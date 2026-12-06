//! In-process admission controls: token buckets, session counts, replay
//! idempotency and per-submission single flight.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A monotone token bucket. Time is passed in so tests and request handlers
/// use one clock reading per decision.
pub struct TokenBucket {
    capacity: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u32, per_sec: f64, now: Instant) -> Self {
        Self {
            capacity: f64::from(capacity.max(1)),
            per_sec,
            tokens: f64::from(capacity.max(1)),
            last: now,
        }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.per_sec).min(self.capacity);
            self.last = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedVerdict {
    pub accepted: bool,
    pub submission_id: Option<String>,
    pub reason: Option<String>,
}

/// Terminal, bounded replay cache keyed by `(lease_id, nonce)`. A duplicate
/// submission returns the first verdict instead of asking the gateway twice,
/// which keeps client retries idempotent while bound both in count and age.
pub struct ReplayCache<K> {
    capacity: usize,
    ttl: Duration,
    entries: HashMap<K, (Instant, CachedVerdict)>,
    order: VecDeque<(K, Instant)>,
}

impl<K> ReplayCache<K>
where
    K: Eq + Hash + Clone,
{
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn get(&mut self, key: &K, now: Instant) -> Option<CachedVerdict> {
        let (stored_at, verdict) = self.entries.get(key)?;
        if now.saturating_duration_since(*stored_at) > self.ttl {
            self.entries.remove(key);
            return None;
        }
        Some(verdict.clone())
    }

    pub fn insert(&mut self, key: K, verdict: CachedVerdict, now: Instant) {
        self.prune(now);
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.capacity {
                let Some((oldest, stored_at)) = self.order.pop_front() else {
                    break;
                };
                if let Some((at, _)) = self.entries.get(&oldest) {
                    if *at == stored_at {
                        self.entries.remove(&oldest);
                    }
                }
            }
        }
        // Always push an order entry. A refreshed key leaves its old timestamp
        // behind; `prune` checks the map's timestamp before evicting, so the
        // stale order entry cannot drop live data.
        self.order.push_back((key.clone(), now));
        self.entries.insert(key, (now, verdict));
    }

    fn prune(&mut self, now: Instant) {
        while let Some((key, stored_at)) = self.order.front() {
            if now.saturating_duration_since(*stored_at) <= self.ttl {
                break;
            }
            let expired_key = key.clone();
            let expired_at = *stored_at;
            self.order.pop_front();
            if let Some((at, _)) = self.entries.get(&expired_key) {
                if *at == expired_at {
                    self.entries.remove(&expired_key);
                }
            }
        }
    }
}

/// Serializes work for one key. Duplicate submissions wait for the first
/// gateway call, then read its cached verdict instead of starting another.
#[derive(Clone, Default)]
pub struct KeyedFlight {
    inner: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
}

pub struct FlightGuard {
    flights: KeyedFlight,
    key: String,
    semaphore: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl KeyedFlight {
    pub async fn acquire(&self, key: String) -> FlightGuard {
        let semaphore = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(1)))
                .clone()
        };
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .expect("flight semaphore is never closed");
        FlightGuard {
            flights: self.clone(),
            key,
            semaphore,
            permit: Some(permit),
        }
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut inner = self
            .flights
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Arc::strong_count(&self.semaphore) == 2 {
            inner.remove(&self.key);
        }
    }
}

/// Connection and per-token counts. The global and per-IP caps are checked
/// before the upgrade; the token cap is checked once authentication succeeds.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<SessionCounts>>,
    max_sessions: usize,
    max_per_ip: usize,
    max_per_token: usize,
}

#[derive(Default)]
struct SessionCounts {
    total: usize,
    by_ip: HashMap<String, usize>,
    by_token: HashMap<String, usize>,
}

pub struct SessionGuard {
    registry: SessionRegistry,
    ip: Option<String>,
    token: Option<String>,
}

impl SessionRegistry {
    pub fn new(max_sessions: usize, max_per_ip: usize, max_per_token: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SessionCounts::default())),
            max_sessions: max_sessions.max(1),
            max_per_ip: max_per_ip.max(1),
            max_per_token: max_per_token.max(1),
        }
    }

    pub fn try_open(&self, ip: Option<&str>) -> Option<SessionGuard> {
        let mut counts = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if counts.total >= self.max_sessions {
            return None;
        }
        if let Some(ip) = ip {
            let current = counts.by_ip.get(ip).copied().unwrap_or(0);
            if current >= self.max_per_ip {
                return None;
            }
        }
        counts.total += 1;
        if let Some(ip) = ip {
            *counts.by_ip.entry(ip.to_owned()).or_insert(0) += 1;
        }
        Some(SessionGuard {
            registry: self.clone(),
            ip: ip.map(str::to_owned),
            token: None,
        })
    }

    /// Bind one admitted token to the session. Returns false without binding
    /// when the per-token cap is already reached.
    pub fn bind_token(&self, guard: &mut SessionGuard, token: String) -> bool {
        if guard.token.as_ref() == Some(&token) {
            return true;
        }
        let mut counts = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = counts.by_token.get(&token).copied().unwrap_or(0);
        if current >= self.max_per_token {
            return false;
        }
        *counts.by_token.entry(token.clone()).or_insert(0) += 1;
        guard.token = Some(token);
        true
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut counts = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counts.total = counts.total.saturating_sub(1);
        if let Some(ip) = &self.ip {
            if let Some(value) = counts.by_ip.get_mut(ip) {
                *value = value.saturating_sub(1);
                if *value == 0 {
                    counts.by_ip.remove(ip);
                }
            }
        }
        if let Some(token) = &self.token {
            if let Some(value) = counts.by_token.get_mut(token) {
                *value = value.saturating_sub(1);
                if *value == 0 {
                    counts.by_token.remove(token);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CachedVerdict, ReplayCache, TokenBucket};
    use std::time::{Duration, Instant};

    #[test]
    fn token_bucket_refills_and_caps() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(2, 1.0, start);
        assert!(bucket.take(start));
        assert!(bucket.take(start));
        assert!(!bucket.take(start));
        assert!(bucket.take(start + Duration::from_secs(2)));
    }

    #[test]
    fn replay_cache_expires_and_bounds() {
        let start = Instant::now();
        let verdict = CachedVerdict {
            accepted: true,
            submission_id: Some("c_1".to_owned()),
            reason: None,
        };
        let mut cache = ReplayCache::new(2, Duration::from_secs(10));
        cache.insert(("l", "n1"), verdict.clone(), start);
        assert_eq!(cache.get(&("l", "n1"), start), Some(verdict.clone()));
        cache.insert(("l", "n2"), verdict.clone(), start);
        cache.insert(("l", "n3"), verdict.clone(), start);
        assert_eq!(cache.entries.len(), 2);
        assert!(cache
            .get(&("l", "n1"), start + Duration::from_secs(11))
            .is_none());
    }
}
