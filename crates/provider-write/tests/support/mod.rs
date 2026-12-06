//! A tiny raw HTTP/1.1 keep-alive mock provider for tests that need to observe
//! TCP connections (wiremock hides the connection pool).
#![allow(dead_code)]

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};

pub const VERDICT: &str = concat!(
    r#"{"mode":"live","dedupId":"ant-00000000000000ff","status":"accepted","#,
    r#""verdict":"accepted","verdictCode":0,"epoch":242,"receivedTick":92900012,"hosted":true}"#
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every request returns the accepted verdict.
    AlwaysOk,
    /// Requests alternate between `503` and the accepted verdict (per-process
    /// request index), so a retried submit always ends in success.
    FailThenOk,
    /// The first request is dropped without a response; later requests succeed.
    DropThenOk,
    /// The request is read and then the connection is left open without a
    /// response until the client gives up.
    Hang,
}

#[derive(Default)]
struct Stats {
    accepted: AtomicUsize,
    requests: AtomicUsize,
    bodies: Mutex<Vec<Vec<u8>>>,
}

pub struct MockProvider {
    addr: SocketAddr,
    stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
}

impl MockProvider {
    pub fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock provider");
        let addr = listener.local_addr().expect("mock provider address");
        let stats = Arc::new(Stats::default());
        let stop = Arc::new(AtomicBool::new(false));

        let accepted = Arc::clone(&stats);
        let stopping = Arc::clone(&stop);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                if stopping.load(Ordering::Relaxed) {
                    break;
                }
                accepted.accepted.fetch_add(1, Ordering::Relaxed);
                let stats = Arc::clone(&accepted);
                thread::spawn(move || serve(stream, mode, stats));
            }
        });

        Self { addr, stats, stop }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Accepted TCP connections since start.
    pub fn accepted(&self) -> usize {
        self.stats.accepted.load(Ordering::Relaxed)
    }

    /// HTTP requests read (fully, including the body) since start.
    pub fn requests(&self) -> usize {
        self.stats.requests.load(Ordering::Relaxed)
    }

    pub fn bodies(&self) -> Vec<Vec<u8>> {
        self.stats.bodies.lock().expect("bodies lock").clone()
    }
}

impl Drop for MockProvider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wake the blocking `accept` so the listener thread can observe `stop`.
        let _ = TcpStream::connect(self.addr);
    }
}

fn serve(mut stream: TcpStream, mode: Mode, stats: Arc<Stats>) {
    let _ = stream.set_nodelay(true);
    let mut pending = Vec::new();
    let mut scratch = [0u8; 8192];

    loop {
        let Some(header_end) = read_until(&mut stream, &mut pending, &mut scratch, b"\r\n\r\n")
        else {
            return;
        };
        let head_len = header_end + 4;
        let content_length = content_length(&pending[..head_len]);
        let total = head_len + content_length;
        while pending.len() < total {
            match stream.read(&mut scratch) {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&scratch[..n]),
            }
        }

        let body = pending[header_end + 4..total].to_vec();
        pending.drain(..total);
        let index = stats.requests.fetch_add(1, Ordering::Relaxed);
        stats.bodies.lock().expect("bodies lock").push(body);

        let response = match mode {
            Mode::AlwaysOk => Some(("200 OK", VERDICT)),
            Mode::FailThenOk if index.is_multiple_of(2) => {
                Some(("503 Service Unavailable", r#"{"title":"busy"}"#))
            }
            Mode::FailThenOk => Some(("200 OK", VERDICT)),
            Mode::DropThenOk if index == 0 => return,
            Mode::DropThenOk => Some(("200 OK", VERDICT)),
            Mode::Hang => {
                // Wait for the client to close the connection after its timeout.
                let mut byte = [0u8; 1];
                let _ = stream.read(&mut byte);
                return;
            }
        };
        let Some((status, body)) = response else {
            return;
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
    }
}

fn read_until(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    scratch: &mut [u8],
    needle: &[u8],
) -> Option<usize> {
    loop {
        if let Some(position) = find(pending, needle) {
            return Some(position);
        }
        match stream.read(scratch) {
            Ok(0) | Err(_) => return None,
            Ok(n) => pending.extend_from_slice(&scratch[..n]),
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().unwrap_or(0);
        }
    }
    0
}
