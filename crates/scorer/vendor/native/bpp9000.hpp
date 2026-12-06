// bpp9000 production scoring kernel.
//
// This is a clean-room port of the walk defined by Qubic's reference scorer
// (Qiner/src/score_bpp9000.h, rating.h, task_file.h, score_common.h) at the
// production parameters. The K12/Keccak permutation is vendored verbatim from
// Qiner/src/K12AndKeyUtil.h; see NOTICE.md for the upstream licence.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace gp {

// Production bpp9000 parameters (public_settings.h / score_bpp9000.h defaults).
constexpr unsigned POPULATION = 1024;
constexpr unsigned NEIGHBORS = 3;
constexpr unsigned LUT_SIZE = 27;  // 3^3
constexpr unsigned SEQUENCE_LENGTH = 24 * 365 + 24 * 7;  // 8928
constexpr unsigned WINDOW_WIDTH = 24 * 365;               // 8760
constexpr unsigned SHIFT_CAP = 24 * 7;                    // 168
constexpr unsigned MUTATIONS = 1000;
constexpr unsigned MAX_CHANGES_PER_STEP = 10;
constexpr unsigned MAX_TICKS = 100000;
constexpr unsigned ADVANCE_THRESHOLD = 3504;
constexpr unsigned SOLUTION_THRESHOLD = 4350;
constexpr unsigned INPUT_NEURONS = 18;
constexpr unsigned OUTPUT_NEURONS = 1;

constexpr std::size_t LINKS = POPULATION * NEIGHBORS;
constexpr std::size_t NEURON_COUNT = POPULATION;
constexpr std::size_t LUT_CELLS = NEURON_COUNT * LUT_SIZE;
constexpr std::size_t MUTATION_SEEDS = MUTATIONS * MAX_CHANGES_PER_STEP;
constexpr std::size_t ROOT_BYTES = LUT_CELLS + NEURON_COUNT + LINKS * sizeof(uint64_t);  // 53248
constexpr std::size_t ANN_BYTES = LINKS * sizeof(uint16_t) + NEURON_COUNT + LUT_CELLS;    // 34816

// Pool geometry from score_common.h: 2^32+64 bits drawn 200 bytes at a time.
constexpr std::size_t POOL_VEC_SIZE = (((1ULL << 32) + 64) >> 3);
constexpr std::size_t POOL_BYTES = (POOL_VEC_SIZE + 200 - 1) / 200 * 200;  // 536871000

constexpr uint32_t INVALID_ERROR = 0xFFFFFFFFu;
constexpr uint8_t TRIT_UNKNOWN = 2;

constexpr uint8_t MODE_START = 1;
constexpr uint8_t MODE_WIRING = 2;
constexpr uint8_t MODE_LUT = 3;

// Exchanged form of a network. Byte layout matches the reference struct (no padding).
struct Ann {
    uint16_t neighbor[LINKS];
    uint8_t initial[NEURON_COUNT];
    uint8_t lut[LUT_CELLS];
};

struct Rating {
    uint32_t error;
    uint32_t shift;

    bool valid() const { return error != INVALID_ERROR; }
    bool is_better_than(const Rating& other) const {
        if (shift != other.shift) {
            return shift > other.shift;
        }
        return error < other.error;
    }
    bool is_not_worse_than(const Rating& other) const { return !other.is_better_than(*this); }
    bool error_worse_or_equal(const Rating& other) const { return error >= other.error; }
    bool clears_floor(uint32_t threshold) const { return shift > 0 || error <= threshold; }
    static Rating worst() { return Rating{INVALID_ERROR, 0}; }
};

// Epoch/build parameters supplied by the caller. The kernel refuses a set that
// does not match its compiled layout rather than silently substituting one.
struct Config {
    uint32_t advance_threshold;
    uint32_t population;
    uint32_t solution_threshold;
    uint32_t shift_limit;
};

// True when `config` is self-consistent and matches this build.
bool config_is_valid(const Config& config, std::string* error);

enum class EngineKind : int {
    Auto = 0,
    Scalar = 1,
    Avx2 = 2,
};

bool avx2_available();

// K12 one-shot digest.
void k12_digest(const uint8_t* data, std::size_t len, uint8_t* out, std::size_t out_len);

// RNG pool derived from the epoch mining seed (score_common.h generateRandom2Pool).
void build_pool(const uint8_t seed[32], uint8_t* pool);

// random2 draw over a caller-owned pool (score_common.h random2).
void random2(const uint8_t seed[32], const uint8_t* pool, uint8_t* out, std::size_t out_len);

// Nonce predicate, byte-identical to score_bpp9000.h.
bool is_canonical_nonce(const uint8_t nonce[32], bool ant);
unsigned changes_per_step(const uint8_t nonce[32]);
uint8_t mode_of(const uint8_t nonce[32]);

// Per-identity root material drawn from the pubkey seed (padding-free).
struct RootMaterial {
    uint8_t lut[LUT_CELLS];
    uint8_t start[NEURON_COUNT];
    uint64_t wire[LINKS];
};

struct WalkState {
    uint8_t initial[NEURON_COUNT];
    uint32_t wiring[LINKS];
    uint8_t lut[LUT_CELLS];
};

class Engine {
public:
    // `kind` selects the tick kernel; Auto picks AVX2 when the CPU supports it.
    // When `shared_pool` is non-null it must point at POOL_BYTES built by
    // `build_pool` for this seed, and it must outlive the Engine; the caller
    // then avoids the per-instance 536 MB pool build. Null keeps ownership.
    Engine(const uint8_t seed[32], EngineKind kind, const Config& config,
           const uint8_t* shared_pool = nullptr);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    // Load and hash-verify the unified task file, keeping the target column.
    bool load_task(const std::string& path, std::string* error);
    // Same verification and target parsing, from an in-memory task file.
    bool load_task_bytes(const uint8_t* bytes, std::size_t len, std::string* error);
    // Load targets from memory (one byte per target, count <= SEQUENCE_LENGTH).
    bool load_targets(const uint8_t* targets, std::size_t count, std::string* error);

    EngineKind kind() const { return kind_; }
    const char* kernel_name() const;
    const Config& config() const { return config_; }
    uint32_t control_index() const { return control_; }
    uint32_t output_index() const { return output_; }
    const uint8_t* targets() const { return targets_.data(); }

    // Root network for one identity.
    void derive_root_ann(const uint8_t pubkey[32], Ann& out);
    void derive_root_ann_digest(const uint8_t pubkey[32], uint8_t digest[32]);

    // Standalone walk: root from pubkey, K = 0.
    Rating compute_score(const uint8_t pubkey[32], const uint8_t nonce[32], Ann* best_ann);
    // Ant walk: inherit parentAnn, parentShift, child's own seeds and anchor.
    Rating compute_score_from_parent(const Ann& parent, uint32_t parent_shift,
                                     const uint8_t pubkey[32], const uint8_t nonce[32],
                                     const uint8_t anchor[32], uint32_t limit, Ann* best_ann);
    // Parent re-rated on this engine's current targets, from its recorded shift.
    Rating rating_from_parent(const Ann& parent, uint32_t parent_shift, uint32_t limit);

    // Number of neuron ticks executed since construction (for benchmarks).
    uint64_t ticks() const { return ticks_; }

    // Scoring scratch and state, public for the tick kernels.
    const uint8_t* pool_data() const { return pool_data_; }
    // Four bytes of pad let the AVX2 gather read a 32-bit window past the end.
    uint8_t neuron_out[NEURON_COUNT + 8];
    uint8_t neuron_prev[NEURON_COUNT + 8];
    uint32_t control_ = 0;
    uint32_t output_ = 0;

    WalkState cur;
    WalkState prev;
    WalkState best;

    uint64_t mutation_seed[MUTATION_SEEDS];

    uint64_t shift = 0;
    uint64_t shift_limit = SHIFT_CAP;

    // AVX2 scratch: per-neighbour index arrays and the 27-entry LUT packed
    // as 2-bit fields into one u64 per neuron.
    uint32_t avx_slot[3][NEURON_COUNT];
    uint64_t avx_packed_lut[NEURON_COUNT];

    uint64_t ticks_ = 0;

private:
    EngineKind kind_;
    Config config_;
    std::vector<uint8_t> targets_;
    // Owned epoch pool when no shared pool was bound.
    std::vector<uint8_t> owned_pool_;
    const uint8_t* pool_data_ = nullptr;
    void derive_control_output(const uint8_t digest[32]);
    void apply_root_material(const RootMaterial& root);
    void derive_root_material(const uint8_t seed[32], RootMaterial& root);
    void derive_mutation_seeds(const uint8_t pubkey[32], const uint8_t nonce[32],
                               const uint8_t* anchor_tick_digest);
    void mutation_seeds_into(const uint8_t pubkey[32], const uint8_t nonce[32],
                             const uint8_t* anchor_tick_digest);
    Rating advance_shift();
    // Advance until a frame exceeds the advance threshold, stopping a frame
    // as soon as it is guaranteed worse than `rival`. Returns Rating::worst()
    // when the walk was abandoned; the caller rolls the network back exactly
    // as it would for any rejected mutation.
    Rating advance_shift_against(const Rating& rival);
    Rating compute_from_current(unsigned L, uint64_t K, uint8_t mode);
    void mutate(uint8_t mode, uint64_t seed_value);
    void snapshot_prev();
    void rollback_prev();
    void snapshot_best();
    void apply_best(Ann* out);
    void expand(const Ann& ann);
};

// Frame kernels: run the reference score() loop (synchronous ticks, control
// emit gate, graded frame) and return the failure count. Both increment
// engine.ticks_ once per neuron update.
unsigned score_frame_scalar(Engine& engine);
unsigned score_frame_avx2(Engine& engine);

}  // namespace gp
