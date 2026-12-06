// C ABI for the vendored bpp9000 kernel.
//
// Rust owns task bytes, hashing policy and verdicts; this layer owns the pool
// and the walk. No allocation happens in a compute call, and no secret is
// accepted per call: the epoch seed is bound when the scorer is created.
#include "bpp9000.hpp"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr uint32_t GP_STATUS_OK = 0;
constexpr uint32_t GP_STATUS_ARGUMENT = 1;
constexpr uint32_t GP_STATUS_CONFIG = 2;
constexpr uint32_t GP_STATUS_TASK = 3;
constexpr uint32_t GP_STATUS_NONCE = 4;
constexpr uint32_t GP_STATUS_PARENT = 5;
constexpr uint32_t GP_STATUS_TIMEOUT = 6;
constexpr uint32_t GP_STATUS_INTERNAL = 7;

void write_error(char* error, std::size_t error_len, const char* message) {
    if (error != nullptr && error_len > 0) {
        std::snprintf(error, error_len, "%s", message);
    }
}

}  // namespace

extern "C" {

struct gp_scorer {
    std::unique_ptr<gp::Engine> engine;
};

struct gp_config {
    uint32_t advance_threshold;
    uint32_t population;
    uint32_t solution_threshold;
    uint32_t shift_limit;
};

struct gp_result {
    uint32_t status;
    uint32_t reason;
    uint32_t error;
    uint32_t shift;
    uint32_t valid;
    uint32_t ann_len;
    uint8_t ann_digest[32];
};

uint32_t gp_scorer_ann_size(void) { return static_cast<uint32_t>(gp::ANN_BYTES); }

uint32_t gp_pool_bytes(void) { return static_cast<uint32_t>(gp::POOL_BYTES); }

uint32_t gp_pool_build(const uint8_t* seed, uint8_t* pool, std::size_t pool_len) {
    if (seed == nullptr || pool == nullptr || pool_len != gp::POOL_BYTES) {
        return GP_STATUS_ARGUMENT;
    }
    gp::build_pool(seed, pool);
    return GP_STATUS_OK;
}

uint32_t gp_k12(const uint8_t* data, std::size_t len, uint8_t* out32) {
    if (out32 == nullptr || (data == nullptr && len != 0)) {
        return GP_STATUS_ARGUMENT;
    }
    gp::k12_digest(data, len, out32, 32);
    return GP_STATUS_OK;
}

uint32_t gp_ann_digest(const uint8_t* ann, std::size_t len, uint8_t* out32) {
    if (ann == nullptr || out32 == nullptr || len != gp::ANN_BYTES) {
        return GP_STATUS_ARGUMENT;
    }
    gp::k12_digest(ann, len, out32, 32);
    return GP_STATUS_OK;
}

int32_t gp_avx2_available(void) { return gp::avx2_available() ? 1 : 0; }

gp_scorer* gp_scorer_new(const uint8_t* seed, const uint8_t* task, std::size_t task_len,
                         const gp_config* config, int32_t engine_kind, const uint8_t* pool,
                         std::size_t pool_len, char* error, std::size_t error_len) {
    if (seed == nullptr || (task == nullptr && task_len != 0)) {
        write_error(error, error_len, "seed and task bytes are required");
        return nullptr;
    }
    if (pool != nullptr && pool_len != gp::POOL_BYTES) {
        write_error(error, error_len, "shared pool length does not match this build");
        return nullptr;
    }
    if (pool == nullptr && pool_len != 0) {
        write_error(error, error_len, "shared pool bytes are required with a length");
        return nullptr;
    }
    gp::Config effective{};
    if (config == nullptr) {
        effective.advance_threshold = gp::ADVANCE_THRESHOLD;
        effective.population = gp::POPULATION;
        effective.solution_threshold = gp::SOLUTION_THRESHOLD;
        effective.shift_limit = gp::SHIFT_CAP;
    } else {
        effective.advance_threshold = config->advance_threshold;
        effective.population = config->population;
        effective.solution_threshold = config->solution_threshold;
        effective.shift_limit = config->shift_limit;
    }
    std::string config_error;
    if (!gp::config_is_valid(effective, &config_error)) {
        write_error(error, error_len, config_error.c_str());
        return nullptr;
    }
    gp::EngineKind kind = gp::EngineKind::Scalar;
    if (engine_kind == 2) {
        kind = gp::EngineKind::Avx2;
    } else if (engine_kind != 0 && engine_kind != 1) {
        write_error(error, error_len, "unknown engine kind");
        return nullptr;
    }
    try {
        auto handle = std::make_unique<gp_scorer>();
        handle->engine = std::make_unique<gp::Engine>(seed, kind, effective, pool);
        if (task != nullptr) {
            std::string task_error;
            if (!handle->engine->load_task_bytes(task, task_len, &task_error)) {
                write_error(error, error_len, task_error.c_str());
                return nullptr;
            }
        }
        return handle.release();
    } catch (const std::exception& ex) {
        write_error(error, error_len, ex.what());
        return nullptr;
    } catch (...) {
        write_error(error, error_len, "native scorer initialisation failed");
        return nullptr;
    }
}

void gp_scorer_free(gp_scorer* handle) { delete handle; }

uint32_t gp_scorer_load_targets(gp_scorer* handle, const uint8_t* targets,
                                std::size_t count) {
    if (handle == nullptr || (targets == nullptr && count != 0)) {
        return GP_STATUS_ARGUMENT;
    }
    std::string error;
    if (!handle->engine->load_targets(targets, count, &error)) {
        return GP_STATUS_TASK;
    }
    return GP_STATUS_OK;
}

int32_t gp_scorer_kernel(const gp_scorer* handle) {
    return handle->engine->kind() == gp::EngineKind::Avx2 ? 2 : 1;
}

uint32_t gp_scorer_config_read(const gp_scorer* handle, gp_config* out) {
    if (out == nullptr) {
        return GP_STATUS_ARGUMENT;
    }
    const gp::Config& config = handle->engine->config();
    out->advance_threshold = config.advance_threshold;
    out->population = config.population;
    out->solution_threshold = config.solution_threshold;
    out->shift_limit = config.shift_limit;
    return GP_STATUS_OK;
}

uint32_t gp_scorer_is_canonical(const uint8_t* nonce, int32_t ant) {
    if (nonce == nullptr) {
        return GP_STATUS_ARGUMENT;
    }
    return gp::is_canonical_nonce(nonce, ant != 0) ? 1 : 0;
}

uint32_t gp_scorer_root(gp_scorer* handle, const uint8_t* pubkey, uint8_t* ann_out,
                        uint8_t* digest_out) {
    if (handle == nullptr || pubkey == nullptr || (ann_out == nullptr && digest_out == nullptr)) {
        return GP_STATUS_ARGUMENT;
    }
    gp::Ann ann;
    handle->engine->derive_root_ann(pubkey, ann);
    if (ann_out != nullptr) {
        std::memcpy(ann_out, &ann, sizeof(ann));
    }
    if (digest_out != nullptr) {
        gp::k12_digest(reinterpret_cast<const uint8_t*>(&ann), sizeof(ann), digest_out, 32);
    }
    return GP_STATUS_OK;
}

// Root LUT digest for a population this build does not walk (used to replay the
// Qiner P=64 root vectors). Derivation is the reference one draw + % 3.
uint32_t gp_scorer_root_digest_population(gp_scorer* handle, const uint8_t* pubkey,
                                          uint32_t population, uint8_t* digest_out) {
    if (handle == nullptr || pubkey == nullptr || digest_out == nullptr || population == 0 ||
        population > 65536 || population % 16 != 0) {
        return GP_STATUS_ARGUMENT;
    }
    uint8_t root_hash[32];
    gp::k12_digest(pubkey, 32, root_hash, 32);
    const std::size_t lut_len = static_cast<std::size_t>(population) * gp::LUT_SIZE;
    const std::size_t start_len = population;
    const std::size_t wire_len = static_cast<std::size_t>(population) * gp::NEIGHBORS * 8;
    std::vector<uint8_t> material(lut_len + start_len + wire_len);
    gp::random2(root_hash, handle->engine->pool_data(), material.data(), material.size());
    for (std::size_t i = 0; i < lut_len; ++i) {
        material[i] = static_cast<uint8_t>(material[i] % 3);
    }
    gp::k12_digest(material.data(), lut_len, digest_out, 32);
    return GP_STATUS_OK;
}

static uint32_t run_standalone(gp_scorer* handle, const uint8_t* pubkey, const uint8_t* nonce,
                               uint8_t* ann_out, std::size_t ann_cap, gp_result* result) {
    if (handle == nullptr || pubkey == nullptr || nonce == nullptr || result == nullptr) {
        return GP_STATUS_ARGUMENT;
    }
    if (ann_out != nullptr && ann_cap < gp::ANN_BYTES) {
        return GP_STATUS_ARGUMENT;
    }
    std::memset(result, 0, sizeof(*result));
    gp::Ann ann;
    const gp::Rating rating = handle->engine->compute_score(pubkey, nonce, &ann);
    result->error = rating.error;
    result->shift = rating.shift;
    result->valid = rating.valid() ? 1 : 0;
    result->ann_len = static_cast<uint32_t>(gp::ANN_BYTES);
    gp::k12_digest(reinterpret_cast<const uint8_t*>(&ann), sizeof(ann), result->ann_digest, 32);
    if (ann_out != nullptr) {
        std::memcpy(ann_out, &ann, sizeof(ann));
    }
    if (!rating.valid()) {
        result->status = GP_STATUS_TIMEOUT;
        result->reason = GP_STATUS_TIMEOUT;
        return GP_STATUS_TIMEOUT;
    }
    return GP_STATUS_OK;
}

uint32_t gp_scorer_score(gp_scorer* handle, const uint8_t* pubkey, const uint8_t* nonce,
                         uint8_t* ann_out, std::size_t ann_cap, gp_result* result) {
    return run_standalone(handle, pubkey, nonce, ann_out, ann_cap, result);
}

uint32_t gp_scorer_score_from_parent(gp_scorer* handle, const uint8_t* parent_ann,
                                     std::size_t parent_len, uint32_t parent_shift,
                                     uint32_t limit, const uint8_t* pubkey, const uint8_t* nonce,
                                     const uint8_t* anchor, uint8_t* ann_out, std::size_t ann_cap,
                                     gp_result* result) {
    if (handle == nullptr || parent_ann == nullptr || pubkey == nullptr || nonce == nullptr ||
        anchor == nullptr || result == nullptr) {
        return GP_STATUS_ARGUMENT;
    }
    if (ann_out != nullptr && ann_cap < gp::ANN_BYTES) {
        return GP_STATUS_ARGUMENT;
    }
    std::memset(result, 0, sizeof(*result));
    if (parent_len != gp::ANN_BYTES) {
        result->status = GP_STATUS_PARENT;
        result->reason = GP_STATUS_PARENT;
        return GP_STATUS_PARENT;
    }
    if (!gp::is_canonical_nonce(nonce, true)) {
        result->status = GP_STATUS_NONCE;
        result->reason = GP_STATUS_NONCE;
        return GP_STATUS_NONCE;
    }
    if (limit > gp::SHIFT_CAP || parent_shift > limit) {
        result->status = GP_STATUS_ARGUMENT;
        result->reason = GP_STATUS_ARGUMENT;
        return GP_STATUS_ARGUMENT;
    }
    gp::Ann parent;
    std::memcpy(&parent, parent_ann, sizeof(parent));
    gp::Ann ann;
    const gp::Rating rating = handle->engine->compute_score_from_parent(
        parent, parent_shift, pubkey, nonce, anchor, limit, &ann);
    result->error = rating.error;
    result->shift = rating.shift;
    result->valid = rating.valid() ? 1 : 0;
    result->ann_len = static_cast<uint32_t>(gp::ANN_BYTES);
    gp::k12_digest(reinterpret_cast<const uint8_t*>(&ann), sizeof(ann), result->ann_digest, 32);
    if (ann_out != nullptr) {
        std::memcpy(ann_out, &ann, sizeof(ann));
    }
    if (!rating.valid()) {
        result->status = GP_STATUS_TIMEOUT;
        result->reason = GP_STATUS_TIMEOUT;
        return GP_STATUS_TIMEOUT;
    }
    return GP_STATUS_OK;
}

uint32_t gp_scorer_parent_rating(gp_scorer* handle, const uint8_t* parent_ann,
                                     std::size_t parent_len, uint32_t parent_shift,
                                     uint32_t limit, gp_result* result) {
    if (handle == nullptr || parent_ann == nullptr || result == nullptr) {
        return GP_STATUS_ARGUMENT;
    }
    std::memset(result, 0, sizeof(*result));
    if (parent_len != gp::ANN_BYTES) {
        result->status = GP_STATUS_PARENT;
        result->reason = GP_STATUS_PARENT;
        return GP_STATUS_PARENT;
    }
    if (limit > gp::SHIFT_CAP || parent_shift > limit) {
        result->status = GP_STATUS_ARGUMENT;
        result->reason = GP_STATUS_ARGUMENT;
        return GP_STATUS_ARGUMENT;
    }
    gp::Ann parent;
    std::memcpy(&parent, parent_ann, sizeof(parent));
    const gp::Rating rating =
        handle->engine->rating_from_parent(parent, parent_shift, limit);
    result->error = rating.error;
    result->shift = rating.shift;
    result->valid = rating.valid() ? 1 : 0;
    return rating.valid() ? GP_STATUS_OK : GP_STATUS_TIMEOUT;
}

}  // extern "C"
