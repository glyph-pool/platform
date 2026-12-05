// AVX2 bpp9000 tick kernel.
//
// Same walk as the scalar oracle: a synchronous update of all 1024 neurons,
// each reading its three wiring targets from the previous trit state and
// indexing its own 27-entry LUT. Sixteen neurons are updated per iteration:
// three byte gathers fetch the neighbour trits, and the LUT result is read
// from a 2-bit-packed u64 per neuron with variable 64-bit shifts.
#include "bpp9000.hpp"

#include <cstring>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>

#pragma GCC push_options
#pragma GCC target("avx2")

namespace gp {
namespace {

inline void build_caches(Engine& engine) {
    for (std::size_t n = 0; n < NEURON_COUNT; ++n) {
        engine.avx_slot[0][n] = engine.cur.wiring[n * 3 + 0];
        engine.avx_slot[1][n] = engine.cur.wiring[n * 3 + 1];
        engine.avx_slot[2][n] = engine.cur.wiring[n * 3 + 2];
        uint64_t packed = 0;
        for (std::size_t e = 0; e < LUT_SIZE; ++e) {
            packed |= static_cast<uint64_t>(engine.cur.lut[n * LUT_SIZE + e] & 3) << (2 * e);
        }
        engine.avx_packed_lut[n] = packed;
    }
    engine.neuron_prev[NEURON_COUNT] = 2;
    engine.neuron_prev[NEURON_COUNT + 1] = 2;
    engine.neuron_prev[NEURON_COUNT + 2] = 2;
    engine.neuron_prev[NEURON_COUNT + 3] = 2;
    engine.neuron_out[NEURON_COUNT] = 2;
    engine.neuron_out[NEURON_COUNT + 1] = 2;
    engine.neuron_out[NEURON_COUNT + 2] = 2;
    engine.neuron_out[NEURON_COUNT + 3] = 2;
}

// Eight source trits, one per 32-bit lane.
inline __m256i gather_slot(const uint8_t* prev, const uint32_t* idx) {
    const __m256i raw = _mm256_i32gather_epi32(
        reinterpret_cast<const int*>(prev),
        _mm256_loadu_si256(reinterpret_cast<const __m256i*>(idx)), 1);
    return _mm256_and_si256(raw, _mm256_set1_epi32(0xFF));
}

// 2 * (t0 + 3*t1 + 9*t2): the entry's bit offset in the neuron's packed word.
inline __m256i lut_bit_offset(__m256i t0, __m256i t1, __m256i t2) {
    const __m256i a = _mm256_add_epi32(t1, _mm256_slli_epi32(t1, 1));
    const __m256i b = _mm256_add_epi32(t2, _mm256_slli_epi32(t2, 3));
    return _mm256_slli_epi32(_mm256_add_epi32(t0, _mm256_add_epi32(a, b)), 1);
}

// Eight LUT entries at `offset` (bit offsets), each in the low byte of a lane.
inline __m256i read_packed_lut(const uint64_t* lut, __m256i offset) {
    const __m256i entry_mask = _mm256_set1_epi64x(3);
    const __m256i words_lo = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(lut));
    const __m256i words_hi = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(lut + 4));
    const __m256i lo = _mm256_and_si256(
        _mm256_srlv_epi64(words_lo,
                          _mm256_cvtepu32_epi64(_mm256_castsi256_si128(offset))),
        entry_mask);
    const __m256i hi = _mm256_and_si256(
        _mm256_srlv_epi64(words_hi,
                          _mm256_cvtepu32_epi64(_mm256_extracti128_si256(offset, 1))),
        entry_mask);
    return _mm256_permutevar8x32_epi32(
        _mm256_blend_epi32(lo, _mm256_slli_epi64(hi, 32), 0xAA),
        _mm256_setr_epi32(0, 2, 4, 6, 1, 3, 5, 7));
}

inline void store_eight(uint8_t* out, __m256i v) {
    const __m128i lo = _mm256_castsi256_si128(v);
    const __m128i hi = _mm256_extracti128_si256(v, 1);
    const __m128i packed16 = _mm_packus_epi32(lo, hi);
    const __m128i packed8 = _mm_packus_epi16(packed16, packed16);
    _mm_storel_epi64(reinterpret_cast<__m128i*>(out), packed8);
}

inline void tick_avx2(Engine& engine) {
    std::memcpy(engine.neuron_prev, engine.neuron_out, NEURON_COUNT);
    for (std::size_t n = 0; n < NEURON_COUNT; n += 16) {
        const __m256i a0 = gather_slot(engine.neuron_prev, engine.avx_slot[0] + n);
        const __m256i a1 = gather_slot(engine.neuron_prev, engine.avx_slot[1] + n);
        const __m256i a2 = gather_slot(engine.neuron_prev, engine.avx_slot[2] + n);
        const __m256i b0 = gather_slot(engine.neuron_prev, engine.avx_slot[0] + n + 8);
        const __m256i b1 = gather_slot(engine.neuron_prev, engine.avx_slot[1] + n + 8);
        const __m256i b2 = gather_slot(engine.neuron_prev, engine.avx_slot[2] + n + 8);
        store_eight(engine.neuron_out + n,
                    read_packed_lut(engine.avx_packed_lut + n,
                                    lut_bit_offset(a0, a1, a2)));
        store_eight(engine.neuron_out + n + 8,
                    read_packed_lut(engine.avx_packed_lut + n + 8,
                                    lut_bit_offset(b0, b1, b2)));
    }
}

}  // namespace

unsigned score_frame_avx2(Engine& engine) {
    build_caches(engine);
    std::memcpy(engine.neuron_out, engine.cur.initial, NEURON_COUNT);

    unsigned failures = 0;
    uint64_t counter = 0;
    uint64_t ticks = 0;
    const uint64_t limit = engine.shift + WINDOW_WIDTH;
    const uint32_t control = engine.control_;
    const uint32_t output = engine.output_;
    const uint8_t* targets = engine.targets();

    while (counter < limit) {
        if (++ticks >= MAX_TICKS) {
            engine.ticks_ += ticks;
            return INVALID_ERROR;
        }
        tick_avx2(engine);
        if (engine.neuron_out[control] != TRIT_UNKNOWN) {
            if (counter >= engine.shift && engine.neuron_out[output] != targets[counter]) {
                ++failures;
            }
            ++counter;
        }
    }
    engine.ticks_ += ticks;
    return failures;
}

}  // namespace gp

#pragma GCC pop_options

#else

namespace gp {
unsigned score_frame_avx2(Engine& engine) { return score_frame_scalar(engine); }
}  // namespace gp

#endif
