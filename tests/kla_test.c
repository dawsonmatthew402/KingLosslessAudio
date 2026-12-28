#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "kla_internal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
        return; \
    } \
} while (0)

typedef struct MemWriteCtx {
    KlaBuf buf;
} MemWriteCtx;

static size_t mw_write(void* ud, const void* data, size_t bytes) {
    MemWriteCtx* m = (MemWriteCtx*)ud;
    return (kla_buf_append(&m->buf, data, bytes) == KLA_OK) ? bytes : 0u;
}

static double now_sec(void) {
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
    }
#endif
    return (double)clock() / (double)CLOCKS_PER_SEC;
}

static void bytes_to_hex(const uint8_t* in, size_t len, char* out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = H[(in[i] >> 4) & 0xFu];
        out[i * 2 + 1] = H[in[i] & 0xFu];
    }
    out[len * 2] = '\0';
}

/* ==================== 1. Hash & CRC32C Vectors ==================== */

static void test_hashes(void) {
    /* CRC32C standard check vector: "123456789" -> 0xE3069283 */
    const char* s = "123456789";
    uint32_t crc = kla_crc32c(0u, s, 9u);
    CHECK(crc == 0xE3069283u, "CRC32C check vector mismatch");

    /* SHA-256("") */
    KlaHasher h;
    uint8_t dig[32];
    uint32_t dlen = 0;
    char hex[65];

    kla_hasher_init(&h, KLA_HASH_SHA256);
    kla_hasher_final(&h, dig, &dlen);
    bytes_to_hex(dig, 32, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "SHA-256 empty vector mismatch");

    /* SHA-256("abc") */
    kla_hasher_init(&h, KLA_HASH_SHA256);
    kla_hasher_update(&h, "abc", 3);
    kla_hasher_final(&h, dig, &dlen);
    bytes_to_hex(dig, 32, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256 abc vector mismatch");

    /* BLAKE3("") official vector */
    kla_hasher_init(&h, KLA_HASH_BLAKE3);
    kla_hasher_final(&h, dig, &dlen);
    bytes_to_hex(dig, 32, hex);
    CHECK(strcmp(hex, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") == 0,
          "BLAKE3 empty vector mismatch");

    /* BLAKE3("abc") */
    kla_hasher_init(&h, KLA_HASH_BLAKE3);
    kla_hasher_update(&h, "abc", 3);
    kla_hasher_final(&h, dig, &dlen);
    bytes_to_hex(dig, 32, hex);
    CHECK(strcmp(hex, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85") == 0,
          "BLAKE3 abc vector mismatch");

    /* BLAKE3 multi-chunk: 1025 bytes of i % 251 (official test vector) */
    uint8_t seq[1025];
    for (size_t i = 0; i < sizeof(seq); ++i) seq[i] = (uint8_t)(i % 251u);
    kla_hasher_init(&h, KLA_HASH_BLAKE3);
    kla_hasher_update(&h, seq, sizeof(seq));
    kla_hasher_final(&h, dig, &dlen);
    bytes_to_hex(dig, 32, hex);
    CHECK(strcmp(hex, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444") == 0,
          "BLAKE3 1025-byte multi-chunk vector mismatch");

    printf("[PASS] CRC32C, SHA-256, and BLAKE3-256 official test vectors\n");
}

/* ==================== 2. Generic Round-Trip Helper ==================== */

static void roundtrip_check(
    const char* name,
    const KlaEncodeConfig* cfg,
    const uint8_t* raw,
    size_t raw_bytes,
    uint32_t frames,
    int check_seek,
    size_t bpf
) {
    MemWriteCtx mw = {0};
    KlaWriteStream ws = { &mw, mw_write, NULL, NULL };
    KlaEncoder* enc = NULL;
    KlaStatus st = kla_encoder_create_stream(ws, cfg, &enc);
    CHECK(st == KLA_OK, name);

    CHECK(kla_encoder_add_tag(enc, "TITLE", name) == KLA_OK, "add_tag TITLE");
    CHECK(kla_encoder_add_tag(enc, "FORMAT", "KingLosslessAudio") == KLA_OK, "add_tag FORMAT");
    CHECK(kla_encoder_write_raw(enc, raw, raw_bytes, frames) == KLA_OK, "write_raw");
    CHECK(kla_encoder_finish(enc) == KLA_OK, "finish");
    kla_encoder_destroy(enc);

    KlaDecoder* dec = NULL;
    CHECK(kla_open_memory(mw.buf.data, mw.buf.len, &dec) == KLA_OK, "open_memory");
    kla_decoder_set_verify(dec, 1, 1);

    CHECK(kla_get_tag_count(dec) == 2u, "tag count");
    CHECK(strcmp(kla_get_tag(dec, 0)->value, name) == 0, "tag value");

    uint8_t* out = (uint8_t*)malloc(raw_bytes + 64u);
    CHECK(out != NULL, "malloc out");
    size_t got_total = 0;
    size_t bytes_total = 0;
    while (1) {
        size_t ob = 0;
        size_t gf = kla_read_raw(dec, out + bytes_total, raw_bytes + 64u - bytes_total, 777u, &ob, &st);
        if (gf == 0) {
            CHECK(st == KLA_ERR_EOF, "expected clean EOF with verified hash");
            break;
        }
        got_total += gf;
        bytes_total += ob;
    }
    CHECK(got_total == frames, "decoded frame count mismatch");
    CHECK(bytes_total == raw_bytes, "decoded byte count mismatch");
    CHECK(memcmp(out, raw, raw_bytes) == 0, "BIT-EXACT MISMATCH!");

    if (check_seek && frames > 16u && bpf > 0) {
        uint64_t targets[4] = { 0, frames / 3u, (frames * 2u) / 3u, frames - 1u };
        if (cfg->sample_type == KLA_SAMPLE_DSD_1BIT) {
            for (int t = 0; t < 4; ++t) targets[t] = (targets[t] / 8u) * 8u;
        }
        for (int t = 0; t < 4; ++t) {
            CHECK(kla_seek_frame(dec, targets[t]) == KLA_OK, "seek_frame");
            CHECK(kla_tell_frame(dec) == targets[t], "tell_frame");
            size_t sf = (cfg->sample_type == KLA_SAMPLE_DSD_1BIT) ? 8u : 1u;
            size_t ob = 0;
            uint8_t sample_out[1024];
            size_t gf = kla_read_raw(dec, sample_out, sizeof(sample_out), sf, &ob, &st);
            CHECK(gf == sf && st == KLA_OK, "read after seek");
            size_t off = (cfg->sample_type == KLA_SAMPLE_DSD_1BIT)
                ? ((size_t)(targets[t] / 8u) * bpf)
                : ((size_t)targets[t] * bpf);
            CHECK(memcmp(sample_out, raw + off, ob) == 0, "seek sample bit-exact mismatch");
        }
    }

    double ratio = (raw_bytes > 0) ? (100.0 * (double)mw.buf.len / (double)raw_bytes) : 0.0;
    printf("[PASS] %-30s raw=%7zuB  kla=%7zuB (%.1f%%)\n", name, raw_bytes, mw.buf.len, ratio);

    free(out);
    kla_close(dec);
    kla_buf_free(&mw.buf);
}

/* ==================== 3. Comprehensive Format Matrix ==================== */

static void test_format_matrix(void) {
    /* A. 24-bit / 384 kHz stereo correlated sine+harmonics (tests M/S + DELTA_BITPACK) */
    {
        uint32_t frames = 20000u;
        size_t bpf = 2u * 3u;
        uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
        for (uint32_t i = 0; i < frames; ++i) {
            double t = (double)i / 384000.0;
            int32_t l = (int32_t)(5000000.0 * sin(2.0 * 3.14159265358979 * 1000.0 * t)
                                + 800000.0 * sin(2.0 * 3.14159265358979 * 7000.0 * t));
            int32_t r = (int32_t)(4800000.0 * sin(2.0 * 3.14159265358979 * 1000.0 * t)
                                + 780000.0 * sin(2.0 * 3.14159265358979 * 7000.0 * t) + 123.0);
            kla_write_sample_u64(raw + i * bpf + 0, (uint64_t)(int64_t)l, 3);
            kla_write_sample_u64(raw + i * bpf + 3, (uint64_t)(int64_t)r, 3);
        }
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 384000u;
        cfg.sample_rate_den_u64 = 1u;
        cfg.bit_depth_u64 = 24u;
        cfg.channels_u64 = 2u;
        cfg.total_frames_u64 = frames;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        cfg.padding_bytes = 256u;
        roundtrip_check("S24/384kHz stereo AUTO", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);
        free(raw);
    }

    /* B. 32-bit container holding 24-bit shifted audio (tests SHIFT_PACK / DELTA) */
    {
        uint32_t frames = 8192u;
        size_t bpf = 2u * 4u;
        uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
        uint32_t rng = 0x12345678u;
        for (uint32_t i = 0; i < frames; ++i) {
            rng = rng * 1664525u + 1013904223u;
            int32_t l = (int32_t)(rng & 0xFFFFFF00u);
            rng = rng * 1664525u + 1013904223u;
            int32_t r = (int32_t)(rng & 0xFFFFFF00u);
            kla_store_u32_le(raw + i * bpf + 0, (uint32_t)l);
            kla_store_u32_le(raw + i * bpf + 4, (uint32_t)r);
        }
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 192000u;
        cfg.bit_depth_u64 = 32u;
        cfg.channels_u64 = 2u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_SHA256;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("S32 (24b wasted) noise AUTO", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);
        free(raw);
    }

    /* C. Constant / pure silence block (tests CONST) */
    {
        uint32_t frames = 16384u;
        size_t bpf = 2u * 4u;
        uint8_t* raw = (uint8_t*)calloc(frames, bpf);
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 768000u;
        cfg.bit_depth_u64 = 32u;
        cfg.channels_u64 = 2u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("S32/768kHz silence CONST", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);
        free(raw);
    }

    /* D. 64-bit unsigned full-range edge wraparound (tests 57..64-bit BitPack & UB-free zigzag) */
    {
        uint32_t frames = 4096u;
        size_t bpf = 1u * 8u;
        uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
        uint64_t val = 0;
        for (uint32_t i = 0; i < frames; ++i) {
            if (i % 5u == 0) val = UINT64_MAX - i;
            else if (i % 5u == 1) val = i;
            else if (i % 5u == 2) val = (UINT64_C(1) << 63) + (uint64_t)i * 17u;
            else if (i % 5u == 3) val = (UINT64_C(1) << 59) + i;
            else val += (UINT64_C(1) << 60);
            kla_store_u64_le(raw + i * bpf, val);
        }
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_UINT;
        cfg.sample_rate_num_u64 = 1536000u;
        cfg.bit_depth_u64 = 64u;
        cfg.channels_u64 = 1u;
        cfg.strategy = KLA_STRATEGY_DELTA_AGGRESS;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("U64 full-range DELTA", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);
        free(raw);
    }

    /* E. 128-bit PCM + 1 GHz rational sample rate (NO upper ceiling test!) */
    {
        uint32_t frames = 512u;
        size_t bpf = 2u * 16u;
        uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
        for (size_t i = 0; i < (size_t)frames * bpf; ++i) raw[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);

        /* 10^24 Hz represented as 10-byte LE UBIG! (exceeds uint64_t!) */
        uint8_t huge_rate[10] = { 0x00, 0x00, 0x64, 0xA7, 0xB3, 0xB6, 0xE0, 0x0D, 0x00, 0x00 };
        /* Actually 10^24 = 0x0000D3C21BCECCEDA1000000 (10 bytes LE: 00 00 00 A1 ED CC CE 1B C2 D3) */
        huge_rate[0] = 0x00; huge_rate[1] = 0x00; huge_rate[2] = 0x00; huge_rate[3] = 0xA1;
        huge_rate[4] = 0xED; huge_rate[5] = 0xCC; huge_rate[6] = 0xCE; huge_rate[7] = 0x1B;
        huge_rate[8] = 0xC2; huge_rate[9] = 0xD3;

        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_le = huge_rate;
        cfg.sample_rate_num_le_len = sizeof(huge_rate);
        cfg.sample_rate_den_u64 = 1001u;
        cfg.bit_depth_u64 = 128u;
        cfg.channels_u64 = 2u;
        cfg.total_frames_u64 = frames;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("S128 / 10^24:1001Hz UBIG", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);

        /* Verify decimal printing of > 64-bit rate */
        KlaBigUint bu = {0};
        CHECK(kla_biguint_from_le(&bu, huge_rate, sizeof(huge_rate)) == KLA_OK, "biguint_from_le");
        CHECK(bu.fits_u64 == 0, "10^24 must not fit u64");
        char dec[64];
        CHECK(kla_biguint_to_decimal(&bu, dec, sizeof(dec)) == KLA_OK, "biguint_to_decimal");
        CHECK(strcmp(dec, "1000000000000000000000000") == 0, "exact 10^24 decimal check");
        kla_biguint_clear(&bu);
        free(raw);
    }

    /* F. IEEE Float32 preserving -0.0, subnormals, +inf, -inf, and custom NaN payload */
    {
        uint32_t frames = 2048u;
        size_t bpf = 2u * 4u;
        uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
        uint32_t specials[6] = {
            0x80000000u, /* -0.0f */
            0x00000001u, /* smallest subnormal */
            0x7F800000u, /* +inf */
            0xFF800000u, /* -inf */
            0x7FC01234u, /* quiet NaN with payload */
            0x7F800001u  /* signaling NaN with payload */
        };
        for (uint32_t i = 0; i < frames * 2u; ++i) {
            uint32_t bits;
            if (i < 6u) bits = specials[i];
            else {
                float f = (float)sin((double)i * 0.01);
                memcpy(&bits, &f, 4u);
            }
            kla_store_u32_le(raw + i * 4u, bits);
        }
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_FLOAT;
        cfg.sample_rate_num_u64 = 384000u;
        cfg.bit_depth_u64 = 32u;
        cfg.channels_u64 = 2u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("F32 bit-exact NaN/-0.0/sub", &cfg, raw, (size_t)frames * bpf, frames, 1, bpf);
        free(raw);
    }

    /* G. Native DSD256 (11.2896 MHz 1-bit stereo) */
    {
        uint32_t ticks = 65536u; /* 8192 bytes/ch */
        size_t bpf = 2u * 1u;
        size_t raw_bytes = (size_t)(ticks / 8u) * bpf;
        uint8_t* raw = (uint8_t*)malloc(raw_bytes);
        for (size_t i = 0; i < raw_bytes; ++i) raw[i] = (uint8_t)((i * 73u + 0x55u) & 0xFFu);
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_DSD_1BIT;
        cfg.sample_rate_num_u64 = 11289600u;
        cfg.bit_depth_u64 = 1u;
        cfg.channels_u64 = 2u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;
        roundtrip_check("DSD256 / 11.2896MHz 1-bit", &cfg, raw, raw_bytes, ticks, 1, bpf);
        free(raw);
    }
}

/* ==================== 4. Altoleg Fast-Path & Corruption Rejection ==================== */

static void test_altoleg_api_and_corruption(void) {
    uint32_t frames = 4096u;
    size_t bpf = 2u * 3u;
    uint8_t* raw = (uint8_t*)malloc((size_t)frames * bpf);
    int32_t* expect_i32 = (int32_t*)malloc((size_t)frames * 2u * sizeof(int32_t));
    for (uint32_t i = 0; i < frames; ++i) {
        int32_t l = (int32_t)(3000000.0 * sin((double)i * 0.02));
        int32_t r = (int32_t)(2500000.0 * cos((double)i * 0.015));
        expect_i32[i * 2 + 0] = l;
        expect_i32[i * 2 + 1] = r;
        kla_write_sample_u64(raw + i * bpf + 0, (uint64_t)(int64_t)l, 3);
        kla_write_sample_u64(raw + i * bpf + 3, (uint64_t)(int64_t)r, 3);
    }

    MemWriteCtx mw = {0};
    KlaWriteStream ws = { &mw, mw_write, NULL, NULL };
    KlaEncodeConfig cfg = {0};
    cfg.sample_type = KLA_SAMPLE_PCM_SINT;
    cfg.sample_rate_num_u64 = 192000u;
    cfg.bit_depth_u64 = 24u;
    cfg.channels_u64 = 2u;
    cfg.strategy = KLA_STRATEGY_AUTO;
    cfg.hash_alg = KLA_HASH_BLAKE3;
    cfg.write_seek_idx = 1;
    cfg.write_hash = 1;

    KlaEncoder* enc = NULL;
    CHECK(kla_encoder_create_stream(ws, &cfg, &enc) == KLA_OK, "enc create");
    CHECK(kla_encoder_write_raw(enc, raw, (size_t)frames * bpf, frames) == KLA_OK, "enc write");
    CHECK(kla_encoder_finish(enc) == KLA_OK, "enc finish");
    kla_encoder_destroy(enc);

    /* Fast-path i32 read */
    KlaDecoder* dec = NULL;
    CHECK(kla_open_memory(mw.buf.data, mw.buf.len, &dec) == KLA_OK, "open_memory");
    int32_t* got_i32 = (int32_t*)malloc((size_t)frames * 2u * sizeof(int32_t));
    KlaStatus st = KLA_OK;
    size_t got = kla_read_i32(dec, got_i32, frames, &st);
    CHECK(got == frames && st == KLA_OK, "read_i32 count");
    CHECK(memcmp(got_i32, expect_i32, (size_t)frames * 2u * sizeof(int32_t)) == 0, "read_i32 exact match");
    CHECK(kla_verify_hash(dec) == KLA_OK, "explicit verify_hash OK");
    kla_close(dec);

    /* Flip 1 bit in audio block body -> MUST fail CRC32C */
    uint8_t* bad = (uint8_t*)malloc(mw.buf.len);
    memcpy(bad, mw.buf.data, mw.buf.len);
    bad[mw.buf.len / 2u] ^= 0x01u;
    if (kla_open_memory(bad, mw.buf.len, &dec) == KLA_OK) {
        size_t ob = 0;
        (void)kla_read_raw(dec, raw, (size_t)frames * bpf, frames, &ob, &st);
        CHECK(st == KLA_ERR_CRC_MISMATCH, "1-bit corruption must trigger CRC32C mismatch");
        kla_close(dec);
    }

    /* Disable CRC check -> whole-stream BLAKE3 HASH MUST still catch the 1-bit flip */
    CHECK(kla_open_memory(bad, mw.buf.len, &dec) == KLA_OK, "open corrupted with hash check");
    kla_decoder_set_verify(dec, 0, 1);
    size_t ob = 0;
    uint8_t* tmp = (uint8_t*)malloc((size_t)frames * bpf);
    (void)kla_read_raw(dec, tmp, (size_t)frames * bpf, frames, &ob, &st);
    (void)kla_read_raw(dec, tmp, (size_t)frames * bpf, frames, &ob, &st);
    CHECK(st == KLA_ERR_HASH_MISMATCH, "BLAKE3 must catch 1-bit flip even when CRC disabled");
    kla_close(dec);

    free(tmp);
    free(bad);
    free(got_i32);
    free(expect_i32);
    free(raw);
    kla_buf_free(&mw.buf);
    printf("[PASS] Altoleg fast-path i32 read + CRC32C & BLAKE3 1-bit tamper rejection\n");
}

/* ==================== 4B. v0.2 Pipe Streaming + Full Metadata + In-Place Retag ==================== */

typedef struct PipeReadCtx {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
} PipeReadCtx;

static size_t pipe_read_cb(void* ud, void* buf, size_t bytes) {
    PipeReadCtx* p = (PipeReadCtx*)ud;
    size_t avail = p->size - p->pos;
    if (bytes > avail) bytes = avail;
    /* Intentionally return small chunks (<= 113 bytes) to stress partial pipe reads */
    if (bytes > 113u) bytes = 113u;
    if (bytes > 0u) {
        memcpy(buf, p->data + p->pos, bytes);
        p->pos += bytes;
    }
    return bytes;
}

static void test_v02_streaming_and_metadata(void) {
    /* Smooth cubic polynomial + high-rate sine -> tests 3rd-order DELTA_BITPACK */
    const uint32_t frames = 6000u;
    const size_t bpf = 2u * 3u;
    const size_t raw_bytes = (size_t)frames * bpf;
    uint8_t* raw = (uint8_t*)malloc(raw_bytes);
    CHECK(raw != NULL, "malloc v02 raw");
    for (uint32_t i = 0; i < frames; ++i) {
        double t = (double)i / 384000.0;
        int32_t l = (int32_t)(6000000.0 * sin(2.0 * 3.14159265358979 * 300.0 * t));
        int32_t r = (int32_t)(5800000.0 * sin(2.0 * 3.14159265358979 * 300.0 * t + 0.03));
        kla_write_sample_u64(raw + (size_t)i * bpf + 0, (uint64_t)(int64_t)l, 3);
        kla_write_sample_u64(raw + (size_t)i * bpf + 3, (uint64_t)(int64_t)r, 3);
    }

    const uint8_t fake_png[16] = { 0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A, 1,2,3,4,5,6,7,8 };
    const char* lrc = "[00:00.00]KingLosslessAudio Test Line\n[00:05.00]Second Line\n";
    const char* mstr = "ADC=PrismADA8XR;Clock=10MHzRubidium;LUFS=-14.2";

    /* 1) Test non-seekable pipe streaming with BOTH BLAKE3 and SHA-256 */
    KlaHashAlg algs[2] = { KLA_HASH_BLAKE3, KLA_HASH_SHA256 };
    for (int a = 0; a < 2; ++a) {
        MemWriteCtx mw = {0};
        KlaWriteStream ws = { &mw, mw_write, NULL, NULL };
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 384000u;
        cfg.sample_rate_den_u64 = 1u;
        cfg.bit_depth_u64 = 24u;
        cfg.channels_u64 = 2u;
        cfg.total_frames_u64 = frames;
        cfg.block_frames = 2048u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = algs[a];
        cfg.padding_bytes = 512u;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;

        KlaEncoder* enc = NULL;
        CHECK(kla_encoder_create_stream(ws, &cfg, &enc) == KLA_OK, "pipe enc create");
        CHECK(kla_encoder_add_tag(enc, "TITLE", "PipeMaster") == KLA_OK, "pipe tag");
        CHECK(kla_encoder_add_picture(enc, KLA_PICT_FRONT_COVER, "image/png", "Front", fake_png, sizeof(fake_png)) == KLA_OK, "pipe pict");
        CHECK(kla_encoder_set_lyrics(enc, KLA_LYRICS_LRC, "en", lrc, strlen(lrc)) == KLA_OK, "pipe lyrc");
        CHECK(kla_encoder_set_master_info(enc, mstr, strlen(mstr)) == KLA_OK, "pipe mstr");
        CHECK(kla_encoder_add_cue(enc, 0, "Track 01") == KLA_OK, "pipe cue0");
        CHECK(kla_encoder_add_cue(enc, 3000, "Track 02") == KLA_OK, "pipe cue1");
        CHECK(kla_encoder_write_raw(enc, raw, raw_bytes, frames) == KLA_OK, "pipe write");
        CHECK(kla_encoder_finish(enc) == KLA_OK, "pipe finish");
        kla_encoder_destroy(enc);

        /* Non-seekable pipe: seek == NULL, size == NULL */
        PipeReadCtx pr = { mw.buf.data, mw.buf.len, 0 };
        KlaReadStream rs = { &pr, pipe_read_cb, NULL, NULL };
        KlaDecoder* dec = NULL;
        CHECK(kla_open_stream(rs, &dec) == KLA_OK, "pipe open_stream");
        kla_decoder_set_verify(dec, 1, 1);

        CHECK(kla_get_picture_count(dec) == 1u, "pipe pict count");
        CHECK(memcmp(kla_get_picture(dec, 0)->data, fake_png, sizeof(fake_png)) == 0, "pipe pict bytes");
        CHECK(kla_get_lyrics(dec) != NULL && strcmp(kla_get_lyrics(dec)->text, lrc) == 0, "pipe lyrc text");
        size_t mlen = 0;
        CHECK(kla_get_master_info(dec, &mlen) != NULL && strcmp(kla_get_master_info(dec, &mlen), mstr) == 0, "pipe mstr text");
        CHECK(kla_get_cue_count(dec) == 2u && kla_get_cue(dec, 1)->start_frame == 3000u, "pipe cue1");
        CHECK(kla_seek_frame(dec, 10) == KLA_ERR_UNSUPPORTED, "pipe seek must be unsupported");

        uint8_t* out = (uint8_t*)malloc(raw_bytes + 64u);
        size_t pos = 0;
        KlaStatus st = KLA_OK;
        for (;;) {
            size_t ob = 0;
            size_t gf = kla_read_raw(dec, out + pos, raw_bytes + 64u - pos, 500u, &ob, &st);
            if (gf == 0) {
                CHECK(st == KLA_ERR_EOF, "pipe EOF with verified hash");
                break;
            }
            pos += ob;
        }
        CHECK(pos == raw_bytes && memcmp(out, raw, raw_bytes) == 0, "pipe bit-exact match");
        kla_close(dec);

        /* Verify pipe stream catches 1-bit flip via trailing HASH even with CRC disabled */
        uint8_t* bad = (uint8_t*)malloc(mw.buf.len);
        memcpy(bad, mw.buf.data, mw.buf.len);
        bad[mw.buf.len / 2u] ^= 0x01u;
        PipeReadCtx pr2 = { bad, mw.buf.len, 0 };
        KlaReadStream rs2 = { &pr2, pipe_read_cb, NULL, NULL };
        CHECK(kla_open_stream(rs2, &dec) == KLA_OK, "pipe bad open");
        kla_decoder_set_verify(dec, 0, 1);
        for (;;) {
            size_t ob = 0;
            size_t gf = kla_read_raw(dec, out, raw_bytes, 4096u, &ob, &st);
            if (gf == 0) break;
        }
        CHECK(st == KLA_ERR_HASH_MISMATCH, "pipe trailing hash must reject 1-bit flip");
        kla_close(dec);
        free(bad);
        free(out);
        kla_buf_free(&mw.buf);
    }

    /* 2) Test file-level IN-PLACE PAD rewrite AND overflow lossless rewrite */
    const char* tmp_ka = "kla_retag_test.ka";
    {
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 384000u;
        cfg.bit_depth_u64 = 24u;
        cfg.channels_u64 = 2u;
        cfg.total_frames_u64 = frames;
        cfg.block_frames = 2048u;
        cfg.strategy = KLA_STRATEGY_AUTO;
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.padding_bytes = 1024u;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;

        KlaEncoder* enc = NULL;
        CHECK(kla_encoder_create_file(tmp_ka, &cfg, &enc) == KLA_OK, "retag enc create");
        CHECK(kla_encoder_add_tag(enc, "TITLE", "Original") == KLA_OK, "retag tag orig");
        CHECK(kla_encoder_write_raw(enc, raw, raw_bytes, frames) == KLA_OK, "retag write");
        CHECK(kla_encoder_finish(enc) == KLA_OK, "retag finish");
        kla_encoder_destroy(enc);

        /* Small update -> MUST fit IN-PLACE via PAD */
        KlaTag nt[2] = {
            { "TITLE", 5, "Updated In-Place", 16 },
            { "ARTIST", 6, "Sheffield", 9 }
        };
        KlaMetadataSet ms = {0};
        ms.tags = nt;
        ms.tag_count = 2u;
        ms.master_info = mstr;
        ms.master_info_len = strlen(mstr);
        int inplace = 0;
        CHECK(kla_rewrite_metadata_file(tmp_ka, &ms, &inplace) == KLA_OK, "retag inplace call");
        CHECK(inplace == 1, "retag must succeed in-place via PAD");

        KlaDecoder* dec = NULL;
        CHECK(kla_open_file(tmp_ka, &dec) == KLA_OK, "retag inplace open");
        CHECK(kla_get_tag_count(dec) == 2u && strcmp(kla_get_tag(dec, 0)->value, "Updated In-Place") == 0, "retag inplace tag");
        CHECK(kla_verify_hash(dec) == KLA_OK, "retag inplace hash intact");
        CHECK(kla_seek_frame(dec, 4000u) == KLA_OK, "retag inplace seek intact");
        kla_close(dec);

        /* Large cover (8 KiB > 1 KiB PAD) -> MUST trigger lossless fallback rewrite & shift IDX */
        uint8_t* big_img = (uint8_t*)malloc(8192u);
        for (size_t i = 0; i < 8192u; ++i) big_img[i] = (uint8_t)(i & 0xFFu);
        KlaPicture pic = { KLA_PICT_FRONT_COVER, "image/png", 9, "BigCover", 8, big_img, 8192u };
        ms.pictures = &pic;
        ms.picture_count = 1u;
        ms.fallback_padding_bytes = 2048u;
        inplace = 1;
        CHECK(kla_rewrite_metadata_file(tmp_ka, &ms, &inplace) == KLA_OK, "retag overflow call");
        CHECK(inplace == 0, "retag overflow must report full lossless rewrite");
        free(big_img);

        CHECK(kla_open_file(tmp_ka, &dec) == KLA_OK, "retag overflow open");
        CHECK(kla_get_picture_count(dec) == 1u && kla_get_picture(dec, 0)->data_len == 8192u, "retag overflow pict");
        CHECK(kla_verify_hash(dec) == KLA_OK, "retag overflow hash intact");
        CHECK(kla_seek_frame(dec, 4500u) == KLA_OK, "retag overflow seek intact");
        uint8_t samp[6];
        size_t ob = 0;
        KlaStatus st = KLA_OK;
        CHECK(kla_read_raw(dec, samp, sizeof(samp), 1u, &ob, &st) == 1u, "retag overflow read after seek");
        CHECK(memcmp(samp, raw + 4500u * bpf, 6u) == 0, "retag overflow seek sample exact");
        kla_close(dec);
        remove(tmp_ka);
    }

    free(raw);
    printf("[PASS] v0.2 pipe streaming (BLAKE3+SHA256), PICT/LYRC/MSTR/CUE, in-place & overflow retag\n");
}

/* ==================== 5. High-Rate Decode Throughput Benchmark ==================== */

static void bench_decode_speed(void) {
    /* 16 MiB of realistic stereo 24-bit/384kHz music-like signal (~2.7M frames) */
    const uint32_t frames = 2u * 1024u * 1024u;
    const size_t bpf = 2u * 3u;
    const size_t raw_bytes = (size_t)frames * bpf; /* 12 MiB */
    uint8_t* raw = (uint8_t*)malloc(raw_bytes);
    if (!raw) return;
    double phase1 = 0.0, phase2 = 0.0;
    for (uint32_t i = 0; i < frames; ++i) {
        phase1 += 2.0 * 3.14159265358979 * 440.0 / 384000.0;
        phase2 += 2.0 * 3.14159265358979 * 1320.0 / 384000.0;
        int32_t l = (int32_t)(4000000.0 * sin(phase1) + 1200000.0 * sin(phase2));
        int32_t r = (int32_t)(3900000.0 * sin(phase1) + 1150000.0 * sin(phase2) + (double)((i & 31u) - 16));
        kla_write_sample_u64(raw + (size_t)i * bpf + 0, (uint64_t)(int64_t)l, 3);
        kla_write_sample_u64(raw + (size_t)i * bpf + 3, (uint64_t)(int64_t)r, 3);
    }

    KlaEncodeStrategy strats[2] = { KLA_STRATEGY_RAW, KLA_STRATEGY_AUTO };
    const char* labels[2] = { "RAW  (memcpy)", "AUTO (fast)  " };
    uint8_t* out = (uint8_t*)malloc(raw_bytes);
    if (!out) { free(raw); return; }

    for (int s = 0; s < 2; ++s) {
        MemWriteCtx mw = {0};
        KlaWriteStream ws = { &mw, mw_write, NULL, NULL };
        KlaEncodeConfig cfg = {0};
        cfg.sample_type = KLA_SAMPLE_PCM_SINT;
        cfg.sample_rate_num_u64 = 384000u;
        cfg.bit_depth_u64 = 24u;
        cfg.channels_u64 = 2u;
        cfg.total_frames_u64 = frames;
        cfg.strategy = strats[s];
        cfg.hash_alg = KLA_HASH_BLAKE3;
        cfg.write_seek_idx = 1;
        cfg.write_hash = 1;

        double te0 = now_sec();
        KlaEncoder* enc = NULL;
        (void)kla_encoder_create_stream(ws, &cfg, &enc);
        (void)kla_encoder_write_raw(enc, raw, raw_bytes, frames);
        (void)kla_encoder_finish(enc);
        kla_encoder_destroy(enc);
        double te = now_sec() - te0;

        /* Repeat decode 5x with CRC on, and 5x with CRC off (to isolate codec vs CRC throughput) */
        const int iters = 5;
        double td_crc = 0.0, td_nocrc = 0.0;
        for (int mode_crc = 1; mode_crc >= 0; --mode_crc) {
            double td0 = now_sec();
            for (int k = 0; k < iters; ++k) {
                KlaDecoder* dec = NULL;
                (void)kla_open_memory(mw.buf.data, mw.buf.len, &dec);
                kla_decoder_set_verify(dec, mode_crc, 0);
                size_t pos = 0;
                for (;;) {
                    size_t ob = 0;
                    KlaStatus st = KLA_OK;
                    size_t gf = kla_read_raw(dec, out + pos, raw_bytes - pos, 32768u, &ob, &st);
                    if (gf == 0) break;
                    pos += ob;
                }
                kla_close(dec);
            }
            double elapsed = (now_sec() - td0) / (double)iters;
            if (mode_crc) td_crc = elapsed;
            else td_nocrc = elapsed;
        }
        double mb = (double)raw_bytes / (1024.0 * 1024.0);
        printf("[BENCH] %s  size=%.2f/%.2f MiB (%.1f%%)  enc=%.0f MiB/s  dec+CRC=%.0f MiB/s  dec(noCRC)=%.0f MiB/s\n",
               labels[s], (double)mw.buf.len / (1024.0 * 1024.0), mb,
               100.0 * (double)mw.buf.len / (double)raw_bytes,
               mb / te, mb / td_crc, mb / td_nocrc);
        kla_buf_free(&mw.buf);
    }

    free(out);
    free(raw);
}

int main(void) {
    printf("=== KingLosslessAudio (KLA) v%d.%d.%d Test Suite ===\n",
           KLA_VERSION_MAJOR, KLA_VERSION_MINOR, KLA_VERSION_PATCH);
    test_hashes();
    test_format_matrix();
    test_altoleg_api_and_corruption();
    test_v02_streaming_and_metadata();
    bench_decode_speed();

    if (g_failures == 0) {
        printf("=== ALL TESTS PASSED ===\n");
        return 0;
    }
    fprintf(stderr, "=== %d TEST(S) FAILED ===\n", g_failures);
    return 1;
}
