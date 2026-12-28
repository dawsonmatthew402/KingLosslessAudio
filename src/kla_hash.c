#include "kla_internal.h"

#include <string.h>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#define KLA_HAVE_ARM_CRC32C 1
#define KLA_HAVE_X86_CRC32C 0
#elif (defined(__x86_64__) || defined(_M_X64)) && defined(__SSE4_2__)
#include <nmmintrin.h>
#define KLA_HAVE_ARM_CRC32C 0
#define KLA_HAVE_X86_CRC32C 1
#else
#define KLA_HAVE_ARM_CRC32C 0
#define KLA_HAVE_X86_CRC32C 0
#endif

/* ==================== CRC-32C (Castagnoli, poly 0x82F63B78) ==================== */

#if !KLA_HAVE_ARM_CRC32C && !KLA_HAVE_X86_CRC32C
static uint32_t g_crc32c_table[8][256];
static int      g_crc32c_ready = 0;

static void kla_crc32c_init_table(void) {
    if (g_crc32c_ready) return;
    for (uint32_t i = 0; i < 256u; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
        }
        g_crc32c_table[0][i] = c;
    }
    for (int t = 1; t < 8; ++t) {
        for (uint32_t i = 0; i < 256u; ++i) {
            uint32_t prev = g_crc32c_table[t - 1][i];
            g_crc32c_table[t][i] = g_crc32c_table[0][prev & 0xFFu] ^ (prev >> 8);
        }
    }
    g_crc32c_ready = 1;
}
#endif

uint32_t kla_crc32c(uint32_t seed, const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    uint32_t c = ~seed;
    if (!p || len == 0) return ~c;

#if KLA_HAVE_ARM_CRC32C
    while (len >= 8u) {
        uint64_t v = kla_load_u64_le(p);
        c = __crc32cd(c, v);
        p += 8;
        len -= 8;
    }
    while (len > 0u) {
        c = __crc32cb(c, *p++);
        --len;
    }
    return ~c;
#elif KLA_HAVE_X86_CRC32C
    uint64_t c64 = (uint64_t)c;
    while (len >= 8u) {
        uint64_t v = kla_load_u64_le(p);
        c64 = _mm_crc32_u64(c64, v);
        p += 8;
        len -= 8;
    }
    c = (uint32_t)c64;
    while (len > 0u) {
        c = _mm_crc32_u8(c, *p++);
        --len;
    }
    return ~c;
#else
    if (!g_crc32c_ready) kla_crc32c_init_table();
    while (len >= 8u) {
        uint32_t lo = kla_load_u32_le(p) ^ c;
        uint32_t hi = kla_load_u32_le(p + 4);
        c = g_crc32c_table[7][ lo        & 0xFFu]
          ^ g_crc32c_table[6][(lo >>  8) & 0xFFu]
          ^ g_crc32c_table[5][(lo >> 16) & 0xFFu]
          ^ g_crc32c_table[4][(lo >> 24) & 0xFFu]
          ^ g_crc32c_table[3][ hi        & 0xFFu]
          ^ g_crc32c_table[2][(hi >>  8) & 0xFFu]
          ^ g_crc32c_table[1][(hi >> 16) & 0xFFu]
          ^ g_crc32c_table[0][(hi >> 24) & 0xFFu];
        p += 8;
        len -= 8;
    }
    while (len > 0u) {
        c = g_crc32c_table[0][(c ^ *p++) & 0xFFu] ^ (c >> 8);
        --len;
    }
    return ~c;
#endif
}

/* ==================== SHA-256 (FIPS 180-4) ==================== */

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static const uint32_t K_SHA256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t load_u32_be(const uint8_t* p) {
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         |  (uint32_t)p[3];
}

static inline void store_u32_be(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)( v        & 0xFFu);
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_u32_be(block + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)  ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1  = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch  = (e & f) ^ ((~e) & g);
        uint32_t t1  = h + S1 + ch + K_SHA256[i] + w[i];
        uint32_t S0  = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2  = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sha256_init(KlaSha256Ctx* ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0;
    ctx->buf_len  = 0;
}

static void sha256_update(KlaSha256Ctx* ctx, const uint8_t* data, size_t len) {
    if (!data || len == 0) return;
    ctx->bitcount += (uint64_t)len * 8u;
    if (ctx->buf_len > 0) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len  -= take;
        if (ctx->buf_len == 64u) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 64u) {
        sha256_compress(ctx->state, data);
        data += 64u;
        len  -= 64u;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void sha256_final(KlaSha256Ctx* ctx, uint8_t out[32]) {
    uint64_t bits = ctx->bitcount;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
    }
    sha256_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        store_u32_be(out + i * 4, ctx->state[i]);
    }
}

/* ==================== BLAKE3-256 (Official Reference Algorithm) ==================== */

#define B3_CHUNK_START 1u
#define B3_CHUNK_END   2u
#define B3_PARENT      4u
#define B3_ROOT        8u

static const uint32_t B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t B3_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static void b3_g(uint32_t state[16], size_t a, size_t b, size_t c, size_t d,
                 uint32_t mx, uint32_t my) {
    state[a] = state[a] + state[b] + mx;
    state[d] = rotr32(state[d] ^ state[a], 16);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 12);
    state[a] = state[a] + state[b] + my;
    state[d] = rotr32(state[d] ^ state[a], 8);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 7);
}

static void b3_round(uint32_t state[16], const uint32_t m[16]) {
    b3_g(state, 0, 4,  8, 12, m[ 0], m[ 1]);
    b3_g(state, 1, 5,  9, 13, m[ 2], m[ 3]);
    b3_g(state, 2, 6, 10, 14, m[ 4], m[ 5]);
    b3_g(state, 3, 7, 11, 15, m[ 6], m[ 7]);
    b3_g(state, 0, 5, 10, 15, m[ 8], m[ 9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7,  8, 13, m[12], m[13]);
    b3_g(state, 3, 4,  9, 14, m[14], m[15]);
}

static void b3_permute(uint32_t m[16]) {
    uint32_t t[16];
    for (size_t i = 0; i < 16; ++i) t[i] = m[B3_PERM[i]];
    memcpy(m, t, sizeof(t));
}

static void b3_compress(const uint32_t cv[8], const uint8_t block[64],
                        uint32_t block_len, uint64_t counter, uint32_t flags,
                        uint32_t out[16]) {
    uint32_t m[16];
    uint32_t st[16];
    for (size_t i = 0; i < 16; ++i) m[i] = kla_load_u32_le(block + i * 4);
    for (size_t i = 0; i < 8; ++i)  st[i] = cv[i];
    st[ 8] = B3_IV[0];
    st[ 9] = B3_IV[1];
    st[10] = B3_IV[2];
    st[11] = B3_IV[3];
    st[12] = (uint32_t)(counter & 0xFFFFFFFFu);
    st[13] = (uint32_t)(counter >> 32);
    st[14] = block_len;
    st[15] = flags;

    b3_round(st, m); b3_permute(m);
    b3_round(st, m); b3_permute(m);
    b3_round(st, m); b3_permute(m);
    b3_round(st, m); b3_permute(m);
    b3_round(st, m); b3_permute(m);
    b3_round(st, m); b3_permute(m);
    b3_round(st, m);

    for (size_t i = 0; i < 8; ++i) {
        out[i]     = st[i] ^ st[i + 8];
        out[i + 8] = st[i + 8] ^ cv[i];
    }
}

typedef struct B3Output {
    uint32_t input_cv[8];
    uint8_t  block[64];
    uint32_t block_len;
    uint64_t counter;
    uint32_t flags;
} B3Output;

static void b3_output_cv(const B3Output* o, uint32_t out_cv[8]) {
    uint32_t full[16];
    b3_compress(o->input_cv, o->block, o->block_len, o->counter, o->flags, full);
    memcpy(out_cv, full, 32);
}

static void b3_output_root32(const B3Output* o, uint8_t out[32]) {
    uint32_t full[16];
    b3_compress(o->input_cv, o->block, o->block_len, 0, o->flags | B3_ROOT, full);
    for (size_t i = 0; i < 8; ++i) {
        kla_store_u32_le(out + i * 4, full[i]);
    }
}

static void b3_chunk_init(KlaBlake3ChunkState* cs, const uint32_t key[8], uint64_t counter) {
    memcpy(cs->cv, key, 32);
    cs->chunk_counter     = counter;
    memset(cs->buf, 0, sizeof(cs->buf));
    cs->buf_len           = 0;
    cs->blocks_compressed = 0;
    cs->flags             = 0;
}

static size_t b3_chunk_len(const KlaBlake3ChunkState* cs) {
    return (size_t)KLA_BLAKE3_BLOCK_LEN * (size_t)cs->blocks_compressed + (size_t)cs->buf_len;
}

static uint32_t b3_chunk_start_flag(const KlaBlake3ChunkState* cs) {
    return (cs->blocks_compressed == 0) ? B3_CHUNK_START : 0u;
}

static void b3_chunk_update(KlaBlake3ChunkState* cs, const uint8_t* input, size_t len) {
    while (len > 0) {
        if (cs->buf_len == KLA_BLAKE3_BLOCK_LEN) {
            uint32_t out[16];
            b3_compress(cs->cv, cs->buf, KLA_BLAKE3_BLOCK_LEN, cs->chunk_counter,
                        (uint32_t)cs->flags | b3_chunk_start_flag(cs), out);
            memcpy(cs->cv, out, 32);
            cs->blocks_compressed++;
            memset(cs->buf, 0, sizeof(cs->buf));
            cs->buf_len = 0;
        }
        size_t take = KLA_BLAKE3_BLOCK_LEN - (size_t)cs->buf_len;
        if (take > len) take = len;
        memcpy(cs->buf + cs->buf_len, input, take);
        cs->buf_len = (uint8_t)(cs->buf_len + (uint8_t)take);
        input += take;
        len   -= take;
    }
}

static B3Output b3_chunk_output(const KlaBlake3ChunkState* cs) {
    B3Output o;
    memcpy(o.input_cv, cs->cv, 32);
    memcpy(o.block, cs->buf, 64);
    o.block_len = (uint32_t)cs->buf_len;
    o.counter   = cs->chunk_counter;
    o.flags     = (uint32_t)cs->flags | b3_chunk_start_flag(cs) | B3_CHUNK_END;
    return o;
}

static B3Output b3_parent_output(const uint8_t left[32], const uint8_t right[32],
                                 const uint32_t key[8]) {
    B3Output o;
    memcpy(o.input_cv, key, 32);
    memcpy(o.block, left, 32);
    memcpy(o.block + 32, right, 32);
    o.block_len = 64u;
    o.counter   = 0;
    o.flags     = B3_PARENT;
    return o;
}

static void b3_cv_to_bytes(const uint32_t cv[8], uint8_t out[32]) {
    for (size_t i = 0; i < 8; ++i) kla_store_u32_le(out + i * 4, cv[i]);
}

static void b3_push_stack(KlaBlake3Ctx* ctx, const uint8_t cv[32]) {
    memcpy(ctx->cv_stack + (size_t)ctx->cv_stack_len * 32u, cv, 32);
    ctx->cv_stack_len++;
}

static void b3_pop_stack(KlaBlake3Ctx* ctx, uint8_t out[32]) {
    ctx->cv_stack_len--;
    memcpy(out, ctx->cv_stack + (size_t)ctx->cv_stack_len * 32u, 32);
}

static void b3_add_chunk_cv(KlaBlake3Ctx* ctx, uint8_t new_cv[32], uint64_t total_chunks) {
    while ((total_chunks & 1u) == 0u) {
        uint8_t left[32];
        b3_pop_stack(ctx, left);
        B3Output p = b3_parent_output(left, new_cv, ctx->key);
        uint32_t pcv[8];
        b3_output_cv(&p, pcv);
        b3_cv_to_bytes(pcv, new_cv);
        total_chunks >>= 1;
    }
    b3_push_stack(ctx, new_cv);
}

static void blake3_init(KlaBlake3Ctx* ctx) {
    memcpy(ctx->key, B3_IV, sizeof(B3_IV));
    b3_chunk_init(&ctx->chunk, ctx->key, 0);
    ctx->cv_stack_len = 0;
    memset(ctx->cv_stack, 0, sizeof(ctx->cv_stack));
}

static void blake3_update(KlaBlake3Ctx* ctx, const uint8_t* input, size_t len) {
    while (len > 0) {
        if (b3_chunk_len(&ctx->chunk) == KLA_BLAKE3_CHUNK_LEN) {
            B3Output co = b3_chunk_output(&ctx->chunk);
            uint32_t ccv_u32[8];
            uint8_t  ccv[32];
            b3_output_cv(&co, ccv_u32);
            b3_cv_to_bytes(ccv_u32, ccv);
            uint64_t total_chunks = ctx->chunk.chunk_counter + 1u;
            b3_add_chunk_cv(ctx, ccv, total_chunks);
            b3_chunk_init(&ctx->chunk, ctx->key, total_chunks);
        }
        size_t take = KLA_BLAKE3_CHUNK_LEN - b3_chunk_len(&ctx->chunk);
        if (take > len) take = len;
        b3_chunk_update(&ctx->chunk, input, take);
        input += take;
        len   -= take;
    }
}

static void blake3_final(KlaBlake3Ctx* ctx, uint8_t out[32]) {
    B3Output o = b3_chunk_output(&ctx->chunk);
    uint8_t stack_len = ctx->cv_stack_len;
    while (stack_len > 0) {
        stack_len--;
        uint32_t rcv_u32[8];
        uint8_t  rcv[32];
        b3_output_cv(&o, rcv_u32);
        b3_cv_to_bytes(rcv_u32, rcv);
        const uint8_t* left = ctx->cv_stack + (size_t)stack_len * 32u;
        o = b3_parent_output(left, rcv, ctx->key);
    }
    b3_output_root32(&o, out);
}

/* ==================== Unified Hasher Dispatch ==================== */

void kla_hasher_init(KlaHasher* h, KlaHashAlg alg) {
    memset(h, 0, sizeof(*h));
    h->alg = alg;
    if (alg == KLA_HASH_SHA256) {
        sha256_init(&h->sha256);
    } else if (alg == KLA_HASH_BLAKE3) {
        blake3_init(&h->blake3);
    }
}

void kla_hasher_update(KlaHasher* h, const void* data, size_t len) {
    if (!h || !data || len == 0) return;
    if (h->alg == KLA_HASH_SHA256) {
        sha256_update(&h->sha256, (const uint8_t*)data, len);
    } else if (h->alg == KLA_HASH_BLAKE3) {
        blake3_update(&h->blake3, (const uint8_t*)data, len);
    }
}

void kla_hasher_final(KlaHasher* h, uint8_t out_digest[32], uint32_t* out_len) {
    memset(out_digest, 0, 32);
    if (out_len) *out_len = 0;
    if (!h) return;
    if (h->alg == KLA_HASH_SHA256) {
        sha256_final(&h->sha256, out_digest);
        if (out_len) *out_len = 32u;
    } else if (h->alg == KLA_HASH_BLAKE3) {
        blake3_final(&h->blake3, out_digest);
        if (out_len) *out_len = 32u;
    }
}
