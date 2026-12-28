#ifndef KLA_INTERNAL_H
#define KLA_INTERNAL_H

#include "kla.h"

#define KLA_MAGIC_BYTES   "KLA!\r\n\x1a\n"
#define KLA_MAGIC_LEN     8u
#define KLA_HEADER_LEN    8u
#define KLA_CHUNK_HDR_LEN 12u
#define KLA_BLK_HDR_LEN   48u
#define KLA_BLK_SYNC      0x4B4C424Bu /* "KBLK" LE */
#define KLA_FOOTER_LEN    16u
#define KLA_FOOTER_MAGIC  "KLA$"

#define KLA_DEFAULT_GROUP_SIZE 128u

/* ==================== Little-Endian Helpers ==================== */

static inline uint16_t kla_load_u16_le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t kla_load_u32_le(const uint8_t* p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t kla_load_u64_le(const uint8_t* p) {
    return ((uint64_t)p[0])
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline void kla_store_u16_le(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void kla_store_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void kla_store_u64_le(uint8_t* p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/* Strictly portable unsigned two's-complement helpers (zero UB / impl-defined shifts). */
static inline uint64_t kla_zigzag_encode_u64(uint64_t d) {
    uint64_t mask = (uint64_t)0 - (d >> 63);
    return (d << 1) ^ mask;
}

static inline uint64_t kla_zigzag_decode_u64(uint64_t z) {
    uint64_t mask = (uint64_t)0 - (z & 1u);
    return (z >> 1) ^ mask;
}

static inline uint64_t kla_arshift1_u64(uint64_t v) {
    return (v >> 1) | ((v >> 63) ? (UINT64_C(1) << 63) : UINT64_C(0));
}

static inline uint64_t kla_read_sample_u64(const uint8_t* p, size_t nbytes, int is_signed) {
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; ++i) {
        v |= ((uint64_t)p[i]) << (i * 8u);
    }
    if (is_signed && nbytes > 0 && nbytes < 8u && (p[nbytes - 1] & 0x80u) != 0u) {
        v |= ~((UINT64_C(1) << (nbytes * 8u)) - UINT64_C(1));
    }
    return v;
}

static inline void kla_write_sample_u64(uint8_t* p, uint64_t v, size_t nbytes) {
    for (size_t i = 0; i < nbytes; ++i) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static inline uint64_t kla_fourcc_eq(const uint8_t a[4], const char b[4]) {
    return a[0] == (uint8_t)b[0]
        && a[1] == (uint8_t)b[1]
        && a[2] == (uint8_t)b[2]
        && a[3] == (uint8_t)b[3];
}

/* Overflow-safe u64 multiply. Returns 0 on overflow. */
static inline int kla_mul_size(size_t a, size_t b, size_t* out) {
    if (a != 0 && b > SIZE_MAX / a) return 0;
    *out = a * b;
    return 1;
}

static inline int kla_mul_u64(uint64_t a, uint64_t b, uint64_t* out) {
    if (a != 0 && b > UINT64_MAX / a) return 0;
    *out = a * b;
    return 1;
}

/* ==================== Dynamic Byte Buffer ==================== */

typedef struct KlaBuf {
    uint8_t* data;
    size_t   len;
    size_t   cap;
} KlaBuf;

KlaStatus kla_buf_reserve(KlaBuf* b, size_t need);
KlaStatus kla_buf_append(KlaBuf* b, const void* data, size_t len);
KlaStatus kla_buf_append_u8(KlaBuf* b, uint8_t v);
KlaStatus kla_buf_append_u16_le(KlaBuf* b, uint16_t v);
KlaStatus kla_buf_append_u32_le(KlaBuf* b, uint32_t v);
KlaStatus kla_buf_append_u64_le(KlaBuf* b, uint64_t v);
KlaStatus kla_buf_append_uvarint(KlaBuf* b, uint64_t v);
KlaStatus kla_buf_append_ubig(KlaBuf* b, const KlaBigUint* v);
void      kla_buf_free(KlaBuf* b);

/* ==================== Cursor Reader ==================== */

typedef struct KlaCursor {
    const uint8_t* p;
    const uint8_t* end;
} KlaCursor;

KlaStatus kla_cur_u8(KlaCursor* c, uint8_t* out);
KlaStatus kla_cur_u16_le(KlaCursor* c, uint16_t* out);
KlaStatus kla_cur_u32_le(KlaCursor* c, uint32_t* out);
KlaStatus kla_cur_u64_le(KlaCursor* c, uint64_t* out);
KlaStatus kla_cur_bytes(KlaCursor* c, const uint8_t** out_ptr, size_t len);
KlaStatus kla_cur_uvarint(KlaCursor* c, uint64_t* out);
KlaStatus kla_cur_ubig(KlaCursor* c, KlaBigUint* out);

/* ==================== BigUint Internal Helpers ==================== */

int       kla_biguint_is_zero(const KlaBigUint* v);
KlaStatus kla_biguint_copy(KlaBigUint* dst, const KlaBigUint* src);
KlaStatus kla_biguint_ceil_div8(const KlaBigUint* bits, KlaBigUint* out_bytes);
int       kla_biguint_eq(const KlaBigUint* a, const KlaBigUint* b);

/* ==================== Streaming Hash Context ==================== */

typedef struct KlaSha256Ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buf_len;
} KlaSha256Ctx;

#define KLA_BLAKE3_BLOCK_LEN 64u
#define KLA_BLAKE3_CHUNK_LEN 1024u
#define KLA_BLAKE3_MAX_DEPTH 54u

typedef struct KlaBlake3ChunkState {
    uint32_t cv[8];
    uint64_t chunk_counter;
    uint8_t  buf[KLA_BLAKE3_BLOCK_LEN];
    uint8_t  buf_len;
    uint8_t  blocks_compressed;
    uint8_t  flags;
} KlaBlake3ChunkState;

typedef struct KlaBlake3Ctx {
    uint32_t            key[8];
    KlaBlake3ChunkState chunk;
    uint8_t             cv_stack_len;
    uint8_t             cv_stack[(KLA_BLAKE3_MAX_DEPTH + 1u) * 32u];
} KlaBlake3Ctx;

typedef struct KlaHasher {
    KlaHashAlg   alg;
    KlaSha256Ctx sha256;
    KlaBlake3Ctx blake3;
} KlaHasher;

void kla_hasher_init(KlaHasher* h, KlaHashAlg alg);
void kla_hasher_update(KlaHasher* h, const void* data, size_t len);
void kla_hasher_final(KlaHasher* h, uint8_t out_digest[32], uint32_t* out_len);

/* ==================== Seek Entry ==================== */

typedef struct KlaSeekEntry {
    uint64_t first_frame;
    uint64_t file_offset;
    uint32_t frame_count;
} KlaSeekEntry;

/* ==================== Bit-Width Utility ==================== */

static inline uint8_t kla_bit_width_u64(uint64_t v) {
    uint8_t b = 0;
    while (v != 0) {
        v >>= 1;
        ++b;
    }
    return b;
}

/* ==================== Metadata Serialization Helpers (kla_meta.c) ==================== */

KlaStatus kla_serialize_tags_chunk(KlaBuf* out, const KlaTag* tags, size_t count);
KlaStatus kla_serialize_picture_chunk(KlaBuf* out, const KlaPicture* pic);
KlaStatus kla_serialize_lyrics_chunk(KlaBuf* out, const KlaLyrics* lyr);
KlaStatus kla_serialize_master_chunk(KlaBuf* out, const char* text, size_t len);
KlaStatus kla_serialize_cue_chunk(KlaBuf* out, const KlaCueEntry* cues, size_t count);
KlaStatus kla_serialize_pad_chunk(KlaBuf* out, uint64_t pad_payload_bytes);

#endif /* KLA_INTERNAL_H */
