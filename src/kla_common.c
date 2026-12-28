#include "kla_internal.h"

#include <stdlib.h>
#include <string.h>

/* ==================== Big-Uint Helpers ==================== */

static size_t trim_trailing_zeros(const uint8_t* bytes, size_t len) {
    while (len > 0 && bytes[len - 1] == 0u) {
        --len;
    }
    return len;
}

KlaStatus kla_biguint_from_u64(KlaBigUint* out, uint64_t val) {
    if (!out) return KLA_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->u64 = val;
    out->fits_u64 = 1;
    if (val == 0) return KLA_OK;
    uint8_t tmp[8];
    size_t len = 0;
    uint64_t t = val;
    while (t != 0) {
        tmp[len++] = (uint8_t)(t & 0xFFu);
        t >>= 8;
    }
    out->bytes = (uint8_t*)malloc(len);
    if (!out->bytes) return KLA_ERR_NO_MEMORY;
    memcpy(out->bytes, tmp, len);
    out->len = len;
    return KLA_OK;
}

KlaStatus kla_biguint_from_le(KlaBigUint* out, const uint8_t* bytes, size_t len) {
    if (!out) return KLA_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    if (len > 0 && !bytes) return KLA_ERR_INVALID_ARG;
    size_t norm = trim_trailing_zeros(bytes, len);
    if (norm == 0) {
        out->u64 = 0;
        out->fits_u64 = 1;
        return KLA_OK;
    }
    out->bytes = (uint8_t*)malloc(norm);
    if (!out->bytes) return KLA_ERR_NO_MEMORY;
    memcpy(out->bytes, bytes, norm);
    out->len = norm;
    if (norm <= 8u) {
        uint64_t v = 0;
        for (size_t i = 0; i < norm; ++i) {
            v |= ((uint64_t)out->bytes[i]) << (i * 8u);
        }
        out->u64 = v;
        out->fits_u64 = 1;
    } else {
        out->u64 = 0;
        out->fits_u64 = 0;
    }
    return KLA_OK;
}

void kla_biguint_clear(KlaBigUint* v) {
    if (!v) return;
    free(v->bytes);
    memset(v, 0, sizeof(*v));
}

int kla_biguint_is_zero(const KlaBigUint* v) {
    return !v || v->len == 0;
}

int kla_biguint_eq(const KlaBigUint* a, const KlaBigUint* b) {
    if (!a || !b) return 0;
    if (a->len != b->len) return 0;
    if (a->len == 0) return 1;
    return memcmp(a->bytes, b->bytes, a->len) == 0;
}

KlaStatus kla_biguint_copy(KlaBigUint* dst, const KlaBigUint* src) {
    if (!dst || !src) return KLA_ERR_INVALID_ARG;
    return kla_biguint_from_le(dst, src->bytes, src->len);
}

/* Computes ceil(bits / 8) for arbitrary-precision unsigned integer. */
KlaStatus kla_biguint_ceil_div8(const KlaBigUint* bits, KlaBigUint* out_bytes) {
    if (!bits || !out_bytes) return KLA_ERR_INVALID_ARG;
    if (bits->len == 0) {
        return kla_biguint_from_u64(out_bytes, 0);
    }
    /* tmp = bits + 7 */
    size_t cap = bits->len + 1u;
    uint8_t* tmp = (uint8_t*)malloc(cap);
    if (!tmp) return KLA_ERR_NO_MEMORY;
    unsigned carry = 7u;
    for (size_t i = 0; i < bits->len; ++i) {
        unsigned sum = (unsigned)bits->bytes[i] + carry;
        tmp[i] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8;
    }
    size_t tlen = bits->len;
    if (carry != 0) tmp[tlen++] = (uint8_t)carry;

    /* Shift right by 3 bits */
    uint8_t* q = (uint8_t*)malloc(tlen);
    if (!q) {
        free(tmp);
        return KLA_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < tlen; ++i) {
        uint8_t lo = (uint8_t)(tmp[i] >> 3);
        uint8_t hi = (i + 1u < tlen) ? (uint8_t)((tmp[i + 1u] & 0x07u) << 5) : 0u;
        q[i] = (uint8_t)(lo | hi);
    }
    KlaStatus st = kla_biguint_from_le(out_bytes, q, tlen);
    free(tmp);
    free(q);
    return st;
}

KlaStatus kla_biguint_to_decimal(const KlaBigUint* v, char* buf, size_t cap) {
    if (!v || !buf || cap < 2u) return KLA_ERR_INVALID_ARG;
    if (v->len == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return KLA_OK;
    }
    /* Work on big-endian copy for repeated divide-by-10 */
    uint8_t* work = (uint8_t*)malloc(v->len);
    if (!work) return KLA_ERR_NO_MEMORY;
    for (size_t i = 0; i < v->len; ++i) {
        work[i] = v->bytes[v->len - 1u - i];
    }
    size_t start = 0;
    size_t pos = 0;
    while (start < v->len) {
        unsigned rem = 0;
        for (size_t i = start; i < v->len; ++i) {
            unsigned cur = (rem << 8) | (unsigned)work[i];
            work[i] = (uint8_t)(cur / 10u);
            rem = cur % 10u;
        }
        while (start < v->len && work[start] == 0u) ++start;
        if (pos + 1u >= cap) {
            free(work);
            return KLA_ERR_INVALID_ARG;
        }
        buf[pos++] = (char)('0' + rem);
    }
    free(work);
    buf[pos] = '\0';
    for (size_t i = 0; i < pos / 2u; ++i) {
        char c = buf[i];
        buf[i] = buf[pos - 1u - i];
        buf[pos - 1u - i] = c;
    }
    return KLA_OK;
}

void kla_stream_info_clear(KlaStreamInfo* info) {
    if (!info) return;
    kla_biguint_clear(&info->sample_rate_num);
    kla_biguint_clear(&info->sample_rate_den);
    kla_biguint_clear(&info->bit_depth);
    kla_biguint_clear(&info->channels);
    kla_biguint_clear(&info->total_frames);
    kla_biguint_clear(&info->sample_bytes);
    if (info->channel_names) {
        for (size_t i = 0; i < info->channel_name_count; ++i) {
            free(info->channel_names[i]);
        }
        free(info->channel_names);
    }
    memset(info, 0, sizeof(*info));
}

void kla_tags_free(KlaTag* tags, size_t count) {
    if (!tags) return;
    for (size_t i = 0; i < count; ++i) {
        free(tags[i].key);
        free(tags[i].value);
    }
    free(tags);
}

void kla_pictures_free(KlaPicture* pics, size_t count) {
    if (!pics) return;
    for (size_t i = 0; i < count; ++i) {
        free(pics[i].mime);
        free(pics[i].desc);
        free(pics[i].data);
    }
    free(pics);
}

void kla_lyrics_clear(KlaLyrics* lyr) {
    if (!lyr) return;
    free(lyr->lang);
    free(lyr->text);
    memset(lyr, 0, sizeof(*lyr));
}

void kla_cues_free(KlaCueEntry* cues, size_t count) {
    if (!cues) return;
    for (size_t i = 0; i < count; ++i) {
        free(cues[i].meta);
    }
    free(cues);
}

/* ==================== Dynamic Byte Buffer ==================== */

KlaStatus kla_buf_reserve(KlaBuf* b, size_t need) {
    if (!b) return KLA_ERR_INVALID_ARG;
    if (need > SIZE_MAX - b->len) return KLA_ERR_NO_MEMORY;
    size_t req = b->len + need;
    if (req <= b->cap) return KLA_OK;
    size_t ncap = (b->cap == 0) ? 256u : b->cap;
    while (ncap < req) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = req;
            break;
        }
        ncap *= 2u;
    }
    uint8_t* nd = (uint8_t*)realloc(b->data, ncap);
    if (!nd) return KLA_ERR_NO_MEMORY;
    b->data = nd;
    b->cap  = ncap;
    return KLA_OK;
}

KlaStatus kla_buf_append(KlaBuf* b, const void* data, size_t len) {
    if (len == 0) return KLA_OK;
    if (!data) return KLA_ERR_INVALID_ARG;
    KlaStatus st = kla_buf_reserve(b, len);
    if (st != KLA_OK) return st;
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return KLA_OK;
}

KlaStatus kla_buf_append_u8(KlaBuf* b, uint8_t v) {
    return kla_buf_append(b, &v, 1u);
}

KlaStatus kla_buf_append_u16_le(KlaBuf* b, uint16_t v) {
    uint8_t t[2];
    kla_store_u16_le(t, v);
    return kla_buf_append(b, t, 2u);
}

KlaStatus kla_buf_append_u32_le(KlaBuf* b, uint32_t v) {
    uint8_t t[4];
    kla_store_u32_le(t, v);
    return kla_buf_append(b, t, 4u);
}

KlaStatus kla_buf_append_u64_le(KlaBuf* b, uint64_t v) {
    uint8_t t[8];
    kla_store_u64_le(t, v);
    return kla_buf_append(b, t, 8u);
}

KlaStatus kla_buf_append_uvarint(KlaBuf* b, uint64_t v) {
    uint8_t t[10];
    size_t n = 0;
    do {
        uint8_t byte = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0) byte |= 0x80u;
        t[n++] = byte;
    } while (v != 0);
    return kla_buf_append(b, t, n);
}

KlaStatus kla_buf_append_ubig(KlaBuf* b, const KlaBigUint* v) {
    if (!v) return KLA_ERR_INVALID_ARG;
    KlaStatus st = kla_buf_append_uvarint(b, (uint64_t)v->len);
    if (st != KLA_OK) return st;
    if (v->len == 0) return KLA_OK;
    return kla_buf_append(b, v->bytes, v->len);
}

void kla_buf_free(KlaBuf* b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

/* ==================== Cursor Reader ==================== */

KlaStatus kla_cur_u8(KlaCursor* c, uint8_t* out) {
    if ((size_t)(c->end - c->p) < 1u) return KLA_ERR_BAD_FORMAT;
    *out = *c->p++;
    return KLA_OK;
}

KlaStatus kla_cur_u16_le(KlaCursor* c, uint16_t* out) {
    if ((size_t)(c->end - c->p) < 2u) return KLA_ERR_BAD_FORMAT;
    *out = kla_load_u16_le(c->p);
    c->p += 2;
    return KLA_OK;
}

KlaStatus kla_cur_u32_le(KlaCursor* c, uint32_t* out) {
    if ((size_t)(c->end - c->p) < 4u) return KLA_ERR_BAD_FORMAT;
    *out = kla_load_u32_le(c->p);
    c->p += 4;
    return KLA_OK;
}

KlaStatus kla_cur_u64_le(KlaCursor* c, uint64_t* out) {
    if ((size_t)(c->end - c->p) < 8u) return KLA_ERR_BAD_FORMAT;
    *out = kla_load_u64_le(c->p);
    c->p += 8;
    return KLA_OK;
}

KlaStatus kla_cur_bytes(KlaCursor* c, const uint8_t** out_ptr, size_t len) {
    if ((size_t)(c->end - c->p) < len) return KLA_ERR_BAD_FORMAT;
    *out_ptr = c->p;
    c->p += len;
    return KLA_OK;
}

KlaStatus kla_cur_uvarint(KlaCursor* c, uint64_t* out) {
    uint64_t v = 0;
    unsigned shift = 0;
    size_t count = 0;
    while (c->p < c->end) {
        uint8_t byte = *c->p++;
        ++count;
        if (count == 10u && byte > 1u) return KLA_ERR_BAD_FORMAT;
        v |= ((uint64_t)(byte & 0x7Fu)) << shift;
        if ((byte & 0x80u) == 0u) {
            if (count > 1u && byte == 0u) return KLA_ERR_BAD_FORMAT; /* non-canonical */
            *out = v;
            return KLA_OK;
        }
        shift += 7u;
        if (shift >= 64u) return KLA_ERR_BAD_FORMAT;
    }
    return KLA_ERR_BAD_FORMAT;
}

KlaStatus kla_cur_ubig(KlaCursor* c, KlaBigUint* out) {
    uint64_t len64 = 0;
    KlaStatus st = kla_cur_uvarint(c, &len64);
    if (st != KLA_OK) return st;
    if (len64 > (uint64_t)(c->end - c->p)) return KLA_ERR_BAD_FORMAT;
    size_t len = (size_t)len64;
    if (len > 0 && c->p[len - 1u] == 0u) return KLA_ERR_BAD_FORMAT; /* non-canonical trailing zero */
    st = kla_biguint_from_le(out, c->p, len);
    if (st != KLA_OK) return st;
    c->p += len;
    return KLA_OK;
}

/* ==================== String Names ==================== */

const char* kla_status_string(KlaStatus status) {
    switch (status) {
        case KLA_OK:                return "OK";
        case KLA_ERR_INVALID_ARG:   return "Invalid argument";
        case KLA_ERR_IO:            return "I/O error";
        case KLA_ERR_BAD_FORMAT:    return "Bad KLA format";
        case KLA_ERR_UNSUPPORTED:   return "Unsupported KLA feature";
        case KLA_ERR_NO_MEMORY:     return "Out of memory";
        case KLA_ERR_CRC_MISMATCH:  return "CRC32C mismatch";
        case KLA_ERR_HASH_MISMATCH: return "Stream hash mismatch";
        case KLA_ERR_EOF:           return "End of stream";
        default:                    return "Unknown error";
    }
}

const char* kla_sample_type_name(KlaSampleType type) {
    switch (type) {
        case KLA_SAMPLE_PCM_SINT:  return "PCM_SINT";
        case KLA_SAMPLE_PCM_UINT:  return "PCM_UINT";
        case KLA_SAMPLE_PCM_FLOAT: return "PCM_FLOAT";
        case KLA_SAMPLE_DSD_1BIT:  return "DSD_1BIT";
        case KLA_SAMPLE_EXT:       return "EXT";
        default:                   return "UNKNOWN";
    }
}

const char* kla_mode_name(KlaBlockMode mode) {
    switch (mode) {
        case KLA_MODE_RAW_INTERLEAVED: return "RAW_INTERLEAVED";
        case KLA_MODE_RAW_PLANAR:      return "RAW_PLANAR";
        case KLA_MODE_CONST:           return "CONST";
        case KLA_MODE_SHIFT_PACK:      return "SHIFT_PACK";
        case KLA_MODE_DELTA_BITPACK:   return "DELTA_BITPACK";
        default:                       return "UNKNOWN";
    }
}

const char* kla_decorr_name(KlaDecorrMode decorr) {
    switch (decorr) {
        case KLA_DECORR_NONE:       return "NONE";
        case KLA_DECORR_LEFT_SIDE:  return "LEFT_SIDE";
        case KLA_DECORR_RIGHT_SIDE: return "RIGHT_SIDE";
        case KLA_DECORR_MID_SIDE:   return "MID_SIDE";
        default:                    return "UNKNOWN";
    }
}

const char* kla_hash_alg_name(KlaHashAlg alg) {
    switch (alg) {
        case KLA_HASH_NONE:   return "NONE";
        case KLA_HASH_SHA256: return "SHA-256";
        case KLA_HASH_BLAKE3: return "BLAKE3-256";
        default:              return "UNKNOWN";
    }
}
