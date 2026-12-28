#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif

#include "kla_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct KlaFileReadCtx {
    FILE*   fp;
    int64_t size;
} KlaFileReadCtx;

static size_t file_read_cb(void* ud, void* buf, size_t bytes) {
    return fread(buf, 1u, bytes, ((KlaFileReadCtx*)ud)->fp);
}

static int file_seek_r_cb(void* ud, int64_t offset, int whence) {
    FILE* fp = ((KlaFileReadCtx*)ud)->fp;
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)offset, whence);
#else
    return fseeko(fp, (off_t)offset, whence);
#endif
}

static int64_t file_size_r_cb(void* ud) {
    return ((const KlaFileReadCtx*)ud)->size;
}

typedef struct KlaMemReadCtx {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
} KlaMemReadCtx;

static size_t mem_read_cb(void* ud, void* buf, size_t bytes) {
    KlaMemReadCtx* m = (KlaMemReadCtx*)ud;
    size_t avail = m->size - m->pos;
    if (bytes > avail) bytes = avail;
    if (bytes > 0) {
        memcpy(buf, m->data + m->pos, bytes);
        m->pos += bytes;
    }
    return bytes;
}

static int mem_seek_cb(void* ud, int64_t offset, int whence) {
    KlaMemReadCtx* m = (KlaMemReadCtx*)ud;
    int64_t base = 0;
    if (whence == 0) base = 0;
    else if (whence == 1) base = (int64_t)m->pos;
    else if (whence == 2) base = (int64_t)m->size;
    else return -1;
    if (offset < -base || base + offset > (int64_t)m->size) return -1;
    m->pos = (size_t)(base + offset);
    return 0;
}

static int64_t mem_size_cb(void* ud) {
    return (int64_t)((const KlaMemReadCtx*)ud)->size;
}

struct KlaDecoder {
    KlaReadStream   rs;
    KlaFileReadCtx* file_ctx;
    KlaMemReadCtx*  mem_ctx;
    int64_t         file_size;
    int64_t         data_end;
    uint64_t        cur_offset;
    uint64_t        first_blk_offset;

    /* For non-seekable linear pipe streaming (rs.seek == NULL) */
    uint8_t         pending_blk_env[KLA_CHUNK_HDR_LEN];
    int             has_pending_blk_env;

    KlaStreamInfo   info;
    KlaTag*         tags;
    size_t          tag_count;
    KlaPicture*     pictures;
    size_t          picture_count;
    KlaLyrics       lyrics;
    int             has_lyrics;
    char*           master_info;
    size_t          master_info_len;
    KlaCueEntry*    cues;
    size_t          cue_count;
    KlaSeekEntry*   seeks;
    size_t          seek_count;

    int             verify_crc;
    int             verify_hash;
    KlaHasher       hasher;
    KlaHasher       hasher_alt; /* fallback dual-hasher when pipe stream has unknown alg until trailing HASH */
    int             dual_hash_active;
    int             hash_stream_valid;
    int             hash_checked;
    int             eof;

    uint64_t        cur_frame;
    uint64_t        block_first_frame;
    uint32_t        block_frame_count;
    uint32_t        block_pos_frame;
    uint8_t*        block_raw;
    size_t          block_raw_bytes;
    size_t          block_raw_cap;

    uint8_t*        body_buf;
    size_t          body_cap;
    uint64_t*       chan_work;
    size_t          chan_work_cap;
    uint64_t*       res_work;
    size_t          res_work_cap;

    KlaBlockStats   last_stats;
    int             has_last_stats;
};

static KlaStatus rs_read_exact(KlaDecoder* dec, void* buf, size_t len) {
    if (len == 0) return KLA_OK;
    uint8_t* dst = (uint8_t*)buf;
    size_t got = 0;
    while (got < len) {
        size_t r = dec->rs.read(dec->rs.user_data, dst + got, len - got);
        if (r == 0) {
            dec->cur_offset += (uint64_t)got;
            return KLA_ERR_IO;
        }
        got += r;
    }
    dec->cur_offset += (uint64_t)got;
    return KLA_OK;
}

static KlaStatus rs_seek_abs(KlaDecoder* dec, uint64_t off) {
    if (!dec->rs.seek || off > (uint64_t)INT64_MAX) return KLA_ERR_IO;
    if (dec->rs.seek(dec->rs.user_data, (int64_t)off, 0) != 0) return KLA_ERR_IO;
    dec->cur_offset = off;
    dec->has_pending_blk_env = 0;
    return KLA_OK;
}

static KlaStatus rs_skip(KlaDecoder* dec, uint64_t bytes) {
    if (bytes == 0) return KLA_OK;
    if (dec->rs.seek && bytes <= (uint64_t)INT64_MAX) {
        if (dec->rs.seek(dec->rs.user_data, (int64_t)bytes, 1) == 0) {
            dec->cur_offset += bytes;
            return KLA_OK;
        }
    }
    uint8_t tmp[4096];
    while (bytes > 0) {
        size_t take = (bytes > sizeof(tmp)) ? sizeof(tmp) : (size_t)bytes;
        KlaStatus st = rs_read_exact(dec, tmp, take);
        if (st != KLA_OK) return st;
        bytes -= (uint64_t)take;
    }
    return KLA_OK;
}

/* ==================== Chunk Parsers ==================== */

static KlaStatus parse_strm_payload(const uint8_t* payload, size_t len, KlaStreamInfo* info) {
    if (len < 12u) return KLA_ERR_BAD_FORMAT;
    uint32_t stored_crc = kla_load_u32_le(payload + len - 4u);
    uint32_t calc_crc   = kla_crc32c(0u, payload, len - 4u);
    if (stored_crc != calc_crc) return KLA_ERR_CRC_MISMATCH;

    KlaCursor c = { payload, payload + len - 4u };
    uint8_t stype = 0, sflags = 0, ltype = 0, res = 0;
    KlaStatus st;
    if ((st = kla_cur_u8(&c, &stype)) != KLA_OK) return st;
    if ((st = kla_cur_u8(&c, &sflags)) != KLA_OK) return st;
    if ((st = kla_cur_u8(&c, &ltype)) != KLA_OK) return st;
    if ((st = kla_cur_u8(&c, &res)) != KLA_OK) return st;
    if (res != 0u) return KLA_ERR_BAD_FORMAT;
    if ((sflags & ~KLA_STRM_FLAG_DSD_LSB_FIRST) != 0u) return KLA_ERR_UNSUPPORTED;

    if (stype != KLA_SAMPLE_PCM_SINT && stype != KLA_SAMPLE_PCM_UINT &&
        stype != KLA_SAMPLE_PCM_FLOAT && stype != KLA_SAMPLE_DSD_1BIT) {
        return KLA_ERR_UNSUPPORTED;
    }
    info->sample_type  = (KlaSampleType)stype;
    info->stream_flags = sflags;
    info->layout_type  = (KlaLayoutType)ltype;

    if ((st = kla_cur_u32_le(&c, &info->default_block_frames)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->sample_rate_num)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->sample_rate_den)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->bit_depth)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->channels)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->total_frames)) != KLA_OK) return st;
    if ((st = kla_cur_ubig(&c, &info->sample_bytes)) != KLA_OK) return st;

    if (kla_biguint_is_zero(&info->sample_rate_num) ||
        kla_biguint_is_zero(&info->sample_rate_den) ||
        kla_biguint_is_zero(&info->bit_depth) ||
        kla_biguint_is_zero(&info->channels) ||
        kla_biguint_is_zero(&info->sample_bytes)) {
        return KLA_ERR_BAD_FORMAT;
    }

    if (info->sample_type == KLA_SAMPLE_DSD_1BIT) {
        if (!info->bit_depth.fits_u64 || info->bit_depth.u64 != 1u ||
            !info->sample_bytes.fits_u64 || info->sample_bytes.u64 != 1u) {
            return KLA_ERR_BAD_FORMAT;
        }
    } else {
        KlaBigUint expect_sb = {0};
        st = kla_biguint_ceil_div8(&info->bit_depth, &expect_sb);
        if (st != KLA_OK) return st;
        int match = kla_biguint_eq(&expect_sb, &info->sample_bytes);
        kla_biguint_clear(&expect_sb);
        if (!match) return KLA_ERR_BAD_FORMAT;
        if (info->sample_type == KLA_SAMPLE_PCM_FLOAT &&
            ((info->bit_depth.bytes[0] & 0x07u) != 0u ||
             (info->bit_depth.fits_u64 && info->bit_depth.u64 < 16u))) {
            return KLA_ERR_BAD_FORMAT;
        }
    }

    if (ltype == KLA_LAYOUT_UNSPECIFIED) {
        /* empty */
    } else if (ltype == KLA_LAYOUT_WAVE_MASK) {
        if ((st = kla_cur_u64_le(&c, &info->wave_channel_mask)) != KLA_OK) return st;
    } else if (ltype == KLA_LAYOUT_NAMED) {
        if (!info->channels.fits_u64 || info->channels.u64 > 65536u) return KLA_ERR_UNSUPPORTED;
        size_t cc = (size_t)info->channels.u64;
        info->channel_names = (char**)calloc(cc, sizeof(char*));
        if (!info->channel_names) return KLA_ERR_NO_MEMORY;
        info->channel_name_count = cc;
        for (size_t i = 0; i < cc; ++i) {
            uint64_t slen64 = 0;
            if ((st = kla_cur_uvarint(&c, &slen64)) != KLA_OK) return st;
            if (slen64 > (uint64_t)(c.end - c.p)) return KLA_ERR_BAD_FORMAT;
            const uint8_t* ptr = NULL;
            if ((st = kla_cur_bytes(&c, &ptr, (size_t)slen64)) != KLA_OK) return st;
            info->channel_names[i] = (char*)malloc((size_t)slen64 + 1u);
            if (!info->channel_names[i]) return KLA_ERR_NO_MEMORY;
            if (slen64 > 0) memcpy(info->channel_names[i], ptr, (size_t)slen64);
            info->channel_names[i][slen64] = '\0';
        }
    } else {
        return KLA_ERR_UNSUPPORTED;
    }

    if (c.p != c.end) return KLA_ERR_BAD_FORMAT;
    return KLA_OK;
}

static KlaStatus parse_tags_payload(KlaDecoder* dec, const uint8_t* payload, size_t len) {
    KlaCursor c = { payload, payload + len };
    uint32_t count = 0;
    KlaStatus st = kla_cur_u32_le(&c, &count);
    if (st != KLA_OK) return st;
    if (count > 100000u) return KLA_ERR_BAD_FORMAT;
    kla_tags_free(dec->tags, dec->tag_count);
    dec->tags = NULL;
    dec->tag_count = 0;
    if (count == 0) return KLA_OK;

    dec->tags = (KlaTag*)calloc(count, sizeof(KlaTag));
    if (!dec->tags) return KLA_ERR_NO_MEMORY;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t kl = 0, vl = 0;
        const uint8_t* kp = NULL;
        const uint8_t* vp = NULL;
        if ((st = kla_cur_u32_le(&c, &kl)) != KLA_OK ||
            (st = kla_cur_bytes(&c, &kp, kl)) != KLA_OK ||
            (st = kla_cur_u32_le(&c, &vl)) != KLA_OK ||
            (st = kla_cur_bytes(&c, &vp, vl)) != KLA_OK) {
            kla_tags_free(dec->tags, dec->tag_count);
            dec->tags = NULL;
            dec->tag_count = 0;
            return st;
        }
        dec->tags[i].key   = (char*)malloc((size_t)kl + 1u);
        dec->tags[i].value = (char*)malloc((size_t)vl + 1u);
        if (!dec->tags[i].key || !dec->tags[i].value) {
            free(dec->tags[i].key);
            free(dec->tags[i].value);
            kla_tags_free(dec->tags, dec->tag_count);
            dec->tags = NULL;
            dec->tag_count = 0;
            return KLA_ERR_NO_MEMORY;
        }
        if (kl > 0) memcpy(dec->tags[i].key, kp, kl);
        dec->tags[i].key[kl] = '\0';
        dec->tags[i].key_len = kl;
        if (vl > 0) memcpy(dec->tags[i].value, vp, vl);
        dec->tags[i].value[vl] = '\0';
        dec->tags[i].value_len = vl;
        dec->tag_count++;
    }
    return (c.p == c.end) ? KLA_OK : KLA_ERR_BAD_FORMAT;
}

static KlaStatus parse_picture_payload(KlaDecoder* dec, const uint8_t* payload, size_t len) {
    KlaCursor c = { payload, payload + len };
    uint8_t ptype = 0;
    uint32_t ml = 0, dl = 0;
    uint64_t ilen = 0;
    const uint8_t* mp = NULL;
    const uint8_t* dp = NULL;
    const uint8_t* ip = NULL;
    KlaStatus st;
    if ((st = kla_cur_u8(&c, &ptype)) != KLA_OK ||
        (st = kla_cur_u32_le(&c, &ml)) != KLA_OK ||
        (st = kla_cur_bytes(&c, &mp, ml)) != KLA_OK ||
        (st = kla_cur_u32_le(&c, &dl)) != KLA_OK ||
        (st = kla_cur_bytes(&c, &dp, dl)) != KLA_OK ||
        (st = kla_cur_u64_le(&c, &ilen)) != KLA_OK ||
        ilen > (uint64_t)(c.end - c.p) ||
        (st = kla_cur_bytes(&c, &ip, (size_t)ilen)) != KLA_OK) {
        return KLA_ERR_BAD_FORMAT;
    }
    if (c.p != c.end) return KLA_ERR_BAD_FORMAT;

    KlaPicture* np = (KlaPicture*)realloc(dec->pictures, (dec->picture_count + 1u) * sizeof(*np));
    if (!np) return KLA_ERR_NO_MEMORY;
    dec->pictures = np;
    KlaPicture* pic = &dec->pictures[dec->picture_count];
    memset(pic, 0, sizeof(*pic));
    pic->pic_type = ptype;
    pic->mime     = (char*)malloc((size_t)ml + 1u);
    pic->desc     = (char*)malloc((size_t)dl + 1u);
    pic->data     = (ilen > 0u) ? (uint8_t*)malloc((size_t)ilen) : NULL;
    if (!pic->mime || !pic->desc || (ilen > 0u && !pic->data)) {
        free(pic->mime); free(pic->desc); free(pic->data);
        return KLA_ERR_NO_MEMORY;
    }
    if (ml > 0u) memcpy(pic->mime, mp, ml);
    pic->mime[ml] = '\0';
    pic->mime_len = ml;
    if (dl > 0u) memcpy(pic->desc, dp, dl);
    pic->desc[dl] = '\0';
    pic->desc_len = dl;
    if (ilen > 0u) memcpy(pic->data, ip, (size_t)ilen);
    pic->data_len = (size_t)ilen;
    dec->picture_count++;
    return KLA_OK;
}

static KlaStatus parse_lyrics_payload(KlaDecoder* dec, const uint8_t* payload, size_t len) {
    KlaCursor c = { payload, payload + len };
    uint8_t kind = 0, ll = 0;
    const uint8_t* lp = NULL;
    KlaStatus st;
    if ((st = kla_cur_u8(&c, &kind)) != KLA_OK ||
        (st = kla_cur_u8(&c, &ll)) != KLA_OK ||
        (st = kla_cur_bytes(&c, &lp, ll)) != KLA_OK) {
        return KLA_ERR_BAD_FORMAT;
    }
    size_t tl = (size_t)(c.end - c.p);
    char* nl = (char*)malloc((size_t)ll + 1u);
    char* nt = (char*)malloc(tl + 1u);
    if (!nl || !nt) {
        free(nl); free(nt);
        return KLA_ERR_NO_MEMORY;
    }
    if (ll > 0u) memcpy(nl, lp, ll);
    nl[ll] = '\0';
    if (tl > 0u) memcpy(nt, c.p, tl);
    nt[tl] = '\0';

    kla_lyrics_clear(&dec->lyrics);
    dec->lyrics.kind     = kind;
    dec->lyrics.lang     = nl;
    dec->lyrics.lang_len = ll;
    dec->lyrics.text     = nt;
    dec->lyrics.text_len = tl;
    dec->has_lyrics      = 1;
    return KLA_OK;
}

static KlaStatus parse_cue_payload(KlaDecoder* dec, const uint8_t* payload, size_t len) {
    KlaCursor c = { payload, payload + len };
    uint32_t count = 0;
    KlaStatus st = kla_cur_u32_le(&c, &count);
    if (st != KLA_OK) return st;
    if (count > 100000u) return KLA_ERR_BAD_FORMAT;
    kla_cues_free(dec->cues, dec->cue_count);
    dec->cues = NULL;
    dec->cue_count = 0;
    if (count == 0u) return KLA_OK;

    dec->cues = (KlaCueEntry*)calloc(count, sizeof(KlaCueEntry));
    if (!dec->cues) return KLA_ERR_NO_MEMORY;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t sf = 0;
        uint32_t ml = 0;
        const uint8_t* mp = NULL;
        if ((st = kla_cur_u64_le(&c, &sf)) != KLA_OK ||
            (st = kla_cur_u32_le(&c, &ml)) != KLA_OK ||
            (st = kla_cur_bytes(&c, &mp, ml)) != KLA_OK) {
            kla_cues_free(dec->cues, dec->cue_count);
            dec->cues = NULL;
            dec->cue_count = 0;
            return st;
        }
        dec->cues[i].start_frame = sf;
        dec->cues[i].meta        = (char*)malloc((size_t)ml + 1u);
        if (!dec->cues[i].meta) {
            kla_cues_free(dec->cues, dec->cue_count);
            dec->cues = NULL;
            dec->cue_count = 0;
            return KLA_ERR_NO_MEMORY;
        }
        if (ml > 0u) memcpy(dec->cues[i].meta, mp, ml);
        dec->cues[i].meta[ml] = '\0';
        dec->cues[i].meta_len = ml;
        dec->cue_count++;
    }
    return (c.p == c.end) ? KLA_OK : KLA_ERR_BAD_FORMAT;
}

static KlaStatus parse_seek_payload(KlaDecoder* dec, const uint8_t* payload, size_t len) {
    KlaCursor c = { payload, payload + len };
    uint32_t count = 0;
    KlaStatus st = kla_cur_u32_le(&c, &count);
    if (st != KLA_OK) return st;
    if ((uint64_t)count * 24u != (uint64_t)(c.end - c.p)) return KLA_ERR_BAD_FORMAT;
    free(dec->seeks);
    dec->seeks = NULL;
    dec->seek_count = 0;
    dec->info.seek_entry_count = 0;
    if (count == 0) return KLA_OK;

    dec->seeks = (KlaSeekEntry*)malloc((size_t)count * sizeof(KlaSeekEntry));
    if (!dec->seeks) return KLA_ERR_NO_MEMORY;
    uint64_t prev_frame = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t ff = 0, off = 0;
        uint32_t fc = 0, res = 0;
        if ((st = kla_cur_u64_le(&c, &ff)) != KLA_OK ||
            (st = kla_cur_u64_le(&c, &off)) != KLA_OK ||
            (st = kla_cur_u32_le(&c, &fc)) != KLA_OK ||
            (st = kla_cur_u32_le(&c, &res)) != KLA_OK) {
            free(dec->seeks);
            dec->seeks = NULL;
            return st;
        }
        if (i > 0 && ff <= prev_frame) {
            free(dec->seeks);
            dec->seeks = NULL;
            return KLA_ERR_BAD_FORMAT;
        }
        prev_frame = ff;
        dec->seeks[i].first_frame = ff;
        dec->seeks[i].file_offset = off;
        dec->seeks[i].frame_count = fc;
    }
    dec->seek_count = count;
    dec->info.seek_entry_count = count;
    return KLA_OK;
}

static KlaStatus parse_hash_payload(const uint8_t* payload, size_t len, KlaStreamInfo* info) {
    if (len < 8u) return KLA_ERR_BAD_FORMAT;
    uint8_t alg = payload[0];
    uint32_t dlen = kla_load_u32_le(payload + 4);
    if (8u + (size_t)dlen != len) return KLA_ERR_BAD_FORMAT;
    if (alg == KLA_HASH_NONE) return KLA_OK;
    if ((alg != KLA_HASH_SHA256 && alg != KLA_HASH_BLAKE3) || dlen != 32u) {
        return KLA_ERR_UNSUPPORTED;
    }
    info->hash_alg = (KlaHashAlg)alg;
    info->hash_len = dlen;
    memcpy(info->hash_digest, payload + 8, 32u);
    info->has_hash = 1;
    return KLA_OK;
}

static void init_stream_hasher(KlaDecoder* dec) {
    dec->hash_checked = 0;
    if (dec->info.has_hash) {
        kla_hasher_init(&dec->hasher, dec->info.hash_alg);
        dec->dual_hash_active  = 0;
        dec->hash_stream_valid = 1;
    } else if ((dec->info.header_flags & KLA_FLAG_HAS_HASH) && !dec->rs.seek) {
        /* Non-seekable pipe with trailing HASH: track both BLAKE3 and SHA-256 until HASH chunk arrives */
        kla_hasher_init(&dec->hasher, KLA_HASH_BLAKE3);
        kla_hasher_init(&dec->hasher_alt, KLA_HASH_SHA256);
        dec->dual_hash_active  = 1;
        dec->hash_stream_valid = 1;
    } else {
        dec->dual_hash_active  = 0;
        dec->hash_stream_valid = 0;
    }
}

static KlaStatus check_stream_hash_at_eof(KlaDecoder* dec) {
    if (!dec->verify_hash || !dec->info.has_hash || !dec->hash_stream_valid || dec->hash_checked) {
        return KLA_OK;
    }
    uint8_t digest[32];
    uint32_t dlen = 0;
    if (dec->dual_hash_active && dec->info.hash_alg == KLA_HASH_SHA256) {
        kla_hasher_final(&dec->hasher_alt, digest, &dlen);
    } else {
        kla_hasher_final(&dec->hasher, digest, &dlen);
    }
    dec->hash_checked = 1;
    if (dlen != dec->info.hash_len || memcmp(digest, dec->info.hash_digest, 32u) != 0) {
        return KLA_ERR_HASH_MISMATCH;
    }
    return KLA_OK;
}

static KlaStatus read_file_prefix(KlaDecoder* dec, int probe_only) {
    uint8_t prefix[KLA_MAGIC_LEN + KLA_HEADER_LEN];
    KlaStatus st = rs_read_exact(dec, prefix, sizeof(prefix));
    if (st != KLA_OK) return KLA_ERR_BAD_FORMAT;
    if (memcmp(prefix, KLA_MAGIC_BYTES, KLA_MAGIC_LEN) != 0) return KLA_ERR_BAD_FORMAT;

    dec->info.version_major = kla_load_u16_le(prefix + KLA_MAGIC_LEN + 0);
    dec->info.version_minor = kla_load_u16_le(prefix + KLA_MAGIC_LEN + 2);
    dec->info.header_flags  = kla_load_u32_le(prefix + KLA_MAGIC_LEN + 4);
    if (dec->info.version_major != KLA_VERSION_MAJOR) return KLA_ERR_UNSUPPORTED;

    dec->file_size = dec->rs.size ? dec->rs.size(dec->rs.user_data) : -1;
    dec->data_end  = dec->file_size;

    uint8_t env[KLA_CHUNK_HDR_LEN];
    if ((st = rs_read_exact(dec, env, sizeof(env))) != KLA_OK) return KLA_ERR_BAD_FORMAT;
    if (!kla_fourcc_eq(env, "STRM")) return KLA_ERR_BAD_FORMAT;
    uint64_t slen = kla_load_u64_le(env + 4);
    if (slen > 16u * 1024u * 1024u) return KLA_ERR_BAD_FORMAT;
    uint8_t* spay = (uint8_t*)malloc((size_t)slen);
    if (!spay) return KLA_ERR_NO_MEMORY;
    st = rs_read_exact(dec, spay, (size_t)slen);
    if (st == KLA_OK) st = parse_strm_payload(spay, (size_t)slen, &dec->info);
    free(spay);
    if (st != KLA_OK) return st;

    uint64_t after_strm = dec->cur_offset;

    /* O(1) footer tail load for IDX and trailing HASH when seekable */
    if ((dec->info.header_flags & KLA_FLAG_HAS_FOOTER) &&
        dec->rs.seek && dec->file_size >= (int64_t)(after_strm + KLA_FOOTER_LEN)) {
        uint64_t footer_off = (uint64_t)dec->file_size - KLA_FOOTER_LEN;
        if (rs_seek_abs(dec, footer_off) == KLA_OK) {
            uint8_t foot[KLA_FOOTER_LEN];
            if (rs_read_exact(dec, foot, sizeof(foot)) == KLA_OK &&
                memcmp(foot + 8, KLA_FOOTER_MAGIC, 4u) == 0 &&
                kla_load_u32_le(foot + 12) == kla_crc32c(0u, foot, 12u)) {
                dec->data_end = (int64_t)footer_off;
                uint64_t idx_off = kla_load_u64_le(foot + 0);
                if (idx_off >= after_strm && idx_off + KLA_CHUNK_HDR_LEN <= footer_off) {
                    if (rs_seek_abs(dec, idx_off) == KLA_OK) {
                        while (dec->cur_offset + KLA_CHUNK_HDR_LEN <= footer_off) {
                            uint8_t tenv[KLA_CHUNK_HDR_LEN];
                            if (rs_read_exact(dec, tenv, sizeof(tenv)) != KLA_OK) break;
                            uint64_t tlen = kla_load_u64_le(tenv + 4);
                            if (tlen > footer_off - dec->cur_offset) break;
                            if (kla_fourcc_eq(tenv, "IDX ") && !probe_only && tlen <= 64u * 1024u * 1024u) {
                                uint8_t* tp = (uint8_t*)malloc((size_t)tlen);
                                if (tp && rs_read_exact(dec, tp, (size_t)tlen) == KLA_OK) {
                                    (void)parse_seek_payload(dec, tp, (size_t)tlen);
                                }
                                free(tp);
                            } else if (kla_fourcc_eq(tenv, "IDX ") && probe_only && tlen >= 4u) {
                                uint8_t cnt[4];
                                if (rs_read_exact(dec, cnt, 4u) == KLA_OK) {
                                    dec->info.seek_entry_count = kla_load_u32_le(cnt);
                                }
                                (void)rs_skip(dec, tlen - 4u);
                            } else if (kla_fourcc_eq(tenv, "HASH") && tlen <= 256u) {
                                uint8_t* hp = (uint8_t*)malloc((size_t)tlen);
                                if (hp && rs_read_exact(dec, hp, (size_t)tlen) == KLA_OK) {
                                    (void)parse_hash_payload(hp, (size_t)tlen, &dec->info);
                                }
                                free(hp);
                            } else {
                                (void)rs_skip(dec, tlen);
                            }
                        }
                    }
                }
            }
            (void)rs_seek_abs(dec, after_strm);
        }
    }

    /* Walk pre-audio metadata chunks until the first BLK chunk */
    dec->first_blk_offset = after_strm;
    for (;;) {
        if (dec->data_end >= 0 && (int64_t)dec->cur_offset >= dec->data_end) break;
        uint64_t chunk_off = dec->cur_offset;
        uint8_t cenv[KLA_CHUNK_HDR_LEN];
        st = rs_read_exact(dec, cenv, sizeof(cenv));
        if (st != KLA_OK) break;
        uint64_t clen = kla_load_u64_le(cenv + 4);
        if (kla_fourcc_eq(cenv, "BLK ")) {
            dec->first_blk_offset = chunk_off;
            if (dec->rs.seek) {
                st = rs_seek_abs(dec, chunk_off);
                if (st != KLA_OK) return st;
            } else {
                /* Linear pipe streaming: stash BLK chunk header for read_next_block() */
                memcpy(dec->pending_blk_env, cenv, sizeof(cenv));
                dec->has_pending_blk_env = 1;
            }
            break;
        }
        if (kla_fourcc_eq(cenv, "PAD ")) {
            dec->info.padding_bytes += clen;
            if ((st = rs_skip(dec, clen)) != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "TAGS") && !probe_only && clen <= 32u * 1024u * 1024u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_tags_payload(dec, p, (size_t)clen);
            free(p);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "PICT") && !probe_only && clen <= 64u * 1024u * 1024u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_picture_payload(dec, p, (size_t)clen);
            free(p);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "LYRC") && !probe_only && clen <= 16u * 1024u * 1024u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_lyrics_payload(dec, p, (size_t)clen);
            free(p);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "MSTR") && !probe_only && clen <= 16u * 1024u * 1024u) {
            char* p = (char*)malloc((size_t)clen + 1u);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st != KLA_OK) { free(p); return st; }
            p[clen] = '\0';
            free(dec->master_info);
            dec->master_info     = p;
            dec->master_info_len = (size_t)clen;
        } else if (kla_fourcc_eq(cenv, "CUE ") && !probe_only && clen <= 16u * 1024u * 1024u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_cue_payload(dec, p, (size_t)clen);
            free(p);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "SEEK") && !probe_only && clen <= 64u * 1024u * 1024u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_seek_payload(dec, p, (size_t)clen);
            free(p);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(cenv, "HASH") && clen <= 256u) {
            uint8_t* p = (uint8_t*)malloc((size_t)clen);
            if (!p) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, p, (size_t)clen);
            if (st == KLA_OK) st = parse_hash_payload(p, (size_t)clen, &dec->info);
            free(p);
            if (st != KLA_OK) return st;
        } else {
            if ((st = rs_skip(dec, clen)) != KLA_OK) return st;
        }
    }

    init_stream_hasher(dec);
    return KLA_OK;
}

/* ==================== BitPack Unpacker (UB-free) ==================== */

static KlaStatus unpack_group_residuals(KlaCursor* c, uint64_t* z, size_t n) {
    uint8_t bw = 0;
    KlaStatus st = kla_cur_u8(c, &bw);
    if (st != KLA_OK) return st;
    if (bw > 64u) return KLA_ERR_BAD_FORMAT;
    if (bw == 0u) {
        memset(z, 0, n * sizeof(uint64_t));
        return KLA_OK;
    }
    if (bw == 8u) {
        const uint8_t* p = NULL;
        if ((st = kla_cur_bytes(c, &p, n)) != KLA_OK) return st;
        for (size_t i = 0; i < n; ++i) z[i] = (uint64_t)p[i];
        return KLA_OK;
    }
    if (bw == 16u) {
        const uint8_t* p = NULL;
        if ((st = kla_cur_bytes(c, &p, n * 2u)) != KLA_OK) return st;
        for (size_t i = 0; i < n; ++i) z[i] = (uint64_t)kla_load_u16_le(p + i * 2u);
        return KLA_OK;
    }
    if (bw == 24u) {
        const uint8_t* p = NULL;
        if ((st = kla_cur_bytes(c, &p, n * 3u)) != KLA_OK) return st;
        for (size_t i = 0; i < n; ++i) {
            z[i] = ((uint64_t)p[i * 3u + 0u])
                 | ((uint64_t)p[i * 3u + 1u] << 8)
                 | ((uint64_t)p[i * 3u + 2u] << 16);
        }
        return KLA_OK;
    }
    if (bw == 32u) {
        const uint8_t* p = NULL;
        if ((st = kla_cur_bytes(c, &p, n * 4u)) != KLA_OK) return st;
        for (size_t i = 0; i < n; ++i) z[i] = (uint64_t)kla_load_u32_le(p + i * 4u);
        return KLA_OK;
    }
    if (bw == 64u) {
        const uint8_t* p = NULL;
        if ((st = kla_cur_bytes(c, &p, n * 8u)) != KLA_OK) return st;
        for (size_t i = 0; i < n; ++i) z[i] = kla_load_u64_le(p + i * 8u);
        return KLA_OK;
    }

    size_t packed_bytes = (n * (size_t)bw + 7u) / 8u;
    const uint8_t* p = NULL;
    if ((st = kla_cur_bytes(c, &p, packed_bytes)) != KLA_OK) return st;
    const uint8_t* pend = p + packed_bytes;

    const uint8_t* base = p;
    if (bw <= 56u) {
        uint64_t mask = (UINT64_C(1) << bw) - UINT64_C(1);
        size_t bpos = 0;
        for (size_t i = 0; i < n; ++i) {
            size_t boff = bpos >> 3;
            unsigned bsh = (unsigned)(bpos & 7u);
            uint64_t w;
            if (boff + 8u <= packed_bytes) {
                w = kla_load_u64_le(base + boff);
            } else {
                w = 0;
                for (size_t k = 0; boff + k < packed_bytes; ++k) {
                    w |= ((uint64_t)base[boff + k]) << (k * 8u);
                }
            }
            z[i] = (w >> bsh) & mask;
            bpos += (size_t)bw;
        }
        unsigned rem_bits = (unsigned)(bpos & 7u);
        if (rem_bits != 0u && (base[packed_bytes - 1u] >> rem_bits) != 0u) {
            return KLA_ERR_BAD_FORMAT;
        }
        return KLA_OK;
    }

    uint64_t acc = 0;
    unsigned bits = 0;
    {
        unsigned hi_bits = (unsigned)bw - 32u;
        uint64_t hi_mask = (UINT64_C(1) << hi_bits) - UINT64_C(1);
        for (size_t i = 0; i < n; ++i) {
            while (bits < 32u) {
                if (p >= pend) return KLA_ERR_BAD_FORMAT;
                acc |= ((uint64_t)(*p++)) << bits;
                bits += 8u;
            }
            uint64_t lo = acc & 0xFFFFFFFFu;
            acc >>= 32;
            bits -= 32u;
            while (bits < hi_bits) {
                if (p >= pend) return KLA_ERR_BAD_FORMAT;
                acc |= ((uint64_t)(*p++)) << bits;
                bits += 8u;
            }
            uint64_t hi = acc & hi_mask;
            acc >>= hi_bits;
            bits -= hi_bits;
            z[i] = lo | (hi << 32);
        }
    }
    if (p != pend || acc != 0u) return KLA_ERR_BAD_FORMAT;
    return KLA_OK;
}

static KlaStatus decode_delta_channel(KlaCursor* c, uint64_t* out, uint32_t frames, uint64_t* ztmp) {
    uint8_t order = 0, res = 0;
    uint16_t group_size = 0;
    KlaStatus st;
    if ((st = kla_cur_u8(c, &order)) != KLA_OK ||
        (st = kla_cur_u8(c, &res)) != KLA_OK ||
        (st = kla_cur_u16_le(c, &group_size)) != KLA_OK) {
        return st;
    }
    if (order > 3u || res != 0u || group_size < 16u || group_size > 4096u) {
        return KLA_ERR_BAD_FORMAT;
    }

    uint32_t warm = (frames < order) ? frames : order;
    for (uint32_t i = 0; i < warm; ++i) {
        if ((st = kla_cur_u64_le(c, &out[i])) != KLA_OK) return st;
    }
    if (frames <= order) return KLA_OK;

    uint32_t rem = frames - order;
    uint32_t pos = 0;
    while (pos < rem) {
        uint32_t n = rem - pos;
        if (n > group_size) n = group_size;
        st = unpack_group_residuals(c, ztmp + pos, n);
        if (st != KLA_OK) return st;
        pos += n;
    }

    if (order == 0u) {
        for (uint32_t i = 0; i < rem; ++i) {
            out[i] = kla_zigzag_decode_u64(ztmp[i]);
        }
    } else if (order == 1u) {
        uint64_t prev = out[0];
        for (uint32_t i = 0; i < rem; ++i) {
            uint64_t cur = prev + kla_zigzag_decode_u64(ztmp[i]);
            out[i + 1u] = cur;
            prev = cur;
        }
    } else if (order == 2u) {
        uint64_t p2 = out[0];
        uint64_t p1 = out[1];
        for (uint32_t i = 0; i < rem; ++i) {
            uint64_t cur = kla_zigzag_decode_u64(ztmp[i]) + (p1 << 1) - p2;
            out[i + 2u] = cur;
            p2 = p1;
            p1 = cur;
        }
    } else {
        uint64_t p3 = out[0];
        uint64_t p2 = out[1];
        uint64_t p1 = out[2];
        for (uint32_t i = 0; i < rem; ++i) {
            uint64_t diff = p1 - p2;
            uint64_t cur  = kla_zigzag_decode_u64(ztmp[i]) + (diff << 1) + diff + p3;
            out[i + 3u] = cur;
            p3 = p2;
            p2 = p1;
            p1 = cur;
        }
    }
    return KLA_OK;
}

/* ==================== Hoisted Stereo Interleave Helpers ==================== */

static void interleave_stereo_s24(uint8_t* dp, const uint64_t* c0, const uint64_t* c1,
                                  uint32_t frames, uint8_t decorr) {
    if (decorr == KLA_DECORR_NONE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t l = c0[i], r = c1[i];
            dp[0] = (uint8_t)(l);       dp[1] = (uint8_t)(l >> 8); dp[2] = (uint8_t)(l >> 16);
            dp[3] = (uint8_t)(r);       dp[4] = (uint8_t)(r >> 8); dp[5] = (uint8_t)(r >> 16);
            dp += 6u;
        }
    } else if (decorr == KLA_DECORR_LEFT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t l = c0[i], r = l - c1[i];
            dp[0] = (uint8_t)(l);       dp[1] = (uint8_t)(l >> 8); dp[2] = (uint8_t)(l >> 16);
            dp[3] = (uint8_t)(r);       dp[4] = (uint8_t)(r >> 8); dp[5] = (uint8_t)(r >> 16);
            dp += 6u;
        }
    } else if (decorr == KLA_DECORR_RIGHT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t r = c1[i], l = c0[i] + r;
            dp[0] = (uint8_t)(l);       dp[1] = (uint8_t)(l >> 8); dp[2] = (uint8_t)(l >> 16);
            dp[3] = (uint8_t)(r);       dp[4] = (uint8_t)(r >> 8); dp[5] = (uint8_t)(r >> 16);
            dp += 6u;
        }
    } else {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t s = c1[i];
            uint64_t m = (c0[i] << 1) | (s & 1u);
            uint64_t l = kla_arshift1_u64(m + s);
            uint64_t r = kla_arshift1_u64(m - s);
            dp[0] = (uint8_t)(l);       dp[1] = (uint8_t)(l >> 8); dp[2] = (uint8_t)(l >> 16);
            dp[3] = (uint8_t)(r);       dp[4] = (uint8_t)(r >> 8); dp[5] = (uint8_t)(r >> 16);
            dp += 6u;
        }
    }
}

static void interleave_stereo_s16(uint8_t* dp, const uint64_t* c0, const uint64_t* c1,
                                  uint32_t frames, uint8_t decorr) {
    if (decorr == KLA_DECORR_NONE) {
        for (uint32_t i = 0; i < frames; ++i) {
            kla_store_u16_le(dp + 0, (uint16_t)c0[i]);
            kla_store_u16_le(dp + 2, (uint16_t)c1[i]);
            dp += 4u;
        }
    } else if (decorr == KLA_DECORR_LEFT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t l = c0[i], r = l - c1[i];
            kla_store_u16_le(dp + 0, (uint16_t)l);
            kla_store_u16_le(dp + 2, (uint16_t)r);
            dp += 4u;
        }
    } else if (decorr == KLA_DECORR_RIGHT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t r = c1[i], l = c0[i] + r;
            kla_store_u16_le(dp + 0, (uint16_t)l);
            kla_store_u16_le(dp + 2, (uint16_t)r);
            dp += 4u;
        }
    } else {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t s = c1[i];
            uint64_t m = (c0[i] << 1) | (s & 1u);
            kla_store_u16_le(dp + 0, (uint16_t)kla_arshift1_u64(m + s));
            kla_store_u16_le(dp + 2, (uint16_t)kla_arshift1_u64(m - s));
            dp += 4u;
        }
    }
}

static void interleave_stereo_s32(uint8_t* dp, const uint64_t* c0, const uint64_t* c1,
                                  uint32_t frames, uint8_t decorr) {
    if (decorr == KLA_DECORR_NONE) {
        for (uint32_t i = 0; i < frames; ++i) {
            kla_store_u32_le(dp + 0, (uint32_t)c0[i]);
            kla_store_u32_le(dp + 4, (uint32_t)c1[i]);
            dp += 8u;
        }
    } else if (decorr == KLA_DECORR_LEFT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t l = c0[i], r = l - c1[i];
            kla_store_u32_le(dp + 0, (uint32_t)l);
            kla_store_u32_le(dp + 4, (uint32_t)r);
            dp += 8u;
        }
    } else if (decorr == KLA_DECORR_RIGHT_SIDE) {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t r = c1[i], l = c0[i] + r;
            kla_store_u32_le(dp + 0, (uint32_t)l);
            kla_store_u32_le(dp + 4, (uint32_t)r);
            dp += 8u;
        }
    } else {
        for (uint32_t i = 0; i < frames; ++i) {
            uint64_t s = c1[i];
            uint64_t m = (c0[i] << 1) | (s & 1u);
            kla_store_u32_le(dp + 0, (uint32_t)kla_arshift1_u64(m + s));
            kla_store_u32_le(dp + 4, (uint32_t)kla_arshift1_u64(m - s));
            dp += 8u;
        }
    }
}

/* ==================== Block Reader ==================== */

static KlaStatus read_next_block(KlaDecoder* dec) {
    for (;;) {
        uint8_t env[KLA_CHUNK_HDR_LEN];
        KlaStatus st;
        if (dec->has_pending_blk_env) {
            memcpy(env, dec->pending_blk_env, sizeof(env));
            dec->has_pending_blk_env = 0;
        } else {
            if (dec->data_end >= 0 && (int64_t)dec->cur_offset >= dec->data_end) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
            st = rs_read_exact(dec, env, sizeof(env));
            if (st != KLA_OK) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
        }
        uint64_t clen = kla_load_u64_le(env + 4);
        if (kla_fourcc_eq(env, "BLK ")) {
            if (clen < KLA_BLK_HDR_LEN) return KLA_ERR_BAD_FORMAT;
            uint8_t bhdr[KLA_BLK_HDR_LEN];
            if ((st = rs_read_exact(dec, bhdr, sizeof(bhdr))) != KLA_OK) return st;
            if (kla_load_u32_le(bhdr + 0) != KLA_BLK_SYNC) return KLA_ERR_BAD_FORMAT;
            if (dec->verify_crc) {
                uint32_t hcrc = kla_crc32c(0u, bhdr, 36u);
                if (hcrc != kla_load_u32_le(bhdr + 36)) return KLA_ERR_CRC_MISMATCH;
            }
            uint8_t  mode        = bhdr[6];
            uint8_t  decorr      = bhdr[7];
            uint32_t frames      = kla_load_u32_le(bhdr + 8);
            uint64_t first_frame = kla_load_u64_le(bhdr + 12);
            uint64_t body_len    = kla_load_u64_le(bhdr + 20);
            uint64_t raw_bytes   = kla_load_u64_le(bhdr + 28);
            uint32_t body_crc    = kla_load_u32_le(bhdr + 40);

            if (frames == 0 || (uint64_t)KLA_BLK_HDR_LEN + body_len != clen) {
                return KLA_ERR_BAD_FORMAT;
            }
            if (body_len > (uint64_t)SIZE_MAX || raw_bytes > (uint64_t)SIZE_MAX) {
                return KLA_ERR_UNSUPPORTED;
            }

            if (raw_bytes > dec->block_raw_cap) {
                uint8_t* nr = (uint8_t*)realloc(dec->block_raw, (size_t)raw_bytes);
                if (!nr) return KLA_ERR_NO_MEMORY;
                dec->block_raw = nr;
                dec->block_raw_cap = (size_t)raw_bytes;
            }

            if (mode == KLA_MODE_RAW_INTERLEAVED) {
                if (decorr != 0 || body_len != raw_bytes) return KLA_ERR_BAD_FORMAT;
                if ((st = rs_read_exact(dec, dec->block_raw, (size_t)body_len)) != KLA_OK) return st;
                if (dec->verify_crc && kla_crc32c(0u, dec->block_raw, (size_t)body_len) != body_crc) {
                    return KLA_ERR_CRC_MISMATCH;
                }
            } else {
                if (body_len > dec->body_cap) {
                    uint8_t* nb = (uint8_t*)realloc(dec->body_buf, (size_t)body_len);
                    if (!nb) return KLA_ERR_NO_MEMORY;
                    dec->body_buf = nb;
                    dec->body_cap = (size_t)body_len;
                }
                if ((st = rs_read_exact(dec, dec->body_buf, (size_t)body_len)) != KLA_OK) return st;
                if (dec->verify_crc && kla_crc32c(0u, dec->body_buf, (size_t)body_len) != body_crc) {
                    return KLA_ERR_CRC_MISMATCH;
                }

                if (!dec->info.channels.fits_u64 || !dec->info.sample_bytes.fits_u64) {
                    return KLA_ERR_UNSUPPORTED;
                }
                size_t ch = (size_t)dec->info.channels.u64;
                size_t sb = (size_t)dec->info.sample_bytes.u64;
                size_t groups = (dec->info.sample_type == KLA_SAMPLE_DSD_1BIT)
                    ? (((size_t)frames + 7u) / 8u) : (size_t)frames;
                size_t stride = 0, expect_raw = 0;
                if (!kla_mul_size(ch, sb, &stride) || !kla_mul_size(groups, stride, &expect_raw) ||
                    expect_raw != (size_t)raw_bytes) {
                    return KLA_ERR_BAD_FORMAT;
                }

                if (mode == KLA_MODE_RAW_PLANAR) {
                    if (decorr != 0 || body_len != raw_bytes) return KLA_ERR_BAD_FORMAT;
                    for (size_t c = 0; c < ch; ++c) {
                        const uint8_t* sp = dec->body_buf + c * groups * sb;
                        for (size_t g = 0; g < groups; ++g) {
                            memcpy(dec->block_raw + g * stride + c * sb, sp + g * sb, sb);
                        }
                    }
                } else if (mode == KLA_MODE_CONST) {
                    if (decorr != 0 || (size_t)body_len != stride) return KLA_ERR_BAD_FORMAT;
                    for (size_t g = 0; g < groups; ++g) {
                        memcpy(dec->block_raw + g * stride, dec->body_buf, stride);
                    }
                } else if (mode == KLA_MODE_SHIFT_PACK) {
                    if (decorr != 0 ||
                        (dec->info.sample_type != KLA_SAMPLE_PCM_SINT &&
                         dec->info.sample_type != KLA_SAMPLE_PCM_UINT)) {
                        return KLA_ERR_BAD_FORMAT;
                    }
                    KlaCursor cur = { dec->body_buf, dec->body_buf + (size_t)body_len };
                    for (size_t c = 0; c < ch; ++c) {
                        uint64_t wasted64 = 0;
                        if ((st = kla_cur_uvarint(&cur, &wasted64)) != KLA_OK) return st;
                        if (wasted64 >= sb) return KLA_ERR_BAD_FORMAT;
                        size_t wasted = (size_t)wasted64;
                        size_t kept   = sb - wasted;
                        const uint8_t* sp = NULL;
                        size_t need = 0;
                        if (!kla_mul_size(groups, kept, &need) ||
                            (st = kla_cur_bytes(&cur, &sp, need)) != KLA_OK) {
                            return KLA_ERR_BAD_FORMAT;
                        }
                        for (size_t g = 0; g < groups; ++g) {
                            uint8_t* dp = dec->block_raw + g * stride + c * sb;
                            if (wasted > 0) memset(dp, 0, wasted);
                            memcpy(dp + wasted, sp + g * kept, kept);
                        }
                    }
                    if (cur.p != cur.end) return KLA_ERR_BAD_FORMAT;
                } else if (mode == KLA_MODE_DELTA_BITPACK) {
                    if ((dec->info.sample_type != KLA_SAMPLE_PCM_SINT &&
                         dec->info.sample_type != KLA_SAMPLE_PCM_UINT) || sb > 8u) {
                        return KLA_ERR_BAD_FORMAT;
                    }
                    if (decorr > KLA_DECORR_MID_SIDE) return KLA_ERR_BAD_FORMAT;
                    if (decorr != KLA_DECORR_NONE && ch != 2u) return KLA_ERR_BAD_FORMAT;
                    if (decorr == KLA_DECORR_MID_SIDE &&
                        (dec->info.sample_type != KLA_SAMPLE_PCM_SINT ||
                         !dec->info.bit_depth.fits_u64 || dec->info.bit_depth.u64 > 62u)) {
                        return KLA_ERR_BAD_FORMAT;
                    }
                    size_t need_cw = 0;
                    if (!kla_mul_size(ch, (size_t)frames, &need_cw)) return KLA_ERR_NO_MEMORY;
                    if (need_cw > dec->chan_work_cap) {
                        uint64_t* nc = (uint64_t*)realloc(dec->chan_work, need_cw * sizeof(uint64_t));
                        if (!nc) return KLA_ERR_NO_MEMORY;
                        dec->chan_work = nc;
                        dec->chan_work_cap = need_cw;
                    }
                    if ((size_t)frames > dec->res_work_cap) {
                        uint64_t* nr = (uint64_t*)realloc(dec->res_work, (size_t)frames * sizeof(uint64_t));
                        if (!nr) return KLA_ERR_NO_MEMORY;
                        dec->res_work = nr;
                        dec->res_work_cap = (size_t)frames;
                    }
                    KlaCursor cur = { dec->body_buf, dec->body_buf + (size_t)body_len };
                    for (size_t c = 0; c < ch; ++c) {
                        st = decode_delta_channel(&cur, dec->chan_work + c * (size_t)frames,
                                                  frames, dec->res_work);
                        if (st != KLA_OK) return st;
                    }
                    if (cur.p != cur.end) return KLA_ERR_BAD_FORMAT;

                    if (ch == 2u && sb == 3u) {
                        interleave_stereo_s24(dec->block_raw, dec->chan_work,
                                              dec->chan_work + (size_t)frames, frames, decorr);
                    } else if (ch == 2u && sb == 2u) {
                        interleave_stereo_s16(dec->block_raw, dec->chan_work,
                                              dec->chan_work + (size_t)frames, frames, decorr);
                    } else if (ch == 2u && sb == 4u) {
                        interleave_stereo_s32(dec->block_raw, dec->chan_work,
                                              dec->chan_work + (size_t)frames, frames, decorr);
                    } else if (ch == 2u && decorr != KLA_DECORR_NONE) {
                        uint64_t* c0 = dec->chan_work;
                        uint64_t* c1 = dec->chan_work + (size_t)frames;
                        for (uint32_t i = 0; i < frames; ++i) {
                            uint64_t l, r;
                            if (decorr == KLA_DECORR_LEFT_SIDE) {
                                l = c0[i]; r = c0[i] - c1[i];
                            } else if (decorr == KLA_DECORR_RIGHT_SIDE) {
                                l = c0[i] + c1[i]; r = c1[i];
                            } else {
                                uint64_t m = (c0[i] << 1) | (c1[i] & 1u);
                                l = kla_arshift1_u64(m + c1[i]);
                                r = kla_arshift1_u64(m - c1[i]);
                            }
                            uint8_t* dp = dec->block_raw + (size_t)i * stride;
                            kla_write_sample_u64(dp, l, sb);
                            kla_write_sample_u64(dp + sb, r, sb);
                        }
                    } else {
                        for (size_t c = 0; c < ch; ++c) {
                            const uint64_t* cp = dec->chan_work + c * (size_t)frames;
                            for (uint32_t i = 0; i < frames; ++i) {
                                kla_write_sample_u64(dec->block_raw + (size_t)i * stride + c * sb,
                                                     cp[i], sb);
                            }
                        }
                    }
                } else {
                    return KLA_ERR_UNSUPPORTED;
                }
            }

            if (dec->hash_stream_valid) {
                kla_hasher_update(&dec->hasher, dec->block_raw, (size_t)raw_bytes);
                if (dec->dual_hash_active) {
                    kla_hasher_update(&dec->hasher_alt, dec->block_raw, (size_t)raw_bytes);
                }
            }

            dec->block_first_frame = first_frame;
            dec->block_frame_count = frames;
            dec->block_pos_frame   = 0;
            dec->block_raw_bytes   = (size_t)raw_bytes;

            dec->last_stats.first_frame = first_frame;
            dec->last_stats.frame_count = frames;
            dec->last_stats.mode        = mode;
            dec->last_stats.decorr      = decorr;
            dec->last_stats.body_len    = body_len;
            dec->last_stats.raw_bytes   = raw_bytes;
            dec->has_last_stats = 1;
            return KLA_OK;
        } else if (kla_fourcc_eq(env, "HASH") && clen <= 256u) {
            uint8_t* hp = (uint8_t*)malloc((size_t)clen);
            if (!hp) return KLA_ERR_NO_MEMORY;
            st = rs_read_exact(dec, hp, (size_t)clen);
            if (st == KLA_OK && !dec->info.has_hash) {
                (void)parse_hash_payload(hp, (size_t)clen, &dec->info);
            }
            free(hp);
            if (st != KLA_OK) return st;
        } else if (kla_fourcc_eq(env, "IDX ")) {
            /* Skip IDX and continue scanning for trailing HASH chunk (important for pipe streams!) */
            if (dec->info.has_hash) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
            if ((st = rs_skip(dec, clen)) != KLA_OK) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
        } else {
            /* Non-seekable stream may encounter 16-byte footer bytes at end; stop cleanly on EOF */
            if (memcmp(env + 8, KLA_FOOTER_MAGIC, 4u) == 0 && !dec->rs.seek) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
            if ((st = rs_skip(dec, clen)) != KLA_OK) {
                dec->eof = 1;
                return KLA_ERR_EOF;
            }
        }
    }
}

/* ==================== Public Decoder API ==================== */

KlaStatus kla_probe_stream(KlaReadStream rs, KlaStreamInfo* out_info) {
    if (!rs.read || !out_info) return KLA_ERR_INVALID_ARG;
    memset(out_info, 0, sizeof(*out_info));
    KlaDecoder dec;
    memset(&dec, 0, sizeof(dec));
    dec.rs = rs;
    dec.verify_crc = 1;
    KlaStatus st = read_file_prefix(&dec, 1);
    if (st == KLA_OK) {
        *out_info = dec.info;
        memset(&dec.info, 0, sizeof(dec.info));
    } else {
        kla_stream_info_clear(&dec.info);
    }
    return st;
}

KlaStatus kla_probe_memory(const uint8_t* data, size_t size, KlaStreamInfo* out_info) {
    if (!data || !out_info) return KLA_ERR_INVALID_ARG;
    KlaMemReadCtx mc = { data, size, 0 };
    KlaReadStream rs = { &mc, mem_read_cb, mem_seek_cb, mem_size_cb };
    return kla_probe_stream(rs, out_info);
}

KlaStatus kla_probe_file(const char* path, KlaStreamInfo* out_info) {
    if (!path || !out_info) return KLA_ERR_INVALID_ARG;
    FILE* fp = fopen(path, "rb");
    if (!fp) return KLA_ERR_IO;
    KlaFileReadCtx fc = { fp, -1 };
    if (file_seek_r_cb(&fc, 0, 2) == 0) {
#if defined(_WIN32)
        fc.size = (int64_t)_ftelli64(fp);
#else
        fc.size = (int64_t)ftello(fp);
#endif
        (void)file_seek_r_cb(&fc, 0, 0);
    }
    KlaReadStream rs = { &fc, file_read_cb, file_seek_r_cb, file_size_r_cb };
    KlaStatus st = kla_probe_stream(rs, out_info);
    fclose(fp);
    return st;
}

KlaStatus kla_open_stream(KlaReadStream rs, KlaDecoder** out_dec) {
    if (!rs.read || !out_dec) return KLA_ERR_INVALID_ARG;
    *out_dec = NULL;
    KlaDecoder* dec = (KlaDecoder*)calloc(1, sizeof(*dec));
    if (!dec) return KLA_ERR_NO_MEMORY;
    dec->rs = rs;
    dec->verify_crc = 1;
    KlaStatus st = read_file_prefix(dec, 0);
    if (st != KLA_OK) {
        kla_close(dec);
        return st;
    }
    *out_dec = dec;
    return KLA_OK;
}

KlaStatus kla_open_memory(const uint8_t* data, size_t size, KlaDecoder** out_dec) {
    if (!data || !out_dec) return KLA_ERR_INVALID_ARG;
    *out_dec = NULL;
    KlaMemReadCtx* mc = (KlaMemReadCtx*)malloc(sizeof(*mc));
    if (!mc) return KLA_ERR_NO_MEMORY;
    mc->data = data;
    mc->size = size;
    mc->pos  = 0;
    KlaReadStream rs = { mc, mem_read_cb, mem_seek_cb, mem_size_cb };
    KlaStatus st = kla_open_stream(rs, out_dec);
    if (st != KLA_OK) {
        free(mc);
        return st;
    }
    (*out_dec)->mem_ctx = mc;
    return KLA_OK;
}

KlaStatus kla_open_file(const char* path, KlaDecoder** out_dec) {
    if (!path || !out_dec) return KLA_ERR_INVALID_ARG;
    *out_dec = NULL;
    FILE* fp = fopen(path, "rb");
    if (!fp) return KLA_ERR_IO;
    KlaFileReadCtx* fc = (KlaFileReadCtx*)malloc(sizeof(*fc));
    if (!fc) {
        fclose(fp);
        return KLA_ERR_NO_MEMORY;
    }
    fc->fp = fp;
    fc->size = -1;
    if (file_seek_r_cb(fc, 0, 2) == 0) {
#if defined(_WIN32)
        fc->size = (int64_t)_ftelli64(fp);
#else
        fc->size = (int64_t)ftello(fp);
#endif
        (void)file_seek_r_cb(fc, 0, 0);
    }
    KlaReadStream rs = { fc, file_read_cb, file_seek_r_cb, file_size_r_cb };
    KlaStatus st = kla_open_stream(rs, out_dec);
    if (st != KLA_OK) {
        fclose(fp);
        free(fc);
        return st;
    }
    (*out_dec)->file_ctx = fc;
    return KLA_OK;
}

const KlaStreamInfo* kla_get_info(const KlaDecoder* dec) {
    return dec ? &dec->info : NULL;
}

size_t kla_get_tag_count(const KlaDecoder* dec) {
    return dec ? dec->tag_count : 0;
}

const KlaTag* kla_get_tag(const KlaDecoder* dec, size_t index) {
    if (!dec || index >= dec->tag_count) return NULL;
    return &dec->tags[index];
}

size_t kla_get_picture_count(const KlaDecoder* dec) {
    return dec ? dec->picture_count : 0;
}

const KlaPicture* kla_get_picture(const KlaDecoder* dec, size_t index) {
    if (!dec || index >= dec->picture_count) return NULL;
    return &dec->pictures[index];
}

const KlaLyrics* kla_get_lyrics(const KlaDecoder* dec) {
    if (!dec || !dec->has_lyrics) return NULL;
    return &dec->lyrics;
}

const char* kla_get_master_info(const KlaDecoder* dec, size_t* out_len) {
    if (out_len) *out_len = 0;
    if (!dec || !dec->master_info) return NULL;
    if (out_len) *out_len = dec->master_info_len;
    return dec->master_info;
}

size_t kla_get_cue_count(const KlaDecoder* dec) {
    return dec ? dec->cue_count : 0;
}

const KlaCueEntry* kla_get_cue(const KlaDecoder* dec, size_t index) {
    if (!dec || index >= dec->cue_count) return NULL;
    return &dec->cues[index];
}

void kla_decoder_set_verify(KlaDecoder* dec, int verify_crc, int verify_hash) {
    if (!dec) return;
    dec->verify_crc  = verify_crc ? 1 : 0;
    dec->verify_hash = verify_hash ? 1 : 0;
}

size_t kla_read_raw(
    KlaDecoder* dec,
    void*       out_buf,
    size_t      out_cap_bytes,
    size_t      max_frames,
    size_t*     out_bytes_written,
    KlaStatus*  out_status
) {
    if (out_bytes_written) *out_bytes_written = 0;
    if (!dec || !out_buf || max_frames == 0) {
        if (out_status) *out_status = KLA_ERR_INVALID_ARG;
        return 0;
    }
    if (!dec->info.channels.fits_u64 || !dec->info.sample_bytes.fits_u64) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    size_t ch = (size_t)dec->info.channels.u64;
    size_t sb = (size_t)dec->info.sample_bytes.u64;
    size_t bpf = 0;
    if (!kla_mul_size(ch, sb, &bpf) || bpf == 0) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    int is_dsd = (dec->info.sample_type == KLA_SAMPLE_DSD_1BIT);

    uint8_t* dst = (uint8_t*)out_buf;
    size_t copied_frames = 0;
    size_t copied_bytes  = 0;

    while (copied_frames < max_frames) {
        if (dec->block_pos_frame >= dec->block_frame_count) {
            if (dec->eof) break;
            KlaStatus st = read_next_block(dec);
            if (st == KLA_ERR_EOF) break;
            if (st != KLA_OK) {
                if (out_status) *out_status = st;
                return copied_frames;
            }
        }
        uint32_t avail_f = dec->block_frame_count - dec->block_pos_frame;
        size_t need_f = max_frames - copied_frames;
        size_t take_f = (need_f < (size_t)avail_f) ? need_f : (size_t)avail_f;
        if (is_dsd && (take_f % 8u) != 0 && (dec->block_pos_frame + take_f < dec->block_frame_count)) {
            take_f = (take_f / 8u) * 8u;
            if (take_f == 0) break;
        }
        size_t take_b = is_dsd
            ? (((take_f + 7u) / 8u) * bpf)
            : (take_f * bpf);
        if (copied_bytes + take_b > out_cap_bytes) {
            if (copied_frames == 0) {
                if (out_status) *out_status = KLA_ERR_INVALID_ARG;
                return 0;
            }
            break;
        }
        size_t src_off = is_dsd
            ? ((size_t)(dec->block_pos_frame / 8u) * bpf)
            : ((size_t)dec->block_pos_frame * bpf);
        memcpy(dst + copied_bytes, dec->block_raw + src_off, take_b);
        dec->block_pos_frame += (uint32_t)take_f;
        dec->cur_frame       += (uint64_t)take_f;
        copied_frames        += take_f;
        copied_bytes         += take_b;
    }

    if (out_bytes_written) *out_bytes_written = copied_bytes;

    if (copied_frames == 0 && dec->eof) {
        KlaStatus hst = check_stream_hash_at_eof(dec);
        if (hst != KLA_OK) {
            if (out_status) *out_status = hst;
            return 0;
        }
        if (out_status) *out_status = KLA_ERR_EOF;
        return 0;
    }
    if (out_status) *out_status = KLA_OK;
    return copied_frames;
}

static inline int32_t f64_to_i32_clamped(double d) {
    if (!(d == d)) return 0;
    if (d >= 1.0)  return 2147483647;
    if (d <= -1.0) return -2147483647;
    double s = d * 2147483647.0;
    return (int32_t)(s >= 0.0 ? (s + 0.5) : (s - 0.5));
}

size_t kla_read_i32(KlaDecoder* dec, int32_t* out_interleaved, size_t max_frames, KlaStatus* out_status) {
    if (!dec || !out_interleaved || max_frames == 0) {
        if (out_status) *out_status = KLA_ERR_INVALID_ARG;
        return 0;
    }
    if (!dec->info.channels.fits_u64 || !dec->info.bit_depth.fits_u64 || !dec->info.sample_bytes.fits_u64) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    uint64_t bd = dec->info.bit_depth.u64;
    size_t   ch = (size_t)dec->info.channels.u64;
    size_t   sb = (size_t)dec->info.sample_bytes.u64;
    KlaSampleType stype = dec->info.sample_type;

    if (stype == KLA_SAMPLE_DSD_1BIT) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    if ((stype == KLA_SAMPLE_PCM_SINT || stype == KLA_SAMPLE_PCM_UINT) && bd > 32u) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    if (stype == KLA_SAMPLE_PCM_FLOAT && bd != 32u && bd != 64u) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }

    size_t copied = 0;
    while (copied < max_frames) {
        if (dec->block_pos_frame >= dec->block_frame_count) {
            if (dec->eof) break;
            KlaStatus st = read_next_block(dec);
            if (st == KLA_ERR_EOF) break;
            if (st != KLA_OK) {
                if (out_status) *out_status = st;
                return copied;
            }
        }
        size_t take = max_frames - copied;
        size_t avail = (size_t)(dec->block_frame_count - dec->block_pos_frame);
        if (take > avail) take = avail;
        size_t total = take * ch;
        const uint8_t* src = dec->block_raw + (size_t)dec->block_pos_frame * ch * sb;
        int32_t* dst = out_interleaved + copied * ch;

        if (stype == KLA_SAMPLE_PCM_SINT && sb == 2u) {
            for (size_t i = 0; i < total; ++i) dst[i] = (int32_t)(int16_t)kla_load_u16_le(src + i * 2u);
        } else if (stype == KLA_SAMPLE_PCM_SINT && sb == 3u) {
            for (size_t i = 0; i < total; ++i) {
                uint32_t u = (uint32_t)src[i * 3u] | ((uint32_t)src[i * 3u + 1u] << 8) | ((uint32_t)src[i * 3u + 2u] << 16);
                dst[i] = (int32_t)((u ^ 0x800000u) - 0x800000u);
            }
        } else if (stype == KLA_SAMPLE_PCM_SINT && sb == 4u) {
            for (size_t i = 0; i < total; ++i) dst[i] = (int32_t)kla_load_u32_le(src + i * 4u);
        } else if (stype == KLA_SAMPLE_PCM_SINT) {
            for (size_t i = 0; i < total; ++i) dst[i] = (int32_t)kla_read_sample_u64(src + i * sb, sb, 1);
        } else if (stype == KLA_SAMPLE_PCM_UINT) {
            int64_t mid = (int64_t)(UINT64_C(1) << (bd - 1u));
            for (size_t i = 0; i < total; ++i) {
                int64_t u = (int64_t)kla_read_sample_u64(src + i * sb, sb, 0);
                dst[i] = (int32_t)(u - mid);
            }
        } else if (bd == 32u) {
            for (size_t i = 0; i < total; ++i) {
                float f;
                memcpy(&f, src + i * 4u, 4u);
                dst[i] = f64_to_i32_clamped((double)f);
            }
        } else {
            for (size_t i = 0; i < total; ++i) {
                double d;
                memcpy(&d, src + i * 8u, 8u);
                dst[i] = f64_to_i32_clamped(d);
            }
        }

        dec->block_pos_frame += (uint32_t)take;
        dec->cur_frame       += (uint64_t)take;
        copied               += take;
    }

    if (copied == 0 && dec->eof) {
        KlaStatus hst = check_stream_hash_at_eof(dec);
        if (hst != KLA_OK) {
            if (out_status) *out_status = hst;
            return 0;
        }
        if (out_status) *out_status = KLA_ERR_EOF;
        return 0;
    }
    if (out_status) *out_status = KLA_OK;
    return copied;
}

size_t kla_read_f32(KlaDecoder* dec, float* out_interleaved, size_t max_frames, KlaStatus* out_status) {
    if (!dec || !out_interleaved || max_frames == 0) {
        if (out_status) *out_status = KLA_ERR_INVALID_ARG;
        return 0;
    }
    if (!dec->info.channels.fits_u64 || !dec->info.bit_depth.fits_u64 || !dec->info.sample_bytes.fits_u64) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    uint64_t bd = dec->info.bit_depth.u64;
    size_t   ch = (size_t)dec->info.channels.u64;
    size_t   sb = (size_t)dec->info.sample_bytes.u64;
    KlaSampleType stype = dec->info.sample_type;

    if (stype == KLA_SAMPLE_DSD_1BIT) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    if ((stype == KLA_SAMPLE_PCM_SINT || stype == KLA_SAMPLE_PCM_UINT) && bd > 32u) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }
    if (stype == KLA_SAMPLE_PCM_FLOAT && bd != 32u && bd != 64u) {
        if (out_status) *out_status = KLA_ERR_UNSUPPORTED;
        return 0;
    }

    double scale = (stype == KLA_SAMPLE_PCM_FLOAT) ? 1.0 : (1.0 / (double)(UINT64_C(1) << (bd - 1u)));
    int64_t mid  = (stype == KLA_SAMPLE_PCM_UINT) ? (int64_t)(UINT64_C(1) << (bd - 1u)) : 0;

    size_t copied = 0;
    while (copied < max_frames) {
        if (dec->block_pos_frame >= dec->block_frame_count) {
            if (dec->eof) break;
            KlaStatus st = read_next_block(dec);
            if (st == KLA_ERR_EOF) break;
            if (st != KLA_OK) {
                if (out_status) *out_status = st;
                return copied;
            }
        }
        size_t take = max_frames - copied;
        size_t avail = (size_t)(dec->block_frame_count - dec->block_pos_frame);
        if (take > avail) take = avail;
        size_t total = take * ch;
        const uint8_t* src = dec->block_raw + (size_t)dec->block_pos_frame * ch * sb;
        float* dst = out_interleaved + copied * ch;

        if (stype == KLA_SAMPLE_PCM_FLOAT && bd == 32u) {
            memcpy(dst, src, total * 4u);
        } else if (stype == KLA_SAMPLE_PCM_FLOAT && bd == 64u) {
            for (size_t i = 0; i < total; ++i) {
                double d;
                memcpy(&d, src + i * 8u, 8u);
                dst[i] = (float)d;
            }
        } else if (stype == KLA_SAMPLE_PCM_SINT) {
            for (size_t i = 0; i < total; ++i) {
                int32_t s = (int32_t)kla_read_sample_u64(src + i * sb, sb, 1);
                dst[i] = (float)((double)s * scale);
            }
        } else {
            for (size_t i = 0; i < total; ++i) {
                int64_t u = (int64_t)kla_read_sample_u64(src + i * sb, sb, 0) - mid;
                dst[i] = (float)((double)u * scale);
            }
        }

        dec->block_pos_frame += (uint32_t)take;
        dec->cur_frame       += (uint64_t)take;
        copied               += take;
    }

    if (copied == 0 && dec->eof) {
        KlaStatus hst = check_stream_hash_at_eof(dec);
        if (hst != KLA_OK) {
            if (out_status) *out_status = hst;
            return 0;
        }
        if (out_status) *out_status = KLA_ERR_EOF;
        return 0;
    }
    if (out_status) *out_status = KLA_OK;
    return copied;
}

KlaStatus kla_seek_frame(KlaDecoder* dec, uint64_t frame_index) {
    if (!dec) return KLA_ERR_INVALID_ARG;
    if (!dec->rs.seek) return KLA_ERR_UNSUPPORTED;

    if (frame_index != 0) {
        dec->hash_stream_valid = 0;
    } else {
        init_stream_hasher(dec);
    }
    dec->eof = 0;
    dec->block_pos_frame = 0;
    dec->block_frame_count = 0;

    if (frame_index == 0) {
        dec->cur_frame = 0;
        return rs_seek_abs(dec, dec->first_blk_offset);
    }

    if (dec->seek_count > 0) {
        size_t lo = 0, hi = dec->seek_count;
        while (lo + 1u < hi) {
            size_t mid = lo + (hi - lo) / 2u;
            if (dec->seeks[mid].first_frame <= frame_index) lo = mid;
            else hi = mid;
        }
        const KlaSeekEntry* e = &dec->seeks[lo];
        if (e->first_frame <= frame_index && frame_index < e->first_frame + (uint64_t)e->frame_count) {
            KlaStatus st = rs_seek_abs(dec, e->file_offset);
            if (st != KLA_OK) return st;
            st = read_next_block(dec);
            if (st != KLA_OK) return st;
            uint32_t inside = (uint32_t)(frame_index - dec->block_first_frame);
            if (dec->info.sample_type == KLA_SAMPLE_DSD_1BIT && (inside % 8u) != 0) {
                return KLA_ERR_INVALID_ARG;
            }
            dec->block_pos_frame = inside;
            dec->cur_frame       = frame_index;
            return KLA_OK;
        }
    }

    KlaStatus st = rs_seek_abs(dec, dec->first_blk_offset);
    if (st != KLA_OK) return st;
    for (;;) {
        if (dec->data_end >= 0 && (int64_t)dec->cur_offset >= dec->data_end) return KLA_ERR_EOF;
        uint64_t chunk_off = dec->cur_offset;
        uint8_t env[KLA_CHUNK_HDR_LEN];
        st = rs_read_exact(dec, env, sizeof(env));
        if (st != KLA_OK) return KLA_ERR_EOF;
        uint64_t clen = kla_load_u64_le(env + 4);
        if (kla_fourcc_eq(env, "BLK ")) {
            if (clen < KLA_BLK_HDR_LEN) return KLA_ERR_BAD_FORMAT;
            uint8_t bhdr[KLA_BLK_HDR_LEN];
            if ((st = rs_read_exact(dec, bhdr, sizeof(bhdr))) != KLA_OK) return st;
            if (kla_load_u32_le(bhdr + 0) != KLA_BLK_SYNC) return KLA_ERR_BAD_FORMAT;
            uint32_t fc = kla_load_u32_le(bhdr + 8);
            uint64_t ff = kla_load_u64_le(bhdr + 12);
            if (ff <= frame_index && frame_index < ff + (uint64_t)fc) {
                st = rs_seek_abs(dec, chunk_off);
                if (st != KLA_OK) return st;
                st = read_next_block(dec);
                if (st != KLA_OK) return st;
                uint32_t inside = (uint32_t)(frame_index - dec->block_first_frame);
                if (dec->info.sample_type == KLA_SAMPLE_DSD_1BIT && (inside % 8u) != 0) {
                    return KLA_ERR_INVALID_ARG;
                }
                dec->block_pos_frame = inside;
                dec->cur_frame       = frame_index;
                return KLA_OK;
            }
            if ((st = rs_skip(dec, clen - KLA_BLK_HDR_LEN)) != KLA_OK) return st;
        } else if (kla_fourcc_eq(env, "IDX ")) {
            return KLA_ERR_EOF;
        } else {
            if ((st = rs_skip(dec, clen)) != KLA_OK) return st;
        }
    }
}

uint64_t kla_tell_frame(const KlaDecoder* dec) {
    return dec ? dec->cur_frame : 0;
}

int kla_get_last_block_stats(const KlaDecoder* dec, KlaBlockStats* out_stats) {
    if (!dec || !out_stats || !dec->has_last_stats) return 0;
    *out_stats = dec->last_stats;
    return 1;
}

KlaStatus kla_verify_hash(KlaDecoder* dec) {
    if (!dec) return KLA_ERR_INVALID_ARG;
    if (!dec->info.has_hash) return KLA_OK;
    if (!dec->rs.seek) return KLA_ERR_UNSUPPORTED;

    uint64_t saved_frame = dec->cur_frame;
    int saved_vc = dec->verify_crc;
    int saved_vh = dec->verify_hash;

    dec->verify_crc  = 1;
    dec->verify_hash = 1;
    KlaStatus st = kla_seek_frame(dec, 0);
    if (st != KLA_OK) goto restore;

    for (;;) {
        st = read_next_block(dec);
        if (st == KLA_ERR_EOF) {
            st = check_stream_hash_at_eof(dec);
            break;
        }
        if (st != KLA_OK) goto restore;
    }

restore:
    dec->verify_crc  = saved_vc;
    dec->verify_hash = saved_vh;
    (void)kla_seek_frame(dec, saved_frame);
    return st;
}

void kla_close(KlaDecoder* dec) {
    if (!dec) return;
    if (dec->file_ctx) {
        if (dec->file_ctx->fp) fclose(dec->file_ctx->fp);
        free(dec->file_ctx);
    }
    free(dec->mem_ctx);
    kla_stream_info_clear(&dec->info);
    kla_tags_free(dec->tags, dec->tag_count);
    kla_pictures_free(dec->pictures, dec->picture_count);
    kla_lyrics_clear(&dec->lyrics);
    free(dec->master_info);
    kla_cues_free(dec->cues, dec->cue_count);
    free(dec->seeks);
    free(dec->block_raw);
    free(dec->body_buf);
    free(dec->chan_work);
    free(dec->res_work);
    free(dec);
}
