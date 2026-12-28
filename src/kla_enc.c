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

typedef struct KlaFileWriteCtx {
    FILE* fp;
} KlaFileWriteCtx;

static size_t file_write_cb(void* ud, const void* buf, size_t bytes) {
    return fwrite(buf, 1u, bytes, ((KlaFileWriteCtx*)ud)->fp);
}

static int file_seek_w_cb(void* ud, int64_t offset, int whence) {
    FILE* fp = ((KlaFileWriteCtx*)ud)->fp;
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)offset, whence);
#else
    return fseeko(fp, (off_t)offset, whence);
#endif
}

static int64_t file_tell_w_cb(void* ud) {
    FILE* fp = ((KlaFileWriteCtx*)ud)->fp;
#if defined(_WIN32)
    return (int64_t)_ftelli64(fp);
#else
    return (int64_t)ftello(fp);
#endif
}

typedef struct PendingChunk {
    char     fourcc[4];
    uint8_t* data;
    uint64_t len;
} PendingChunk;

struct KlaEncoder {
    KlaWriteStream    ws;
    KlaFileWriteCtx*  file_ctx;
    KlaStreamInfo     info;
    KlaEncodeStrategy strategy;
    uint16_t          group_size;
    uint32_t          padding_bytes;
    int               write_seek_idx;
    int               write_hash;
    int               header_written;
    int               finished;

    uint64_t          frames_written;
    uint64_t          header_flags_offset;
    uint64_t          stream_pos;

    KlaHasher         hasher;
    KlaTag*           tags;
    size_t            tag_count;
    KlaPicture*       pictures;
    size_t            picture_count;
    KlaLyrics         lyrics;
    int               has_lyrics;
    char*             master_info;
    size_t            master_info_len;
    KlaCueEntry*      cues;
    size_t            cue_count;
    PendingChunk*     extra_chunks;
    size_t            extra_count;

    KlaSeekEntry*     seeks;
    size_t            seek_count;
    size_t            seek_cap;

    uint8_t*          pending_raw;
    size_t            pending_raw_bytes;
    size_t            pending_raw_cap;
    uint32_t          pending_frames;
    uint32_t          block_frames;

    KlaBuf            trial_best;
    KlaBuf            trial_cur;
    uint64_t*         chan_buf[2];
    uint64_t*         res_buf;
    size_t            work_frames_cap;
    uint64_t*         multi_ch_buf;
    size_t            multi_samples_cap;
};

static KlaStatus ws_write_all(KlaEncoder* enc, const void* data, size_t len) {
    if (len == 0) return KLA_OK;
    if (enc->ws.write(enc->ws.user_data, data, len) != len) {
        return KLA_ERR_IO;
    }
    enc->stream_pos += (uint64_t)len;
    return KLA_OK;
}

static KlaStatus write_chunk_envelope(KlaEncoder* enc, const char fourcc[4], const void* payload, uint64_t len) {
    uint8_t env[KLA_CHUNK_HDR_LEN];
    memcpy(env, fourcc, 4u);
    kla_store_u64_le(env + 4, len);
    KlaStatus st = ws_write_all(enc, env, sizeof(env));
    if (st != KLA_OK) return st;
    if (len > 0) {
        if (len > (uint64_t)SIZE_MAX) return KLA_ERR_UNSUPPORTED;
        st = ws_write_all(enc, payload, (size_t)len);
    }
    return st;
}

static KlaStatus fill_biguint_cfg(KlaBigUint* out, uint64_t uval, const uint8_t* le, size_t le_len) {
    if (le && le_len > 0) {
        return kla_biguint_from_le(out, le, le_len);
    }
    return kla_biguint_from_u64(out, uval);
}

static uint32_t choose_default_block_frames(const KlaStreamInfo* info) {
    if (info->sample_type == KLA_SAMPLE_DSD_1BIT) {
        return 32768u;
    }
    uint64_t rate = 48000u;
    if (info->sample_rate_num.fits_u64 && info->sample_rate_den.fits_u64 &&
        info->sample_rate_den.u64 > 0) {
        rate = info->sample_rate_num.u64 / info->sample_rate_den.u64;
    }
    uint32_t frames = 4096u;
    if (rate >= 300000u)      frames = 32768u;
    else if (rate >= 150000u) frames = 16384u;
    else if (rate >= 80000u)  frames = 8192u;

    if (info->channels.fits_u64 && info->sample_bytes.fits_u64) {
        uint64_t bpf = 0;
        if (kla_mul_u64(info->channels.u64, info->sample_bytes.u64, &bpf) && bpf > 0) {
            uint64_t target = 1048576u / bpf;
            if (target < 256u) target = 256u;
            if ((uint64_t)frames > target) frames = (uint32_t)target;
        }
    }
    if (info->sample_type == KLA_SAMPLE_DSD_1BIT && (frames % 8u) != 0) {
        frames = (frames / 8u) * 8u;
        if (frames == 0) frames = 8u;
    }
    return frames;
}

static KlaStatus validate_and_copy_cfg(KlaEncoder* enc, const KlaEncodeConfig* cfg) {
    KlaStreamInfo* info = &enc->info;
    if (cfg->sample_type != KLA_SAMPLE_PCM_SINT &&
        cfg->sample_type != KLA_SAMPLE_PCM_UINT &&
        cfg->sample_type != KLA_SAMPLE_PCM_FLOAT &&
        cfg->sample_type != KLA_SAMPLE_DSD_1BIT) {
        return KLA_ERR_INVALID_ARG;
    }
    if ((cfg->stream_flags & ~KLA_STRM_FLAG_DSD_LSB_FIRST) != 0) {
        return KLA_ERR_INVALID_ARG;
    }
    if (cfg->sample_type != KLA_SAMPLE_DSD_1BIT && (cfg->stream_flags & KLA_STRM_FLAG_DSD_LSB_FIRST) != 0) {
        return KLA_ERR_INVALID_ARG;
    }
    if (cfg->layout_type != KLA_LAYOUT_UNSPECIFIED &&
        cfg->layout_type != KLA_LAYOUT_WAVE_MASK &&
        cfg->layout_type != KLA_LAYOUT_NAMED) {
        return KLA_ERR_INVALID_ARG;
    }

    info->sample_type       = cfg->sample_type;
    info->stream_flags      = cfg->stream_flags;
    info->layout_type       = cfg->layout_type;
    info->version_major     = KLA_VERSION_MAJOR;
    info->version_minor     = KLA_VERSION_MINOR;
    info->wave_channel_mask = cfg->wave_channel_mask;

    KlaStatus st;
    st = fill_biguint_cfg(&info->sample_rate_num, cfg->sample_rate_num_u64,
                          cfg->sample_rate_num_le, cfg->sample_rate_num_le_len);
    if (st != KLA_OK) return st;

    uint64_t den_def = (cfg->sample_rate_den_le && cfg->sample_rate_den_le_len > 0)
        ? 0u : ((cfg->sample_rate_den_u64 == 0u) ? 1u : cfg->sample_rate_den_u64);
    st = fill_biguint_cfg(&info->sample_rate_den, den_def,
                          cfg->sample_rate_den_le, cfg->sample_rate_den_le_len);
    if (st != KLA_OK) return st;

    st = fill_biguint_cfg(&info->bit_depth, cfg->bit_depth_u64,
                          cfg->bit_depth_le, cfg->bit_depth_le_len);
    if (st != KLA_OK) return st;

    st = fill_biguint_cfg(&info->channels, cfg->channels_u64,
                          cfg->channels_le, cfg->channels_le_len);
    if (st != KLA_OK) return st;

    st = fill_biguint_cfg(&info->total_frames, cfg->total_frames_u64,
                          cfg->total_frames_le, cfg->total_frames_le_len);
    if (st != KLA_OK) return st;

    if (kla_biguint_is_zero(&info->sample_rate_num) ||
        kla_biguint_is_zero(&info->sample_rate_den) ||
        kla_biguint_is_zero(&info->bit_depth) ||
        kla_biguint_is_zero(&info->channels)) {
        return KLA_ERR_INVALID_ARG;
    }

    if (info->sample_type == KLA_SAMPLE_DSD_1BIT) {
        if (!info->bit_depth.fits_u64 || info->bit_depth.u64 != 1u) {
            return KLA_ERR_INVALID_ARG;
        }
        st = kla_biguint_from_u64(&info->sample_bytes, 1u);
    } else if (info->sample_type == KLA_SAMPLE_PCM_FLOAT) {
        if ((info->bit_depth.bytes[0] & 0x07u) != 0u ||
            (info->bit_depth.fits_u64 && info->bit_depth.u64 < 16u)) {
            return KLA_ERR_INVALID_ARG;
        }
        st = kla_biguint_ceil_div8(&info->bit_depth, &info->sample_bytes);
    } else {
        st = kla_biguint_ceil_div8(&info->bit_depth, &info->sample_bytes);
    }
    if (st != KLA_OK) return st;

    if (info->layout_type == KLA_LAYOUT_NAMED) {
        if (!info->channels.fits_u64 || !cfg->channel_names) {
            return KLA_ERR_INVALID_ARG;
        }
        size_t cc = (size_t)info->channels.u64;
        info->channel_names = (char**)calloc(cc, sizeof(char*));
        if (!info->channel_names) return KLA_ERR_NO_MEMORY;
        info->channel_name_count = cc;
        for (size_t i = 0; i < cc; ++i) {
            if (!cfg->channel_names[i]) return KLA_ERR_INVALID_ARG;
            size_t slen = strlen(cfg->channel_names[i]);
            info->channel_names[i] = (char*)malloc(slen + 1u);
            if (!info->channel_names[i]) return KLA_ERR_NO_MEMORY;
            memcpy(info->channel_names[i], cfg->channel_names[i], slen + 1u);
        }
    }

    if (cfg->block_frames > 0) {
        enc->block_frames = cfg->block_frames;
        if (info->sample_type == KLA_SAMPLE_DSD_1BIT && (enc->block_frames % 8u) != 0) {
            return KLA_ERR_INVALID_ARG;
        }
    } else {
        enc->block_frames = choose_default_block_frames(info);
    }
    info->default_block_frames = enc->block_frames;

    enc->group_size = (cfg->group_size == 0) ? KLA_DEFAULT_GROUP_SIZE : cfg->group_size;
    if (enc->group_size < 16u || enc->group_size > 4096u) {
        return KLA_ERR_INVALID_ARG;
    }

    enc->strategy       = cfg->strategy;
    enc->padding_bytes  = cfg->padding_bytes;
    enc->write_seek_idx = cfg->write_seek_idx ? 1 : 0;
    enc->write_hash     = (cfg->write_hash && cfg->hash_alg != KLA_HASH_NONE) ? 1 : 0;
    info->hash_alg      = cfg->hash_alg;
    if (enc->write_hash) {
        kla_hasher_init(&enc->hasher, cfg->hash_alg);
    }
    return KLA_OK;
}

/* ==================== BitPack Writer (UB-free) ==================== */

static KlaStatus pack_group_residuals(KlaBuf* out, const uint64_t* z, size_t n, uint8_t bw) {
    KlaStatus st = kla_buf_append_u8(out, bw);
    if (st != KLA_OK) return st;
    if (bw == 0u || n == 0u) return KLA_OK;

    if (bw == 8u) {
        st = kla_buf_reserve(out, n);
        if (st != KLA_OK) return st;
        uint8_t* d = out->data + out->len;
        for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)(z[i] & 0xFFu);
        out->len += n;
        return KLA_OK;
    }
    if (bw == 16u) {
        st = kla_buf_reserve(out, n * 2u);
        if (st != KLA_OK) return st;
        uint8_t* d = out->data + out->len;
        for (size_t i = 0; i < n; ++i) kla_store_u16_le(d + i * 2u, (uint16_t)z[i]);
        out->len += n * 2u;
        return KLA_OK;
    }
    if (bw == 24u) {
        st = kla_buf_reserve(out, n * 3u);
        if (st != KLA_OK) return st;
        uint8_t* d = out->data + out->len;
        for (size_t i = 0; i < n; ++i) {
            uint64_t v = z[i];
            d[i * 3u + 0u] = (uint8_t)(v & 0xFFu);
            d[i * 3u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
            d[i * 3u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
        }
        out->len += n * 3u;
        return KLA_OK;
    }
    if (bw == 32u) {
        st = kla_buf_reserve(out, n * 4u);
        if (st != KLA_OK) return st;
        uint8_t* d = out->data + out->len;
        for (size_t i = 0; i < n; ++i) kla_store_u32_le(d + i * 4u, (uint32_t)z[i]);
        out->len += n * 4u;
        return KLA_OK;
    }
    if (bw == 64u) {
        st = kla_buf_reserve(out, n * 8u);
        if (st != KLA_OK) return st;
        uint8_t* d = out->data + out->len;
        for (size_t i = 0; i < n; ++i) kla_store_u64_le(d + i * 8u, z[i]);
        out->len += n * 8u;
        return KLA_OK;
    }

    size_t packed_bytes = (n * (size_t)bw + 7u) / 8u;
    st = kla_buf_reserve(out, packed_bytes);
    if (st != KLA_OK) return st;
    uint8_t* d = out->data + out->len;

    uint64_t acc = 0;
    unsigned bits = 0;
    if (bw <= 56u) {
        for (size_t i = 0; i < n; ++i) {
            acc |= (z[i] << bits);
            bits += bw;
            while (bits >= 8u) {
                *d++ = (uint8_t)(acc & 0xFFu);
                acc >>= 8;
                bits -= 8u;
            }
        }
    } else {
        unsigned hi_bits = (unsigned)bw - 32u;
        for (size_t i = 0; i < n; ++i) {
            uint64_t lo = z[i] & 0xFFFFFFFFu;
            acc |= (lo << bits);
            bits += 32u;
            while (bits >= 8u) {
                *d++ = (uint8_t)(acc & 0xFFu);
                acc >>= 8;
                bits -= 8u;
            }
            uint64_t hi = z[i] >> 32;
            acc |= (hi << bits);
            bits += hi_bits;
            while (bits >= 8u) {
                *d++ = (uint8_t)(acc & 0xFFu);
                acc >>= 8;
                bits -= 8u;
            }
        }
    }
    if (bits > 0u) {
        *d++ = (uint8_t)(acc & 0xFFu);
    }
    out->len += packed_bytes;
    return KLA_OK;
}

static void compute_delta_residuals(const uint64_t* s, uint32_t frames, uint8_t order, uint64_t* ztmp) {
    uint32_t rem = (frames > order) ? (frames - order) : 0u;
    if (order == 0u) {
        for (uint32_t i = 0; i < rem; ++i) {
            ztmp[i] = kla_zigzag_encode_u64(s[i]);
        }
    } else if (order == 1u) {
        for (uint32_t i = 0; i < rem; ++i) {
            ztmp[i] = kla_zigzag_encode_u64(s[i + 1u] - s[i]);
        }
    } else if (order == 2u) {
        for (uint32_t i = 0; i < rem; ++i) {
            uint64_t d = s[i + 2u] - ((s[i + 1u] << 1) - s[i]);
            ztmp[i] = kla_zigzag_encode_u64(d);
        }
    } else {
        /* Order 3: d = s[i] - 3*s[i-1] + 3*s[i-2] - s[i-3] (pure shift/add, zero multiply) */
        for (uint32_t i = 0; i < rem; ++i) {
            uint64_t diff = s[i + 2u] - s[i + 1u];
            uint64_t pred = (diff << 1) + diff + s[i];
            ztmp[i] = kla_zigzag_encode_u64(s[i + 3u] - pred);
        }
    }
}

static size_t estimate_delta_channel_cost(const uint64_t* samples, uint32_t frames,
                                          uint8_t order, uint16_t group_size, uint64_t* ztmp) {
    size_t cost = 4u + (size_t)order * 8u;
    uint32_t rem = (frames > order) ? (frames - order) : 0u;
    compute_delta_residuals(samples, frames, order, ztmp);
    uint32_t pos = 0;
    while (pos < rem) {
        uint32_t n = rem - pos;
        if (n > group_size) n = group_size;
        uint64_t or_val = 0;
        for (uint32_t k = 0; k < n; ++k) or_val |= ztmp[pos + k];
        uint8_t bw = kla_bit_width_u64(or_val);
        cost += 1u + ((size_t)n * (size_t)bw + 7u) / 8u;
        pos += n;
    }
    return cost;
}

static void pick_best_delta_order(const uint64_t* samples, uint32_t frames,
                                  uint16_t group_size, uint64_t* ztmp,
                                  uint8_t* out_order, size_t* out_cost) {
    uint8_t best_o = 1u;
    size_t best_c = estimate_delta_channel_cost(samples, frames, 1u, group_size, ztmp);
    for (uint8_t o = 2u; o <= 3u; ++o) {
        size_t c = estimate_delta_channel_cost(samples, frames, o, group_size, ztmp);
        if (c < best_c) {
            best_c = c;
            best_o = o;
        }
    }
    *out_order = best_o;
    *out_cost  = best_c;
}

static KlaStatus encode_delta_channel(KlaBuf* out, const uint64_t* samples, uint32_t frames,
                                      uint8_t order, uint16_t group_size, uint64_t* ztmp) {
    KlaStatus st = kla_buf_append_u8(out, order);
    if (st != KLA_OK) return st;
    st = kla_buf_append_u8(out, 0u);
    if (st != KLA_OK) return st;
    st = kla_buf_append_u16_le(out, group_size);
    if (st != KLA_OK) return st;

    uint32_t warm = (frames < order) ? frames : order;
    for (uint32_t i = 0; i < warm; ++i) {
        st = kla_buf_append_u64_le(out, samples[i]);
        if (st != KLA_OK) return st;
    }
    if (frames <= order) return KLA_OK;

    uint32_t rem = frames - order;
    compute_delta_residuals(samples, frames, order, ztmp);

    uint32_t pos = 0;
    while (pos < rem) {
        uint32_t n = rem - pos;
        if (n > group_size) n = group_size;
        uint64_t or_val = 0;
        for (uint32_t k = 0; k < n; ++k) or_val |= ztmp[pos + k];
        uint8_t bw = kla_bit_width_u64(or_val);
        st = pack_group_residuals(out, ztmp + pos, n, bw);
        if (st != KLA_OK) return st;
        pos += n;
    }
    return KLA_OK;
}

/* ==================== Header & Metadata Flushing ==================== */

static KlaStatus write_file_header_and_meta(KlaEncoder* enc) {
    if (enc->header_written) return KLA_OK;

    uint32_t flags = 0;
    if (enc->write_seek_idx) flags |= KLA_FLAG_HAS_FOOTER | KLA_FLAG_HAS_SEEK_TABLE;
    if (enc->write_hash)     flags |= KLA_FLAG_HAS_HASH;

    KlaStatus st = ws_write_all(enc, KLA_MAGIC_BYTES, KLA_MAGIC_LEN);
    if (st != KLA_OK) return st;

    uint8_t hdr[KLA_HEADER_LEN];
    kla_store_u16_le(hdr + 0, KLA_VERSION_MAJOR);
    kla_store_u16_le(hdr + 2, KLA_VERSION_MINOR);
    kla_store_u32_le(hdr + 4, flags);
    enc->header_flags_offset = KLA_MAGIC_LEN + 4u;
    st = ws_write_all(enc, hdr, sizeof(hdr));
    if (st != KLA_OK) return st;

    /* Build STRM payload */
    KlaBuf strm = {0};
    st = kla_buf_append_u8(&strm, (uint8_t)enc->info.sample_type);
    if (st == KLA_OK) st = kla_buf_append_u8(&strm, enc->info.stream_flags);
    if (st == KLA_OK) st = kla_buf_append_u8(&strm, (uint8_t)enc->info.layout_type);
    if (st == KLA_OK) st = kla_buf_append_u8(&strm, 0u);
    if (st == KLA_OK) st = kla_buf_append_u32_le(&strm, enc->info.default_block_frames);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.sample_rate_num);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.sample_rate_den);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.bit_depth);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.channels);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.total_frames);
    if (st == KLA_OK) st = kla_buf_append_ubig(&strm, &enc->info.sample_bytes);
    if (st == KLA_OK) {
        if (enc->info.layout_type == KLA_LAYOUT_WAVE_MASK) {
            st = kla_buf_append_u64_le(&strm, enc->info.wave_channel_mask);
        } else if (enc->info.layout_type == KLA_LAYOUT_NAMED) {
            for (size_t i = 0; i < enc->info.channel_name_count && st == KLA_OK; ++i) {
                size_t slen = strlen(enc->info.channel_names[i]);
                st = kla_buf_append_uvarint(&strm, (uint64_t)slen);
                if (st == KLA_OK) st = kla_buf_append(&strm, enc->info.channel_names[i], slen);
            }
        }
    }
    if (st == KLA_OK) {
        uint32_t crc = kla_crc32c(0u, strm.data, strm.len);
        st = kla_buf_append_u32_le(&strm, crc);
    }
    if (st == KLA_OK) {
        st = write_chunk_envelope(enc, "STRM", strm.data, (uint64_t)strm.len);
    }
    kla_buf_free(&strm);
    if (st != KLA_OK) return st;

    /* Standard metadata chunks */
    KlaBuf mb = {0};
    if (enc->tag_count > 0u) {
        st = kla_serialize_tags_chunk(&mb, enc->tags, enc->tag_count);
    }
    for (size_t i = 0; i < enc->picture_count && st == KLA_OK; ++i) {
        st = kla_serialize_picture_chunk(&mb, &enc->pictures[i]);
    }
    if (st == KLA_OK && enc->has_lyrics) {
        st = kla_serialize_lyrics_chunk(&mb, &enc->lyrics);
    }
    if (st == KLA_OK && enc->master_info && enc->master_info_len > 0u) {
        st = kla_serialize_master_chunk(&mb, enc->master_info, enc->master_info_len);
    }
    if (st == KLA_OK && enc->cue_count > 0u) {
        st = kla_serialize_cue_chunk(&mb, enc->cues, enc->cue_count);
    }
    if (st == KLA_OK && mb.len > 0u) {
        st = ws_write_all(enc, mb.data, mb.len);
    }
    kla_buf_free(&mb);
    if (st != KLA_OK) return st;

    /* Custom extra chunks */
    for (size_t i = 0; i < enc->extra_count; ++i) {
        st = write_chunk_envelope(enc, enc->extra_chunks[i].fourcc,
                                  enc->extra_chunks[i].data, enc->extra_chunks[i].len);
        if (st != KLA_OK) return st;
    }

    /* Optional PAD chunk */
    if (enc->padding_bytes > 0u) {
        uint8_t* zeros = (uint8_t*)calloc(enc->padding_bytes, 1u);
        if (!zeros) return KLA_ERR_NO_MEMORY;
        st = write_chunk_envelope(enc, "PAD ", zeros, (uint64_t)enc->padding_bytes);
        free(zeros);
        if (st != KLA_OK) return st;
    }

    enc->header_written = 1;
    return KLA_OK;
}

static KlaStatus record_seek(KlaEncoder* enc, uint64_t first_frame, uint64_t offset, uint32_t frames) {
    if (!enc->write_seek_idx) return KLA_OK;
    if (enc->seek_count == enc->seek_cap) {
        size_t ncap = (enc->seek_cap == 0) ? 256u : (enc->seek_cap * 2u);
        KlaSeekEntry* ne = (KlaSeekEntry*)realloc(enc->seeks, ncap * sizeof(*ne));
        if (!ne) return KLA_ERR_NO_MEMORY;
        enc->seeks    = ne;
        enc->seek_cap = ncap;
    }
    enc->seeks[enc->seek_count].first_frame = first_frame;
    enc->seeks[enc->seek_count].file_offset = offset;
    enc->seeks[enc->seek_count].frame_count = frames;
    enc->seek_count++;
    return KLA_OK;
}

static KlaStatus emit_block(KlaEncoder* enc, const uint8_t* raw, size_t raw_bytes,
                            uint32_t frames, int is_last) {
    if (frames == 0) return KLA_OK;
    KlaStatus st = write_file_header_and_meta(enc);
    if (st != KLA_OK) return st;

    uint64_t blk_offset = enc->stream_pos;
    uint64_t first_frame = enc->frames_written;

    if (enc->write_hash) {
        kla_hasher_update(&enc->hasher, raw, raw_bytes);
    }

    KlaBlockMode   chosen_mode   = KLA_MODE_RAW_INTERLEAVED;
    KlaDecorrMode  chosen_decorr = KLA_DECORR_NONE;
    const uint8_t* body_ptr      = raw;
    size_t         body_len      = raw_bytes;

    int dims_fit = enc->info.channels.fits_u64 && enc->info.sample_bytes.fits_u64 &&
                   enc->info.channels.u64 <= 65536u;
    size_t ch = dims_fit ? (size_t)enc->info.channels.u64 : 0u;
    size_t sb = dims_fit ? (size_t)enc->info.sample_bytes.u64 : 0u;
    int is_int = (enc->info.sample_type == KLA_SAMPLE_PCM_SINT ||
                  enc->info.sample_type == KLA_SAMPLE_PCM_UINT);
    int is_signed = (enc->info.sample_type == KLA_SAMPLE_PCM_SINT);
    size_t groups = (enc->info.sample_type == KLA_SAMPLE_DSD_1BIT)
        ? (((size_t)frames + 7u) / 8u) : (size_t)frames;

    if (enc->strategy != KLA_STRATEGY_RAW && dims_fit && sb > 0 && ch > 0 && groups > 0) {
        size_t stride = ch * sb;

        /* 1. Check CONST */
        int is_const = 1;
        for (size_t g = 1; g < groups; ++g) {
            if (memcmp(raw + g * stride, raw, stride) != 0) {
                is_const = 0;
                break;
            }
        }
        if (is_const && stride < raw_bytes) {
            chosen_mode   = KLA_MODE_CONST;
            chosen_decorr = KLA_DECORR_NONE;
            body_ptr      = raw;
            body_len      = stride;
        } else if (is_int) {
            /* 2. Check SHIFT_PACK */
            size_t shift_est = 0;
            int has_wasted = 0;
            KlaBuf* tb = &enc->trial_best;
            tb->len = 0;

            size_t* wb_arr = (size_t*)calloc(ch, sizeof(size_t));
            if (wb_arr) {
                for (size_t c = 0; c < ch; ++c) {
                    size_t w = sb - 1u;
                    for (size_t g = 0; g < groups && w > 0; ++g) {
                        const uint8_t* sp = raw + g * stride + c * sb;
                        size_t z = 0;
                        while (z < w && sp[z] == 0u) ++z;
                        if (z < w) w = z;
                    }
                    wb_arr[c] = w;
                    if (w > 0) has_wasted = 1;
                    size_t kept = sb - w;
                    shift_est += 1u + groups * kept;
                }
                if (has_wasted && shift_est < raw_bytes) {
                    st = KLA_OK;
                    for (size_t c = 0; c < ch && st == KLA_OK; ++c) {
                        size_t w = wb_arr[c];
                        size_t kept = sb - w;
                        st = kla_buf_append_uvarint(tb, (uint64_t)w);
                        if (st == KLA_OK) st = kla_buf_reserve(tb, groups * kept);
                        if (st == KLA_OK) {
                            uint8_t* dst = tb->data + tb->len;
                            for (size_t g = 0; g < groups; ++g) {
                                memcpy(dst + g * kept, raw + g * stride + c * sb + w, kept);
                            }
                            tb->len += groups * kept;
                        }
                    }
                    if (st == KLA_OK && tb->len < raw_bytes) {
                        chosen_mode   = KLA_MODE_SHIFT_PACK;
                        chosen_decorr = KLA_DECORR_NONE;
                        body_ptr      = tb->data;
                        body_len      = tb->len;
                    }
                }
            }
            free(wb_arr);

            /* 3. Evaluate DELTA_BITPACK (orders 1, 2, 3) */
            if (sb <= 8u && frames >= 32u) {
                size_t best_size = body_len;
                size_t threshold = (enc->strategy == KLA_STRATEGY_DELTA_AGGRESS)
                    ? best_size : (best_size - best_size / 12u);

                if (frames > enc->work_frames_cap) {
                    uint64_t* n0 = (uint64_t*)realloc(enc->chan_buf[0], frames * sizeof(uint64_t));
                    uint64_t* n1 = (uint64_t*)realloc(enc->chan_buf[1], frames * sizeof(uint64_t));
                    uint64_t* nr = (uint64_t*)realloc(enc->res_buf, frames * sizeof(uint64_t));
                    if (n0 && n1 && nr) {
                        enc->chan_buf[0] = n0;
                        enc->chan_buf[1] = n1;
                        enc->res_buf     = nr;
                        enc->work_frames_cap = frames;
                    } else {
                        if (n0) enc->chan_buf[0] = n0;
                        if (n1) enc->chan_buf[1] = n1;
                        if (nr) enc->res_buf     = nr;
                    }
                }

                size_t total_samples = (size_t)frames * ch;
                if (ch > 2u && total_samples > enc->multi_samples_cap) {
                    uint64_t* nm = (uint64_t*)realloc(enc->multi_ch_buf, total_samples * sizeof(uint64_t));
                    if (nm) {
                        enc->multi_ch_buf = nm;
                        enc->multi_samples_cap = total_samples;
                    }
                }

                int ready = (enc->work_frames_cap >= frames) &&
                            (ch <= 2u || enc->multi_samples_cap >= total_samples);
                if (ready) {
                    uint64_t* c0 = (ch <= 2u) ? enc->chan_buf[0] : enc->multi_ch_buf;
                    uint64_t* c1 = (ch == 2u) ? enc->chan_buf[1] : NULL;

                    if (ch == 1u) {
                        for (uint32_t i = 0; i < frames; ++i) {
                            c0[i] = kla_read_sample_u64(raw + (size_t)i * sb, sb, is_signed);
                        }
                        uint8_t best_o = 1u;
                        size_t est = 0;
                        pick_best_delta_order(c0, frames, enc->group_size, enc->res_buf, &best_o, &est);
                        if (est < threshold) {
                            enc->trial_cur.len = 0;
                            if (encode_delta_channel(&enc->trial_cur, c0, frames, best_o,
                                                     enc->group_size, enc->res_buf) == KLA_OK &&
                                enc->trial_cur.len < threshold) {
                                KlaBuf tmp = enc->trial_best;
                                enc->trial_best = enc->trial_cur;
                                enc->trial_cur  = tmp;
                                chosen_mode     = KLA_MODE_DELTA_BITPACK;
                                chosen_decorr   = KLA_DECORR_NONE;
                                body_ptr        = enc->trial_best.data;
                                body_len        = enc->trial_best.len;
                            }
                        }
                    } else if (ch == 2u) {
                        int can_ms = is_signed && enc->info.bit_depth.fits_u64 &&
                                     enc->info.bit_depth.u64 <= 62u;
                        KlaDecorrMode best_dec = KLA_DECORR_NONE;
                        uint8_t best_o0 = 1u, best_o1 = 1u;
                        size_t best_est = threshold;
                        int found = 0;

                        KlaDecorrMode cands[3] = {
                            KLA_DECORR_NONE, KLA_DECORR_LEFT_SIDE, KLA_DECORR_MID_SIDE
                        };
                        size_t ncand = can_ms ? 3u : 2u;
                        for (size_t ci = 0; ci < ncand; ++ci) {
                            KlaDecorrMode dm = cands[ci];
                            for (uint32_t i = 0; i < frames; ++i) {
                                const uint8_t* fp = raw + (size_t)i * stride;
                                uint64_t l = kla_read_sample_u64(fp, sb, is_signed);
                                uint64_t r = kla_read_sample_u64(fp + sb, sb, is_signed);
                                if (dm == KLA_DECORR_NONE) {
                                    c0[i] = l; c1[i] = r;
                                } else if (dm == KLA_DECORR_LEFT_SIDE) {
                                    c0[i] = l; c1[i] = l - r;
                                } else {
                                    c0[i] = kla_arshift1_u64(l + r);
                                    c1[i] = l - r;
                                }
                            }
                            uint8_t o0 = 1u, o1 = 1u;
                            size_t e0 = 0, e1 = 0;
                            pick_best_delta_order(c0, frames, enc->group_size, enc->res_buf, &o0, &e0);
                            pick_best_delta_order(c1, frames, enc->group_size, enc->res_buf, &o1, &e1);
                            if (e0 + e1 < best_est) {
                                best_est = e0 + e1;
                                best_dec = dm;
                                best_o0  = o0;
                                best_o1  = o1;
                                found    = 1;
                            }
                        }

                        if (found) {
                            for (uint32_t i = 0; i < frames; ++i) {
                                const uint8_t* fp = raw + (size_t)i * stride;
                                uint64_t l = kla_read_sample_u64(fp, sb, is_signed);
                                uint64_t r = kla_read_sample_u64(fp + sb, sb, is_signed);
                                if (best_dec == KLA_DECORR_NONE) {
                                    c0[i] = l; c1[i] = r;
                                } else if (best_dec == KLA_DECORR_LEFT_SIDE) {
                                    c0[i] = l; c1[i] = l - r;
                                } else {
                                    c0[i] = kla_arshift1_u64(l + r);
                                    c1[i] = l - r;
                                }
                            }
                            enc->trial_cur.len = 0;
                            if (encode_delta_channel(&enc->trial_cur, c0, frames, best_o0,
                                                     enc->group_size, enc->res_buf) == KLA_OK &&
                                encode_delta_channel(&enc->trial_cur, c1, frames, best_o1,
                                                     enc->group_size, enc->res_buf) == KLA_OK &&
                                enc->trial_cur.len < threshold) {
                                KlaBuf tmp = enc->trial_best;
                                enc->trial_best = enc->trial_cur;
                                enc->trial_cur  = tmp;
                                chosen_mode     = KLA_MODE_DELTA_BITPACK;
                                chosen_decorr   = best_dec;
                                body_ptr        = enc->trial_best.data;
                                body_len        = enc->trial_best.len;
                            }
                        }
                    } else {
                        enc->trial_cur.len = 0;
                        size_t est_total = 0;
                        uint8_t* orders = (uint8_t*)calloc(ch, 1u);
                        if (orders) {
                            for (size_t c = 0; c < ch; ++c) {
                                uint64_t* cp = enc->multi_ch_buf + c * (size_t)frames;
                                for (uint32_t i = 0; i < frames; ++i) {
                                    cp[i] = kla_read_sample_u64(raw + (size_t)i * stride + c * sb, sb, is_signed);
                                }
                                size_t ec = 0;
                                pick_best_delta_order(cp, frames, enc->group_size, enc->res_buf, &orders[c], &ec);
                                est_total += ec;
                            }
                            if (est_total < threshold) {
                                KlaStatus ds = KLA_OK;
                                for (size_t c = 0; c < ch && ds == KLA_OK; ++c) {
                                    ds = encode_delta_channel(&enc->trial_cur,
                                                              enc->multi_ch_buf + c * (size_t)frames,
                                                              frames, orders[c], enc->group_size, enc->res_buf);
                                }
                                if (ds == KLA_OK && enc->trial_cur.len < threshold) {
                                    KlaBuf tmp = enc->trial_best;
                                    enc->trial_best = enc->trial_cur;
                                    enc->trial_cur  = tmp;
                                    chosen_mode     = KLA_MODE_DELTA_BITPACK;
                                    chosen_decorr   = KLA_DECORR_NONE;
                                    body_ptr        = enc->trial_best.data;
                                    body_len        = enc->trial_best.len;
                                }
                            }
                            free(orders);
                        }
                    }
                }
            }
        }
    }

    uint8_t bhdr[KLA_BLK_HDR_LEN];
    kla_store_u32_le(bhdr +  0, KLA_BLK_SYNC);
    kla_store_u16_le(bhdr +  4, is_last ? KLA_BLK_FLAG_LAST : 0u);
    bhdr[6] = (uint8_t)chosen_mode;
    bhdr[7] = (uint8_t)chosen_decorr;
    kla_store_u32_le(bhdr +  8, frames);
    kla_store_u64_le(bhdr + 12, first_frame);
    kla_store_u64_le(bhdr + 20, (uint64_t)body_len);
    kla_store_u64_le(bhdr + 28, (uint64_t)raw_bytes);
    kla_store_u32_le(bhdr + 36, kla_crc32c(0u, bhdr, 36u));
    kla_store_u32_le(bhdr + 40, kla_crc32c(0u, body_ptr, body_len));
    kla_store_u32_le(bhdr + 44, 0u);

    uint8_t env[KLA_CHUNK_HDR_LEN];
    memcpy(env, "BLK ", 4u);
    kla_store_u64_le(env + 4, (uint64_t)KLA_BLK_HDR_LEN + (uint64_t)body_len);

    st = ws_write_all(enc, env, sizeof(env));
    if (st == KLA_OK) st = ws_write_all(enc, bhdr, sizeof(bhdr));
    if (st == KLA_OK && body_len > 0) st = ws_write_all(enc, body_ptr, body_len);
    if (st != KLA_OK) return st;

    st = record_seek(enc, first_frame, blk_offset, frames);
    if (st != KLA_OK) return st;

    enc->frames_written += (uint64_t)frames;
    return KLA_OK;
}

/* ==================== Public Encoder API ==================== */

KlaStatus kla_encoder_create_stream(KlaWriteStream ws, const KlaEncodeConfig* cfg, KlaEncoder** out_enc) {
    if (!ws.write || !cfg || !out_enc) return KLA_ERR_INVALID_ARG;
    *out_enc = NULL;

    KlaEncoder* enc = (KlaEncoder*)calloc(1, sizeof(*enc));
    if (!enc) return KLA_ERR_NO_MEMORY;
    enc->ws = ws;

    KlaStatus st = validate_and_copy_cfg(enc, cfg);
    if (st != KLA_OK) {
        kla_encoder_destroy(enc);
        return st;
    }
    *out_enc = enc;
    return KLA_OK;
}

KlaStatus kla_encoder_create_file(const char* path, const KlaEncodeConfig* cfg, KlaEncoder** out_enc) {
    if (!path || !cfg || !out_enc) return KLA_ERR_INVALID_ARG;
    *out_enc = NULL;

    FILE* fp = fopen(path, "wb");
    if (!fp) return KLA_ERR_IO;

    KlaFileWriteCtx* fc = (KlaFileWriteCtx*)malloc(sizeof(*fc));
    if (!fc) {
        fclose(fp);
        return KLA_ERR_NO_MEMORY;
    }
    fc->fp = fp;

    KlaWriteStream ws = { fc, file_write_cb, file_seek_w_cb, file_tell_w_cb };
    KlaStatus st = kla_encoder_create_stream(ws, cfg, out_enc);
    if (st != KLA_OK) {
        fclose(fp);
        free(fc);
        return st;
    }
    (*out_enc)->file_ctx = fc;
    return KLA_OK;
}

KlaStatus kla_encoder_add_tag(KlaEncoder* enc, const char* key, const char* value) {
    if (!enc || !key || !value || enc->header_written || enc->finished) return KLA_ERR_INVALID_ARG;
    size_t klen = strlen(key);
    size_t vlen = strlen(value);
    KlaTag* nt = (KlaTag*)realloc(enc->tags, (enc->tag_count + 1u) * sizeof(*nt));
    if (!nt) return KLA_ERR_NO_MEMORY;
    enc->tags = nt;
    KlaTag* t = &enc->tags[enc->tag_count];
    t->key   = (char*)malloc(klen + 1u);
    t->value = (char*)malloc(vlen + 1u);
    if (!t->key || !t->value) {
        free(t->key);
        free(t->value);
        return KLA_ERR_NO_MEMORY;
    }
    memcpy(t->key, key, klen + 1u);
    memcpy(t->value, value, vlen + 1u);
    t->key_len   = klen;
    t->value_len = vlen;
    enc->tag_count++;
    return KLA_OK;
}

KlaStatus kla_encoder_add_picture(
    KlaEncoder*    enc,
    uint8_t        pic_type,
    const char*    mime,
    const char*    desc,
    const uint8_t* data,
    size_t         data_len
) {
    if (!enc || !mime || !data || data_len == 0u || enc->header_written || enc->finished) {
        return KLA_ERR_INVALID_ARG;
    }
    size_t ml = strlen(mime);
    size_t dl = desc ? strlen(desc) : 0u;
    KlaPicture* np = (KlaPicture*)realloc(enc->pictures, (enc->picture_count + 1u) * sizeof(*np));
    if (!np) return KLA_ERR_NO_MEMORY;
    enc->pictures = np;
    KlaPicture* p = &enc->pictures[enc->picture_count];
    memset(p, 0, sizeof(*p));
    p->pic_type = pic_type;
    p->mime     = (char*)malloc(ml + 1u);
    p->desc     = (char*)malloc(dl + 1u);
    p->data     = (uint8_t*)malloc(data_len);
    if (!p->mime || !p->desc || !p->data) {
        free(p->mime); free(p->desc); free(p->data);
        return KLA_ERR_NO_MEMORY;
    }
    memcpy(p->mime, mime, ml + 1u);
    if (dl > 0u) memcpy(p->desc, desc, dl);
    p->desc[dl] = '\0';
    memcpy(p->data, data, data_len);
    p->mime_len = ml;
    p->desc_len = dl;
    p->data_len = data_len;
    enc->picture_count++;
    return KLA_OK;
}

KlaStatus kla_encoder_set_lyrics(
    KlaEncoder* enc,
    uint8_t     kind,
    const char* lang,
    const char* text,
    size_t      text_len
) {
    if (!enc || !text || enc->header_written || enc->finished) return KLA_ERR_INVALID_ARG;
    size_t ll = lang ? strlen(lang) : 0u;
    if (ll > 255u) return KLA_ERR_INVALID_ARG;
    if (text_len == 0u) text_len = strlen(text);
    char* nl = (char*)malloc(ll + 1u);
    char* nt = (char*)malloc(text_len + 1u);
    if (!nl || !nt) {
        free(nl); free(nt);
        return KLA_ERR_NO_MEMORY;
    }
    if (ll > 0u) memcpy(nl, lang, ll);
    nl[ll] = '\0';
    if (text_len > 0u) memcpy(nt, text, text_len);
    nt[text_len] = '\0';

    kla_lyrics_clear(&enc->lyrics);
    enc->lyrics.kind     = kind;
    enc->lyrics.lang     = nl;
    enc->lyrics.lang_len = ll;
    enc->lyrics.text     = nt;
    enc->lyrics.text_len = text_len;
    enc->has_lyrics      = 1;
    return KLA_OK;
}

KlaStatus kla_encoder_set_master_info(KlaEncoder* enc, const char* text, size_t text_len) {
    if (!enc || !text || enc->header_written || enc->finished) return KLA_ERR_INVALID_ARG;
    if (text_len == 0u) text_len = strlen(text);
    char* nm = (char*)malloc(text_len + 1u);
    if (!nm) return KLA_ERR_NO_MEMORY;
    if (text_len > 0u) memcpy(nm, text, text_len);
    nm[text_len] = '\0';
    free(enc->master_info);
    enc->master_info     = nm;
    enc->master_info_len = text_len;
    return KLA_OK;
}

KlaStatus kla_encoder_add_cue(KlaEncoder* enc, uint64_t start_frame, const char* meta) {
    if (!enc || !meta || enc->header_written || enc->finished) return KLA_ERR_INVALID_ARG;
    size_t ml = strlen(meta);
    KlaCueEntry* nc = (KlaCueEntry*)realloc(enc->cues, (enc->cue_count + 1u) * sizeof(*nc));
    if (!nc) return KLA_ERR_NO_MEMORY;
    enc->cues = nc;
    KlaCueEntry* ce = &enc->cues[enc->cue_count];
    ce->start_frame = start_frame;
    ce->meta        = (char*)malloc(ml + 1u);
    if (!ce->meta) return KLA_ERR_NO_MEMORY;
    memcpy(ce->meta, meta, ml + 1u);
    ce->meta_len = ml;
    enc->cue_count++;
    return KLA_OK;
}

KlaStatus kla_encoder_add_chunk(KlaEncoder* enc, const char fourcc[4], const void* payload, uint64_t len) {
    if (!enc || !fourcc || enc->header_written || enc->finished) return KLA_ERR_INVALID_ARG;
    if (len > 0 && !payload) return KLA_ERR_INVALID_ARG;
    if (len > (uint64_t)SIZE_MAX) return KLA_ERR_UNSUPPORTED;
    if (memcmp(fourcc, "STRM", 4) == 0 || memcmp(fourcc, "BLK ", 4) == 0 ||
        memcmp(fourcc, "IDX ", 4) == 0 || memcmp(fourcc, "HASH", 4) == 0 ||
        memcmp(fourcc, "PAD ", 4) == 0) {
        return KLA_ERR_INVALID_ARG;
    }
    PendingChunk* nc = (PendingChunk*)realloc(enc->extra_chunks, (enc->extra_count + 1u) * sizeof(*nc));
    if (!nc) return KLA_ERR_NO_MEMORY;
    enc->extra_chunks = nc;
    PendingChunk* pc = &enc->extra_chunks[enc->extra_count];
    memcpy(pc->fourcc, fourcc, 4u);
    pc->len = len;
    if (len > 0) {
        pc->data = (uint8_t*)malloc((size_t)len);
        if (!pc->data) return KLA_ERR_NO_MEMORY;
        memcpy(pc->data, payload, (size_t)len);
    } else {
        pc->data = NULL;
    }
    enc->extra_count++;
    return KLA_OK;
}

static int compute_expected_bytes(const KlaStreamInfo* info, uint32_t frames, size_t* out_bytes) {
    if (!info->channels.fits_u64 || !info->sample_bytes.fits_u64) return 0;
    size_t ch = (size_t)info->channels.u64;
    size_t sb = (size_t)info->sample_bytes.u64;
    size_t groups = (info->sample_type == KLA_SAMPLE_DSD_1BIT)
        ? (((size_t)frames + 7u) / 8u) : (size_t)frames;
    size_t bpf = 0;
    if (!kla_mul_size(ch, sb, &bpf)) return 0;
    return kla_mul_size(groups, bpf, out_bytes);
}

KlaStatus kla_encoder_write_raw(KlaEncoder* enc, const void* raw_interleaved, size_t raw_bytes, uint32_t frame_count) {
    if (!enc || enc->finished) return KLA_ERR_INVALID_ARG;
    if (frame_count == 0) return (raw_bytes == 0) ? KLA_OK : KLA_ERR_INVALID_ARG;
    if (!raw_interleaved) return KLA_ERR_INVALID_ARG;

    size_t expected = 0;
    if (!compute_expected_bytes(&enc->info, frame_count, &expected) || expected != raw_bytes) {
        return KLA_ERR_INVALID_ARG;
    }

    int is_dsd = (enc->info.sample_type == KLA_SAMPLE_DSD_1BIT);
    if (is_dsd && (enc->pending_frames % 8u) != 0) {
        return KLA_ERR_INVALID_ARG;
    }

    size_t bpf = 0;
    if (!kla_mul_size((size_t)enc->info.channels.u64, (size_t)enc->info.sample_bytes.u64, &bpf)) {
        return KLA_ERR_INVALID_ARG;
    }
    const uint8_t* src = (const uint8_t*)raw_interleaved;
    uint32_t rem = frame_count;

    while (rem > 0) {
        if (enc->pending_frames == 0 && rem >= enc->block_frames) {
            uint32_t take = enc->block_frames;
            size_t take_bytes = is_dsd ? ((size_t)(take / 8u) * bpf) : ((size_t)take * bpf);
            KlaStatus st = emit_block(enc, src, take_bytes, take, 0);
            if (st != KLA_OK) return st;
            src += take_bytes;
            rem -= take;
            continue;
        }
        if (is_dsd && (rem % 8u) != 0 && rem <= enc->block_frames && enc->pending_frames == 0) {
            size_t take_bytes = (((size_t)rem + 7u) / 8u) * bpf;
            return emit_block(enc, src, take_bytes, rem, 1);
        }

        uint32_t space = enc->block_frames - enc->pending_frames;
        uint32_t take = (rem < space) ? rem : space;
        if (is_dsd && (take % 8u) != 0) {
            take = (take / 8u) * 8u;
            if (take == 0) {
                KlaStatus st = emit_block(enc, enc->pending_raw, enc->pending_raw_bytes, enc->pending_frames, 0);
                if (st != KLA_OK) return st;
                enc->pending_raw_bytes = 0;
                enc->pending_frames = 0;
                size_t tail_bytes = (((size_t)rem + 7u) / 8u) * bpf;
                return emit_block(enc, src, tail_bytes, rem, 1);
            }
        }
        size_t take_bytes = is_dsd ? ((size_t)(take / 8u) * bpf) : ((size_t)take * bpf);
        if (enc->pending_raw_bytes + take_bytes > enc->pending_raw_cap) {
            size_t ncap = enc->block_frames;
            size_t max_b = is_dsd ? ((ncap + 7u) / 8u) * bpf : ncap * bpf;
            if (max_b < enc->pending_raw_bytes + take_bytes) max_b = enc->pending_raw_bytes + take_bytes;
            uint8_t* np = (uint8_t*)realloc(enc->pending_raw, max_b);
            if (!np) return KLA_ERR_NO_MEMORY;
            enc->pending_raw = np;
            enc->pending_raw_cap = max_b;
        }
        memcpy(enc->pending_raw + enc->pending_raw_bytes, src, take_bytes);
        enc->pending_raw_bytes += take_bytes;
        enc->pending_frames    += take;
        src += take_bytes;
        rem -= take;

        if (enc->pending_frames == enc->block_frames) {
            KlaStatus st = emit_block(enc, enc->pending_raw, enc->pending_raw_bytes, enc->pending_frames, 0);
            if (st != KLA_OK) return st;
            enc->pending_raw_bytes = 0;
            enc->pending_frames    = 0;
        }
    }
    return KLA_OK;
}

KlaStatus kla_encoder_finish(KlaEncoder* enc) {
    if (!enc || enc->finished) return KLA_ERR_INVALID_ARG;

    KlaStatus st = write_file_header_and_meta(enc);
    if (st != KLA_OK) return st;

    if (enc->pending_frames > 0) {
        st = emit_block(enc, enc->pending_raw, enc->pending_raw_bytes, enc->pending_frames, 1);
        if (st != KLA_OK) return st;
        enc->pending_raw_bytes = 0;
        enc->pending_frames    = 0;
    }

    uint64_t idx_offset = 0;
    if (enc->write_seek_idx) {
        idx_offset = enc->stream_pos;
        KlaBuf ib = {0};
        st = kla_buf_append_u32_le(&ib, (uint32_t)enc->seek_count);
        for (size_t i = 0; i < enc->seek_count && st == KLA_OK; ++i) {
            st = kla_buf_append_u64_le(&ib, enc->seeks[i].first_frame);
            if (st == KLA_OK) st = kla_buf_append_u64_le(&ib, enc->seeks[i].file_offset);
            if (st == KLA_OK) st = kla_buf_append_u32_le(&ib, enc->seeks[i].frame_count);
            if (st == KLA_OK) st = kla_buf_append_u32_le(&ib, 0u);
        }
        if (st == KLA_OK) st = write_chunk_envelope(enc, "IDX ", ib.data, (uint64_t)ib.len);
        kla_buf_free(&ib);
        if (st != KLA_OK) return st;
    }

    if (enc->write_hash) {
        uint8_t digest[32];
        uint32_t dlen = 0;
        kla_hasher_final(&enc->hasher, digest, &dlen);
        uint8_t hp[8 + 32];
        hp[0] = (uint8_t)enc->info.hash_alg;
        hp[1] = 0; hp[2] = 0; hp[3] = 0;
        kla_store_u32_le(hp + 4, dlen);
        memcpy(hp + 8, digest, dlen);
        st = write_chunk_envelope(enc, "HASH", hp, (uint64_t)(8u + dlen));
        if (st != KLA_OK) return st;
    }

    if (enc->write_seek_idx) {
        uint8_t footer[KLA_FOOTER_LEN];
        kla_store_u64_le(footer + 0, idx_offset);
        memcpy(footer + 8, KLA_FOOTER_MAGIC, 4u);
        kla_store_u32_le(footer + 12, kla_crc32c(0u, footer, 12u));
        st = ws_write_all(enc, footer, sizeof(footer));
        if (st != KLA_OK) return st;
    }

    enc->finished = 1;
    if (enc->file_ctx && enc->file_ctx->fp) {
        fflush(enc->file_ctx->fp);
    }
    return KLA_OK;
}

void kla_encoder_destroy(KlaEncoder* enc) {
    if (!enc) return;
    if (enc->file_ctx) {
        if (enc->file_ctx->fp) fclose(enc->file_ctx->fp);
        free(enc->file_ctx);
    }
    kla_stream_info_clear(&enc->info);
    kla_tags_free(enc->tags, enc->tag_count);
    kla_pictures_free(enc->pictures, enc->picture_count);
    kla_lyrics_clear(&enc->lyrics);
    free(enc->master_info);
    kla_cues_free(enc->cues, enc->cue_count);
    for (size_t i = 0; i < enc->extra_count; ++i) {
        free(enc->extra_chunks[i].data);
    }
    free(enc->extra_chunks);
    free(enc->seeks);
    free(enc->pending_raw);
    kla_buf_free(&enc->trial_best);
    kla_buf_free(&enc->trial_cur);
    free(enc->chan_buf[0]);
    free(enc->chan_buf[1]);
    free(enc->res_buf);
    free(enc->multi_ch_buf);
    free(enc);
}
