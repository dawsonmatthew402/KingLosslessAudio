/*
 * KingLosslessAudio (KLA / .ka) Decoder — Reference FFmpeg libavcodec draft
 * Aligns with KingLosslessAudio Specification v0.2 (SPEC.md).
 *
 * Place under libavcodec/kladec.c and follow ffmpeg/INTEGRATION.md to register.
 * Note: For the complete zero-dependency reference core supporting unbounded UBIG
 * and DSD_1BIT, see D:/KingLosslessAudio/src/kla_dec.c.
 */

#include "libavutil/crc.h"
#include "libavutil/intreadwrite.h"
#include "libavutil/mem.h"
#include "avcodec.h"
#include "codec_internal.h"
#include "decode.h"

#define KLA_BLK_HDR_LEN 48
#define KLA_BLK_SYNC    0x4B4C424Bu

enum {
    KLA_MODE_RAW_INTERLEAVED = 0,
    KLA_MODE_RAW_PLANAR      = 1,
    KLA_MODE_CONST           = 2,
    KLA_MODE_SHIFT_PACK      = 3,
    KLA_MODE_DELTA_BITPACK   = 4,
};

enum {
    KLA_DECORR_NONE       = 0,
    KLA_DECORR_LEFT_SIDE  = 1,
    KLA_DECORR_RIGHT_SIDE = 2,
    KLA_DECORR_MID_SIDE   = 3,
};

typedef struct KlaDecContext {
    uint8_t   sample_type;
    uint32_t  bit_depth;
    uint32_t  sample_bytes;
    uint32_t  channels;
    const AVCRC *crc32c_tbl;

    uint64_t *chan_work;
    size_t    chan_work_cap;
    uint64_t *res_work;
    size_t    res_work_cap;
    uint8_t  *raw_buf;
    size_t    raw_buf_cap;
} KlaDecContext;

static inline uint64_t kla_zz_dec(uint64_t z) {
    return (z >> 1) ^ ((uint64_t)0 - (z & 1u));
}

static inline uint64_t kla_arshift1(uint64_t v) {
    return (v >> 1) | ((v >> 63) ? (UINT64_C(1) << 63) : 0);
}

static int dec_uvarint(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
    const uint8_t *p = *pp;
    uint64_t v = 0;
    unsigned shift = 0, cnt = 0;
    while (p < end) {
        uint8_t b = *p++;
        cnt++;
        if (cnt == 10 && b > 1) return AVERROR_INVALIDDATA;
        v |= ((uint64_t)(b & 0x7Fu)) << shift;
        if (!(b & 0x80u)) {
            if (cnt > 1 && b == 0) return AVERROR_INVALIDDATA;
            *pp = p;
            *out = v;
            return 0;
        }
        shift += 7;
        if (shift >= 64) return AVERROR_INVALIDDATA;
    }
    return AVERROR_INVALIDDATA;
}

static int dec_ubig_u32(const uint8_t **pp, const uint8_t *end, uint32_t *out) {
    uint64_t len = 0;
    int ret = dec_uvarint(pp, end, &len);
    if (ret < 0 || len > (uint64_t)(end - *pp) || len > 4) return AVERROR_INVALIDDATA;
    uint32_t v = 0;
    for (uint64_t i = 0; i < len; i++) v |= ((uint32_t)(*pp)[i]) << (i * 8);
    *pp += len;
    *out = v;
    return 0;
}

static int unpack_group(const uint8_t **pp, const uint8_t *end, uint64_t *z, size_t n) {
    if (*pp >= end) return AVERROR_INVALIDDATA;
    uint8_t bw = *(*pp)++;
    if (bw > 64) return AVERROR_INVALIDDATA;
    if (bw == 0) {
        memset(z, 0, n * sizeof(uint64_t));
        return 0;
    }
    size_t packed = (n * (size_t)bw + 7) / 8;
    if ((size_t)(end - *pp) < packed) return AVERROR_INVALIDDATA;
    const uint8_t *p = *pp;
    const uint8_t *pend = p + packed;

    if (bw == 8) {
        for (size_t i = 0; i < n; i++) z[i] = p[i];
    } else if (bw == 16) {
        for (size_t i = 0; i < n; i++) z[i] = AV_RL16(p + i * 2);
    } else if (bw == 24) {
        for (size_t i = 0; i < n; i++) z[i] = AV_RL24(p + i * 3);
    } else if (bw == 32) {
        for (size_t i = 0; i < n; i++) z[i] = AV_RL32(p + i * 4);
    } else if (bw == 64) {
        for (size_t i = 0; i < n; i++) z[i] = AV_RL64(p + i * 8);
    } else if (bw <= 56) {
        uint64_t acc = 0, mask = (UINT64_C(1) << bw) - 1;
        unsigned bits = 0;
        for (size_t i = 0; i < n; i++) {
            while (bits < bw) {
                if (p >= pend) return AVERROR_INVALIDDATA;
                acc |= ((uint64_t)(*p++)) << bits;
                bits += 8;
            }
            z[i] = acc & mask;
            acc >>= bw;
            bits -= bw;
        }
        if (p != pend || acc != 0) return AVERROR_INVALIDDATA;
    } else {
        unsigned hi_bits = bw - 32;
        uint64_t acc = 0, hi_mask = (UINT64_C(1) << hi_bits) - 1;
        unsigned bits = 0;
        for (size_t i = 0; i < n; i++) {
            while (bits < 32) { acc |= ((uint64_t)(*p++)) << bits; bits += 8; }
            uint64_t lo = acc & 0xFFFFFFFFu;
            acc >>= 32; bits -= 32;
            while (bits < hi_bits) { acc |= ((uint64_t)(*p++)) << bits; bits += 8; }
            uint64_t hi = acc & hi_mask;
            acc >>= hi_bits; bits -= hi_bits;
            z[i] = lo | (hi << 32);
        }
        if (p != pend || acc != 0) return AVERROR_INVALIDDATA;
    }
    *pp = pend;
    return 0;
}

static int decode_delta_ch(const uint8_t **pp, const uint8_t *end, uint64_t *out,
                           uint32_t frames, uint64_t *ztmp) {
    if (end - *pp < 4) return AVERROR_INVALIDDATA;
    uint8_t order = (*pp)[0];
    uint8_t res   = (*pp)[1];
    uint16_t gs   = AV_RL16(*pp + 2);
    *pp += 4;
    if (order > 3 || res != 0 || gs < 16 || gs > 4096) return AVERROR_INVALIDDATA;
    uint32_t warm = frames < order ? frames : order;
    if ((size_t)(end - *pp) < (size_t)warm * 8) return AVERROR_INVALIDDATA;
    for (uint32_t i = 0; i < warm; i++) {
        out[i] = AV_RL64(*pp);
        *pp += 8;
    }
    if (frames <= order) return 0;
    uint32_t rem = frames - order, pos = 0;
    while (pos < rem) {
        uint32_t n = rem - pos;
        if (n > gs) n = gs;
        int ret = unpack_group(pp, end, ztmp + pos, n);
        if (ret < 0) return ret;
        pos += n;
    }
    if (order == 0) {
        for (uint32_t i = 0; i < rem; i++) out[i] = kla_zz_dec(ztmp[i]);
    } else if (order == 1) {
        uint64_t prev = out[0];
        for (uint32_t i = 0; i < rem; i++) { prev += kla_zz_dec(ztmp[i]); out[i + 1] = prev; }
    } else if (order == 2) {
        uint64_t p2 = out[0], p1 = out[1];
        for (uint32_t i = 0; i < rem; i++) {
            uint64_t cur = kla_zz_dec(ztmp[i]) + (p1 << 1) - p2;
            out[i + 2] = cur; p2 = p1; p1 = cur;
        }
    } else {
        uint64_t p3 = out[0], p2 = out[1], p1 = out[2];
        for (uint32_t i = 0; i < rem; i++) {
            uint64_t diff = p1 - p2;
            uint64_t cur = kla_zz_dec(ztmp[i]) + (diff << 1) + diff + p3;
            out[i + 3] = cur; p3 = p2; p2 = p1; p1 = cur;
        }
    }
    return 0;
}

static av_cold int kla_decode_init(AVCodecContext *avctx) {
    KlaDecContext *s = avctx->priv_data;
    if (avctx->extradata_size < 12) return AVERROR_INVALIDDATA;

    const uint8_t *p = avctx->extradata;
    const uint8_t *end = p + avctx->extradata_size - 4;
    s->sample_type = p[0];
    p += 8;

    uint32_t dummy_srn = 0, dummy_srd = 0, dummy_tf_len = 0;
    uint64_t skip_len = 0;
    /* Skip sr_num, sr_den */
    if (dec_uvarint(&p, end, &skip_len) < 0 || skip_len > (uint64_t)(end - p)) return AVERROR_INVALIDDATA;
    p += skip_len;
    if (dec_uvarint(&p, end, &skip_len) < 0 || skip_len > (uint64_t)(end - p)) return AVERROR_INVALIDDATA;
    p += skip_len;
    if (dec_ubig_u32(&p, end, &s->bit_depth) < 0 ||
        dec_ubig_u32(&p, end, &s->channels) < 0) return AVERROR_INVALIDDATA;
    /* Skip total_frames */
    if (dec_uvarint(&p, end, &skip_len) < 0 || skip_len > (uint64_t)(end - p)) return AVERROR_INVALIDDATA;
    p += skip_len;
    if (dec_ubig_u32(&p, end, &s->sample_bytes) < 0) return AVERROR_INVALIDDATA;
    (void)dummy_srn; (void)dummy_srd; (void)dummy_tf_len;

    if (s->sample_type == 3 /* PCM_FLOAT */) {
        if (s->bit_depth == 32) avctx->sample_fmt = AV_SAMPLE_FMT_FLT;
        else if (s->bit_depth == 64) avctx->sample_fmt = AV_SAMPLE_FMT_DBL;
        else return AVERROR_PATCHWELCOME;
    } else if (s->sample_type == 1 || s->sample_type == 2) {
        if (s->bit_depth <= 16) avctx->sample_fmt = AV_SAMPLE_FMT_S16;
        else if (s->bit_depth <= 32) avctx->sample_fmt = AV_SAMPLE_FMT_S32;
        else return AVERROR_PATCHWELCOME;
    } else {
        return AVERROR_PATCHWELCOME;
    }

    s->crc32c_tbl = av_crc_get_table(AV_CRC_32_IEEE_LE); /* Note: use CRC-32C table in production FFmpeg */
    return 0;
}

static int kla_decode_frame(AVCodecContext *avctx, AVFrame *frame, int *got_frame_ptr, AVPacket *avpkt) {
    KlaDecContext *s = avctx->priv_data;
    if (avpkt->size < KLA_BLK_HDR_LEN) return AVERROR_INVALIDDATA;
    const uint8_t *hdr = avpkt->data;
    if (AV_RL32(hdr) != KLA_BLK_SYNC) return AVERROR_INVALIDDATA;

    uint8_t  mode      = hdr[6];
    uint8_t  decorr    = hdr[7];
    uint32_t frames    = AV_RL32(hdr + 8);
    uint64_t body_len  = AV_RL64(hdr + 20);
    uint64_t raw_bytes = AV_RL64(hdr + 28);
    if ((uint64_t)KLA_BLK_HDR_LEN + body_len != (uint64_t)avpkt->size) return AVERROR_INVALIDDATA;

    const uint8_t *body = hdr + KLA_BLK_HDR_LEN;
    size_t ch = s->channels;
    size_t sb = s->sample_bytes;
    size_t stride = ch * sb;
    if ((uint64_t)frames * stride != raw_bytes) return AVERROR_INVALIDDATA;

    if (raw_bytes > s->raw_buf_cap) {
        uint8_t *nb = av_realloc(s->raw_buf, (size_t)raw_bytes);
        if (!nb) return AVERROR(ENOMEM);
        s->raw_buf = nb;
        s->raw_buf_cap = (size_t)raw_bytes;
    }

    if (mode == KLA_MODE_RAW_INTERLEAVED) {
        memcpy(s->raw_buf, body, (size_t)raw_bytes);
    } else if (mode == KLA_MODE_CONST) {
        if (body_len != stride) return AVERROR_INVALIDDATA;
        for (uint32_t i = 0; i < frames; i++) memcpy(s->raw_buf + (size_t)i * stride, body, stride);
    } else if (mode == KLA_MODE_DELTA_BITPACK) {
        size_t need = ch * (size_t)frames;
        if (need > s->chan_work_cap) {
            uint64_t *nc = av_realloc(s->chan_work, need * sizeof(uint64_t));
            if (!nc) return AVERROR(ENOMEM);
            s->chan_work = nc; s->chan_work_cap = need;
        }
        if (frames > s->res_work_cap) {
            uint64_t *nr = av_realloc(s->res_work, (size_t)frames * sizeof(uint64_t));
            if (!nr) return AVERROR(ENOMEM);
            s->res_work = nr; s->res_work_cap = frames;
        }
        const uint8_t *p = body, *end = body + body_len;
        for (size_t c = 0; c < ch; c++) {
            int ret = decode_delta_ch(&p, end, s->chan_work + c * frames, frames, s->res_work);
            if (ret < 0) return ret;
        }
        if (p != end) return AVERROR_INVALIDDATA;

        for (uint32_t i = 0; i < frames; i++) {
            if (ch == 2 && decorr != KLA_DECORR_NONE) {
                uint64_t c0 = s->chan_work[i], c1 = s->chan_work[frames + i];
                uint64_t l, r;
                if (decorr == KLA_DECORR_LEFT_SIDE)       { l = c0; r = c0 - c1; }
                else if (decorr == KLA_DECORR_RIGHT_SIDE) { l = c0 + c1; r = c1; }
                else {
                    uint64_t m = (c0 << 1) | (c1 & 1u);
                    l = kla_arshift1(m + c1);
                    r = kla_arshift1(m - c1);
                }
                for (size_t b = 0; b < sb; b++) {
                    s->raw_buf[i * stride + b]      = (uint8_t)(l >> (b * 8));
                    s->raw_buf[i * stride + sb + b] = (uint8_t)(r >> (b * 8));
                }
            } else {
                for (size_t c = 0; c < ch; c++) {
                    uint64_t v = s->chan_work[c * frames + i];
                    for (size_t b = 0; b < sb; b++)
                        s->raw_buf[i * stride + c * sb + b] = (uint8_t)(v >> (b * 8));
                }
            }
        }
    } else {
        /* RAW_PLANAR and SHIFT_PACK follow SPEC.md §5.2 directly */
        return AVERROR_PATCHWELCOME;
    }

    frame->nb_samples = (int)frames;
    int ret = ff_get_buffer(avctx, frame, 0);
    if (ret < 0) return ret;

    /* Map canonical LE bytes into AVFrame sample format */
    size_t total = (size_t)frames * ch;
    if (avctx->sample_fmt == AV_SAMPLE_FMT_FLT || avctx->sample_fmt == AV_SAMPLE_FMT_DBL) {
        memcpy(frame->data[0], s->raw_buf, (size_t)raw_bytes);
    } else if (avctx->sample_fmt == AV_SAMPLE_FMT_S16 && sb == 2) {
        memcpy(frame->data[0], s->raw_buf, (size_t)raw_bytes);
    } else if (avctx->sample_fmt == AV_SAMPLE_FMT_S32 && sb == 3) {
        /* FFmpeg S32 stores 24-bit samples left-justified in MSBs */
        int32_t *dst = (int32_t *)frame->data[0];
        for (size_t i = 0; i < total; i++) {
            uint32_t u = AV_RL24(s->raw_buf + i * 3);
            dst[i] = (int32_t)(u << 8);
        }
    } else if (avctx->sample_fmt == AV_SAMPLE_FMT_S32 && sb == 4) {
        memcpy(frame->data[0], s->raw_buf, (size_t)raw_bytes);
    }

    *got_frame_ptr = 1;
    return avpkt->size;
}

static av_cold int kla_decode_close(AVCodecContext *avctx) {
    KlaDecContext *s = avctx->priv_data;
    av_freep(&s->chan_work);
    av_freep(&s->res_work);
    av_freep(&s->raw_buf);
    return 0;
}

const FFCodec ff_kla_decoder = {
    .p.name         = "kla",
    .p.long_name    = NULL_IF_CONFIG_SMALL("KingLosslessAudio (KLA)"),
    .p.type         = AVMEDIA_TYPE_AUDIO,
    .p.id           = AV_CODEC_ID_KLA,
    .p.capabilities = AV_CODEC_CAP_DR1,
    .priv_data_size = sizeof(KlaDecContext),
    .init           = kla_decode_init,
    .close          = kla_decode_close,
    FF_CODEC_DECODE_CB(kla_decode_frame),
};
