/*
 * KingLosslessAudio (KLA / .ka) Demuxer — Reference FFmpeg libavformat draft
 * Aligns with KingLosslessAudio Specification v0.2 (SPEC.md).
 *
 * Place under libavformat/klademux.c and follow ffmpeg/INTEGRATION.md to register.
 */

#include "libavutil/intreadwrite.h"
#include "libavutil/dict.h"
#include "libavutil/mem.h"
#include "avformat.h"
#include "demux.h"
#include "internal.h"

#define KLA_MAGIC_LEN     8
#define KLA_CHUNK_HDR_LEN 12
#define KLA_BLK_HDR_LEN   48
#define KLA_FOOTER_LEN    16
#define KLA_FLAG_FOOTER   0x00000001u

static const uint8_t KLA_MAGIC[KLA_MAGIC_LEN] = {
    'K', 'L', 'A', '!', '\r', '\n', 0x1a, '\n'
};

typedef struct KlaDemuxContext {
    int64_t data_end;
    int64_t first_blk_pos;
} KlaDemuxContext;

static int kla_probe(const AVProbeData *p) {
    if (p->buf_size >= KLA_MAGIC_LEN && !memcmp(p->buf, KLA_MAGIC, KLA_MAGIC_LEN))
        return AVPROBE_SCORE_MAX;
    return 0;
}

static int read_uvarint_buf(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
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

static int read_ubig_u64(const uint8_t **pp, const uint8_t *end, uint64_t *out, int *fits_u64) {
    uint64_t len = 0;
    int ret = read_uvarint_buf(pp, end, &len);
    if (ret < 0 || len > (uint64_t)(end - *pp)) return AVERROR_INVALIDDATA;
    const uint8_t *p = *pp;
    if (len > 0 && p[len - 1] == 0) return AVERROR_INVALIDDATA;
    if (len <= 8) {
        uint64_t v = 0;
        for (uint64_t i = 0; i < len; i++) v |= ((uint64_t)p[i]) << (i * 8);
        *out = v;
        *fits_u64 = 1;
    } else {
        *out = 0;
        *fits_u64 = 0;
    }
    *pp = p + len;
    return 0;
}

static int kla_parse_tags(AVFormatContext *s, const uint8_t *buf, size_t len) {
    if (len < 4) return AVERROR_INVALIDDATA;
    uint32_t cnt = AV_RL32(buf);
    size_t pos = 4;
    for (uint32_t i = 0; i < cnt; i++) {
        if (pos + 4 > len) return AVERROR_INVALIDDATA;
        uint32_t kl = AV_RL32(buf + pos); pos += 4;
        if (pos + kl + 4 > len) return AVERROR_INVALIDDATA;
        const char *kp = (const char *)(buf + pos); pos += kl;
        uint32_t vl = AV_RL32(buf + pos); pos += 4;
        if (pos + vl > len) return AVERROR_INVALIDDATA;
        const char *vp = (const char *)(buf + pos); pos += vl;

        char *k = av_strndup(kp, kl);
        char *v = av_strndup(vp, vl);
        if (k && v) av_dict_set(&s->metadata, k, v, AV_DICT_DONT_STRDUP_KEY | AV_DICT_DONT_STRDUP_VAL);
        else { av_free(k); av_free(v); }
    }
    return 0;
}

static int kla_parse_seek_idx(AVStream *st, const uint8_t *buf, size_t len) {
    if (len < 4) return AVERROR_INVALIDDATA;
    uint32_t cnt = AV_RL32(buf);
    if ((uint64_t)cnt * 24 + 4 != len) return AVERROR_INVALIDDATA;
    for (uint32_t i = 0; i < cnt; i++) {
        const uint8_t *e = buf + 4 + (size_t)i * 24;
        int64_t first_frame = (int64_t)AV_RL64(e + 0);
        int64_t file_offset = (int64_t)AV_RL64(e + 8);
        av_add_index_entry(st, file_offset, first_frame, 0, 0, AVINDEX_KEYFRAME);
    }
    return 0;
}

static int kla_read_header(AVFormatContext *s) {
    KlaDemuxContext *ctx = s->priv_data;
    AVIOContext *pb = s->pb;
    uint8_t prefix[16];
    int ret;

    if ((ret = ffio_read_size(pb, prefix, sizeof(prefix))) < 0)
        return ret;
    if (memcmp(prefix, KLA_MAGIC, KLA_MAGIC_LEN) != 0)
        return AVERROR_INVALIDDATA;

    uint16_t ver_major = AV_RL16(prefix + 8);
    uint32_t hdr_flags = AV_RL32(prefix + 12);
    if (ver_major != 0)
        return AVERROR_PATCHWELCOME;

    uint8_t env[KLA_CHUNK_HDR_LEN];
    if ((ret = ffio_read_size(pb, env, sizeof(env))) < 0)
        return ret;
    if (memcmp(env, "STRM", 4) != 0)
        return AVERROR_INVALIDDATA;
    uint64_t strm_len = AV_RL64(env + 4);
    if (strm_len < 12 || strm_len > (16u << 20))
        return AVERROR_INVALIDDATA;

    AVStream *st = avformat_new_stream(s, NULL);
    if (!st) return AVERROR(ENOMEM);

    if ((ret = ff_alloc_extradata(st->codecpar, (int)strm_len)) < 0)
        return ret;
    if ((ret = ffio_read_size(pb, st->codecpar->extradata, (int)strm_len)) < 0)
        return ret;

    /* Extract key parameters from STRM payload into AVCodecParameters */
    const uint8_t *p   = st->codecpar->extradata;
    const uint8_t *end = p + strm_len - 4;
    uint8_t sample_type = p[0];
    uint8_t layout_type = p[2];
    p += 8;

    uint64_t sr_num = 0, sr_den = 1, bd = 0, ch = 0, total_frames = 0, sb = 0;
    int f_srn = 0, f_srd = 0, f_bd = 0, f_ch = 0, f_tf = 0, f_sb = 0;
    if (read_ubig_u64(&p, end, &sr_num, &f_srn) < 0 ||
        read_ubig_u64(&p, end, &sr_den, &f_srd) < 0 ||
        read_ubig_u64(&p, end, &bd, &f_bd) < 0 ||
        read_ubig_u64(&p, end, &ch, &f_ch) < 0 ||
        read_ubig_u64(&p, end, &total_frames, &f_tf) < 0 ||
        read_ubig_u64(&p, end, &sb, &f_sb) < 0) {
        return AVERROR_INVALIDDATA;
    }
    if (!f_srn || !f_srd || sr_den == 0 || !f_bd || !f_ch || ch == 0 || ch > INT_MAX)
        return AVERROR_PATCHWELCOME;
    if (sample_type == 4 /* DSD_1BIT */ || bd > 64)
        return AVERROR_PATCHWELCOME;

    st->codecpar->codec_type          = AVMEDIA_TYPE_AUDIO;
    st->codecpar->codec_id            = AV_CODEC_ID_KLA;
    st->codecpar->sample_rate         = (int)(sr_num / sr_den);
    st->codecpar->bits_per_raw_sample = (int)bd;
    if (layout_type == 1 && (end - p) >= 8) {
        av_channel_layout_from_mask(&st->codecpar->ch_layout, AV_RL64(p));
    } else {
        av_channel_layout_default(&st->codecpar->ch_layout, (int)ch);
    }
    avpriv_set_pts_info(st, 64, (unsigned)sr_den, (unsigned)sr_num);
    if (f_tf && total_frames > 0)
        st->duration = (int64_t)total_frames;

    int64_t after_strm = avio_tell(pb);
    int64_t fsize = avio_size(pb);
    ctx->data_end = fsize;

    /* Load trailing IDX from 16-byte footer in O(1) when seekable */
    if ((hdr_flags & KLA_FLAG_FOOTER) && (pb->seekable & AVIO_SEEKABLE_NORMAL) &&
        fsize >= after_strm + KLA_FOOTER_LEN) {
        int64_t foot_off = fsize - KLA_FOOTER_LEN;
        if (avio_seek(pb, foot_off, SEEK_SET) >= 0) {
            uint8_t foot[KLA_FOOTER_LEN];
            if (ffio_read_size(pb, foot, sizeof(foot)) >= 0 &&
                memcmp(foot + 8, "KLA$", 4) == 0) {
                ctx->data_end = foot_off;
                int64_t idx_off = (int64_t)AV_RL64(foot);
                if (idx_off >= after_strm && idx_off + KLA_CHUNK_HDR_LEN <= foot_off &&
                    avio_seek(pb, idx_off, SEEK_SET) >= 0) {
                    uint8_t ienv[KLA_CHUNK_HDR_LEN];
                    if (ffio_read_size(pb, ienv, sizeof(ienv)) >= 0 && memcmp(ienv, "IDX ", 4) == 0) {
                        uint64_t ilen = AV_RL64(ienv + 4);
                        if (ilen <= (64u << 20)) {
                            uint8_t *ib = av_malloc((size_t)ilen);
                            if (ib && ffio_read_size(pb, ib, (int)ilen) >= 0)
                                kla_parse_seek_idx(st, ib, (size_t)ilen);
                            av_free(ib);
                        }
                    }
                }
            }
            avio_seek(pb, after_strm, SEEK_SET);
        }
    }

    /* Scan pre-audio metadata chunks up to first BLK */
    ctx->first_blk_pos = after_strm;
    while (!avio_feof(pb) && (ctx->data_end < 0 || avio_tell(pb) < ctx->data_end)) {
        int64_t off = avio_tell(pb);
        if (ffio_read_size(pb, env, sizeof(env)) < 0)
            break;
        uint64_t clen = AV_RL64(env + 4);
        if (memcmp(env, "BLK ", 4) == 0) {
            ctx->first_blk_pos = off;
            avio_seek(pb, off, SEEK_SET);
            break;
        }
        if (memcmp(env, "TAGS", 4) == 0 && clen <= (32u << 20)) {
            uint8_t *tb = av_malloc((size_t)clen);
            if (!tb) return AVERROR(ENOMEM);
            if ((ret = ffio_read_size(pb, tb, (int)clen)) >= 0)
                kla_parse_tags(s, tb, (size_t)clen);
            av_free(tb);
        } else if (memcmp(env, "SEEK", 4) == 0 && clen <= (64u << 20)) {
            uint8_t *sb_buf = av_malloc((size_t)clen);
            if (!sb_buf) return AVERROR(ENOMEM);
            if ((ret = ffio_read_size(pb, sb_buf, (int)clen)) >= 0)
                kla_parse_seek_idx(st, sb_buf, (size_t)clen);
            av_free(sb_buf);
        } else {
            avio_skip(pb, (int64_t)clen);
        }
    }
    return 0;
}

static int kla_read_packet(AVFormatContext *s, AVPacket *pkt) {
    KlaDemuxContext *ctx = s->priv_data;
    AVIOContext *pb = s->pb;

    while (!avio_feof(pb) && (ctx->data_end < 0 || avio_tell(pb) < ctx->data_end)) {
        int64_t pos = avio_tell(pb);
        uint8_t env[KLA_CHUNK_HDR_LEN];
        int ret = ffio_read_size(pb, env, sizeof(env));
        if (ret < 0)
            return AVERROR_EOF;
        uint64_t clen = AV_RL64(env + 4);
        if (memcmp(env, "BLK ", 4) == 0) {
            if (clen < KLA_BLK_HDR_LEN || clen > INT_MAX)
                return AVERROR_INVALIDDATA;
            if ((ret = av_get_packet(pb, pkt, (int)clen)) < 0)
                return ret;
            pkt->stream_index = 0;
            pkt->pos          = pos;
            pkt->duration     = (int64_t)AV_RL32(pkt->data + 8);
            pkt->pts          = (int64_t)AV_RL64(pkt->data + 12);
            pkt->dts          = pkt->pts;
            pkt->flags       |= AV_PKT_FLAG_KEY;
            return 0;
        }
        if (memcmp(env, "IDX ", 4) == 0)
            return AVERROR_EOF;
        avio_skip(pb, (int64_t)clen);
    }
    return AVERROR_EOF;
}

static int kla_read_seek(AVFormatContext *s, int stream_index, int64_t timestamp, int flags) {
    AVStream *st = s->streams[stream_index];
    int idx = av_index_search_timestamp(st, timestamp, flags);
    if (idx < 0)
        return -1;
    const AVIndexEntry *ie = avformat_index_get_entry(st, idx);
    if (!ie)
        return -1;
    return (avio_seek(s->pb, ie->pos, SEEK_SET) < 0) ? -1 : 0;
}

const FFInputFormat ff_kla_demuxer = {
    .p.name         = "kla",
    .p.long_name    = NULL_IF_CONFIG_SMALL("KingLosslessAudio (KLA)"),
    .p.extensions   = "ka",
    .p.flags        = AVFMT_GENERIC_INDEX,
    .priv_data_size = sizeof(KlaDemuxContext),
    .read_probe     = kla_probe,
    .read_header    = kla_read_header,
    .read_packet    = kla_read_packet,
    .read_seek      = kla_read_seek,
};
