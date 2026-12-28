#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif

#include "kla.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint16_t rd_u16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t* p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t* p) {
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void wr_u16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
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

static uint8_t* slurp_file(const char* path, size_t* out_len) {
    *out_len = 0;
    FILE* fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf); fclose(fp); return NULL;
    }
    buf[sz] = 0;
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

static const char* guess_image_mime(const uint8_t* data, size_t len, const char* path) {
    if (len >= 8u && data[0] == 0x89u && data[1] == 'P' && data[2] == 'N' && data[3] == 'G') return "image/png";
    if (len >= 3u && data[0] == 0xFFu && data[1] == 0xD8u && data[2] == 0xFFu) return "image/jpeg";
    if (len >= 12u && memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) return "image/webp";
    size_t pl = path ? strlen(path) : 0u;
    if (pl >= 4u && strcmp(path + pl - 4u, ".png") == 0) return "image/png";
    return "image/jpeg";
}

static void print_hex(const uint8_t* d, size_t n) {
    for (size_t i = 0; i < n; ++i) printf("%02x", d[i]);
}

static void print_info(const KlaStreamInfo* info) {
    char srn[256], srd[256], bd[256], ch[256], tf[256], sb[256];
    (void)kla_biguint_to_decimal(&info->sample_rate_num, srn, sizeof(srn));
    (void)kla_biguint_to_decimal(&info->sample_rate_den, srd, sizeof(srd));
    (void)kla_biguint_to_decimal(&info->bit_depth, bd, sizeof(bd));
    (void)kla_biguint_to_decimal(&info->channels, ch, sizeof(ch));
    (void)kla_biguint_to_decimal(&info->total_frames, tf, sizeof(tf));
    (void)kla_biguint_to_decimal(&info->sample_bytes, sb, sizeof(sb));

    printf("Format      : KingLosslessAudio (KLA) v%u.%u\n", info->version_major, info->version_minor);
    printf("Sample Type : %s\n", kla_sample_type_name(info->sample_type));
    if (strcmp(srd, "1") == 0) {
        printf("Sample Rate : %s Hz\n", srn);
    } else {
        printf("Sample Rate : %s/%s Hz\n", srn, srd);
    }
    printf("Bit Depth   : %s-bit (canonical storage %s B/sample)\n", bd, sb);
    printf("Channels    : %s\n", ch);
    printf("Total Frames: %s\n", tf);
    printf("Block Frames: %u\n", info->default_block_frames);
    printf("Seek Entries: %u\n", info->seek_entry_count);
    printf("Padding     : %llu bytes\n", (unsigned long long)info->padding_bytes);
    printf("Flags       : 0x%08x\n", info->header_flags);
    if (info->has_hash) {
        printf("Hash (%s): ", kla_hash_alg_name(info->hash_alg));
        print_hex(info->hash_digest, info->hash_len);
        printf("\n");
    } else {
        printf("Hash        : (none)\n");
    }
}

/* Minimal WAV/RF64 reader */
typedef struct WavHeader {
    KlaSampleType stype;
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bit_depth;
    uint32_t sample_bytes;
    uint64_t data_offset;
    uint64_t data_bytes;
    uint64_t wave_mask;
} WavHeader;

static int parse_wav(FILE* fp, WavHeader* wh) {
    memset(wh, 0, sizeof(*wh));
    uint8_t riff[12];
    if (fread(riff, 1, 12, fp) != 12) return 0;
    int is_rf64 = (memcmp(riff, "RF64", 4) == 0);
    if (!is_rf64 && memcmp(riff, "RIFF", 4) != 0) return 0;
    if (memcmp(riff + 8, "WAVE", 4) != 0) return 0;

    uint64_t ds64_data = 0;
    int got_fmt = 0, got_data = 0;
    while (!got_data) {
        uint8_t chdr[8];
        if (fread(chdr, 1, 8, fp) != 8) break;
        uint32_t csize = rd_u32(chdr + 4);
        if (memcmp(chdr, "ds64", 4) == 0 && csize >= 24) {
            uint8_t d[24];
            if (fread(d, 1, 24, fp) != 24) return 0;
            ds64_data = rd_u64(d + 8);
            if (csize > 24) fseek(fp, (long)(csize - 24), SEEK_CUR);
        } else if (memcmp(chdr, "fmt ", 4) == 0 && csize >= 16) {
            uint8_t fb[40];
            size_t take = (csize > sizeof(fb)) ? sizeof(fb) : csize;
            if (fread(fb, 1, take, fp) != take) return 0;
            if (csize > take) fseek(fp, (long)(csize - take), SEEK_CUR);

            uint16_t tag = rd_u16(fb + 0);
            uint16_t ch  = rd_u16(fb + 2);
            uint32_t sr  = rd_u32(fb + 4);
            uint16_t bps = rd_u16(fb + 14);
            uint16_t is_float = (tag == 3);
            if (tag == 0xFFFEu && take >= 40) {
                wh->wave_mask = (uint64_t)rd_u32(fb + 20);
                uint16_t sub = rd_u16(fb + 24);
                if (sub == 3) is_float = 1;
                else if (sub != 1) return 0;
            } else if (tag != 1 && tag != 3) {
                return 0;
            }
            if (ch == 0 || sr == 0 || (bps != 8 && bps != 16 && bps != 24 && bps != 32 && bps != 64)) return 0;
            wh->channels     = ch;
            wh->sample_rate  = sr;
            wh->bit_depth    = bps;
            wh->sample_bytes = bps / 8u;
            if (is_float) wh->stype = KLA_SAMPLE_PCM_FLOAT;
            else if (bps == 8) wh->stype = KLA_SAMPLE_PCM_UINT;
            else wh->stype = KLA_SAMPLE_PCM_SINT;
            got_fmt = 1;
        } else if (memcmp(chdr, "data", 4) == 0) {
            wh->data_bytes = (is_rf64 && csize == 0xFFFFFFFFu) ? ds64_data : (uint64_t)csize;
            wh->data_offset = (uint64_t)ftell(fp);
            got_data = 1;
            break;
        } else {
            fseek(fp, (long)csize, SEEK_CUR);
        }
        if (csize & 1u) fseek(fp, 1, SEEK_CUR);
    }
    return got_fmt && got_data;
}

static int cmd_encode(int argc, char** argv) {
    const char* in_wav = argv[2];
    const char* out_ka = argv[3];
    KlaEncodeStrategy strat = KLA_STRATEGY_AUTO;
    KlaHashAlg halg = KLA_HASH_BLAKE3;
    uint32_t pad_bytes = 4096u;
    uint32_t block_frames = 0u;
    const char* cover_path = NULL;
    const char* lyrics_path = NULL;
    const char* master_txt = NULL;

    const char* tag_args[128];
    size_t tag_arg_count = 0;

    for (int i = 4; i < argc; ++i) {
        if (strcmp(argv[i], "--raw") == 0) strat = KLA_STRATEGY_RAW;
        else if (strcmp(argv[i], "--auto") == 0) strat = KLA_STRATEGY_AUTO;
        else if (strcmp(argv[i], "--delta") == 0) strat = KLA_STRATEGY_DELTA_AGGRESS;
        else if (strcmp(argv[i], "--sha256") == 0) halg = KLA_HASH_SHA256;
        else if (strcmp(argv[i], "--blake3") == 0) halg = KLA_HASH_BLAKE3;
        else if (strcmp(argv[i], "--no-hash") == 0) halg = KLA_HASH_NONE;
        else if (strcmp(argv[i], "--pad") == 0 && i + 1 < argc) pad_bytes = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--block") == 0 && i + 1 < argc) block_frames = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--cover") == 0 && i + 1 < argc) cover_path = argv[++i];
        else if (strcmp(argv[i], "--lyrics") == 0 && i + 1 < argc) lyrics_path = argv[++i];
        else if (strcmp(argv[i], "--master") == 0 && i + 1 < argc) master_txt = argv[++i];
        else if (strcmp(argv[i], "--tag") == 0 && i + 1 < argc && tag_arg_count < 128u) tag_args[tag_arg_count++] = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }

    FILE* fp = fopen(in_wav, "rb");
    if (!fp) { fprintf(stderr, "Failed to open input: %s\n", in_wav); return 1; }
    WavHeader wh;
    if (!parse_wav(fp, &wh)) {
        fclose(fp);
        fprintf(stderr, "Unsupported or invalid WAV/RF64: %s\n", in_wav);
        return 1;
    }
    uint64_t bpf = (uint64_t)wh.channels * (uint64_t)wh.sample_bytes;
    uint64_t total_frames = (bpf > 0) ? (wh.data_bytes / bpf) : 0;

    KlaEncodeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sample_type         = wh.stype;
    cfg.layout_type         = (wh.wave_mask != 0) ? KLA_LAYOUT_WAVE_MASK : KLA_LAYOUT_UNSPECIFIED;
    cfg.wave_channel_mask   = wh.wave_mask;
    cfg.sample_rate_num_u64 = wh.sample_rate;
    cfg.sample_rate_den_u64 = 1;
    cfg.bit_depth_u64       = wh.bit_depth;
    cfg.channels_u64        = wh.channels;
    cfg.total_frames_u64    = total_frames;
    cfg.block_frames        = block_frames;
    cfg.strategy            = strat;
    cfg.hash_alg            = halg;
    cfg.padding_bytes       = pad_bytes;
    cfg.write_seek_idx      = 1;
    cfg.write_hash          = (halg != KLA_HASH_NONE);

    KlaEncoder* enc = NULL;
    KlaStatus st = kla_encoder_create_file(out_ka, &cfg, &enc);
    if (st != KLA_OK) {
        fclose(fp);
        fprintf(stderr, "Encoder init failed: %s\n", kla_status_string(st));
        return 1;
    }

    for (size_t i = 0; i < tag_arg_count; ++i) {
        const char* eq = strchr(tag_args[i], '=');
        if (!eq || eq == tag_args[i]) continue;
        size_t kl = (size_t)(eq - tag_args[i]);
        char* k = (char*)malloc(kl + 1u);
        if (k) {
            memcpy(k, tag_args[i], kl);
            k[kl] = '\0';
            (void)kla_encoder_add_tag(enc, k, eq + 1);
            free(k);
        }
    }
    if (cover_path) {
        size_t clen = 0;
        uint8_t* cdata = slurp_file(cover_path, &clen);
        if (!cdata || clen == 0u) {
            fprintf(stderr, "Failed to read cover: %s\n", cover_path);
            free(cdata); kla_encoder_destroy(enc); fclose(fp); return 1;
        }
        (void)kla_encoder_add_picture(enc, KLA_PICT_FRONT_COVER,
                                      guess_image_mime(cdata, clen, cover_path),
                                      "Cover", cdata, clen);
        free(cdata);
    }
    if (lyrics_path) {
        size_t llen = 0;
        uint8_t* ldata = slurp_file(lyrics_path, &llen);
        if (!ldata) {
            fprintf(stderr, "Failed to read lyrics: %s\n", lyrics_path);
            kla_encoder_destroy(enc); fclose(fp); return 1;
        }
        uint8_t kind = (strstr((const char*)ldata, "[0") != NULL) ? KLA_LYRICS_LRC : KLA_LYRICS_PLAIN;
        (void)kla_encoder_set_lyrics(enc, kind, "und", (const char*)ldata, llen);
        free(ldata);
    }
    if (master_txt) {
        (void)kla_encoder_set_master_info(enc, master_txt, strlen(master_txt));
    }

    const size_t chunk_frames = 16384u;
    size_t buf_bytes = chunk_frames * (size_t)bpf;
    uint8_t* buf = (uint8_t*)malloc(buf_bytes);
    if (!buf) { kla_encoder_destroy(enc); fclose(fp); return 1; }

    double t0 = now_sec();
    uint64_t rem = total_frames;
    while (rem > 0) {
        size_t take = (rem < chunk_frames) ? (size_t)rem : chunk_frames;
        size_t nbytes = take * (size_t)bpf;
        if (fread(buf, 1, nbytes, fp) != nbytes) {
            fprintf(stderr, "Short read from input WAV\n");
            free(buf); kla_encoder_destroy(enc); fclose(fp); return 1;
        }
        st = kla_encoder_write_raw(enc, buf, nbytes, (uint32_t)take);
        if (st != KLA_OK) {
            fprintf(stderr, "Encode error: %s\n", kla_status_string(st));
            free(buf); kla_encoder_destroy(enc); fclose(fp); return 1;
        }
        rem -= (uint64_t)take;
    }
    st = kla_encoder_finish(enc);
    double elapsed = now_sec() - t0;
    free(buf);
    kla_encoder_destroy(enc);
    fclose(fp);

    if (st != KLA_OK) {
        fprintf(stderr, "Finish error: %s\n", kla_status_string(st));
        return 1;
    }
    double mb = (double)wh.data_bytes / (1024.0 * 1024.0);
    printf("Encoded %llu frames (%.2f MiB raw) in %.4f s (%.1f MiB/s)\n",
           (unsigned long long)total_frames, mb, elapsed, (elapsed > 0) ? (mb / elapsed) : 0.0);
    return 0;
}

static int cmd_decode(const char* in_ka, const char* out_wav) {
    KlaDecoder* dec = NULL;
    KlaStatus st = kla_open_file(in_ka, &dec);
    if (st != KLA_OK) {
        fprintf(stderr, "Failed to open KLA: %s\n", kla_status_string(st));
        return 1;
    }
    const KlaStreamInfo* info = kla_get_info(dec);
    if (info->sample_type == KLA_SAMPLE_DSD_1BIT ||
        !info->sample_rate_num.fits_u64 || !info->sample_rate_den.fits_u64 || info->sample_rate_den.u64 != 1 ||
        !info->bit_depth.fits_u64 || !info->channels.fits_u64 ||
        (info->bit_depth.u64 != 8 && info->bit_depth.u64 != 16 && info->bit_depth.u64 != 24 &&
         info->bit_depth.u64 != 32 && info->bit_depth.u64 != 64)) {
        kla_close(dec);
        fprintf(stderr, "Stream dimensions exceed classic WAV container; use raw API for lossless export.\n");
        return 1;
    }
    kla_decoder_set_verify(dec, 1, 1);

    FILE* fp = fopen(out_wav, "wb");
    if (!fp) { kla_close(dec); fprintf(stderr, "Failed to open output WAV\n"); return 1; }

    uint8_t whdr[44];
    memset(whdr, 0, sizeof(whdr));
    if (fwrite(whdr, 1, 44, fp) != 44) { fclose(fp); kla_close(dec); return 1; }

    size_t bpf = (size_t)info->channels.u64 * (size_t)info->sample_bytes.u64;
    size_t chunk_frames = 16384u;
    size_t cap = chunk_frames * bpf;
    uint8_t* buf = (uint8_t*)malloc(cap);
    if (!buf) { fclose(fp); kla_close(dec); return 1; }

    uint64_t total_bytes = 0;
    double t0 = now_sec();
    for (;;) {
        size_t out_b = 0;
        size_t got = kla_read_raw(dec, buf, cap, chunk_frames, &out_b, &st);
        if (got == 0) {
            if (st == KLA_ERR_EOF) break;
            fprintf(stderr, "Decode failed: %s\n", kla_status_string(st));
            free(buf); fclose(fp); kla_close(dec); return 1;
        }
        if (fwrite(buf, 1, out_b, fp) != out_b) {
            free(buf); fclose(fp); kla_close(dec); return 1;
        }
        total_bytes += (uint64_t)out_b;
    }
    double elapsed = now_sec() - t0;
    free(buf);

    uint32_t data32 = (total_bytes > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)total_bytes;
    uint16_t ch = (uint16_t)info->channels.u64;
    uint16_t bd = (uint16_t)info->bit_depth.u64;
    uint32_t sr = (uint32_t)info->sample_rate_num.u64;
    uint16_t tag = (info->sample_type == KLA_SAMPLE_PCM_FLOAT) ? 3u : 1u;

    memcpy(whdr + 0, "RIFF", 4);
    wr_u32(whdr + 4, (uint32_t)(36u + data32));
    memcpy(whdr + 8, "WAVEfmt ", 8);
    wr_u32(whdr + 16, 16u);
    wr_u16(whdr + 20, tag);
    wr_u16(whdr + 22, ch);
    wr_u32(whdr + 24, sr);
    wr_u32(whdr + 28, sr * (uint32_t)bpf);
    wr_u16(whdr + 32, (uint16_t)bpf);
    wr_u16(whdr + 34, bd);
    memcpy(whdr + 36, "data", 4);
    wr_u32(whdr + 40, data32);
    fseek(fp, 0, SEEK_SET);
    (void)fwrite(whdr, 1, 44, fp);
    fclose(fp);
    kla_close(dec);

    double mb = (double)total_bytes / (1024.0 * 1024.0);
    printf("Decoded %.2f MiB raw in %.4f s (%.1f MiB/s) — CRC32C & hash verified\n",
           mb, elapsed, (elapsed > 0) ? (mb / elapsed) : 0.0);
    return 0;
}

static int cmd_inspect(const char* path, int show_blocks) {
    KlaDecoder* dec = NULL;
    KlaStatus st = kla_open_file(path, &dec);
    if (st != KLA_OK) {
        fprintf(stderr, "Failed to inspect %s: %s\n", path, kla_status_string(st));
        return 1;
    }
    const KlaStreamInfo* info = kla_get_info(dec);
    print_info(info);

    size_t tc = kla_get_tag_count(dec);
    if (tc > 0) {
        printf("Tags (%zu):\n", tc);
        for (size_t i = 0; i < tc; ++i) {
            const KlaTag* t = kla_get_tag(dec, i);
            printf("  %s = %s\n", t->key, t->value);
        }
    }
    size_t pc = kla_get_picture_count(dec);
    if (pc > 0) {
        printf("Pictures (%zu):\n", pc);
        for (size_t i = 0; i < pc; ++i) {
            const KlaPicture* p = kla_get_picture(dec, i);
            printf("  [%zu] type=%u mime=%s desc=\"%s\" size=%zu bytes\n",
                   i, p->pic_type, p->mime, p->desc, p->data_len);
        }
    }
    const KlaLyrics* lyr = kla_get_lyrics(dec);
    if (lyr) {
        printf("Lyrics      : kind=%s lang=%s size=%zu bytes\n",
               lyr->kind == KLA_LYRICS_LRC ? "LRC" : "PLAIN", lyr->lang, lyr->text_len);
    }
    size_t mlen = 0;
    const char* mstr = kla_get_master_info(dec, &mlen);
    if (mstr && mlen > 0) {
        printf("Master Info : %s\n", mstr);
    }
    size_t cc = kla_get_cue_count(dec);
    if (cc > 0) {
        printf("Cues (%zu):\n", cc);
        for (size_t i = 0; i < cc; ++i) {
            const KlaCueEntry* ce = kla_get_cue(dec, i);
            printf("  frame=%llu  %s\n", (unsigned long long)ce->start_frame, ce->meta);
        }
    }

    if (show_blocks && info->channels.fits_u64 && info->sample_bytes.fits_u64) {
        uint64_t mode_cnt[8] = {0};
        uint64_t mode_body[8] = {0};
        uint64_t mode_raw[8] = {0};
        uint64_t last_ff = UINT64_MAX;
        size_t bpf = (size_t)info->channels.u64 * (size_t)info->sample_bytes.u64;
        size_t chunk_f = info->default_block_frames ? info->default_block_frames : 16384u;
        size_t cap = chunk_f * bpf + 64u;
        uint8_t* tmp = (uint8_t*)malloc(cap);
        if (tmp) {
            for (;;) {
                size_t ob = 0;
                size_t got = kla_read_raw(dec, tmp, cap, chunk_f, &ob, &st);
                if (got == 0) break;
                KlaBlockStats bs;
                if (kla_get_last_block_stats(dec, &bs) && bs.first_frame != last_ff) {
                    last_ff = bs.first_frame;
                    if (bs.mode < 8u) {
                        mode_cnt[bs.mode]++;
                        mode_body[bs.mode] += bs.body_len;
                        mode_raw[bs.mode]  += bs.raw_bytes;
                    }
                }
            }
            free(tmp);
            printf("Block Mode Breakdown:\n");
            for (int m = 0; m <= 4; ++m) {
                if (mode_cnt[m] > 0) {
                    double pct = mode_raw[m] ? (100.0 * (double)mode_body[m] / (double)mode_raw[m]) : 0.0;
                    printf("  %-15s : %llu blocks  (%llu / %llu B, %.1f%%)\n",
                           kla_mode_name((KlaBlockMode)m),
                           (unsigned long long)mode_cnt[m],
                           (unsigned long long)mode_body[m],
                           (unsigned long long)mode_raw[m],
                           pct);
                }
            }
        }
    }
    kla_close(dec);
    return 0;
}

static int cmd_verify(const char* path) {
    KlaDecoder* dec = NULL;
    KlaStatus st = kla_open_file(path, &dec);
    if (st != KLA_OK) {
        fprintf(stderr, "Open failed: %s\n", kla_status_string(st));
        return 1;
    }
    double t0 = now_sec();
    st = kla_verify_hash(dec);
    double elapsed = now_sec() - t0;
    kla_close(dec);
    if (st != KLA_OK) {
        fprintf(stderr, "VERIFY FAILED: %s\n", kla_status_string(st));
        return 1;
    }
    printf("VERIFY OK in %.4f s\n", elapsed);
    return 0;
}

static int cmd_extract(int argc, char** argv) {
    const char* path = argv[2];
    const char* cover_out = NULL;
    const char* lyrics_out = NULL;
    for (int i = 3; i < argc; ++i) {
        if (strcmp(argv[i], "--cover") == 0 && i + 1 < argc) cover_out = argv[++i];
        else if (strcmp(argv[i], "--lyrics") == 0 && i + 1 < argc) lyrics_out = argv[++i];
    }
    KlaDecoder* dec = NULL;
    KlaStatus st = kla_open_file(path, &dec);
    if (st != KLA_OK) { fprintf(stderr, "Open failed: %s\n", kla_status_string(st)); return 1; }
    if (cover_out) {
        const KlaPicture* p = kla_get_picture(dec, 0);
        if (!p) { fprintf(stderr, "No embedded cover found.\n"); kla_close(dec); return 1; }
        FILE* f = fopen(cover_out, "wb");
        if (!f || fwrite(p->data, 1u, p->data_len, f) != p->data_len) {
            if (f) fclose(f);
            kla_close(dec);
            return 1;
        }
        fclose(f);
        printf("Extracted cover (%zu bytes, %s) -> %s\n", p->data_len, p->mime, cover_out);
    }
    if (lyrics_out) {
        const KlaLyrics* l = kla_get_lyrics(dec);
        if (!l) { fprintf(stderr, "No embedded lyrics found.\n"); kla_close(dec); return 1; }
        FILE* f = fopen(lyrics_out, "wb");
        if (!f || fwrite(l->text, 1u, l->text_len, f) != l->text_len) {
            if (f) fclose(f);
            kla_close(dec);
            return 1;
        }
        fclose(f);
        printf("Extracted lyrics (%zu bytes) -> %s\n", l->text_len, lyrics_out);
    }
    kla_close(dec);
    return 0;
}

static int cmd_retag(int argc, char** argv) {
    const char* path = argv[2];
    KlaDecoder* dec = NULL;
    KlaStatus st = kla_open_file(path, &dec);
    if (st != KLA_OK) { fprintf(stderr, "Open failed: %s\n", kla_status_string(st)); return 1; }

    /* Clone existing tags so unspecified tags are preserved */
    size_t tcnt = kla_get_tag_count(dec);
    KlaTag* tags = (tcnt > 0) ? (KlaTag*)calloc(tcnt + 64u, sizeof(KlaTag)) : (KlaTag*)calloc(64u, sizeof(KlaTag));
    if (!tags) { kla_close(dec); return 1; }
    for (size_t i = 0; i < tcnt; ++i) {
        const KlaTag* s = kla_get_tag(dec, i);
        tags[i].key = (char*)malloc(s->key_len + 1u);
        tags[i].value = (char*)malloc(s->value_len + 1u);
        memcpy(tags[i].key, s->key, s->key_len + 1u);
        memcpy(tags[i].value, s->value, s->value_len + 1u);
        tags[i].key_len = s->key_len;
        tags[i].value_len = s->value_len;
    }

    const KlaPicture* keep_pics = kla_get_picture_count(dec) > 0 ? kla_get_picture(dec, 0) : NULL;
    size_t keep_pic_count = kla_get_picture_count(dec);
    KlaPicture new_pic;
    memset(&new_pic, 0, sizeof(new_pic));
    int override_pic = 0;

    const KlaLyrics* keep_lyr = kla_get_lyrics(dec);
    KlaLyrics new_lyr;
    memset(&new_lyr, 0, sizeof(new_lyr));
    int override_lyr = 0;

    size_t mlen = 0;
    const char* keep_mstr = kla_get_master_info(dec, &mlen);
    const char* new_mstr = keep_mstr;
    size_t new_mlen = mlen;

    for (int i = 3; i < argc; ++i) {
        if (strcmp(argv[i], "--tag") == 0 && i + 1 < argc) {
            const char* kv = argv[++i];
            const char* eq = strchr(kv, '=');
            if (!eq || eq == kv) continue;
            size_t kl = (size_t)(eq - kv);
            const char* val = eq + 1;
            size_t vl = strlen(val);
            int updated = 0;
            for (size_t j = 0; j < tcnt; ++j) {
                if (tags[j].key_len == kl && memcmp(tags[j].key, kv, kl) == 0) {
                    free(tags[j].value);
                    tags[j].value = (char*)malloc(vl + 1u);
                    memcpy(tags[j].value, val, vl + 1u);
                    tags[j].value_len = vl;
                    updated = 1;
                    break;
                }
            }
            if (!updated && tcnt < 64u) {
                tags[tcnt].key = (char*)malloc(kl + 1u);
                tags[tcnt].value = (char*)malloc(vl + 1u);
                memcpy(tags[tcnt].key, kv, kl); tags[tcnt].key[kl] = '\0';
                memcpy(tags[tcnt].value, val, vl + 1u);
                tags[tcnt].key_len = kl;
                tags[tcnt].value_len = vl;
                tcnt++;
            }
        } else if (strcmp(argv[i], "--cover") == 0 && i + 1 < argc) {
            const char* cp = argv[++i];
            override_pic = 1;
            if (strcmp(cp, "none") != 0) {
                size_t clen = 0;
                uint8_t* cdata = slurp_file(cp, &clen);
                if (!cdata) { fprintf(stderr, "Cannot read cover: %s\n", cp); goto fail; }
                new_pic.pic_type = KLA_PICT_FRONT_COVER;
                const char* mm = guess_image_mime(cdata, clen, cp);
                new_pic.mime = (char*)mm; new_pic.mime_len = strlen(mm);
                new_pic.desc = (char*)"Cover"; new_pic.desc_len = 5u;
                new_pic.data = cdata; new_pic.data_len = clen;
            }
        } else if (strcmp(argv[i], "--lyrics") == 0 && i + 1 < argc) {
            const char* lp = argv[++i];
            override_lyr = 1;
            if (strcmp(lp, "none") != 0) {
                size_t llen = 0;
                uint8_t* ldata = slurp_file(lp, &llen);
                if (!ldata) { fprintf(stderr, "Cannot read lyrics: %s\n", lp); goto fail; }
                new_lyr.kind = (strstr((const char*)ldata, "[0") != NULL) ? KLA_LYRICS_LRC : KLA_LYRICS_PLAIN;
                new_lyr.lang = (char*)"und"; new_lyr.lang_len = 3u;
                new_lyr.text = (char*)ldata; new_lyr.text_len = llen;
            }
        } else if (strcmp(argv[i], "--master") == 0 && i + 1 < argc) {
            const char* mp = argv[++i];
            if (strcmp(mp, "none") == 0) { new_mstr = NULL; new_mlen = 0; }
            else { new_mstr = mp; new_mlen = strlen(mp); }
        }
    }

    KlaMetadataSet ms;
    memset(&ms, 0, sizeof(ms));
    ms.tags            = tags;
    ms.tag_count       = tcnt;
    ms.pictures        = override_pic ? (new_pic.data ? &new_pic : NULL) : keep_pics;
    ms.picture_count   = override_pic ? (new_pic.data ? 1u : 0u) : keep_pic_count;
    ms.lyrics          = override_lyr ? (new_lyr.text ? &new_lyr : NULL) : keep_lyr;
    ms.master_info     = new_mstr;
    ms.master_info_len = new_mlen;
    ms.cues            = kla_get_cue_count(dec) > 0 ? kla_get_cue(dec, 0) : NULL;
    ms.cue_count       = kla_get_cue_count(dec);
    ms.fallback_padding_bytes = 4096u;

    /* Close decoder handle before rewriting file on Windows */
    /* First copy pictures/lyrics/cues/mstr if we didn't override them! */
    KlaPicture* copied_pics = NULL;
    size_t copied_pic_n = 0;
    KlaLyrics copied_lyr = {0};
    int has_copied_lyr = 0;
    char* copied_mstr = NULL;
    KlaCueEntry* copied_cues = NULL;
    size_t copied_cue_n = 0;

    if (!override_pic && keep_pic_count > 0) {
        copied_pics = (KlaPicture*)calloc(keep_pic_count, sizeof(KlaPicture));
        copied_pic_n = keep_pic_count;
        for (size_t i = 0; i < keep_pic_count; ++i) {
            const KlaPicture* s = kla_get_picture(dec, i);
            copied_pics[i].pic_type = s->pic_type;
            copied_pics[i].mime = (char*)malloc(s->mime_len + 1u); memcpy(copied_pics[i].mime, s->mime, s->mime_len + 1u); copied_pics[i].mime_len = s->mime_len;
            copied_pics[i].desc = (char*)malloc(s->desc_len + 1u); memcpy(copied_pics[i].desc, s->desc, s->desc_len + 1u); copied_pics[i].desc_len = s->desc_len;
            copied_pics[i].data = (uint8_t*)malloc(s->data_len); memcpy(copied_pics[i].data, s->data, s->data_len); copied_pics[i].data_len = s->data_len;
        }
        ms.pictures = copied_pics;
        ms.picture_count = copied_pic_n;
    }
    if (!override_lyr && keep_lyr) {
        copied_lyr.kind = keep_lyr->kind;
        copied_lyr.lang = (char*)malloc(keep_lyr->lang_len + 1u); memcpy(copied_lyr.lang, keep_lyr->lang, keep_lyr->lang_len + 1u); copied_lyr.lang_len = keep_lyr->lang_len;
        copied_lyr.text = (char*)malloc(keep_lyr->text_len + 1u); memcpy(copied_lyr.text, keep_lyr->text, keep_lyr->text_len + 1u); copied_lyr.text_len = keep_lyr->text_len;
        has_copied_lyr = 1;
        ms.lyrics = &copied_lyr;
    }
    if (new_mstr == keep_mstr && keep_mstr && mlen > 0) {
        copied_mstr = (char*)malloc(mlen + 1u);
        memcpy(copied_mstr, keep_mstr, mlen + 1u);
        ms.master_info = copied_mstr;
        ms.master_info_len = mlen;
    }
    if (ms.cue_count > 0) {
        copied_cue_n = ms.cue_count;
        copied_cues = (KlaCueEntry*)calloc(copied_cue_n, sizeof(KlaCueEntry));
        for (size_t i = 0; i < copied_cue_n; ++i) {
            const KlaCueEntry* s = kla_get_cue(dec, i);
            copied_cues[i].start_frame = s->start_frame;
            copied_cues[i].meta = (char*)malloc(s->meta_len + 1u); memcpy(copied_cues[i].meta, s->meta, s->meta_len + 1u); copied_cues[i].meta_len = s->meta_len;
        }
        ms.cues = copied_cues;
    }

    kla_close(dec);
    dec = NULL;

    int inplace = 0;
    double t0 = now_sec();
    st = kla_rewrite_metadata_file(path, &ms, &inplace);
    double elapsed = now_sec() - t0;

    kla_pictures_free(copied_pics, copied_pic_n);
    if (has_copied_lyr) kla_lyrics_clear(&copied_lyr);
    free(copied_mstr);
    kla_cues_free(copied_cues, copied_cue_n);
    free(new_pic.data);
    free(new_lyr.text);
    kla_tags_free(tags, tcnt);

    if (st != KLA_OK) {
        fprintf(stderr, "Retag failed: %s\n", kla_status_string(st));
        return 1;
    }
    printf("Retagged %s in %.4f s (%s)\n", path, elapsed,
           inplace ? "IN-PLACE via PAD, 0 audio bytes touched" : "LOSSLESS audio-copy rewrite, IDX updated");
    return 0;

fail:
    free(new_pic.data);
    free(new_lyr.text);
    kla_tags_free(tags, tcnt);
    if (dec) kla_close(dec);
    return 1;
}

static void usage(void) {
    printf("KingLosslessAudio (KLA) CLI v%d.%d.%d\n",
           KLA_VERSION_MAJOR, KLA_VERSION_MINOR, KLA_VERSION_PATCH);
    printf("Usage:\n");
    printf("  kla_cli encode  <in.wav> <out.ka> [--auto|--raw|--delta] [--blake3|--sha256|--no-hash]\n");
    printf("                  [--pad N] [--block N] [--tag K=V]... [--cover img] [--lyrics lrc] [--master txt]\n");
    printf("  kla_cli decode  <in.ka>  <out.wav>\n");
    printf("  kla_cli inspect <in.ka>  [--blocks]\n");
    printf("  kla_cli verify  <in.ka>\n");
    printf("  kla_cli extract <in.ka>  [--cover out.img] [--lyrics out.lrc]\n");
    printf("  kla_cli retag   <in.ka>  [--tag K=V]... [--cover img|none] [--lyrics lrc|none] [--master txt|none]\n");
}

int main(int argc, char** argv) {
    if (argc < 3) { usage(); return 1; }
    const char* cmd = argv[1];
    if (strcmp(cmd, "inspect") == 0) {
        int show_blocks = (argc >= 4 && strcmp(argv[3], "--blocks") == 0);
        return cmd_inspect(argv[2], show_blocks);
    }
    if (strcmp(cmd, "verify") == 0)  return cmd_verify(argv[2]);
    if (strcmp(cmd, "decode") == 0 && argc >= 4) return cmd_decode(argv[2], argv[3]);
    if (strcmp(cmd, "encode") == 0 && argc >= 4) return cmd_encode(argc, argv);
    if (strcmp(cmd, "extract") == 0) return cmd_extract(argc, argv);
    if (strcmp(cmd, "retag") == 0)   return cmd_retag(argc, argv);
    usage();
    return 1;
}
