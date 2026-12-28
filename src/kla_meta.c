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

static int meta_fseek64(FILE* fp, int64_t off, int whence) {
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)off, whence);
#else
    return fseeko(fp, (off_t)off, whence);
#endif
}

static int64_t meta_ftell64(FILE* fp) {
#if defined(_WIN32)
    return (int64_t)_ftelli64(fp);
#else
    return (int64_t)ftello(fp);
#endif
}

static KlaStatus append_chunk(KlaBuf* out, const char fourcc[4], const void* payload, uint64_t len) {
    KlaStatus st = kla_buf_append(out, fourcc, 4u);
    if (st == KLA_OK) st = kla_buf_append_u64_le(out, len);
    if (st == KLA_OK && len > 0u) {
        if (len > (uint64_t)SIZE_MAX) return KLA_ERR_UNSUPPORTED;
        st = kla_buf_append(out, payload, (size_t)len);
    }
    return st;
}

KlaStatus kla_serialize_tags_chunk(KlaBuf* out, const KlaTag* tags, size_t count) {
    if (!out) return KLA_ERR_INVALID_ARG;
    if (count == 0u) return KLA_OK;
    if (!tags) return KLA_ERR_INVALID_ARG;
    KlaBuf p = {0};
    KlaStatus st = kla_buf_append_u32_le(&p, (uint32_t)count);
    for (size_t i = 0; i < count && st == KLA_OK; ++i) {
        size_t kl = tags[i].key_len ? tags[i].key_len : (tags[i].key ? strlen(tags[i].key) : 0u);
        size_t vl = tags[i].value_len ? tags[i].value_len : (tags[i].value ? strlen(tags[i].value) : 0u);
        st = kla_buf_append_u32_le(&p, (uint32_t)kl);
        if (st == KLA_OK && kl > 0u) st = kla_buf_append(&p, tags[i].key, kl);
        if (st == KLA_OK) st = kla_buf_append_u32_le(&p, (uint32_t)vl);
        if (st == KLA_OK && vl > 0u) st = kla_buf_append(&p, tags[i].value, vl);
    }
    if (st == KLA_OK) st = append_chunk(out, "TAGS", p.data, (uint64_t)p.len);
    kla_buf_free(&p);
    return st;
}

KlaStatus kla_serialize_picture_chunk(KlaBuf* out, const KlaPicture* pic) {
    if (!out || !pic) return KLA_ERR_INVALID_ARG;
    if (pic->data_len > 0u && !pic->data) return KLA_ERR_INVALID_ARG;
    size_t ml = pic->mime_len ? pic->mime_len : (pic->mime ? strlen(pic->mime) : 0u);
    size_t dl = pic->desc_len ? pic->desc_len : (pic->desc ? strlen(pic->desc) : 0u);

    KlaBuf p = {0};
    KlaStatus st = kla_buf_append_u8(&p, pic->pic_type);
    if (st == KLA_OK) st = kla_buf_append_u32_le(&p, (uint32_t)ml);
    if (st == KLA_OK && ml > 0u) st = kla_buf_append(&p, pic->mime, ml);
    if (st == KLA_OK) st = kla_buf_append_u32_le(&p, (uint32_t)dl);
    if (st == KLA_OK && dl > 0u) st = kla_buf_append(&p, pic->desc, dl);
    if (st == KLA_OK) st = kla_buf_append_u64_le(&p, (uint64_t)pic->data_len);
    if (st == KLA_OK && pic->data_len > 0u) st = kla_buf_append(&p, pic->data, pic->data_len);
    if (st == KLA_OK) st = append_chunk(out, "PICT", p.data, (uint64_t)p.len);
    kla_buf_free(&p);
    return st;
}

KlaStatus kla_serialize_lyrics_chunk(KlaBuf* out, const KlaLyrics* lyr) {
    if (!out || !lyr) return KLA_ERR_INVALID_ARG;
    size_t ll = lyr->lang_len ? lyr->lang_len : (lyr->lang ? strlen(lyr->lang) : 0u);
    size_t tl = lyr->text_len ? lyr->text_len : (lyr->text ? strlen(lyr->text) : 0u);
    if (ll > 255u) return KLA_ERR_INVALID_ARG;

    KlaBuf p = {0};
    KlaStatus st = kla_buf_append_u8(&p, lyr->kind);
    if (st == KLA_OK) st = kla_buf_append_u8(&p, (uint8_t)ll);
    if (st == KLA_OK && ll > 0u) st = kla_buf_append(&p, lyr->lang, ll);
    if (st == KLA_OK && tl > 0u) st = kla_buf_append(&p, lyr->text, tl);
    if (st == KLA_OK) st = append_chunk(out, "LYRC", p.data, (uint64_t)p.len);
    kla_buf_free(&p);
    return st;
}

KlaStatus kla_serialize_master_chunk(KlaBuf* out, const char* text, size_t len) {
    if (!out || (!text && len > 0u)) return KLA_ERR_INVALID_ARG;
    if (len == 0u) return KLA_OK;
    return append_chunk(out, "MSTR", text, (uint64_t)len);
}

KlaStatus kla_serialize_cue_chunk(KlaBuf* out, const KlaCueEntry* cues, size_t count) {
    if (!out) return KLA_ERR_INVALID_ARG;
    if (count == 0u) return KLA_OK;
    if (!cues) return KLA_ERR_INVALID_ARG;
    KlaBuf p = {0};
    KlaStatus st = kla_buf_append_u32_le(&p, (uint32_t)count);
    for (size_t i = 0; i < count && st == KLA_OK; ++i) {
        size_t ml = cues[i].meta_len ? cues[i].meta_len : (cues[i].meta ? strlen(cues[i].meta) : 0u);
        st = kla_buf_append_u64_le(&p, cues[i].start_frame);
        if (st == KLA_OK) st = kla_buf_append_u32_le(&p, (uint32_t)ml);
        if (st == KLA_OK && ml > 0u) st = kla_buf_append(&p, cues[i].meta, ml);
    }
    if (st == KLA_OK) st = append_chunk(out, "CUE ", p.data, (uint64_t)p.len);
    kla_buf_free(&p);
    return st;
}

KlaStatus kla_serialize_pad_chunk(KlaBuf* out, uint64_t pad_payload_bytes) {
    if (!out) return KLA_ERR_INVALID_ARG;
    if (pad_payload_bytes > (uint64_t)SIZE_MAX) return KLA_ERR_UNSUPPORTED;
    KlaStatus st = kla_buf_append(out, "PAD ", 4u);
    if (st == KLA_OK) st = kla_buf_append_u64_le(out, pad_payload_bytes);
    if (st == KLA_OK && pad_payload_bytes > 0u) {
        st = kla_buf_reserve(out, (size_t)pad_payload_bytes);
        if (st == KLA_OK) {
            memset(out->data + out->len, 0, (size_t)pad_payload_bytes);
            out->len += (size_t)pad_payload_bytes;
        }
    }
    return st;
}

static KlaStatus build_metadata_blob(KlaBuf* out, const KlaMetadataSet* meta) {
    KlaStatus st = KLA_OK;
    if (meta->tag_count > 0u) {
        st = kla_serialize_tags_chunk(out, meta->tags, meta->tag_count);
    }
    for (size_t i = 0; i < meta->picture_count && st == KLA_OK; ++i) {
        st = kla_serialize_picture_chunk(out, &meta->pictures[i]);
    }
    if (st == KLA_OK && meta->lyrics != NULL) {
        st = kla_serialize_lyrics_chunk(out, meta->lyrics);
    }
    if (st == KLA_OK && meta->master_info != NULL) {
        size_t ml = meta->master_info_len ? meta->master_info_len : strlen(meta->master_info);
        if (ml > 0u) st = kla_serialize_master_chunk(out, meta->master_info, ml);
    }
    if (st == KLA_OK && meta->cue_count > 0u) {
        st = kla_serialize_cue_chunk(out, meta->cues, meta->cue_count);
    }
    return st;
}

static int is_replaced_meta_fourcc(const uint8_t f[4]) {
    return kla_fourcc_eq(f, "TAGS") || kla_fourcc_eq(f, "PICT") ||
           kla_fourcc_eq(f, "LYRC") || kla_fourcc_eq(f, "MSTR") ||
           kla_fourcc_eq(f, "CUE ") || kla_fourcc_eq(f, "PAD ");
}

static KlaStatus copy_bytes_fp(FILE* in, FILE* out, uint64_t n) {
    uint8_t buf[65536];
    while (n > 0u) {
        size_t take = (n > sizeof(buf)) ? sizeof(buf) : (size_t)n;
        if (fread(buf, 1u, take, in) != take) return KLA_ERR_IO;
        if (fwrite(buf, 1u, take, out) != take) return KLA_ERR_IO;
        n -= (uint64_t)take;
    }
    return KLA_OK;
}

KlaStatus kla_rewrite_metadata_file(
    const char*           path,
    const KlaMetadataSet* meta,
    int*                  out_was_inplace
) {
    if (!path || !meta) return KLA_ERR_INVALID_ARG;
    if (out_was_inplace) *out_was_inplace = 0;

    FILE* fp = fopen(path, "r+b");
    if (!fp) return KLA_ERR_IO;

    if (meta_fseek64(fp, 0, SEEK_END) != 0) { fclose(fp); return KLA_ERR_IO; }
    int64_t file_size = meta_ftell64(fp);
    if (file_size < (int64_t)(KLA_MAGIC_LEN + KLA_HEADER_LEN + KLA_CHUNK_HDR_LEN)) {
        fclose(fp);
        return KLA_ERR_BAD_FORMAT;
    }
    if (meta_fseek64(fp, 0, SEEK_SET) != 0) { fclose(fp); return KLA_ERR_IO; }

    uint8_t prefix[KLA_MAGIC_LEN + KLA_HEADER_LEN];
    if (fread(prefix, 1u, sizeof(prefix), fp) != sizeof(prefix) ||
        memcmp(prefix, KLA_MAGIC_BYTES, KLA_MAGIC_LEN) != 0) {
        fclose(fp);
        return KLA_ERR_BAD_FORMAT;
    }
    uint32_t hdr_flags = kla_load_u32_le(prefix + KLA_MAGIC_LEN + 4u);
    int64_t data_end = file_size;
    if (hdr_flags & KLA_FLAG_HAS_FOOTER) {
        if (file_size < (int64_t)(sizeof(prefix) + KLA_FOOTER_LEN)) {
            fclose(fp);
            return KLA_ERR_BAD_FORMAT;
        }
        data_end = file_size - (int64_t)KLA_FOOTER_LEN;
    }

    /* Mandatory STRM chunk */
    uint8_t strm_env[KLA_CHUNK_HDR_LEN];
    if (fread(strm_env, 1u, sizeof(strm_env), fp) != sizeof(strm_env) ||
        !kla_fourcc_eq(strm_env, "STRM")) {
        fclose(fp);
        return KLA_ERR_BAD_FORMAT;
    }
    uint64_t strm_len = kla_load_u64_le(strm_env + 4u);
    uint64_t after_strm = (uint64_t)sizeof(prefix) + (uint64_t)sizeof(strm_env) + strm_len;
    if ((int64_t)after_strm > data_end || meta_fseek64(fp, (int64_t)after_strm, SEEK_SET) != 0) {
        fclose(fp);
        return KLA_ERR_BAD_FORMAT;
    }

    /* Scan pre-audio region [after_strm .. first_blk_off); preserve unknown/custom chunks */
    KlaBuf preserved = {0};
    uint64_t first_blk_off = after_strm;
    while (meta_ftell64(fp) < data_end) {
        uint64_t cur = (uint64_t)meta_ftell64(fp);
        uint8_t cenv[KLA_CHUNK_HDR_LEN];
        if (fread(cenv, 1u, sizeof(cenv), fp) != sizeof(cenv)) break;
        uint64_t clen = kla_load_u64_le(cenv + 4u);
        if (kla_fourcc_eq(cenv, "BLK ") || kla_fourcc_eq(cenv, "IDX ") || kla_fourcc_eq(cenv, "HASH")) {
            first_blk_off = cur;
            break;
        }
        if (is_replaced_meta_fourcc(cenv)) {
            if (meta_fseek64(fp, (int64_t)clen, SEEK_CUR) != 0) {
                kla_buf_free(&preserved);
                fclose(fp);
                return KLA_ERR_BAD_FORMAT;
            }
        } else {
            if (clen > 64u * 1024u * 1024u) {
                kla_buf_free(&preserved);
                fclose(fp);
                return KLA_ERR_UNSUPPORTED;
            }
            KlaStatus st = kla_buf_append(&preserved, cenv, sizeof(cenv));
            if (st == KLA_OK && clen > 0u) {
                st = kla_buf_reserve(&preserved, (size_t)clen);
                if (st == KLA_OK) {
                    if (fread(preserved.data + preserved.len, 1u, (size_t)clen, fp) != (size_t)clen) {
                        st = KLA_ERR_IO;
                    } else {
                        preserved.len += (size_t)clen;
                    }
                }
            }
            if (st != KLA_OK) {
                kla_buf_free(&preserved);
                fclose(fp);
                return st;
            }
        }
        first_blk_off = (uint64_t)meta_ftell64(fp);
    }

    KlaBuf new_meta = {0};
    KlaStatus st = build_metadata_blob(&new_meta, meta);
    if (st == KLA_OK && preserved.len > 0u) {
        st = kla_buf_append(&new_meta, preserved.data, preserved.len);
    }
    kla_buf_free(&preserved);
    if (st != KLA_OK) {
        kla_buf_free(&new_meta);
        fclose(fp);
        return st;
    }

    uint64_t region_size = first_blk_off - after_strm;
    if ((uint64_t)new_meta.len <= region_size) {
        uint64_t rem = region_size - (uint64_t)new_meta.len;
        if (rem == 0u || rem >= KLA_CHUNK_HDR_LEN) {
            if (rem >= KLA_CHUNK_HDR_LEN) {
                st = kla_serialize_pad_chunk(&new_meta, rem - KLA_CHUNK_HDR_LEN);
                if (st != KLA_OK) {
                    kla_buf_free(&new_meta);
                    fclose(fp);
                    return st;
                }
            }
            if (meta_fseek64(fp, (int64_t)after_strm, SEEK_SET) != 0 ||
                fwrite(new_meta.data, 1u, new_meta.len, fp) != new_meta.len ||
                fflush(fp) != 0) {
                kla_buf_free(&new_meta);
                fclose(fp);
                return KLA_ERR_IO;
            }
            kla_buf_free(&new_meta);
            fclose(fp);
            if (out_was_inplace) *out_was_inplace = 1;
            return KLA_OK;
        }
    }

    /* Full lossless rewrite via temp file (copies BLK/HASH verbatim; shifts IDX & footer) */
    uint32_t pad_sz = meta->fallback_padding_bytes ? meta->fallback_padding_bytes : 4096u;
    st = kla_serialize_pad_chunk(&new_meta, pad_sz);
    if (st != KLA_OK) {
        kla_buf_free(&new_meta);
        fclose(fp);
        return st;
    }

    size_t plen = strlen(path);
    char* tmp_path = (char*)malloc(plen + 16u);
    if (!tmp_path) {
        kla_buf_free(&new_meta);
        fclose(fp);
        return KLA_ERR_NO_MEMORY;
    }
    memcpy(tmp_path, path, plen);
    memcpy(tmp_path + plen, ".kla.tmp", 9u);

    FILE* out = fopen(tmp_path, "wb");
    if (!out) {
        free(tmp_path);
        kla_buf_free(&new_meta);
        fclose(fp);
        return KLA_ERR_IO;
    }

    /* Copy [0 .. after_strm) verbatim */
    if (meta_fseek64(fp, 0, SEEK_SET) != 0 || copy_bytes_fp(fp, out, after_strm) != KLA_OK) {
        st = KLA_ERR_IO;
        goto cleanup_tmp;
    }
    /* Write new metadata + PAD */
    if (fwrite(new_meta.data, 1u, new_meta.len, out) != new_meta.len) {
        st = KLA_ERR_IO;
        goto cleanup_tmp;
    }

    uint64_t new_first_blk = (uint64_t)meta_ftell64(out);
    int64_t  delta_off     = (int64_t)new_first_blk - (int64_t)first_blk_off;
    uint64_t new_idx_off   = 0;

    if (meta_fseek64(fp, (int64_t)first_blk_off, SEEK_SET) != 0) {
        st = KLA_ERR_IO;
        goto cleanup_tmp;
    }
    while (meta_ftell64(fp) < data_end) {
        uint8_t cenv[KLA_CHUNK_HDR_LEN];
        if (fread(cenv, 1u, sizeof(cenv), fp) != sizeof(cenv)) {
            st = KLA_ERR_IO;
            goto cleanup_tmp;
        }
        uint64_t clen = kla_load_u64_le(cenv + 4u);
        if (kla_fourcc_eq(cenv, "IDX ")) {
            new_idx_off = (uint64_t)meta_ftell64(out);
            if (clen > 64u * 1024u * 1024u || clen < 4u) { st = KLA_ERR_BAD_FORMAT; goto cleanup_tmp; }
            uint8_t* ibuf = (uint8_t*)malloc((size_t)clen);
            if (!ibuf) { st = KLA_ERR_NO_MEMORY; goto cleanup_tmp; }
            if (fread(ibuf, 1u, (size_t)clen, fp) != (size_t)clen) {
                free(ibuf); st = KLA_ERR_IO; goto cleanup_tmp;
            }
            uint32_t cnt = kla_load_u32_le(ibuf);
            if ((uint64_t)cnt * 24u + 4u != clen) {
                free(ibuf); st = KLA_ERR_BAD_FORMAT; goto cleanup_tmp;
            }
            for (uint32_t i = 0; i < cnt; ++i) {
                uint8_t* ep = ibuf + 4u + (size_t)i * 24u;
                uint64_t old_off = kla_load_u64_le(ep + 8u);
                uint64_t upd_off = (uint64_t)((int64_t)old_off + delta_off);
                kla_store_u64_le(ep + 8u, upd_off);
            }
            if (fwrite(cenv, 1u, sizeof(cenv), out) != sizeof(cenv) ||
                fwrite(ibuf, 1u, (size_t)clen, out) != (size_t)clen) {
                free(ibuf); st = KLA_ERR_IO; goto cleanup_tmp;
            }
            free(ibuf);
        } else {
            if (fwrite(cenv, 1u, sizeof(cenv), out) != sizeof(cenv) ||
                copy_bytes_fp(fp, out, clen) != KLA_OK) {
                st = KLA_ERR_IO;
                goto cleanup_tmp;
            }
        }
    }

    if (hdr_flags & KLA_FLAG_HAS_FOOTER) {
        uint8_t foot[KLA_FOOTER_LEN];
        kla_store_u64_le(foot + 0, new_idx_off);
        memcpy(foot + 8, KLA_FOOTER_MAGIC, 4u);
        kla_store_u32_le(foot + 12, kla_crc32c(0u, foot, 12u));
        if (fwrite(foot, 1u, sizeof(foot), out) != sizeof(foot)) {
            st = KLA_ERR_IO;
            goto cleanup_tmp;
        }
    }

    if (fflush(out) != 0) { st = KLA_ERR_IO; goto cleanup_tmp; }
    fclose(out); out = NULL;
    fclose(fp);  fp = NULL;
    kla_buf_free(&new_meta);

#if defined(_WIN32)
    remove(path);
#endif
    if (rename(tmp_path, path) != 0) {
        remove(tmp_path);
        free(tmp_path);
        return KLA_ERR_IO;
    }
    free(tmp_path);
    if (out_was_inplace) *out_was_inplace = 0;
    return KLA_OK;

cleanup_tmp:
    if (out) fclose(out);
    if (fp) fclose(fp);
    remove(tmp_path);
    free(tmp_path);
    kla_buf_free(&new_meta);
    return st;
}
