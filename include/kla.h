#ifndef KLA_H
#define KLA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KLA_VERSION_MAJOR 0
#define KLA_VERSION_MINOR 2
#define KLA_VERSION_PATCH 0

/* Header flags */
#define KLA_FLAG_HAS_FOOTER     0x00000001u
#define KLA_FLAG_HAS_SEEK_TABLE 0x00000002u
#define KLA_FLAG_HAS_HASH       0x00000004u

/* Stream flags */
#define KLA_STRM_FLAG_DSD_LSB_FIRST 0x01u

/* Block flags */
#define KLA_BLK_FLAG_LAST 0x0001u

/* Picture types (aligned with ID3/FLAC) */
#define KLA_PICT_OTHER       0u
#define KLA_PICT_FRONT_COVER 3u
#define KLA_PICT_BACK_COVER  4u

/* Lyrics kinds */
#define KLA_LYRICS_PLAIN 0u
#define KLA_LYRICS_LRC   1u

typedef enum KlaStatus {
    KLA_OK                =  0,
    KLA_ERR_INVALID_ARG   = -1,
    KLA_ERR_IO            = -2,
    KLA_ERR_BAD_FORMAT    = -3,
    KLA_ERR_UNSUPPORTED   = -4,
    KLA_ERR_NO_MEMORY     = -5,
    KLA_ERR_CRC_MISMATCH  = -6,
    KLA_ERR_HASH_MISMATCH = -7,
    KLA_ERR_EOF           = -8
} KlaStatus;

typedef enum KlaSampleType {
    KLA_SAMPLE_UNKNOWN   = 0,
    KLA_SAMPLE_PCM_SINT  = 1,
    KLA_SAMPLE_PCM_UINT  = 2,
    KLA_SAMPLE_PCM_FLOAT = 3,
    KLA_SAMPLE_DSD_1BIT  = 4,
    KLA_SAMPLE_EXT       = 255
} KlaSampleType;

typedef enum KlaLayoutType {
    KLA_LAYOUT_UNSPECIFIED = 0,
    KLA_LAYOUT_WAVE_MASK   = 1,
    KLA_LAYOUT_NAMED       = 2
} KlaLayoutType;

typedef enum KlaBlockMode {
    KLA_MODE_RAW_INTERLEAVED = 0x00,
    KLA_MODE_RAW_PLANAR      = 0x01,
    KLA_MODE_CONST           = 0x02,
    KLA_MODE_SHIFT_PACK      = 0x03,
    KLA_MODE_DELTA_BITPACK   = 0x04
} KlaBlockMode;

typedef enum KlaDecorrMode {
    KLA_DECORR_NONE       = 0,
    KLA_DECORR_LEFT_SIDE  = 1,
    KLA_DECORR_RIGHT_SIDE = 2,
    KLA_DECORR_MID_SIDE   = 3
} KlaDecorrMode;

typedef enum KlaHashAlg {
    KLA_HASH_NONE   = 0,
    KLA_HASH_SHA256 = 1,
    KLA_HASH_BLAKE3 = 2
} KlaHashAlg;

typedef enum KlaEncodeStrategy {
    KLA_STRATEGY_AUTO           = 0, /* Fast-first automatic mode selection per block */
    KLA_STRATEGY_RAW            = 1, /* Always RAW_INTERLEAVED (pure memcpy decode) */
    KLA_STRATEGY_DELTA_AGGRESS  = 2  /* Prefer DELTA_BITPACK whenever smaller than RAW */
} KlaEncodeStrategy;

/*
 * Unbounded unsigned integer (little-endian magnitude bytes).
 * For values <= 2^64-1, `fits_u64 == 1` and `u64` holds the exact integer.
 * For larger values (no upper bound in spec), `bytes[0..len-1]` holds the exact
 * canonical little-endian magnitude with bytes[len-1] != 0.
 */
typedef struct KlaBigUint {
    uint64_t u64;
    uint8_t* bytes;
    size_t   len;
    int      fits_u64;
} KlaBigUint;

typedef struct KlaTag {
    char*  key;
    size_t key_len;
    char*  value;
    size_t value_len;
} KlaTag;

typedef struct KlaPicture {
    uint8_t  pic_type;
    char*    mime;
    size_t   mime_len;
    char*    desc;
    size_t   desc_len;
    uint8_t* data;
    size_t   data_len;
} KlaPicture;

typedef struct KlaLyrics {
    uint8_t kind;
    char*   lang;
    size_t  lang_len;
    char*   text;
    size_t  text_len;
} KlaLyrics;

typedef struct KlaCueEntry {
    uint64_t start_frame;
    char*    meta;
    size_t   meta_len;
} KlaCueEntry;

/* Bundle used for reading or rewriting pre-audio metadata. */
typedef struct KlaMetadataSet {
    const KlaTag*      tags;
    size_t             tag_count;
    const KlaPicture*  pictures;
    size_t             picture_count;
    const KlaLyrics*   lyrics;       /* NULL if none */
    const char*        master_info;  /* NULL if none */
    size_t             master_info_len;
    const KlaCueEntry* cues;
    size_t             cue_count;
    uint32_t           fallback_padding_bytes; /* used only if full rewrite is needed (default 4096) */
} KlaMetadataSet;

typedef struct KlaStreamInfo {
    KlaSampleType sample_type;
    uint8_t       stream_flags;
    KlaLayoutType layout_type;
    uint32_t      default_block_frames;
    uint32_t      header_flags;
    uint16_t      version_major;
    uint16_t      version_minor;

    KlaBigUint    sample_rate_num;
    KlaBigUint    sample_rate_den;
    KlaBigUint    bit_depth;
    KlaBigUint    channels;
    KlaBigUint    total_frames;
    KlaBigUint    sample_bytes;

    uint64_t      wave_channel_mask;
    char**        channel_names;
    size_t        channel_name_count;

    KlaHashAlg    hash_alg;
    uint8_t       hash_digest[32];
    uint32_t      hash_len;
    int           has_hash;

    uint32_t      seek_entry_count;
    uint64_t      padding_bytes;
} KlaStreamInfo;

/* Custom read/seek stream (matches Altoleg callback style; zero OS deps). */
typedef struct KlaReadStream {
    void*   user_data;
    size_t  (*read)(void* user_data, void* buffer, size_t bytes);
    int     (*seek)(void* user_data, int64_t offset, int whence); /* 0=SET, 1=CUR, 2=END; NULL = streaming pipe */
    int64_t (*size)(void* user_data);                             /* returns -1 if unknown; NULL allowed */
} KlaReadStream;

typedef struct KlaWriteStream {
    void*   user_data;
    size_t  (*write)(void* user_data, const void* buffer, size_t bytes);
    int     (*seek)(void* user_data, int64_t offset, int whence); /* NULL if non-seekable */
    int64_t (*tell)(void* user_data);                             /* NULL if non-seekable */
} KlaWriteStream;

typedef struct KlaEncodeConfig {
    KlaSampleType      sample_type;
    uint8_t            stream_flags;
    KlaLayoutType      layout_type;
    uint64_t           wave_channel_mask;
    const char* const* channel_names;

    uint64_t           sample_rate_num_u64;
    const uint8_t*     sample_rate_num_le;
    size_t             sample_rate_num_le_len;

    uint64_t           sample_rate_den_u64; /* 0 defaults to 1 */
    const uint8_t*     sample_rate_den_le;
    size_t             sample_rate_den_le_len;

    uint64_t           bit_depth_u64;
    const uint8_t*     bit_depth_le;
    size_t             bit_depth_le_len;

    uint64_t           channels_u64;
    const uint8_t*     channels_le;
    size_t             channels_le_len;

    uint64_t           total_frames_u64; /* 0 if streaming / unknown */
    const uint8_t*     total_frames_le;
    size_t             total_frames_le_len;

    uint32_t           block_frames;   /* 0 selects rate-appropriate fast default */
    uint16_t           group_size;     /* 0 selects default (128) */
    KlaEncodeStrategy  strategy;       /* KLA_STRATEGY_AUTO recommended */
    KlaHashAlg         hash_alg;       /* KLA_HASH_BLAKE3 recommended */
    uint32_t           padding_bytes;  /* optional PAD chunk bytes for in-place tag editing */
    int                write_seek_idx; /* 1 writes trailing IDX + 16B footer */
    int                write_hash;     /* 1 writes HASH chunk on finalize (when hash_alg != NONE) */
} KlaEncodeConfig;

typedef struct KlaEncoder KlaEncoder;
typedef struct KlaDecoder KlaDecoder;

/* ==================== Big-Uint & Info Utilities ==================== */

KlaStatus kla_biguint_from_u64(KlaBigUint* out, uint64_t val);
KlaStatus kla_biguint_from_le(KlaBigUint* out, const uint8_t* bytes, size_t len);
void      kla_biguint_clear(KlaBigUint* v);
KlaStatus kla_biguint_to_decimal(const KlaBigUint* v, char* buf, size_t cap);

void kla_stream_info_clear(KlaStreamInfo* info);
void kla_tags_free(KlaTag* tags, size_t count);
void kla_pictures_free(KlaPicture* pics, size_t count);
void kla_lyrics_clear(KlaLyrics* lyr);
void kla_cues_free(KlaCueEntry* cues, size_t count);

const char* kla_status_string(KlaStatus status);
const char* kla_sample_type_name(KlaSampleType type);
const char* kla_mode_name(KlaBlockMode mode);
const char* kla_decorr_name(KlaDecorrMode decorr);
const char* kla_hash_alg_name(KlaHashAlg alg);

/* ==================== CRC32C / Hash Helpers ==================== */

uint32_t kla_crc32c(uint32_t seed, const void* data, size_t len);

/* ==================== Encoder API ==================== */

KlaStatus kla_encoder_create_stream(KlaWriteStream ws, const KlaEncodeConfig* cfg, KlaEncoder** out_enc);
KlaStatus kla_encoder_create_file(const char* path, const KlaEncodeConfig* cfg, KlaEncoder** out_enc);

/* Metadata setters (must be called before writing audio frames). */
KlaStatus kla_encoder_add_tag(KlaEncoder* enc, const char* key, const char* value);
KlaStatus kla_encoder_add_picture(
    KlaEncoder*    enc,
    uint8_t        pic_type,
    const char*    mime,
    const char*    desc,
    const uint8_t* data,
    size_t         data_len
);
KlaStatus kla_encoder_set_lyrics(
    KlaEncoder* enc,
    uint8_t     kind,
    const char* lang,
    const char* text,
    size_t      text_len
);
KlaStatus kla_encoder_set_master_info(KlaEncoder* enc, const char* text, size_t text_len);
KlaStatus kla_encoder_add_cue(KlaEncoder* enc, uint64_t start_frame, const char* meta);
KlaStatus kla_encoder_add_chunk(KlaEncoder* enc, const char fourcc[4], const void* payload, uint64_t len);

KlaStatus kla_encoder_write_raw(KlaEncoder* enc, const void* raw_interleaved, size_t raw_bytes, uint32_t frame_count);
KlaStatus kla_encoder_finish(KlaEncoder* enc);
void      kla_encoder_destroy(KlaEncoder* enc);

/* ==================== Decoder API ==================== */

KlaStatus kla_probe_stream(KlaReadStream rs, KlaStreamInfo* out_info);
KlaStatus kla_probe_memory(const uint8_t* data, size_t size, KlaStreamInfo* out_info);
KlaStatus kla_probe_file(const char* path, KlaStreamInfo* out_info);

/* Supports both seekable streams and non-seekable linear pipes (rs.seek == NULL). */
KlaStatus kla_open_stream(KlaReadStream rs, KlaDecoder** out_dec);
KlaStatus kla_open_memory(const uint8_t* data, size_t size, KlaDecoder** out_dec);
KlaStatus kla_open_file(const char* path, KlaDecoder** out_dec);

const KlaStreamInfo* kla_get_info(const KlaDecoder* dec);
size_t               kla_get_tag_count(const KlaDecoder* dec);
const KlaTag*        kla_get_tag(const KlaDecoder* dec, size_t index);
size_t               kla_get_picture_count(const KlaDecoder* dec);
const KlaPicture*    kla_get_picture(const KlaDecoder* dec, size_t index);
const KlaLyrics*     kla_get_lyrics(const KlaDecoder* dec);
const char*          kla_get_master_info(const KlaDecoder* dec, size_t* out_len);
size_t               kla_get_cue_count(const KlaDecoder* dec);
const KlaCueEntry*   kla_get_cue(const KlaDecoder* dec, size_t index);

void kla_decoder_set_verify(KlaDecoder* dec, int verify_crc, int verify_hash);

size_t kla_read_raw(
    KlaDecoder* dec,
    void*       out_buf,
    size_t      out_cap_bytes,
    size_t      max_frames,
    size_t*     out_bytes_written,
    KlaStatus*  out_status
);

size_t kla_read_i32(KlaDecoder* dec, int32_t* out_interleaved, size_t max_frames, KlaStatus* out_status);
size_t kla_read_f32(KlaDecoder* dec, float*   out_interleaved, size_t max_frames, KlaStatus* out_status);

KlaStatus kla_seek_frame(KlaDecoder* dec, uint64_t frame_index);
uint64_t  kla_tell_frame(const KlaDecoder* dec);

typedef struct KlaBlockStats {
    uint64_t first_frame;
    uint32_t frame_count;
    uint8_t  mode;
    uint8_t  decorr;
    uint64_t body_len;
    uint64_t raw_bytes;
} KlaBlockStats;

int       kla_get_last_block_stats(const KlaDecoder* dec, KlaBlockStats* out_stats);
KlaStatus kla_verify_hash(KlaDecoder* dec);

/*
 * Lossless metadata editor for existing .ka files.
 * - Uses in-place PAD overwriting (< 1 ms, zero audio I/O) when new metadata fits
 *   within the pre-audio metadata region; sets *out_was_inplace = 1.
 * - Otherwise streams raw BLK chunks verbatim (zero re-encoding!) to a temp file,
 *   updates IDX offsets & footer, and atomically replaces `path`; sets *out_was_inplace = 0.
 */
KlaStatus kla_rewrite_metadata_file(
    const char*           path,
    const KlaMetadataSet* meta,
    int*                  out_was_inplace
);

void kla_close(KlaDecoder* dec);

#ifdef __cplusplus
}
#endif

#endif /* KLA_H */
