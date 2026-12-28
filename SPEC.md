# KingLosslessAudio (KLA) Format Specification — v0.2

- **Format Name**: KingLosslessAudio (`KLA`)
- **File Extension**: `.ka`
- **Proposed MIME Type**: `audio/x-kla`
- **Version**: `0.2` (`version_major = 0`, `version_minor = 2`; fully backward-compatible with v0.1 files)
- **Byte Order**: Little-Endian (LE) throughout all headers, indices, and canonical PCM samples.
- **Design Goals**:
  1. **Bit-exact master-grade lossless** — strictly reversible, zero approximation, zero floating-point math in core decoding.
  2. **Unbounded audio dimensions** — no hard specification ceiling on sample rate, bit depth, channel count, or total frame count.
  3. **Ultra-fast decoding** — fixed aligned block headers, zero bit-level Rice/LPC feedback chains, SIMD/memory-bandwidth friendly, zero-dependency pure C11 friendly (Altoleg fast-decode target) and cleanly mappable to FFmpeg (`libavformat` + `libavcodec`).
  4. **Self-contained integrity** — hardware-friendly CRC32C per block header/payload plus whole-stream cryptographic digest (`BLAKE3-256` or `SHA-256`) over canonical decoded sample bytes.

---

## 1. Primitive Types

| Type | Encoding |
| --- | --- |
| `u8`, `u16`, `u32`, `u64` | Fixed-width unsigned little-endian integers. |
| `fourcc` | 4 raw ASCII bytes (`'A'..'Z'`, `'0'..'9'`, `' '`). |
| `uvarint` | Canonical unsigned LEB128 (7 data bits per byte, MSB continuation bit). Non-minimal overlong encodings (`len > 1 && last_byte == 0`) MUST be rejected. |
| `UBIG` | Arbitrary-precision unsigned integer with **no upper bound**: `byte_len (uvarint)` followed by `byte_len` little-endian magnitude bytes. Canonical rule: `byte_len == 0` represents `0`; if `byte_len > 0`, `magnitude[byte_len - 1]` MUST be non-zero. |

---

## 2. File Layout

A `.ka` file consists of an 8-byte magic signature, an 8-byte fixed file header, a linear sequence of TLV chunks, and an optional 16-byte trailing footer.

```text
+------------------------------------------------------------------+
| Magic (8 bytes):  4B 4C 41 21 0D 0A 1A 0A   ("KLA!\r\n\x1a\n")  |
+------------------------------------------------------------------+
| File Header (8 bytes):                                           |
|   version_major : u16 (0)                                        |
|   version_minor : u16 (2)                                        |
|   header_flags  : u32                                            |
+------------------------------------------------------------------+
| Chunk 0: "STRM" (MANDATORY, must be first chunk)                 |
| Chunk 1..N: optional metadata, "BLK " audio blocks, "HASH",      |
|             "SEEK", "IDX ", "PAD ", or future extension chunks   |
+------------------------------------------------------------------+
| Optional Footer (16 bytes, present when HAS_FOOTER flag is set): |
|   idx_offset    : u64 (byte offset of trailing "IDX ", or 0)     |
|   magic_tail    : 4B  ("KLA$" = 4B 4C 41 24)                     |
|   footer_crc32c : u32 (CRC32C of bytes [0..11] of footer)        |
+------------------------------------------------------------------+
```

### `header_flags` bits
- `0x00000001` (`KLA_FLAG_HAS_FOOTER`): File ends with the 16-byte footer.
- `0x00000002` (`KLA_FLAG_HAS_SEEK_TABLE`): File contains a `SEEK` or `IDX ` chunk.
- `0x00000004` (`KLA_FLAG_HAS_HASH`): File contains a `HASH` chunk.
- Bits `3..31`: Reserved; encoders MUST write `0`.

### Chunk Envelope (12 bytes + payload)
```text
fourcc      : 4 bytes
payload_len : u64 (exact byte length of payload; no implicit padding)
payload     : payload_len bytes
```
Readers MUST skip unknown FourCC chunks cleanly by advancing `payload_len` bytes.

---

## 3. Canonical Decoded Sample Stream

All integrity digests (`HASH`) and lossless round-trip definitions refer to the **canonical interleaved little-endian sample byte stream**:

- **`PCM_SINT` (`1`) / `PCM_UINT` (`2`)**:
  - `sample_bytes = ceil(bit_depth / 8)`.
  - Samples are interleaved frame-by-frame, channel-by-channel (`frame 0 ch 0, frame 0 ch 1, ..., frame 1 ch 0, ...`).
  - When `bit_depth` is not a multiple of 8, unused upper bits in the most significant byte MUST be sign-extended for `PCM_SINT` and zero-extended for `PCM_UINT`.
- **`PCM_FLOAT` (`3`)**:
  - IEEE-754 binary floating-point representation in little-endian byte order (`bit_depth` MUST be a multiple of 8 in v0.1, e.g. `16`, `32`, `64`, `128`, `256`).
  - `sample_bytes = bit_depth / 8`.
  - Every raw bit pattern is preserved verbatim (including `-0.0`, subnormals, infinities, and quiet/signaling NaN payloads).
- **`DSD_1BIT` (`4`)**:
  - `bit_depth` MUST equal `1`; `sample_bytes = 1` (representing 8 consecutive 1-bit ticks per channel byte).
  - `sample_rate_num / sample_rate_den` is the true 1-bit tick clock (e.g., `2822400/1` for DSD64, `5644800/1` for DSD128, `11289600/1` for DSD256).
  - Within each byte, bit ordering is MSB-first when `stream_flags & 1 == 0` (DSF/DFF classic) or LSB-first when `stream_flags & 1 == 1`.
  - Bytes are interleaved by channel for every 8-tick group (`group g ch 0, group g ch 1, ...`).
  - Each `BLK ` has `frame_count` in true 1-bit ticks; non-final blocks MUST have `frame_count % 8 == 0`. If the final block has `frame_count % 8 != 0`, unused trailing bits in each channel's final byte MUST be `0`.
- **Duration formula (universal for all sample types)**:
  `duration_seconds = total_frames * sample_rate_den / sample_rate_num`

---

## 4. Chunk Definitions

### 4.1 `STRM` — Stream Specification (mandatory, first chunk)
```text
sample_type          : u8   (1=PCM_SINT, 2=PCM_UINT, 3=PCM_FLOAT, 4=DSD_1BIT, 255=EXT)
stream_flags         : u8   (bit 0: DSD LSB-first; bits 1..7 reserved = 0)
layout_type          : u8   (0=UNSPECIFIED, 1=WAVE_MASK, 2=NAMED)
reserved             : u8   (0)
default_block_frames : u32  (nominal frames per block; 0 = variable)
sample_rate_num      : UBIG (>= 1)
sample_rate_den      : UBIG (>= 1)
bit_depth            : UBIG (>= 1)
channel_count        : UBIG (>= 1)
total_frames         : UBIG (0 = unknown / streaming)
sample_bytes         : UBIG (>= 1; ceil(bit_depth/8) for PCM/Float, 1 for DSD_1BIT)
layout_payload       :
  - if layout_type == 0: empty
  - if layout_type == 1: wave_channel_mask : u64
  - if layout_type == 2: repeated channel_count times: label_len (uvarint) + UTF-8 bytes
strm_crc32c          : u32  (CRC32C (Castagnoli) of all preceding payload bytes)
```

### 4.2 `PAD ` — Free Space Padding (optional)
Arbitrary filler bytes (zero-filled recommended) allowing in-place metadata edits without rewriting audio blocks.

### 4.3 `TAGS` — UTF-8 Key/Value Metadata (optional)
```text
count : u32
repeated count times:
  key_len : u32
  key     : UTF-8 bytes (recommended uppercase: TITLE, ARTIST, ALBUM, DATE, TRACKNUMBER, GENRE, ENCODER)
  val_len : u32
  val     : UTF-8 bytes
```

### 4.4 `PICT` — Embedded Picture (optional)
```text
pic_type  : u8  (0=other, 3=front cover, 4=back cover, ...)
mime_len  : u32
mime      : UTF-8 MIME string (e.g. "image/jpeg", "image/png")
desc_len  : u32
desc      : UTF-8 description
data_len  : u64
data      : raw image bytes
```

### 4.5 `LYRC` — Embedded Lyrics (optional)
```text
kind     : u8   (0=plain text, 1=LRC synced)
lang_len : u8
lang     : UTF-8 BCP-47 tag (e.g. "zh", "en", "und")
text     : remaining payload bytes (UTF-8)
```

### 4.6 `MSTR` — Master Provenance Metadata (optional)
UTF-8 informational payload (e.g., clock source, ADC/dither chain, LUFS, true peak). Strictly informational — never modifies decoded audio bits.

### 4.7 `CUE ` — Track / Chapter Index (optional)
```text
count : u32
repeated count times:
  start_frame : u64
  meta_len    : u32
  meta        : UTF-8 JSON or key=value track info
```

### 4.8 `SEEK` / `IDX ` — Seek Index (optional)
Both chunk types share the identical payload layout (`SEEK` typically precedes `BLK ` chunks; `IDX ` is appended after `BLK ` chunks for single-pass streaming writes and referenced by the 16-byte footer):
```text
entry_count : u32
repeated entry_count times (24 bytes per entry):
  first_frame : u64  (first frame index in the block)
  file_offset : u64  (byte offset of the "BLK " chunk header)
  frame_count : u32  (frames in the block)
  reserved    : u32  (0)
```
Entries MUST be sorted strictly ascending by `first_frame`.

### 4.9 `HASH` — Whole-Stream Integrity Digest (optional, strongly recommended)
```text
hash_alg   : u8     (0=NONE, 1=SHA-256, 2=BLAKE3-256)
reserved   : u8[3]  (0, 0, 0)
digest_len : u32    (32 for SHA-256 and BLAKE3-256)
digest     : digest_len bytes
```
The digest is computed over the exact **canonical interleaved little-endian sample byte stream** (Section 3), completely independent of block sizes or block encoding modes.

---

## 5. Audio Block Format (`BLK `)

Every `BLK ` chunk payload begins with a fixed **48-byte header**:

```text
Offset  Size  Field          Description
0       4     sync           0x4B4C424B ("KBLK" as LE bytes 'K','B','L','K')
4       2     block_flags    bit 0 = last-block hint; bits 1..15 reserved (0)
6       1     mode           Block coding mode (see below)
7       1     decorr         Channel decorrelation mode (see below)
8       4     frame_count    Frames (or 1-bit ticks for DSD) in this block (>= 1)
12      8     first_frame    Sample frame index of first frame in this block
20      8     body_len       Exact length in bytes of encoded body after header
28      8     raw_bytes      Exact canonical decoded byte length of this block
36      4     header_crc32c  CRC32C of bytes [0..35]
40      4     body_crc32c    CRC32C of body[0..body_len-1]
44      4     reserved       0
```
Total `BLK ` chunk `payload_len` MUST equal `48 + body_len`.

### 5.1 Channel Decorrelation (`decorr`)
Used only with `mode = 0x04 (DELTA_BITPACK)` on 2-channel integer PCM (`sample_bytes <= 8`); all other cases MUST set `decorr = 0`:
- `0x00` (`KLA_DECORR_NONE`): channels encoded independently.
- `0x01` (`KLA_DECORR_LEFT_SIDE`): `c0 = L`, `c1 = L - R` (mod `2^64`). Decode: `R = c0 - c1` (mod `2^64`).
- `0x02` (`KLA_DECORR_RIGHT_SIDE`): `c0 = L - R` (mod `2^64`), `c1 = R`. Decode: `L = c0 + c1` (mod `2^64`).
- `0x03` (`KLA_DECORR_MID_SIDE`): valid only for `PCM_SINT` with `bit_depth <= 62`.
  - Encode: `mid = floor((L + R) / 2)`, `side = L - R`.
  - Decode: `m = (mid * 2) | (side & 1)`, `L = (m + side) / 2`, `R = (m - side) / 2`.

### 5.2 Block Coding Modes (`mode`)

#### `0x00` — `RAW_INTERLEAVED`
- Body is the exact canonical interleaved byte stream (`body_len == raw_bytes`).
- Decoder performs a direct sequential read / `memcpy`.

#### `0x01` — `RAW_PLANAR`
- Body stores all frames of channel `0` consecutively, then channel `1`, ..., channel `C-1` (`body_len == raw_bytes`).

#### `0x02` — `CONST`
- Every frame in each channel holds one constant canonical sample value.
- Body is `channel_count * sample_bytes` bytes (one canonical sample value per channel).
- Valid for all sample types including `PCM_FLOAT` and `DSD_1BIT`.

#### `0x03` — `SHIFT_PACK`
- Byte-aligned trailing-zero elimination (zero cross-byte bit twiddling, extremely fast).
- Valid for `PCM_SINT` and `PCM_UINT` (including arbitrary bit depths > 64-bit).
- Body layout:
  - Per channel `c` (`0..C-1`):
    - `wasted_bytes : uvarint` (number of guaranteed zero trailing whole bytes, `0 <= wasted_bytes < sample_bytes`)
    - `kept_bytes = sample_bytes - wasted_bytes`
    - Followed by `frame_count * kept_bytes` bytes (the upper `kept_bytes` of each canonical LE sample for channel `c`).
- Decode writes `wasted_bytes` zero bytes followed by the `kept_bytes` bytes for each sample in channel `c`.

#### `0x04` — `DELTA_BITPACK`
- Ultra-fast, zero-float, overflow-safe pure-integer lossless compression with group-aligned fixed-width packing (no LPC loop, no Rice bit-branching).
- Valid for `PCM_SINT` and `PCM_UINT` with `sample_bytes <= 8` (`bit_depth <= 64`).
- `u64` canonical mapping before decorr/delta:
  - `PCM_SINT`: sign-extend `sample_bytes` to 64-bit two's complement stored as `u64`.
  - `PCM_UINT`: zero-extend `sample_bytes` to `u64`.
- Body layout (repeated per channel `c = 0..C-1`):
  ```text
  order      : u8    (0 = raw residual, 1 = 1st-order, 2 = 2nd-order, 3 = 3rd-order delta)
  reserved   : u8    (0)
  group_size : u16   (nominal residuals per pack group; encoder default = 128; 16..4096)
  warmup     : order * u64  (exact initial samples for i < order; modular u64)
  ```
  Remaining `rem = (frame_count > order) ? (frame_count - order) : 0` residuals are computed using **exact modular `u64` arithmetic**:
  - `order == 0`: `d[i] = x[i]`
  - `order == 1`: `d[i] = x[i] - x[i-1]`
  - `order == 2`: `d[i] = x[i] - 2*x[i-1] + x[i-2]`
  - `order == 3`: `d[i] = x[i] - 3*x[i-1] + 3*x[i-2] - x[i-3]` (v0.2; pure shifts/adds, ideal for smooth high-sample-rate waveforms >= 88.2 kHz)
  Each modular signed/unsigned difference `d` is zigzag-mapped to unsigned `z`:
  - Encode: `mask = (u64)0 - (d >> 63); z = (d << 1) ^ mask;`
  - Decode: `d = (z >> 1) ^ ((u64)0 - (z & 1));`
  Residuals are split into groups of `n = min(group_size, remaining)`:
  ```text
  bit_width : u8  (0..64)
  packed    : ceil(n * bit_width / 8) bytes  (LSB-first contiguous little-endian bit stream; 0 bytes when bit_width == 0)
  ```
  Byte-aligned `bit_width` values (`0, 8, 16, 24, 32, 64`) map directly to flat loads/stores for maximum decode speed.

#### `0x05..0x7F` — Reserved
Reserved for future strictly lossless modes.

### 5.3 Default `AUTO` Encoder Policy
For each block, `KLA_STRATEGY_AUTO` prioritizes fast decode while eliminating obvious redundancy:
1. If every channel is constant → emit `CONST`.
2. Else if `PCM_SINT` / `PCM_UINT` and `sample_bytes <= 8`:
   - Evaluate `SHIFT_PACK` (if any channel has trailing whole zero bytes).
   - Evaluate `DELTA_BITPACK` (order `1`, `2`, or `3`, group size `128`; for stereo, test `NONE` / `LEFT_SIDE` / `MID_SIDE` when valid).
   - Prefer `DELTA_BITPACK` over `RAW_INTERLEAVED` / `SHIFT_PACK` only when it achieves meaningful savings (default threshold: `>= 8%` smaller), avoiding decode arithmetic on incompressible/noise blocks.
3. Else (`PCM_FLOAT`, `DSD_1BIT`, or `bit_depth > 64`):
   - Emit `SHIFT_PACK` if applicable (integer > 64-bit), else `RAW_INTERLEAVED`.

---

## 6. Integrity & CRC32C Definition

All CRCs use **CRC-32C (Castagnoli)**:
- Reflected polynomial: `0x82F63B78`
- Initial value: `0xFFFFFFFF`
- Final XOR: `0xFFFFFFFF`
- Hardware-accelerated on ARMv8 (`crc32c*`) and x86_64 (`SSE4.2 crc32`).

---

## 7. FFmpeg Mapping Notes (Future Integration)

- **Demuxer (`libavformat/klademux.c`)**:
  - Probe: check 8-byte magic `"KLA!\r\n\x1a\n"`.
  - Read `STRM` chunk into `AVCodecParameters` (`codec_id = AV_CODEC_ID_KLA`, `ch_layout`, `sample_rate`, `bits_per_raw_sample`, `extradata` = raw `STRM` payload).
  - Load `SEEK` or footer-pointed `IDX ` into `av_add_index_entry()`.
  - Emit each `BLK ` chunk payload as one `AVPacket` (`pts = first_frame`, `duration = frame_count`).
  - Pass `TAGS`, `PICT`, `LYRC`, `CUE ` to `AVFormatContext` metadata/attached pic/chapters.
- **Decoder (`libavcodec/kladec.c`)**:
  - Parse `extradata` (`STRM`) once in `init()`.
  - Verify `header_crc32c` + `body_crc32c` and dispatch `mode` (`0x00..0x04`) directly into `AVFrame`.
  - Map `PCM_SINT` (8/16/24/32/64) and `PCM_FLOAT` (32/64) to native `AVSampleFormat`; high/arbitrary bit depths keep canonical raw bytes via extended side/raw path.
