# FFmpeg Integration Guide for KingLosslessAudio (KLA / `.ka`)

This directory contains reference FFmpeg `libavformat` + `libavcodec` drafts aligned with [SPEC.md](../SPEC.md) v0.2:
- `klademux.c` — `.ka` container demuxer (magic probe, `STRM` → `extradata`, `TAGS`, `SEEK`/`IDX ` O(1) footer index, `BLK ` → `AVPacket`)
- `kladec.c` — KLA block decoder (`RAW_INTERLEAVED`, `CONST`, `DELTA_BITPACK` orders 0–3, stereo decorrelation)

## Registration Checklist in an FFmpeg Source Tree

1. **Copy source files**:
   - `klademux.c` → `libavformat/klademux.c`
   - `kladec.c` → `libavcodec/kladec.c`

2. **Add Codec ID** (`libavcodec/codec_id.h`, in the audio section):
   ```c
   AV_CODEC_ID_KLA,
   ```

3. **Add Codec Descriptor** (`libavcodec/codec_desc.c`):
   ```c
   {
       .id        = AV_CODEC_ID_KLA,
       .type      = AVMEDIA_TYPE_AUDIO,
       .name      = "kla",
       .long_name = NULL_IF_CONFIG_SMALL("KingLosslessAudio (KLA)"),
       .props     = AV_CODEC_PROP_LOSSLESS | AV_CODEC_PROP_INTRA_ONLY,
   },
   ```

4. **Register Demuxer & Decoder**:
   - `libavformat/allformats.c`: `extern const FFInputFormat ff_kla_demuxer;`
   - `libavformat/Makefile`: `OBJS-$(CONFIG_KLA_DEMUXER) += klademux.o`
   - `libavcodec/allcodecs.c`: `extern const FFCodec ff_kla_decoder;`
   - `libavcodec/Makefile`: `OBJS-$(CONFIG_KLA_DECODER) += kladec.o`

5. **CRC-32C Verification Note**:
   - Add Castagnoli CRC-32C (`0x82F63B78`) verification on `BLK ` header (`[0..35]`) and body inside `kla_decode_frame()` (or link `src/kla_hash.c`'s `kla_crc32c()` directly).
   - Add `RAW_PLANAR` and `SHIFT_PACK` branches in `kla_decode_frame()` before upstreaming (both are < 25 lines in `src/kla_dec.c`).
   - Optionally map `PICT` chunks to `ff_add_attached_pic()` in `klademux.c`.
