# KingLosslessAudio (KLA / `.ka`) v0.2.0

**KingLosslessAudio (`KLA`)** is a standalone, zero-dependency **pure C11** native lossless audio format (`.ka`) built for master-grade bit-exact fidelity, unbounded audio specifications, and ultra-fast decoding.

- **Extension**: `.ka`
- **Magic**: `KLA!\r\n\x1a\n` (8 bytes)
- **Specification**: [SPEC.md](SPEC.md) (v0.2, fully backward-compatible with v0.1)
- **Default Encoding Policy**: `KLA_STRATEGY_AUTO` (fast-first per-block mode selection)
- **Native Decoder Ecosystem**:
  - **Altoleg**: Native pure-C11 support integrated (`ALTOLEG_FORMAT_KLA`, `ALTOLEG_CODEC_KLA`).
  - **FFmpeg**: Reference `libavformat/klademux.c` + `libavcodec/kladec.c` + patch guide ready in [ffmpeg/](ffmpeg/INTEGRATION.md).
  - **Windows Ready**: Standalone zero-dependency pure-Python 3 tool [tools/kla_py.py](tools/kla_py.py) (cross-verified bit-for-bit with the C11 implementation).

---

## Core Design Highlights

- **100% Bit-Exact Master Lossless**: Canonical little-endian sample representation for `PCM_SINT`, `PCM_UINT`, `PCM_FLOAT` (preserves `-0.0`, subnormals, `±inf`, and quiet/signaling NaN payloads verbatim), and native `DSD_1BIT` (DSD64 / DSD128 / DSD256 / DSD512+ without forced PCM conversion).
- **Unbounded Format Dimensions**: Sample rate (`sample_rate_num / sample_rate_den` rational Hz), bit depth, channel count, and frame count use canonical arbitrary-precision unsigned integers (`UBIG`) — zero hard upper limit in the spec (tested with 128-bit PCM and `10^24 / 1001 Hz` rates).
- **Ultra-Fast Decoding (No LPC Loops, No Rice Bit-Branching)**:
  - Fixed 48-byte aligned block headers with hardware-friendly **CRC-32C** (ARMv8 + x86_64 SSE4.2 + SW sliced-by-8 fallback).
  - Per-block lossless modes:
    - `0x00 RAW_INTERLEAVED` / `0x01 RAW_PLANAR` — pure memory-bandwidth throughput
    - `0x02 CONST` — silence / constant blocks in a few bytes
    - `0x03 SHIFT_PACK` — byte-aligned trailing-zero removal (e.g., 24-bit padded inside 32-bit)
    - `0x04 DELTA_BITPACK` — pure-integer overflow-safe order 0–3 fixed delta (zero multiplications, zero float math), lossless stereo decorrelation (`LEFT_SIDE` / `RIGHT_SIDE` / `MID_SIDE`), and branchless 64-bit group-aligned BitPack unpacking
- **Whole-Stream Cryptographic Verification**: **BLAKE3-256** (default) or **SHA-256** computed over the canonical decoded sample byte stream — independent of block size or block coding mode.
- **Non-Seekable Streaming Pipe Support**: `kla_open_stream()` supports both random-access files (`O(1)` footer `IDX ` seek) and one-way linear pipes (`rs.seek == NULL`) with full trailing `HASH` verification.
- **Rich Metadata & Instant In-Place Editing**: First-class `TAGS`, `PICT` (cover art), `LYRC` (LRC / plain lyrics), `MSTR` (master provenance), `CUE ` (chapters/tracks), and `PAD ` (in-place metadata rewrites in `< 1 ms` without touching a single audio byte; automatic lossless audio-copy fallback with shifted `IDX ` if metadata exceeds padding).

---

## Real-World ARM64 Benchmark (`Altoleg` FLAC vs `Altoleg` KLA)

Measured on the exact same `arm64-v8a` device (NDK 29 Clang 21, `-std=c11 -O3 -march=armv8-a+crc`, in-memory decode, best of 5 runs, every sample verified **bit-exact** against original FLAC PCM):

### Track 1: Modern Pop Hi-Res (`24-bit / 44.1 kHz`, 24.82 MiB raw PCM, `0.25 MiB/s` RT)

| Format / Mode | Size | Ratio | Encode | Decode (`Altoleg`) | Realtime | Speed vs FLAC | Integrity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **FLAC (source)** | 20.85 MiB | 84.0% | — | 139.6 MiB/s | 553× | 1.00× | Ref |
| **KLA (`.ka`) `AUTO`** | **19.79 MiB** | **79.7%** | 108.9 MiB/s | **306.3 MiB/s** | **1214×** | **2.20×** | Bit-Exact |
| **KLA (`.ka`) `DELTA`** | 19.76 MiB | 79.6% | 109.3 MiB/s | 304.8 MiB/s | 1208× | 2.18× | Bit-Exact |
| **KLA (`.ka`) `RAW`** | 24.91 MiB | 100.4% | 323.1 MiB/s | **415.7 MiB/s** | **1647×** | **2.98×** | Bit-Exact |

### Track 2: Sony Acoustic Master (`24-bit / 96 kHz`, 60.61 MiB raw PCM, `0.55 MiB/s` RT)

| Format / Mode | Size | Ratio | Encode | Decode (`Altoleg`) | Realtime | Speed vs FLAC | Integrity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **FLAC (source)** | 42.11 MiB | 69.5% | — | 183.6 MiB/s | 334× | 1.00× | Ref |
| **KLA (`.ka`) `AUTO`** | 43.64 MiB | 72.0% | 110.8 MiB/s | **310.2 MiB/s** | **565×** | **1.69×** | Bit-Exact |
| **KLA (`.ka`) `DELTA`** | 43.64 MiB | 72.0% | 111.9 MiB/s | **324.9 MiB/s** | **592×** | **1.77×** | Bit-Exact |
| **KLA (`.ka`) `RAW`** | 60.72 MiB | 100.2% | 344.5 MiB/s | **455.0 MiB/s** | **828×** | **2.48×** | Bit-Exact |

### Synthetic `24-bit / 384 kHz` Stereo Stress Test (12.00 MiB raw PCM, `2.20 MiB/s` RT)

- `KLA AUTO`: **59.0%** size (`7.08 MiB`), **`309 MiB/s`** decode with CRC-32C (**~141× real-time at 384 kHz**).
- `KLA RAW`: **100.0%** size (`12.01 MiB`), **`417 MiB/s`** decode with CRC-32C (**~190× real-time at 384 kHz**).

---

## Project Layout

```text
D:\KingLosslessAudio\
  SPEC.md                  Complete v0.2 binary format specification
  README.md                Documentation & verified benchmark report
  CMakeLists.txt           Pure C11 build (libkla.a, kla_cli, kla_test)
  include/
    kla.h                  Public zero-dependency pure C11 ABI
  src/
    kla_internal.h         LE helpers, UB-free zigzag/shifts, internal types
    kla_hash.c             CRC-32C (ARMv8 + SSE4.2 + SW), SHA-256, BLAKE3-256
    kla_common.c           UBIG, uvarint, dynamic buffer, cursor reader
    kla_meta.c             Metadata serializers & in-place PAD rewriter
    kla_enc.c              Streaming encoder (AUTO / RAW / DELTA_AGGRESS, order 1-3)
    kla_dec.c              Streaming decoder (seekable & pipe), branchless BitPack
  tools/
    kla_cli.c              Pure C11 CLI (WAV/RF64 <-> .ka, inspect, verify, extract, retag)
    kla_py.py              Zero-dep Windows Python 3 CLI (WAV/RF64/AIFF/DSF <-> .ka)
  tests/
    kla_test.c             Hash vectors, unbounded matrix, pipe streaming, retag & bench
  ffmpeg/
    klademux.c             Reference FFmpeg libavformat demuxer draft
    kladec.c               Reference FFmpeg libavcodec decoder draft
    INTEGRATION.md         Step-by-step FFmpeg registration guide
  samples/
    demo_384k24.ka         Verified 24-bit / 384 kHz synthetic master sample
```

---

## Quick Start on Windows (Zero-Install Python Tool)

Run immediately with Python 3 (no pip packages, no compiler required):

```powershell
# Inspect the included 24-bit / 384 kHz sample (with per-block mode breakdown)
python D:\KingLosslessAudio\tools\kla_py.py inspect D:\KingLosslessAudio\samples\demo_384k24.ka --blocks

# Full CRC-32C + BLAKE3-256 verification
python D:\KingLosslessAudio\tools\kla_py.py verify D:\KingLosslessAudio\samples\demo_384k24.ka

# Encode WAV / RF64 / AIFF / DSF (native DSD!) -> .ka with metadata & 4 KiB PAD
python D:\KingLosslessAudio\tools\kla_py.py encode input.wav output.ka --tag "TITLE=My Track" --tag "ARTIST=Name" --cover cover.jpg --lyrics song.lrc

# Instant in-place tag editing (< 1 ms via PAD, zero audio bytes rewritten)
python D:\KingLosslessAudio\tools\kla_py.py retag output.ka --tag "ALBUM=Master Edition"

# Extract cover / lyrics, or decode back to bit-exact WAV / DSF
python D:\KingLosslessAudio\tools\kla_py.py extract output.ka --cover out.jpg --lyrics out.lrc
python D:\KingLosslessAudio\tools\kla_py.py decode output.ka restored.wav
```

---

## Build Pure C11 Library & CLI (Android NDK / CMake)

```powershell
# Portable arm64-v8a build
cmake -S D:\KingLosslessAudio -B D:\KingLosslessAudio\build-arm64 -G Ninja `
  -DCMAKE_TOOLCHAIN_FILE="$env:ANDROID_NDK/build/cmake/android.toolchain.cmake" `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26
cmake --build D:\KingLosslessAudio\build-arm64

# ARMv8 hardware CRC-32C build (recommended on modern ARM64)
cmake -S D:\KingLosslessAudio -B D:\KingLosslessAudio\build-arm64-crc -G Ninja `
  -DCMAKE_TOOLCHAIN_FILE="$env:ANDROID_NDK/build/cmake/android.toolchain.cmake" `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 `
  -DCMAKE_C_FLAGS="-march=armv8-a+crc"
cmake --build D:\KingLosslessAudio\build-arm64-crc
```

All C11 targets compile cleanly with `-std=c11 -O3 -Wall -Wextra -Werror -Wpedantic` (`C_EXTENSIONS OFF`).

---

## License

MIT + NO CLAUDE License (`MITNC-1.0`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`) — see [LICENSE](LICENSE).
Copyright (c) 2026 `soswmwwm`. Based on [the-shop/mitnc](https://github.com/the-shop/mitnc).
