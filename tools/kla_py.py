#!/usr/bin/env python3
"""
KingLosslessAudio (KLA / .ka) v0.2.0 — Standalone Pure-Python CLI & Reference Tool.
Zero external dependencies (Python 3 stdlib only).

Supports:
  - encode  : WAV / RF64 / AIFF / AIFC / DSF (native DSD_1BIT) -> .ka
  - decode  : .ka -> WAV / RF64 / DSF
  - inspect : stream info (unbounded UBIG), tags, pictures, lyrics, master info, --blocks
  - verify  : full CRC-32C + whole-stream BLAKE3-256 / SHA-256 verification
  - extract : embedded cover art and lyrics
  - retag   : lossless in-place metadata editing via PAD (with safe lossless fallback)
"""

import argparse
import hashlib
import math
import os
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple

MAGIC = b"KLA!\r\n\x1a\n"
FOOTER_MAGIC = b"KLA$"
VER_MAJOR = 0
VER_MINOR = 2

FLAG_HAS_FOOTER = 0x00000001
FLAG_HAS_SEEK = 0x00000002
FLAG_HAS_HASH = 0x00000004

STRM_FLAG_DSD_LSB = 0x01

SAMPLE_PCM_SINT = 1
SAMPLE_PCM_UINT = 2
SAMPLE_PCM_FLOAT = 3
SAMPLE_DSD_1BIT = 4

SAMPLE_NAMES = {
    1: "PCM_SINT",
    2: "PCM_UINT",
    3: "PCM_FLOAT",
    4: "DSD_1BIT",
    255: "EXT",
}

MODE_RAW_INTERLEAVED = 0
MODE_RAW_PLANAR = 1
MODE_CONST = 2
MODE_SHIFT_PACK = 3
MODE_DELTA_BITPACK = 4

MODE_NAMES = {
    0: "RAW_INTERLEAVED",
    1: "RAW_PLANAR",
    2: "CONST",
    3: "SHIFT_PACK",
    4: "DELTA_BITPACK",
}

DECORR_NONE = 0
DECORR_LEFT_SIDE = 1
DECORR_RIGHT_SIDE = 2
DECORR_MID_SIDE = 3

HASH_NONE = 0
HASH_SHA256 = 1
HASH_BLAKE3 = 2

HASH_NAMES = {0: "NONE", 1: "SHA-256", 2: "BLAKE3-256"}

BLK_SYNC = 0x4B4C424B
BLK_HDR_LEN = 48
CHUNK_HDR_LEN = 12
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


# ==================== CRC-32C (Castagnoli) ====================

def _make_crc32c_table() -> List[int]:
    tbl = [0] * 256
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0x82F63B78 ^ (c >> 1)) if (c & 1) else (c >> 1)
        tbl[i] = c
    return tbl


_CRC32C_TBL = _make_crc32c_table()


def crc32c(data: bytes, seed: int = 0) -> int:
    c = (~seed) & MASK32
    tbl = _CRC32C_TBL
    for b in data:
        c = tbl[(c ^ b) & 0xFF] ^ (c >> 8)
    return (~c) & MASK32


# ==================== Pure-Python BLAKE3-256 ====================

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & MASK32)) & MASK32


def _b3_compress(cv: Tuple[int, ...], block: bytes, block_len: int, counter: int, flags: int) -> List[int]:
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    st = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & MASK32, (counter >> 32) & MASK32, block_len, flags,
    ]
    for rnd in range(7):
        for a, b, c, d, ix, iy in (
            (0, 4, 8, 12, 0, 1), (1, 5, 9, 13, 2, 3),
            (2, 6, 10, 14, 4, 5), (3, 7, 11, 15, 6, 7),
            (0, 5, 10, 15, 8, 9), (1, 6, 11, 12, 10, 11),
            (2, 7, 8, 13, 12, 13), (3, 4, 9, 14, 14, 15),
        ):
            st[a] = (st[a] + st[b] + m[ix]) & MASK32
            st[d] = _rotr32(st[d] ^ st[a], 16)
            st[c] = (st[c] + st[d]) & MASK32
            st[b] = _rotr32(st[b] ^ st[c], 12)
            st[a] = (st[a] + st[b] + m[iy]) & MASK32
            st[d] = _rotr32(st[d] ^ st[a], 8)
            st[c] = (st[c] + st[d]) & MASK32
            st[b] = _rotr32(st[b] ^ st[c], 7)
        if rnd < 6:
            m = [m[p] for p in _B3_PERM]
    return [(st[i] ^ st[i + 8]) & MASK32 for i in range(8)]


class Blake3Hasher:
    def __init__(self) -> None:
        self.key = _B3_IV
        self.cv = list(_B3_IV)
        self.chunk_counter = 0
        self.buf = bytearray()
        self.blocks_compressed = 0
        self.cv_stack: List[bytes] = []

    def _chunk_len(self) -> int:
        return self.blocks_compressed * 64 + len(self.buf)

    def _chunk_output(self) -> Tuple[Tuple[int, ...], bytes, int, int, int]:
        sf = _B3_CHUNK_START if self.blocks_compressed == 0 else 0
        return (tuple(self.cv), bytes(self.buf), len(self.buf), self.chunk_counter, sf | _B3_CHUNK_END)

    def _add_chunk_cv(self, new_cv: bytes, total_chunks: int) -> None:
        while (total_chunks & 1) == 0:
            left = self.cv_stack.pop()
            pcv = _b3_compress(self.key, left + new_cv, 64, 0, _B3_PARENT)
            new_cv = struct.pack("<8I", *pcv)
            total_chunks >>= 1
        self.cv_stack.append(new_cv)

    def update(self, data: bytes) -> None:
        mv = memoryview(data)
        pos = 0
        n = len(mv)
        while pos < n:
            if self._chunk_len() == 1024:
                cv, blk, blen, cnt, fl = self._chunk_output()
                ccv = struct.pack("<8I", *_b3_compress(cv, blk, blen, cnt, fl))
                total = self.chunk_counter + 1
                self._add_chunk_cv(ccv, total)
                self.cv = list(self.key)
                self.chunk_counter = total
                self.buf.clear()
                self.blocks_compressed = 0
            take = min(1024 - self._chunk_len(), n - pos)
            chunk_slice = mv[pos : pos + take]
            pos += take
            spos = 0
            while spos < take:
                if len(self.buf) == 64:
                    sf = _B3_CHUNK_START if self.blocks_compressed == 0 else 0
                    self.cv = _b3_compress(tuple(self.cv), bytes(self.buf), 64, self.chunk_counter, sf)
                    self.blocks_compressed += 1
                    self.buf.clear()
                b_take = min(64 - len(self.buf), take - spos)
                self.buf.extend(chunk_slice[spos : spos + b_take])
                spos += b_take

    def digest(self) -> bytes:
        cv, blk, blen, cnt, fl = self._chunk_output()
        stack = list(self.cv_stack)
        while stack:
            rcv = struct.pack("<8I", *_b3_compress(cv, blk, blen, cnt, fl))
            left = stack.pop()
            cv, blk, blen, cnt, fl = self.key, left + rcv, 64, 0, _B3_PARENT
        root = _b3_compress(cv, blk, blen, 0, fl | _B3_ROOT)
        return struct.pack("<8I", *root)


class StreamHasher:
    def __init__(self, alg: int) -> None:
        self.alg = alg
        self._h = hashlib.sha256() if alg == HASH_SHA256 else (Blake3Hasher() if alg == HASH_BLAKE3 else None)

    def update(self, data: bytes) -> None:
        if self._h is not None and data:
            self._h.update(data)

    def digest(self) -> bytes:
        if self._h is None:
            return b""
        return self._h.digest()


# ==================== Primitive Encoding (uvarint, UBIG) ====================

def enc_uvarint(v: int) -> bytes:
    if v < 0:
        raise ValueError("uvarint must be >= 0")
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def dec_uvarint(buf: bytes, pos: int) -> Tuple[int, int]:
    v = 0
    shift = 0
    cnt = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        cnt += 1
        v |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if cnt > 1 and b == 0:
                raise ValueError("Non-canonical uvarint")
            return v, pos
        shift += 7
    raise ValueError("Truncated uvarint")


def enc_ubig(v: int) -> bytes:
    if v < 0:
        raise ValueError("UBIG must be >= 0")
    if v == 0:
        return b"\x00"
    blen = (v.bit_length() + 7) // 8
    return enc_uvarint(blen) + v.to_bytes(blen, "little")


def dec_ubig(buf: bytes, pos: int) -> Tuple[int, int]:
    blen, pos = dec_uvarint(buf, pos)
    if pos + blen > len(buf):
        raise ValueError("Truncated UBIG")
    if blen == 0:
        return 0, pos
    raw = buf[pos : pos + blen]
    if raw[-1] == 0:
        raise ValueError("Non-canonical UBIG trailing zero")
    return int.from_bytes(raw, "little"), pos + blen


def zigzag_enc(d: int) -> int:
    d &= MASK64
    mask = (0 - (d >> 63)) & MASK64
    return ((d << 1) ^ mask) & MASK64


def zigzag_dec(z: int) -> int:
    mask = (0 - (z & 1)) & MASK64
    return ((z >> 1) ^ mask) & MASK64


def arshift1(v: int) -> int:
    v &= MASK64
    return ((v >> 1) | ((1 << 63) if (v >> 63) else 0)) & MASK64


# ==================== BitPack & Delta Codec ====================

def pack_group(zs: List[int], bw: int) -> bytes:
    out = bytearray([bw])
    n = len(zs)
    if bw == 0 or n == 0:
        return bytes(out)
    if bw == 8:
        out.extend(z & 0xFF for z in zs)
        return bytes(out)
    if bw == 16:
        for z in zs:
            out.extend(struct.pack("<H", z & 0xFFFF))
        return bytes(out)
    if bw == 24:
        for z in zs:
            out.extend((z & 0xFF, (z >> 8) & 0xFF, (z >> 16) & 0xFF))
        return bytes(out)
    if bw == 32:
        for z in zs:
            out.extend(struct.pack("<I", z & MASK32))
        return bytes(out)
    if bw == 64:
        for z in zs:
            out.extend(struct.pack("<Q", z & MASK64))
        return bytes(out)
    acc = 0
    bits = 0
    for z in zs:
        acc |= (z << bits)
        bits += bw
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits > 0:
        out.append(acc & 0xFF)
    return bytes(out)


def unpack_group(buf: bytes, pos: int, n: int) -> Tuple[List[int], int]:
    if pos >= len(buf):
        raise ValueError("Truncated group header")
    bw = buf[pos]
    pos += 1
    if bw > 64:
        raise ValueError(f"Invalid bit_width {bw}")
    if bw == 0:
        return [0] * n, pos
    if bw == 8:
        end = pos + n
        if end > len(buf):
            raise ValueError("Truncated 8-bit group")
        return list(buf[pos:end]), end
    if bw == 16:
        end = pos + n * 2
        if end > len(buf):
            raise ValueError("Truncated 16-bit group")
        return list(struct.unpack(f"<{n}H", buf[pos:end])), end
    if bw == 24:
        end = pos + n * 3
        if end > len(buf):
            raise ValueError("Truncated 24-bit group")
        mv = buf[pos:end]
        return [mv[i] | (mv[i + 1] << 8) | (mv[i + 2] << 16) for i in range(0, n * 3, 3)], end
    if bw == 32:
        end = pos + n * 4
        if end > len(buf):
            raise ValueError("Truncated 32-bit group")
        return list(struct.unpack(f"<{n}I", buf[pos:end])), end
    if bw == 64:
        end = pos + n * 8
        if end > len(buf):
            raise ValueError("Truncated 64-bit group")
        return list(struct.unpack(f"<{n}Q", buf[pos:end])), end
    packed_bytes = (n * bw + 7) // 8
    end = pos + packed_bytes
    if end > len(buf):
        raise ValueError("Truncated packed group")
    mask = (1 << bw) - 1
    big = int.from_bytes(buf[pos:end], "little")
    out = [0] * n
    for i in range(n):
        out[i] = big & mask
        big >>= bw
    if big != 0:
        raise ValueError("Non-zero padding bits in packed group")
    return out, end


def decode_delta_channel(buf: bytes, pos: int, frames: int) -> Tuple[List[int], int]:
    if pos + 4 > len(buf):
        raise ValueError("Truncated delta channel header")
    order, res, group_size = struct.unpack_from("<BBH", buf, pos)
    pos += 4
    if order > 3 or res != 0 or group_size < 16 or group_size > 4096:
        raise ValueError(f"Bad delta header order={order} gs={group_size}")
    warm = min(frames, order)
    out = [0] * frames
    for i in range(warm):
        out[i] = struct.unpack_from("<Q", buf, pos)[0]
        pos += 8
    if frames <= order:
        return out, pos
    rem = frames - order
    zs: List[int] = []
    done = 0
    while done < rem:
        n = min(group_size, rem - done)
        g, pos = unpack_group(buf, pos, n)
        zs.extend(g)
        done += n
    if order == 0:
        for i in range(rem):
            out[i] = zigzag_dec(zs[i])
    elif order == 1:
        prev = out[0]
        for i in range(rem):
            prev = (prev + zigzag_dec(zs[i])) & MASK64
            out[i + 1] = prev
    elif order == 2:
        p2, p1 = out[0], out[1]
        for i in range(rem):
            cur = (zigzag_dec(zs[i]) + ((p1 << 1) & MASK64) - p2) & MASK64
            out[i + 2] = cur
            p2, p1 = p1, cur
    else:
        p3, p2, p1 = out[0], out[1], out[2]
        for i in range(rem):
            diff = (p1 - p2) & MASK64
            cur = (zigzag_dec(zs[i]) + ((diff << 1) & MASK64) + diff + p3) & MASK64
            out[i + 3] = cur
            p3, p2, p1 = p2, p1, cur
    return out, pos


def encode_delta_channel(samples: List[int], order: int, group_size: int = 128) -> bytes:
    frames = len(samples)
    out = bytearray(struct.pack("<BBH", order, 0, group_size))
    warm = min(frames, order)
    for i in range(warm):
        out.extend(struct.pack("<Q", samples[i] & MASK64))
    if frames <= order:
        return bytes(out)
    rem = frames - order
    if order == 0:
        zs = [zigzag_enc(samples[i]) for i in range(rem)]
    elif order == 1:
        zs = [zigzag_enc(samples[i + 1] - samples[i]) for i in range(rem)]
    elif order == 2:
        zs = [zigzag_enc(samples[i + 2] - ((samples[i + 1] << 1) - samples[i])) for i in range(rem)]
    else:
        zs = [
            zigzag_enc(samples[i + 3] - (3 * (samples[i + 2] - samples[i + 1]) + samples[i]))
            for i in range(rem)
        ]
    pos = 0
    while pos < rem:
        g = zs[pos : pos + group_size]
        or_v = 0
        for v in g:
            or_v |= v
        bw = or_v.bit_length()
        out.extend(pack_group(g, bw))
        pos += len(g)
    return bytes(out)


# ==================== Chunk Builders & File I/O ====================

def make_chunk(fourcc: bytes, payload: bytes) -> bytes:
    assert len(fourcc) == 4
    return fourcc + struct.pack("<Q", len(payload)) + payload


def serialize_tags(tags: List[Tuple[str, str]]) -> bytes:
    if not tags:
        return b""
    p = bytearray(struct.pack("<I", len(tags)))
    for k, v in tags:
        kb, vb = k.encode("utf-8"), v.encode("utf-8")
        p.extend(struct.pack("<I", len(kb)) + kb + struct.pack("<I", len(vb)) + vb)
    return make_chunk(b"TAGS", bytes(p))


def serialize_picture(pic_type: int, mime: str, desc: str, data: bytes) -> bytes:
    mb, db = mime.encode("utf-8"), desc.encode("utf-8")
    p = struct.pack("<BI", pic_type, len(mb)) + mb + struct.pack("<I", len(db)) + db + struct.pack("<Q", len(data)) + data
    return make_chunk(b"PICT", p)


def serialize_lyrics(kind: int, lang: str, text: str) -> bytes:
    lb, tb = lang.encode("utf-8"), text.encode("utf-8")
    p = struct.pack("<BB", kind, len(lb)) + lb + tb
    return make_chunk(b"LYRC", p)


def guess_mime(data: bytes, path: str) -> str:
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return "image/png" if path.lower().endswith(".png") else "image/jpeg"


class KlaReader:
    def __init__(self, path: str) -> None:
        self.path = path
        self.fp = open(path, "rb")
        self.fp.seek(0, os.SEEK_END)
        self.file_size = self.fp.tell()
        self.fp.seek(0)

        head = self.fp.read(16)
        if len(head) != 16 or head[:8] != MAGIC:
            raise ValueError("Not a valid KLA (.ka) file")
        self.ver_major, self.ver_minor, self.header_flags = struct.unpack("<HHI", head[8:16])
        if self.ver_major != 0:
            raise ValueError(f"Unsupported KLA major version {self.ver_major}")

        self.data_end = self.file_size
        self.info: Dict[str, object] = {}
        self.tags: List[Tuple[str, str]] = []
        self.pictures: List[Dict[str, object]] = []
        self.lyrics: Optional[Dict[str, object]] = None
        self.master_info: Optional[str] = None
        self.cues: List[Tuple[int, str]] = []
        self.seeks: List[Tuple[int, int, int]] = []
        self.padding_bytes = 0
        self.hash_alg = HASH_NONE
        self.hash_digest = b""
        self.after_strm = 0
        self.first_blk_offset = 0

        self._parse_prefix()

    def close(self) -> None:
        self.fp.close()

    def __enter__(self) -> "KlaReader":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _parse_prefix(self) -> None:
        env = self.fp.read(CHUNK_HDR_LEN)
        if len(env) != CHUNK_HDR_LEN or env[:4] != b"STRM":
            raise ValueError("Missing mandatory STRM chunk")
        slen = struct.unpack("<Q", env[4:12])[0]
        spay = self.fp.read(slen)
        if len(spay) != slen or slen < 12:
            raise ValueError("Truncated STRM payload")
        stored_crc = struct.unpack("<I", spay[-4:])[0]
        if crc32c(spay[:-4]) != stored_crc:
            raise ValueError("STRM CRC32C mismatch")

        body = spay[:-4]
        stype, sflags, ltype, res, def_blk = struct.unpack_from("<BBBBI", body, 0)
        if res != 0:
            raise ValueError("Non-zero STRM reserved byte")
        pos = 8
        sr_num, pos = dec_ubig(body, pos)
        sr_den, pos = dec_ubig(body, pos)
        bit_depth, pos = dec_ubig(body, pos)
        channels, pos = dec_ubig(body, pos)
        total_frames, pos = dec_ubig(body, pos)
        sample_bytes, pos = dec_ubig(body, pos)
        wave_mask = 0
        ch_names: List[str] = []
        if ltype == 1:
            wave_mask = struct.unpack_from("<Q", body, pos)[0]
            pos += 8
        elif ltype == 2:
            for _ in range(channels):
                ln, pos = dec_uvarint(body, pos)
                ch_names.append(body[pos : pos + ln].decode("utf-8"))
                pos += ln
        if pos != len(body):
            raise ValueError("Trailing bytes in STRM payload")

        self.info = {
            "sample_type": stype,
            "stream_flags": sflags,
            "layout_type": ltype,
            "default_block_frames": def_blk,
            "sample_rate_num": sr_num,
            "sample_rate_den": sr_den,
            "bit_depth": bit_depth,
            "channels": channels,
            "total_frames": total_frames,
            "sample_bytes": sample_bytes,
            "wave_mask": wave_mask,
            "channel_names": ch_names,
        }
        self.after_strm = self.fp.tell()

        # Check trailing 16-byte footer for IDX & HASH
        if (self.header_flags & FLAG_HAS_FOOTER) and self.file_size >= self.after_strm + 16:
            foot_off = self.file_size - 16
            self.fp.seek(foot_off)
            foot = self.fp.read(16)
            if foot[8:12] == FOOTER_MAGIC and struct.unpack("<I", foot[12:16])[0] == crc32c(foot[:12]):
                self.data_end = foot_off
                idx_off = struct.unpack("<Q", foot[:8])[0]
                if self.after_strm <= idx_off <= foot_off - CHUNK_HDR_LEN:
                    self.fp.seek(idx_off)
                    while self.fp.tell() + CHUNK_HDR_LEN <= foot_off:
                        te = self.fp.read(CHUNK_HDR_LEN)
                        tl = struct.unpack("<Q", te[4:12])[0]
                        if te[:4] == b"IDX ":
                            self._parse_seek(self.fp.read(tl))
                        elif te[:4] == b"HASH":
                            self._parse_hash(self.fp.read(tl))
                        else:
                            self.fp.seek(tl, os.SEEK_CUR)
            self.fp.seek(self.after_strm)

        # Scan pre-audio metadata chunks
        self.first_blk_offset = self.after_strm
        while self.fp.tell() < self.data_end:
            off = self.fp.tell()
            ce = self.fp.read(CHUNK_HDR_LEN)
            if len(ce) != CHUNK_HDR_LEN:
                break
            fc = ce[:4]
            cl = struct.unpack("<Q", ce[4:12])[0]
            if fc == b"BLK ":
                self.first_blk_offset = off
                self.fp.seek(off)
                break
            payload = self.fp.read(cl)
            if fc == b"PAD ":
                self.padding_bytes += cl
            elif fc == b"TAGS":
                self._parse_tags(payload)
            elif fc == b"PICT":
                self._parse_picture(payload)
            elif fc == b"LYRC":
                self._parse_lyrics(payload)
            elif fc == b"MSTR":
                self.master_info = payload.decode("utf-8", errors="replace")
            elif fc == b"CUE ":
                self._parse_cue(payload)
            elif fc == b"SEEK":
                self._parse_seek(payload)
            elif fc == b"HASH":
                self._parse_hash(payload)
            self.first_blk_offset = self.fp.tell()

    def _parse_tags(self, p: bytes) -> None:
        cnt = struct.unpack_from("<I", p, 0)[0]
        pos = 4
        self.tags = []
        for _ in range(cnt):
            kl = struct.unpack_from("<I", p, pos)[0]
            pos += 4
            k = p[pos : pos + kl].decode("utf-8")
            pos += kl
            vl = struct.unpack_from("<I", p, pos)[0]
            pos += 4
            v = p[pos : pos + vl].decode("utf-8")
            pos += vl
            self.tags.append((k, v))

    def _parse_picture(self, p: bytes) -> None:
        ptype, ml = struct.unpack_from("<BI", p, 0)
        pos = 5
        mime = p[pos : pos + ml].decode("utf-8")
        pos += ml
        dl = struct.unpack_from("<I", p, pos)[0]
        pos += 4
        desc = p[pos : pos + dl].decode("utf-8")
        pos += dl
        ilen = struct.unpack_from("<Q", p, pos)[0]
        pos += 8
        self.pictures.append({"type": ptype, "mime": mime, "desc": desc, "data": p[pos : pos + ilen]})

    def _parse_lyrics(self, p: bytes) -> None:
        kind, ll = struct.unpack_from("<BB", p, 0)
        lang = p[2 : 2 + ll].decode("utf-8")
        text = p[2 + ll :].decode("utf-8")
        self.lyrics = {"kind": kind, "lang": lang, "text": text}

    def _parse_cue(self, p: bytes) -> None:
        cnt = struct.unpack_from("<I", p, 0)[0]
        pos = 4
        self.cues = []
        for _ in range(cnt):
            sf, ml = struct.unpack_from("<QI", p, pos)
            pos += 12
            self.cues.append((sf, p[pos : pos + ml].decode("utf-8")))
            pos += ml

    def _parse_seek(self, p: bytes) -> None:
        cnt = struct.unpack_from("<I", p, 0)[0]
        self.seeks = []
        for i in range(cnt):
            ff, off, fc, _ = struct.unpack_from("<QQII", p, 4 + i * 24)
            self.seeks.append((ff, off, fc))

    def _parse_hash(self, p: bytes) -> None:
        alg = p[0]
        dlen = struct.unpack_from("<I", p, 4)[0]
        if alg in (HASH_SHA256, HASH_BLAKE3) and dlen == 32:
            self.hash_alg = alg
            self.hash_digest = p[8 : 8 + dlen]

    def iter_blocks(self, verify_crc: bool = True):
        self.fp.seek(self.first_blk_offset)
        ch = int(self.info["channels"])
        sb = int(self.info["sample_bytes"])
        stype = int(self.info["sample_type"])
        stride = ch * sb

        while self.fp.tell() < self.data_end:
            env = self.fp.read(CHUNK_HDR_LEN)
            if len(env) != CHUNK_HDR_LEN:
                break
            fc = env[:4]
            cl = struct.unpack("<Q", env[4:12])[0]
            if fc == b"BLK ":
                bhdr = self.fp.read(BLK_HDR_LEN)
                sync, bflags, mode, decorr, frames, first_frame, body_len, raw_bytes, hcrc, bcrc, _ = struct.unpack(
                    "<IHBBIQQQIII", bhdr
                )
                if sync != BLK_SYNC:
                    raise ValueError("Invalid BLK sync")
                if verify_crc and crc32c(bhdr[:36]) != hcrc:
                    raise ValueError(f"BLK header CRC32C mismatch at frame {first_frame}")
                body = self.fp.read(body_len)
                if len(body) != body_len:
                    raise ValueError("Truncated BLK body")
                if verify_crc and crc32c(body) != bcrc:
                    raise ValueError(f"BLK body CRC32C mismatch at frame {first_frame}")

                groups = (frames + 7) // 8 if stype == SAMPLE_DSD_1BIT else frames
                if mode == MODE_RAW_INTERLEAVED:
                    raw = body
                elif mode == MODE_RAW_PLANAR:
                    out = bytearray(raw_bytes)
                    for c in range(ch):
                        sp = c * groups * sb
                        for g in range(groups):
                            out[g * stride + c * sb : g * stride + (c + 1) * sb] = body[sp + g * sb : sp + (g + 1) * sb]
                    raw = bytes(out)
                elif mode == MODE_CONST:
                    raw = body * groups
                elif mode == MODE_SHIFT_PACK:
                    out = bytearray(raw_bytes)
                    pos = 0
                    for c in range(ch):
                        wasted, pos = dec_uvarint(body, pos)
                        kept = sb - wasted
                        for g in range(groups):
                            dst = g * stride + c * sb
                            out[dst + wasted : dst + sb] = body[pos : pos + kept]
                            pos += kept
                    if pos != len(body):
                        raise ValueError("Trailing bytes in SHIFT_PACK")
                    raw = bytes(out)
                elif mode == MODE_DELTA_BITPACK:
                    pos = 0
                    chans = []
                    for _ in range(ch):
                        cv, pos = decode_delta_channel(body, pos, frames)
                        chans.append(cv)
                    if pos != len(body):
                        raise ValueError("Trailing bytes in DELTA_BITPACK")
                    if ch == 2 and decorr != DECORR_NONE:
                        c0, c1 = chans[0], chans[1]
                        lch, rch = [0] * frames, [0] * frames
                        if decorr == DECORR_LEFT_SIDE:
                            for i in range(frames):
                                lch[i] = c0[i]
                                rch[i] = (c0[i] - c1[i]) & MASK64
                        elif decorr == DECORR_RIGHT_SIDE:
                            for i in range(frames):
                                lch[i] = (c0[i] + c1[i]) & MASK64
                                rch[i] = c1[i]
                        elif decorr == DECORR_MID_SIDE:
                            for i in range(frames):
                                s = c1[i]
                                m = ((c0[i] << 1) | (s & 1)) & MASK64
                                lch[i] = arshift1(m + s)
                                rch[i] = arshift1(m - s)
                        else:
                            raise ValueError(f"Unknown decorr {decorr}")
                        chans = [lch, rch]
                    out = bytearray(raw_bytes)
                    if sb == 3 and ch == 2:
                        c0, c1 = chans[0], chans[1]
                        for i in range(frames):
                            o = i * 6
                            l, r = c0[i], c1[i]
                            out[o] = l & 0xFF
                            out[o + 1] = (l >> 8) & 0xFF
                            out[o + 2] = (l >> 16) & 0xFF
                            out[o + 3] = r & 0xFF
                            out[o + 4] = (r >> 8) & 0xFF
                            out[o + 5] = (r >> 16) & 0xFF
                    elif sb == 2 and ch == 2:
                        c0, c1 = chans[0], chans[1]
                        for i in range(frames):
                            struct.pack_into("<HH", out, i * 4, c0[i] & 0xFFFF, c1[i] & 0xFFFF)
                    else:
                        for c in range(ch):
                            cp = chans[c]
                            for i in range(frames):
                                out[i * stride + c * sb : i * stride + (c + 1) * sb] = (
                                    cp[i] & ((1 << (sb * 8)) - 1)
                                ).to_bytes(sb, "little")
                    raw = bytes(out)
                else:
                    raise ValueError(f"Unsupported block mode {mode}")

                yield {
                    "first_frame": first_frame,
                    "frames": frames,
                    "mode": mode,
                    "decorr": decorr,
                    "body_len": body_len,
                    "raw_bytes": raw_bytes,
                    "raw": raw,
                }
            elif fc == b"HASH":
                self._parse_hash(self.fp.read(cl))
            elif fc == b"IDX ":
                self.fp.seek(cl, os.SEEK_CUR)
            else:
                self.fp.seek(cl, os.SEEK_CUR)


# ==================== Input Source Readers (WAV / RF64 / AIFF / DSF) ====================

def open_audio_source(path: str):
    fp = open(path, "rb")
    head = fp.read(12)
    fp.seek(0)
    if head[:4] in (b"RIFF", b"RF64") and head[8:12] == b"WAVE":
        return _parse_wav_source(fp, head[:4] == b"RF64")
    if head[:4] == b"FORM" and head[8:12] in (b"AIFF", b"AIFC"):
        return _parse_aiff_source(fp)
    if head[:4] == b"DSD ":
        return _parse_dsf_source(fp)
    fp.close()
    raise ValueError(f"Unsupported input format (expected WAV/RF64/AIFF/DSF): {path}")


def _parse_wav_source(fp, is_rf64: bool):
    fp.seek(12)
    ds64_data = 0
    meta = {}
    while True:
        hdr = fp.read(8)
        if len(hdr) < 8:
            break
        cid, csz = hdr[:4], struct.unpack("<I", hdr[4:8])[0]
        if cid == b"ds64" and csz >= 24:
            d = fp.read(24)
            ds64_data = struct.unpack("<Q", d[8:16])[0]
            fp.seek(csz - 24, os.SEEK_CUR)
        elif cid == b"fmt " and csz >= 16:
            fb = fp.read(csz)
            tag, ch, sr, _, _, bps = struct.unpack_from("<HHIIHH", fb, 0)
            is_float = (tag == 3)
            wmask = 0
            if tag == 0xFFFE and len(fb) >= 40:
                wmask = struct.unpack_from("<I", fb, 20)[0]
                sub = struct.unpack_from("<H", fb, 24)[0]
                is_float = (sub == 3)
                if sub not in (1, 3):
                    raise ValueError(f"Unsupported WAVE_FORMAT_EXTENSIBLE subformat {sub}")
            elif tag not in (1, 3):
                raise ValueError(f"Unsupported WAV format tag {tag}")
            stype = SAMPLE_PCM_FLOAT if is_float else (SAMPLE_PCM_UINT if bps == 8 else SAMPLE_PCM_SINT)
            meta = {
                "fp": fp, "kind": "wav", "sample_type": stype, "stream_flags": 0,
                "sr_num": sr, "sr_den": 1, "bit_depth": bps, "channels": ch,
                "sample_bytes": bps // 8, "wave_mask": wmask, "be": False,
            }
        elif cid == b"data":
            dbytes = ds64_data if (is_rf64 and csz == 0xFFFFFFFF) else csz
            meta["data_offset"] = fp.tell()
            meta["data_bytes"] = dbytes
            meta["total_frames"] = dbytes // (meta["channels"] * meta["sample_bytes"])
            return meta
        else:
            fp.seek(csz, os.SEEK_CUR)
        if csz & 1:
            fp.seek(1, os.SEEK_CUR)
    raise ValueError("Incomplete WAV/RF64 file")


def _ieee80_to_int(b: bytes) -> int:
    exp = ((b[0] & 0x7F) << 8) | b[1]
    mant = int.from_bytes(b[2:10], "big")
    if exp == 0 and mant == 0:
        return 0
    return int(round(math.ldexp(float(mant), exp - 16383 - 63)))


def _parse_aiff_source(fp):
    hdr = fp.read(12)
    is_aifc = (hdr[8:12] == b"AIFC")
    meta = {}
    while True:
        chdr = fp.read(8)
        if len(chdr) < 8:
            break
        cid, csz = chdr[:4], struct.unpack(">I", chdr[4:8])[0]
        if cid == b"COMM":
            cb = fp.read(csz)
            ch, nframes, bps = struct.unpack_from(">HIH", cb, 0)
            sr = _ieee80_to_int(cb[8:18])
            comp = cb[18:22] if (is_aifc and len(cb) >= 22) else b"NONE"
            if comp == b"sowt":
                stype, be = SAMPLE_PCM_SINT, False
            elif comp == b"NONE":
                stype, be = SAMPLE_PCM_SINT, True
            elif comp in (b"fl32", b"FL32", b"fl64", b"FL64"):
                stype, be = SAMPLE_PCM_FLOAT, True
            else:
                raise ValueError(f"Unsupported AIFF compression {comp!r}")
            meta = {
                "fp": fp, "kind": "aiff", "sample_type": stype, "stream_flags": 0,
                "sr_num": sr, "sr_den": 1, "bit_depth": bps, "channels": ch,
                "sample_bytes": (bps + 7) // 8, "wave_mask": 0, "be": be,
                "total_frames": nframes,
            }
        elif cid == b"SSND":
            off, _ = struct.unpack(">II", fp.read(8))
            fp.seek(off, os.SEEK_CUR)
            meta["data_offset"] = fp.tell()
            meta["data_bytes"] = meta["total_frames"] * meta["channels"] * meta["sample_bytes"]
            return meta
        else:
            fp.seek(csz, os.SEEK_CUR)
        if csz & 1:
            fp.seek(1, os.SEEK_CUR)
    raise ValueError("Incomplete AIFF/AIFC file")


def _parse_dsf_source(fp):
    dsd_hdr = fp.read(28)
    if len(dsd_hdr) != 28 or dsd_hdr[:4] != b"DSD ":
        raise ValueError("Bad DSF header")
    fmt_hdr = fp.read(52)
    if len(fmt_hdr) != 52 or fmt_hdr[:4] != b"fmt ":
        raise ValueError("Bad DSF fmt chunk")
    _, _, _, ch_num, sr, bps, sample_cnt, blk_per_ch, _ = struct.unpack_from("<IIIIIIQII", fmt_hdr, 12)
    if bps != 1:
        raise ValueError("DSF must be 1-bit")
    data_hdr = fp.read(12)
    if data_hdr[:4] != b"data":
        raise ValueError("Missing DSF data chunk")
    return {
        "fp": fp, "kind": "dsf", "sample_type": SAMPLE_DSD_1BIT,
        "stream_flags": STRM_FLAG_DSD_LSB, # DSF stores LSB-first bits!
        "sr_num": sr, "sr_den": 1, "bit_depth": 1, "channels": ch_num,
        "sample_bytes": 1, "wave_mask": 0, "be": False,
        "total_frames": sample_cnt, "dsf_blk": blk_per_ch,
        "data_offset": fp.tell(),
    }


def _swap_be_to_le(data: bytes, sb: int) -> bytes:
    if sb <= 1:
        return data
    out = bytearray(len(data))
    for i in range(0, len(data), sb):
        out[i : i + sb] = data[i : i + sb][::-1]
    return bytes(out)


# ==================== KLA Encoder (Python) ====================

def encode_block_payload(raw: bytes, frames: int, stype: int, ch: int, sb: int, bd: int, strategy: str) -> Tuple[int, int, bytes]:
    stride = ch * sb
    groups = (frames + 7) // 8 if stype == SAMPLE_DSD_1BIT else frames
    if strategy == "raw" or groups == 0:
        return MODE_RAW_INTERLEAVED, DECORR_NONE, raw

    # 1. CONST
    first = raw[:stride]
    if groups > 1 and raw == first * groups:
        return MODE_CONST, DECORR_NONE, first

    best_mode, best_decorr, best_body = MODE_RAW_INTERLEAVED, DECORR_NONE, raw
    if stype not in (SAMPLE_PCM_SINT, SAMPLE_PCM_UINT):
        return best_mode, best_decorr, best_body

    # 2. SHIFT_PACK (trailing whole zero bytes)
    wb = [sb - 1] * ch
    for c in range(ch):
        w = sb - 1
        for g in range(groups):
            off = g * stride + c * sb
            z = 0
            while z < w and raw[off + z] == 0:
                z += 1
            w = z
            if w == 0:
                break
        wb[c] = w
    if any(w > 0 for w in wb):
        sp = bytearray()
        for c in range(ch):
            w = wb[c]
            kept = sb - w
            sp.extend(enc_uvarint(w))
            for g in range(groups):
                off = g * stride + c * sb + w
                sp.extend(raw[off : off + kept])
        if len(sp) < len(best_body):
            best_mode, best_decorr, best_body = MODE_SHIFT_PACK, DECORR_NONE, bytes(sp)

    # 3. DELTA_BITPACK (order 1..3, stereo decorr)
    if sb <= 8 and frames >= 32:
        is_signed = (stype == SAMPLE_PCM_SINT)
        threshold = len(best_body) if strategy == "delta" else (len(best_body) - len(best_body) // 12)
        chans: List[List[int]] = [[0] * frames for _ in range(ch)]
        if sb == 3 and is_signed and ch == 2:
            c0, c1 = chans[0], chans[1]
            for i in range(frames):
                o = i * 6
                l = raw[o] | (raw[o + 1] << 8) | (raw[o + 2] << 16)
                if l & 0x800000:
                    l |= ~0xFFFFFF
                r = raw[o + 3] | (raw[o + 4] << 8) | (raw[o + 5] << 16)
                if r & 0x800000:
                    r |= ~0xFFFFFF
                c0[i] = l & MASK64
                c1[i] = r & MASK64
        else:
            for c in range(ch):
                cp = chans[c]
                for i in range(frames):
                    off = i * stride + c * sb
                    val = int.from_bytes(raw[off : off + sb], "little", signed=is_signed)
                    cp[i] = val & MASK64

        def best_ch(arr: List[int]) -> bytes:
            cand = [encode_delta_channel(arr, o, 128) for o in (1, 2, 3)]
            return min(cand, key=len)

        if ch == 2:
            lch, rch = chans[0], chans[1]
            cands = [(DECORR_NONE, lch, rch), (DECORR_LEFT_SIDE, lch, [(lch[i] - rch[i]) & MASK64 for i in range(frames)])]
            if is_signed and bd <= 62:
                cands.append((
                    DECORR_MID_SIDE,
                    [arshift1(lch[i] + rch[i]) for i in range(frames)],
                    [(lch[i] - rch[i]) & MASK64 for i in range(frames)],
                ))
            for dm, a, b in cands:
                body = best_ch(a) + best_ch(b)
                if len(body) < threshold:
                    threshold = len(body)
                    best_mode, best_decorr, best_body = MODE_DELTA_BITPACK, dm, body
        else:
            body = b"".join(best_ch(c) for c in chans)
            if len(body) < threshold:
                best_mode, best_decorr, best_body = MODE_DELTA_BITPACK, DECORR_NONE, body

    return best_mode, best_decorr, best_body


def cmd_encode(args) -> int:
    src = open_audio_source(args.input)
    fp_in = src["fp"]
    stype = src["sample_type"]
    ch = src["channels"]
    sb = src["sample_bytes"]
    bd = src["bit_depth"]
    sr_num = src["sr_num"]
    sr_den = src["sr_den"]
    total_frames = src["total_frames"]
    hash_alg = {"blake3": HASH_BLAKE3, "sha256": HASH_SHA256, "none": HASH_NONE}[args.hash]

    if args.block > 0:
        blk_frames = args.block
    elif stype == SAMPLE_DSD_1BIT:
        blk_frames = 32768
    else:
        rate = sr_num // max(1, sr_den)
        blk_frames = 32768 if rate >= 300000 else (16384 if rate >= 150000 else (8192 if rate >= 80000 else 4096))

    flags = FLAG_HAS_FOOTER | FLAG_HAS_SEEK | (FLAG_HAS_HASH if hash_alg != HASH_NONE else 0)
    hasher = StreamHasher(hash_alg)
    seeks: List[Tuple[int, int, int]] = []

    # Build STRM chunk
    ltype = 1 if src["wave_mask"] else 0
    strm = bytearray(struct.pack("<BBBBI", stype, src["stream_flags"], ltype, 0, blk_frames))
    strm.extend(enc_ubig(sr_num))
    strm.extend(enc_ubig(sr_den))
    strm.extend(enc_ubig(bd))
    strm.extend(enc_ubig(ch))
    strm.extend(enc_ubig(total_frames))
    strm.extend(enc_ubig(sb))
    if ltype == 1:
        strm.extend(struct.pack("<Q", src["wave_mask"]))
    strm.extend(struct.pack("<I", crc32c(bytes(strm))))

    meta_blob = bytearray()
    tags: List[Tuple[str, str]] = []
    for kv in (args.tag or []):
        if "=" in kv:
            k, v = kv.split("=", 1)
            tags.append((k, v))
    if tags:
        meta_blob.extend(serialize_tags(tags))
    if args.cover:
        with open(args.cover, "rb") as cf:
            cdata = cf.read()
        meta_blob.extend(serialize_picture(3, guess_mime(cdata, args.cover), "Cover", cdata))
    if args.lyrics:
        with open(args.lyrics, "r", encoding="utf-8") as lf:
            ltxt = lf.read()
        lkind = 1 if "[0" in ltxt else 0
        meta_blob.extend(serialize_lyrics(lkind, "und", ltxt))
    if args.master:
        meta_blob.extend(make_chunk(b"MSTR", args.master.encode("utf-8")))
    if args.pad > 0:
        meta_blob.extend(make_chunk(b"PAD ", b"\x00" * args.pad))

    t0 = time.perf_counter()
    raw_total = 0
    with open(args.output, "wb") as out:
        out.write(MAGIC)
        out.write(struct.pack("<HHI", VER_MAJOR, VER_MINOR, flags))
        out.write(make_chunk(b"STRM", bytes(strm)))
        out.write(meta_blob)

        fp_in.seek(src["data_offset"])
        first_frame = 0
        if src["kind"] == "dsf":
            dsf_blk = src["dsf_blk"]
            rem_ticks = total_frames
            while rem_ticks > 0:
                ch_blks = [fp_in.read(dsf_blk) for _ in range(ch)]
                if any(len(b) < dsf_blk for b in ch_blks):
                    break
                take_ticks = min(rem_ticks, dsf_blk * 8)
                groups = (take_ticks + 7) // 8
                inter = bytearray(groups * ch)
                for g in range(groups):
                    for c in range(ch):
                        inter[g * ch + c] = ch_blks[c][g]
                raw = bytes(inter)
                hasher.update(raw)
                raw_total += len(raw)
                mode, decorr, body = encode_block_payload(raw, take_ticks, stype, ch, 1, 1, args.strategy)
                off = out.tell()
                is_last = 1 if (rem_ticks - take_ticks == 0) else 0
                bhdr = struct.pack(
                    "<IHBBIQQQ", BLK_SYNC, is_last, mode, decorr, take_ticks, first_frame, len(body), len(raw)
                )
                bhdr += struct.pack("<III", crc32c(bhdr), crc32c(body), 0)
                out.write(make_chunk(b"BLK ", bhdr + body))
                seeks.append((first_frame, off, take_ticks))
                first_frame += take_ticks
                rem_ticks -= take_ticks
        else:
            rem = total_frames
            stride = ch * sb
            while rem > 0:
                take = min(rem, blk_frames)
                raw = fp_in.read(take * stride)
                if len(raw) != take * stride:
                    raise IOError("Short read from audio input")
                if src["be"]:
                    raw = _swap_be_to_le(raw, sb)
                hasher.update(raw)
                raw_total += len(raw)
                mode, decorr, body = encode_block_payload(raw, take, stype, ch, sb, bd, args.strategy)
                off = out.tell()
                is_last = 1 if (rem - take == 0) else 0
                bhdr = struct.pack(
                    "<IHBBIQQQ", BLK_SYNC, is_last, mode, decorr, take, first_frame, len(body), len(raw)
                )
                bhdr += struct.pack("<III", crc32c(bhdr), crc32c(body), 0)
                out.write(make_chunk(b"BLK ", bhdr + body))
                seeks.append((first_frame, off, take))
                first_frame += take
                rem -= take

        idx_off = out.tell()
        ib = bytearray(struct.pack("<I", len(seeks)))
        for ff, off, fc in seeks:
            ib.extend(struct.pack("<QQII", ff, off, fc, 0))
        out.write(make_chunk(b"IDX ", bytes(ib)))

        if hash_alg != HASH_NONE:
            dig = hasher.digest()
            out.write(make_chunk(b"HASH", struct.pack("<BBBB I", hash_alg, 0, 0, 0, len(dig)) + dig))

        foot = struct.pack("<Q", idx_off) + FOOTER_MAGIC
        foot += struct.pack("<I", crc32c(foot))
        out.write(foot)

    fp_in.close()
    dt = time.perf_counter() - t0
    out_sz = os.path.getsize(args.output)
    pct = 100.0 * out_sz / max(1, raw_total)
    print(f"Encoded {total_frames} frames -> {args.output} ({out_sz / 1048576:.2f} / {raw_total / 1048576:.2f} MiB, {pct:.1f}%) in {dt:.3f}s")
    return 0


def cmd_decode(args) -> int:
    t0 = time.perf_counter()
    with KlaReader(args.input) as r:
        stype = int(r.info["sample_type"])
        ch = int(r.info["channels"])
        sb = int(r.info["sample_bytes"])
        bd = int(r.info["bit_depth"])
        sr_num = int(r.info["sample_rate_num"])
        sr_den = int(r.info["sample_rate_den"])
        if sr_den != 1:
            raise ValueError("Rational sample rates cannot be stored in classic WAV/DSF")

        hasher = StreamHasher(r.hash_alg)
        total_raw = 0
        total_frames = 0

        if stype == SAMPLE_DSD_1BIT:
            # Write classic DSF (4096 B/ch blocks)
            all_ch = [bytearray() for _ in range(ch)]
            for blk in r.iter_blocks(verify_crc=True):
                raw = blk["raw"]
                hasher.update(raw)
                total_raw += len(raw)
                total_frames += blk["frames"]
                groups = len(raw) // ch
                for c in range(ch):
                    all_ch[c].extend(raw[c::ch])
            if r.hash_alg != HASH_NONE and hasher.digest() != r.hash_digest:
                raise ValueError("Whole-stream HASH mismatch!")
            dsf_blk = 4096
            nblks = (len(all_ch[0]) + dsf_blk - 1) // dsf_blk
            data_payload = nblks * dsf_blk * ch
            file_sz = 28 + 52 + 12 + data_payload
            with open(args.output, "wb") as out:
                out.write(b"DSD " + struct.pack("<QQQ", 28, file_sz, 0))
                out.write(b"fmt " + struct.pack("<QIIIIIIQII", 52, 1, 0, 2 if ch == 2 else 1, ch, sr_num, 1, total_frames, dsf_blk, 0))
                out.write(b"data" + struct.pack("<Q", 12 + data_payload))
                for b in range(nblks):
                    for c in range(ch):
                        chunk = all_ch[c][b * dsf_blk : (b + 1) * dsf_blk]
                        out.write(chunk.ljust(dsf_blk, b"\x00"))
        else:
            with open(args.output, "wb") as out:
                out.write(b"\x00" * 44)
                for blk in r.iter_blocks(verify_crc=True):
                    raw = blk["raw"]
                    hasher.update(raw)
                    out.write(raw)
                    total_raw += len(raw)
                    total_frames += blk["frames"]
                if r.hash_alg != HASH_NONE and hasher.digest() != r.hash_digest:
                    raise ValueError("Whole-stream HASH mismatch!")
                tag = 3 if stype == SAMPLE_PCM_FLOAT else 1
                bpf = ch * sb
                data32 = min(total_raw, 0xFFFFFFFF)
                whdr = struct.pack(
                    "<4sI4s4sIHHIIHH4sI",
                    b"RIFF", 36 + data32, b"WAVE", b"fmt ", 16, tag, ch, sr_num, sr_num * bpf, bpf, bd, b"data", data32,
                )
                out.seek(0)
                out.write(whdr)

    dt = time.perf_counter() - t0
    print(f"Decoded {total_frames} frames ({total_raw / 1048576:.2f} MiB) -> {args.output} in {dt:.3f}s (CRC32C & hash verified)")
    return 0


def cmd_inspect(args) -> int:
    with KlaReader(args.input) as r:
        inf = r.info
        sr_s = f"{inf['sample_rate_num']} Hz" if inf["sample_rate_den"] == 1 else f"{inf['sample_rate_num']}/{inf['sample_rate_den']} Hz"
        print(f"Format      : KingLosslessAudio (KLA) v{r.ver_major}.{r.ver_minor}")
        print(f"Sample Type : {SAMPLE_NAMES.get(int(inf['sample_type']), 'UNKNOWN')}")
        print(f"Sample Rate : {sr_s}")
        print(f"Bit Depth   : {inf['bit_depth']}-bit (canonical storage {inf['sample_bytes']} B/sample)")
        print(f"Channels    : {inf['channels']}")
        print(f"Total Frames: {inf['total_frames']}")
        print(f"Block Frames: {inf['default_block_frames']}")
        print(f"Seek Entries: {len(r.seeks)}")
        print(f"Padding     : {r.padding_bytes} bytes")
        print(f"Flags       : 0x{r.header_flags:08x}")
        if r.hash_alg != HASH_NONE:
            print(f"Hash ({HASH_NAMES[r.hash_alg]}): {r.hash_digest.hex()}")
        else:
            print("Hash        : (none)")
        if r.tags:
            print(f"Tags ({len(r.tags)}):")
            for k, v in r.tags:
                print(f"  {k} = {v}")
        if r.pictures:
            print(f"Pictures ({len(r.pictures)}):")
            for idx, p in enumerate(r.pictures):
                print(f"  [{idx}] type={p['type']} mime={p['mime']} desc=\"{p['desc']}\" size={len(p['data'])} bytes")
        if r.lyrics:
            kname = "LRC" if r.lyrics["kind"] == 1 else "PLAIN"
            print(f"Lyrics      : kind={kname} lang={r.lyrics['lang']} size={len(r.lyrics['text'].encode('utf-8'))} bytes")
        if r.master_info:
            print(f"Master Info : {r.master_info}")
        if r.cues:
            print(f"Cues ({len(r.cues)}):")
            for sf, m in r.cues:
                print(f"  frame={sf}  {m}")
        if args.blocks:
            stats: Dict[int, List[int]] = {}
            for blk in r.iter_blocks(verify_crc=True):
                m = blk["mode"]
                st = stats.setdefault(m, [0, 0, 0])
                st[0] += 1
                st[1] += blk["body_len"]
                st[2] += blk["raw_bytes"]
            print("Block Mode Breakdown:")
            for m in sorted(stats):
                cnt, bl, rl = stats[m]
                pct = 100.0 * bl / max(1, rl)
                print(f"  {MODE_NAMES.get(m, str(m)):<15s} : {cnt} blocks ({bl} / {rl} B, {pct:.1f}%)")
    return 0


def cmd_verify(args) -> int:
    t0 = time.perf_counter()
    with KlaReader(args.input) as r:
        hasher = StreamHasher(r.hash_alg)
        blocks = 0
        for blk in r.iter_blocks(verify_crc=True):
            hasher.update(blk["raw"])
            blocks += 1
        if r.hash_alg != HASH_NONE:
            dig = hasher.digest()
            if dig != r.hash_digest:
                print(f"VERIFY FAILED: {HASH_NAMES[r.hash_alg]} mismatch!", file=sys.stderr)
                return 1
    dt = time.perf_counter() - t0
    print(f"VERIFY OK ({blocks} blocks, CRC32C + {HASH_NAMES[r.hash_alg]}) in {dt:.3f}s")
    return 0


def cmd_extract(args) -> int:
    with KlaReader(args.input) as r:
        if args.cover:
            if not r.pictures:
                print("No embedded cover found.", file=sys.stderr)
                return 1
            p = r.pictures[0]
            with open(args.cover, "wb") as f:
                f.write(p["data"])
            print(f"Extracted cover ({len(p['data'])} bytes, {p['mime']}) -> {args.cover}")
        if args.lyrics:
            if not r.lyrics:
                print("No embedded lyrics found.", file=sys.stderr)
                return 1
            with open(args.lyrics, "w", encoding="utf-8") as f:
                f.write(r.lyrics["text"])
            print(f"Extracted lyrics -> {args.lyrics}")
    return 0


def cmd_retag(args) -> int:
    t0 = time.perf_counter()
    with KlaReader(args.input) as r:
        tags = dict(r.tags)
        pics = list(r.pictures)
        lyrics = r.lyrics
        mstr = r.master_info
        cues = list(r.cues)
        after_strm = r.after_strm
        first_blk = r.first_blk_offset
        data_end = r.data_end
        hdr_flags = r.header_flags

    for kv in (args.tag or []):
        if "=" in kv:
            k, v = kv.split("=", 1)
            tags[k] = v
    if args.cover is not None:
        if args.cover == "none":
            pics = []
        else:
            with open(args.cover, "rb") as cf:
                cd = cf.read()
            pics = [{"type": 3, "mime": guess_mime(cd, args.cover), "desc": "Cover", "data": cd}]
    if args.lyrics is not None:
        if args.lyrics == "none":
            lyrics = None
        else:
            with open(args.lyrics, "r", encoding="utf-8") as lf:
                lt = lf.read()
            lyrics = {"kind": 1 if "[0" in lt else 0, "lang": "und", "text": lt}
    if args.master is not None:
        mstr = None if args.master == "none" else args.master

    new_meta = bytearray()
    if tags:
        new_meta.extend(serialize_tags(list(tags.items())))
    for p in pics:
        new_meta.extend(serialize_picture(int(p["type"]), str(p["mime"]), str(p["desc"]), bytes(p["data"])))
    if lyrics:
        new_meta.extend(serialize_lyrics(int(lyrics["kind"]), str(lyrics["lang"]), str(lyrics["text"])))
    if mstr:
        new_meta.extend(make_chunk(b"MSTR", mstr.encode("utf-8")))
    if cues:
        cp = bytearray(struct.pack("<I", len(cues)))
        for sf, m in cues:
            mb = m.encode("utf-8")
            cp.extend(struct.pack("<QI", sf, len(mb)) + mb)
        new_meta.extend(make_chunk(b"CUE ", bytes(cp)))

    region = first_blk - after_strm
    rem = region - len(new_meta)
    if len(new_meta) <= region and (rem == 0 or rem >= CHUNK_HDR_LEN):
        if rem >= CHUNK_HDR_LEN:
            new_meta.extend(make_chunk(b"PAD ", b"\x00" * (rem - CHUNK_HDR_LEN)))
        with open(args.input, "r+b") as fp:
            fp.seek(after_strm)
            fp.write(new_meta)
        dt = time.perf_counter() - t0
        print(f"Retagged {args.input} in {dt:.4f}s (IN-PLACE via PAD, 0 audio bytes touched)")
        return 0

    # Lossless audio-copy fallback rewrite
    new_meta.extend(make_chunk(b"PAD ", b"\x00" * 4096))
    tmp = args.input + ".kla.tmp"
    with open(args.input, "rb") as src, open(tmp, "wb") as dst:
        dst.write(src.read(after_strm))
        dst.write(new_meta)
        new_first_blk = dst.tell()
        delta = new_first_blk - first_blk
        new_idx_off = 0
        src.seek(first_blk)
        while src.tell() < data_end:
            env = src.read(CHUNK_HDR_LEN)
            fc, cl = env[:4], struct.unpack("<Q", env[4:12])[0]
            if fc == b"IDX ":
                new_idx_off = dst.tell()
                ib = bytearray(src.read(cl))
                cnt = struct.unpack_from("<I", ib, 0)[0]
                for i in range(cnt):
                    old_off = struct.unpack_from("<Q", ib, 4 + i * 24 + 8)[0]
                    struct.pack_into("<Q", ib, 4 + i * 24 + 8, old_off + delta)
                dst.write(env + ib)
            else:
                dst.write(env)
                left = cl
                while left > 0:
                    chunk = src.read(min(65536, left))
                    dst.write(chunk)
                    left -= len(chunk)
        if hdr_flags & FLAG_HAS_FOOTER:
            foot = struct.pack("<Q", new_idx_off) + FOOTER_MAGIC
            foot += struct.pack("<I", crc32c(foot))
            dst.write(foot)
    os.replace(tmp, args.input)
    dt = time.perf_counter() - t0
    print(f"Retagged {args.input} in {dt:.4f}s (LOSSLESS audio-copy rewrite, IDX updated)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="KingLosslessAudio (KLA / .ka) v0.2 Pure-Python Tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("encode", help="Encode WAV/RF64/AIFF/DSF -> .ka")
    pe.add_argument("input")
    pe.add_argument("output")
    pe.add_argument("--strategy", choices=["auto", "raw", "delta"], default="auto")
    pe.add_argument("--hash", choices=["blake3", "sha256", "none"], default="blake3")
    pe.add_argument("--pad", type=int, default=4096)
    pe.add_argument("--block", type=int, default=0)
    pe.add_argument("--tag", action="append")
    pe.add_argument("--cover")
    pe.add_argument("--lyrics")
    pe.add_argument("--master")

    pd = sub.add_parser("decode", help="Decode .ka -> WAV/DSF")
    pd.add_argument("input")
    pd.add_argument("output")

    pi = sub.add_parser("inspect", help="Inspect .ka metadata & stream info")
    pi.add_argument("input")
    pi.add_argument("--blocks", action="store_true")

    pv = sub.add_parser("verify", help="Verify CRC32C + whole-stream BLAKE3/SHA-256")
    pv.add_argument("input")

    px = sub.add_parser("extract", help="Extract cover/lyrics from .ka")
    px.add_argument("input")
    px.add_argument("--cover")
    px.add_argument("--lyrics")

    pr = sub.add_parser("retag", help="Lossless in-place metadata editor")
    pr.add_argument("input")
    pr.add_argument("--tag", action="append")
    pr.add_argument("--cover")
    pr.add_argument("--lyrics")
    pr.add_argument("--master")

    args = ap.parse_args()
    dispatch = {
        "encode": cmd_encode,
        "decode": cmd_decode,
        "inspect": cmd_inspect,
        "verify": cmd_verify,
        "extract": cmd_extract,
        "retag": cmd_retag,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
