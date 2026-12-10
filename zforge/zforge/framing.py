# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""RFC 1950 (zlib) and RFC 1952 (gzip) headers, trailers, and stream wrappers."""

from __future__ import annotations

import struct
import zlib
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass

from . import constants
from .constants import BytesLike

# -- RFC 1950 (zlib) --


@dataclass(frozen=True, slots=True, kw_only=True)
class ZlibHeader:
    """RFC 1950 §2.2 zlib header (2 bytes, plus 4-byte DICTID if FDICT is active)."""

    cm: int = constants.CM_DEFLATE          # 4-bit compression method (8 = DEFLATE)
    cinfo: int = constants.CINFO_32K        # 4-bit window nibble (0..7 valid; 8..15 illegal)
    flevel: int = constants.FLEVEL_DEFAULT  # 2-bit compression-level hint (FLG bits 7..6)
    fdict: bool = False                     # explicit preset-dictionary flag
    dict_id_override: int | None = None     # explicit 32-bit DICTID (wins over preset_dict)
    dict_id_truncate_to: int | None = None  # keep first N bytes (<=0 omits, None = 4)
    fcheck_override: int | None = None      # explicit 5-bit FCHECK (None = valid mod-31)
    flg_override: int | None = None         # explicit 8-bit FLG byte (keeps DICTID if active)


@dataclass(frozen=True, slots=True, kw_only=True)
class ZlibTrailer:
    """RFC 1950 §2.2 big-endian Adler-32 trailer overrides (nominally 4 bytes)."""

    adler32_override: int | None = None  # explicit 32-bit Adler-32 (None = compute)
    truncate_to: int | None = None       # keep first N bytes (<=0 omits, None = 4)


def encode_zlib_header(
    header: ZlibHeader = ZlibHeader(), *, preset_dict: BytesLike | None = None
) -> bytes:
    """Serialize an RFC 1950 §2.2 zlib header (2 bytes, or 6 with DICTID)."""
    has_fdict = header.fdict or header.dict_id_override is not None or preset_dict is not None
    cmf = ((header.cinfo & 0x0F) << 4) | (header.cm & 0x0F)
    if header.flg_override is None:
        flg_base = ((header.flevel & 0x03) << 6) | (0x20 if has_fdict else 0)
        fcheck = (
            (31 - ((cmf * 256 + flg_base) % 31)) % 31
            if header.fcheck_override is None
            else header.fcheck_override & 0x1F
        )
        flg = flg_base | fcheck
    else:
        flg = header.flg_override & 0xFF

    out = bytearray((cmf, flg))
    if has_fdict:
        if header.dict_id_override is not None:
            dict_id = header.dict_id_override
        elif preset_dict is not None:
            dict_id = zlib.adler32(preset_dict)
        else:
            dict_id = 1
        raw = struct.pack(">I", dict_id & 0xFFFFFFFF)
        if header.dict_id_truncate_to is not None:
            raw = raw[: max(0, header.dict_id_truncate_to)]
        out.extend(raw)
    return bytes(out)


def encode_zlib_trailer(
    uncompressed: BytesLike, trailer: ZlibTrailer = ZlibTrailer()
) -> bytes:
    """Serialize the RFC 1950 §2.2 big-endian Adler-32 trailer (0..4 bytes)."""
    checksum = (
        zlib.adler32(uncompressed) if trailer.adler32_override is None else trailer.adler32_override
    )
    raw = struct.pack(">I", checksum & 0xFFFFFFFF)
    return raw if trailer.truncate_to is None else raw[: max(0, trailer.truncate_to)]


def wrap_zlib(
    payload: BytesLike,
    uncompressed: BytesLike,
    *,
    header: ZlibHeader | BytesLike = ZlibHeader(),
    trailer: ZlibTrailer | BytesLike = ZlibTrailer(),
    preset_dict: BytesLike | None = None,
) -> bytes:
    """Wrap a DEFLATE ``payload`` in an RFC 1950 zlib header and trailer."""
    hdr = (
        encode_zlib_header(header, preset_dict=preset_dict)
        if isinstance(header, ZlibHeader)
        else bytes(header)
    )
    trl = (
        encode_zlib_trailer(uncompressed, trailer)
        if isinstance(trailer, ZlibTrailer)
        else bytes(trailer)
    )
    return hdr + bytes(payload) + trl


# -- RFC 1952 (gzip) --


@dataclass(frozen=True, slots=True)
class GzipExtraSubfield:
    """RFC 1952 §2.3.1.1 FEXTRA subfield (``SI1 || SI2 || LEN_u16le || DATA``)."""

    si1: int                         # first subfield ID byte
    si2: int                         # second subfield ID byte
    data: BytesLike = b""            # subfield payload
    _: KW_ONLY
    len_override: int | None = None  # explicit 16-bit LEN; None = len(data) & 0xFFFF


@dataclass(frozen=True, slots=True, kw_only=True)
class GzipHeader:
    """RFC 1952 §2.3 gzip member header (10 bytes + optional sections)."""

    id1: int = constants.GZIP_ID1                                # magic byte 1 (0x1F)
    id2: int = constants.GZIP_ID2                                # magic byte 2 (0x8B)
    cm: int = constants.CM_DEFLATE                               # compression method (8)
    ftext: bool = False                                          # FTEXT ASCII hint bit
    fhcrc: bool = False                                          # FHCRC 16-bit header CRC flag
    reserved_flg: int = 0                                        # FLG bits 7..5 (non-zero illegal)
    flg_override: int | None = None                              # explicit FLG byte (keeps fields)
    mtime: int = 0                                               # 32-bit LE modification time
    xfl: int = constants.GZIP_XFL_DEFAULT                        # extra flags byte
    os: int = constants.GZIP_OS_UNKNOWN                          # OS identifier (255 = unknown)
    extra: BytesLike | Sequence[GzipExtraSubfield] | None = None  # FEXTRA bytes or subfields
    xlen_override: int | None = None                             # explicit 16-bit LE XLEN
    fname: BytesLike | str | None = None                         # FNAME (Latin-1 str or bytes)
    fname_null_terminate: bool = True                            # append NUL after FNAME
    fcomment: BytesLike | str | None = None                      # FCOMMENT (Latin-1 str or bytes)
    fcomment_null_terminate: bool = True                         # append NUL after FCOMMENT
    hcrc_override: int | None = None                             # explicit 16-bit LE FHCRC


@dataclass(frozen=True, slots=True, kw_only=True)
class GzipTrailer:
    """RFC 1952 §2.3 little-endian ``CRC32 || ISIZE`` trailer overrides (nominally 8 bytes)."""

    crc32_override: int | None = None  # explicit 32-bit CRC-32 (None = compute)
    isize_override: int | None = None  # explicit 32-bit ISIZE (None = len(uncompressed))
    truncate_to: int | None = None     # keep first N bytes (<=0 omits, None = 8)


def encode_gzip_header(header: GzipHeader = GzipHeader()) -> bytes:
    """Serialize an RFC 1952 §2.3 gzip header."""
    has_extra = header.extra is not None or header.xlen_override is not None
    has_fhcrc = header.fhcrc or header.hcrc_override is not None
    if header.flg_override is not None:
        flg = header.flg_override & 0xFF
    else:
        flg = (
            (constants.GZIP_FTEXT if header.ftext else 0)
            | (constants.GZIP_FHCRC if has_fhcrc else 0)
            | (constants.GZIP_FEXTRA if has_extra else 0)
            | (constants.GZIP_FNAME if header.fname is not None else 0)
            | (constants.GZIP_FCOMMENT if header.fcomment is not None else 0)
            | ((header.reserved_flg & 0x07) << 5)
        )
    out = bytearray(
        struct.pack(
            "<BBBBLBB",
            header.id1 & 0xFF,
            header.id2 & 0xFF,
            header.cm & 0xFF,
            flg,
            header.mtime & 0xFFFFFFFF,
            header.xfl & 0xFF,
            header.os & 0xFF,
        )
    )
    if has_extra:
        if header.extra is None:
            extra_bytes = b""
        elif isinstance(header.extra, BytesLike):
            extra_bytes = bytes(header.extra)
        else:
            buf = bytearray()
            for sf in header.extra:
                sf_len = len(sf.data) if sf.len_override is None else sf.len_override
                buf.extend(struct.pack("<BBH", sf.si1 & 0xFF, sf.si2 & 0xFF, sf_len & 0xFFFF))
                buf.extend(sf.data)
            extra_bytes = bytes(buf)
        xlen = len(extra_bytes) if header.xlen_override is None else header.xlen_override
        out.extend(struct.pack("<H", xlen & 0xFFFF) + extra_bytes)
    for value, null_term in (
        (header.fname, header.fname_null_terminate),
        (header.fcomment, header.fcomment_null_terminate),
    ):
        if value is not None:
            out.extend(value.encode("latin-1") if isinstance(value, str) else value)
            if null_term:
                out.append(0)
    if has_fhcrc:
        hcrc = (zlib.crc32(out) if header.hcrc_override is None else header.hcrc_override) & 0xFFFF
        out.extend(struct.pack("<H", hcrc))
    return bytes(out)


def encode_gzip_trailer(
    uncompressed: BytesLike, trailer: GzipTrailer = GzipTrailer()
) -> bytes:
    """Serialize the RFC 1952 §2.3 little-endian ``CRC32 || ISIZE`` trailer (0..8 bytes)."""
    checksum = (
        zlib.crc32(uncompressed) if trailer.crc32_override is None else trailer.crc32_override
    )
    isize = len(uncompressed) if trailer.isize_override is None else trailer.isize_override
    raw = struct.pack("<II", checksum & 0xFFFFFFFF, isize & 0xFFFFFFFF)
    return raw if trailer.truncate_to is None else raw[: max(0, trailer.truncate_to)]


def wrap_gzip(
    payload: BytesLike,
    uncompressed: BytesLike,
    *,
    header: GzipHeader | BytesLike = GzipHeader(),
    trailer: GzipTrailer | BytesLike = GzipTrailer(),
) -> bytes:
    """Wrap a DEFLATE ``payload`` in one RFC 1952 gzip member."""
    hdr = encode_gzip_header(header) if isinstance(header, GzipHeader) else bytes(header)
    trl = (
        encode_gzip_trailer(uncompressed, trailer)
        if isinstance(trailer, GzipTrailer)
        else bytes(trailer)
    )
    return hdr + bytes(payload) + trl
