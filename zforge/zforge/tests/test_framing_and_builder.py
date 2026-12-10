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

"""Unit tests for framing, ZBuilder, published blog-post PoCs, and README quick start."""

from __future__ import annotations

import gzip
import re
import struct
import zlib
from pathlib import Path

import pytest

from zforge import (
    BackRef,
    GzipExtraSubfield,
    GzipHeader,
    GzipTrailer,
    Literal,
    Symbol,
    Token,
    ZBuilder,
    ZlibHeader,
    ZlibTrailer,
    bits_from_histogram,
    constants,
)
from zforge.framing import (
    encode_gzip_header,
    encode_gzip_trailer,
    encode_zlib_header,
    encode_zlib_trailer,
    wrap_gzip,
    wrap_zlib,
)
from zforge.scenarios import SCENARIOS

RAW_WBITS = -15


def _inflate_with_dict(data: bytes, zdict: bytes, *, wbits: int = 15) -> bytes:
    decomp = zlib.decompressobj(wbits=wbits, zdict=zdict)
    out = decomp.decompress(data) + decomp.flush()
    assert decomp.eof
    return out


# -- Framing --


def test_zlib_framing() -> None:
    hdr = encode_zlib_header()
    assert hdr == b"\x78\x9c"
    assert (hdr[0] * 256 + hdr[1]) % 31 == 0

    # FDICT with preset_dict vs explicit dict_id_override & truncation
    with_dict = encode_zlib_header(preset_dict=b"dict")
    assert len(with_dict) == 6 and (with_dict[1] & 0x20)
    assert struct.unpack_from(">I", with_dict, 2)[0] == zlib.adler32(b"dict")
    overridden = encode_zlib_header(
        ZlibHeader(dict_id_override=0x11223344, dict_id_truncate_to=2), preset_dict=b"dict"
    )
    assert overridden[2:] == b"\x11\x22"

    # Hostile header overrides never raise
    bad_hdr = encode_zlib_header(ZlibHeader(cinfo=15, cm=9, fcheck_override=0))
    assert bad_hdr == bytes([0xF9, 0x80])

    # Trailer override, truncation, and raw wrap_zlib
    assert encode_zlib_trailer(b"abc", ZlibTrailer(adler32_override=0x12345678)) == (
        b"\x12\x34\x56\x78"
    )
    assert encode_zlib_trailer(b"abc", ZlibTrailer(truncate_to=2)) == (
        encode_zlib_trailer(b"abc")[:2]
    )
    assert wrap_zlib(b"\x03\x00", b"", header=b"\xAA", trailer=b"\xBB") == b"\xAA\x03\x00\xBB"


def test_gzip_framing_sections_and_errors() -> None:
    default_hdr = encode_gzip_header()
    assert default_hdr == b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"

    full_hdr = encode_gzip_header(
        GzipHeader(
            ftext=True,
            fhcrc=True,
            mtime=0x01020304,
            xfl=constants.GZIP_XFL_MAX_COMPRESSION,
            os=constants.GZIP_OS_UNIX,
            extra=[GzipExtraSubfield(ord("Z"), ord("F"), b"hi")],
            fname="a.txt",
            fcomment="note",
        )
    )
    assert full_hdr[3] == 0x1F  # FTEXT | FHCRC | FEXTRA | FNAME | FCOMMENT
    assert struct.unpack_from("<H", full_hdr, len(full_hdr) - 2)[0] == (
        zlib.crc32(full_hdr[:-2]) & 0xFFFF
    )

    # Oversized XLEN & non-NUL FNAME constructible; non-latin1 raises ValueError
    hostile = encode_gzip_header(
        GzipHeader(extra=b"ab", xlen_override=0xFFFF, fname="x", fname_null_terminate=False)
    )
    assert struct.unpack_from("<H", hostile, 10)[0] == 0xFFFF
    with pytest.raises(ValueError):
        encode_gzip_header(GzipHeader(fname="bad-\u2603"))

    trl = encode_gzip_trailer(b"hello", GzipTrailer(isize_override=42, truncate_to=6))
    assert len(trl) == 6
    assert wrap_gzip(b"\x03\x00", b"", header=b"\x11", trailer=b"\x22") == b"\x11\x03\x00\x22"


# -- ZBuilder --


@pytest.mark.parametrize("payload", [b"", b"Z", b"Repeat! " * 20, bytes(range(256))])
def test_zbuilder_roundtrips_all_formats(payload: bytes) -> None:
    assert zlib.decompress(ZBuilder(payload, fmt="zlib").build()) == payload
    assert zlib.decompress(ZBuilder(payload, fmt="raw").build(), RAW_WBITS) == payload
    assert gzip.decompress(ZBuilder(payload, fmt="gzip").build()) == payload


def test_zbuilder_format_validation_and_preset_dict() -> None:
    with pytest.raises(ValueError):
        ZBuilder(fmt="unknown")  # type: ignore[arg-type]

    z_stream = (
        ZBuilder(fmt="zlib")
        .set_preset_dict(b"hello ")
        .add_fixed_block([BackRef(6, 6), ord("!")], final=True)
        .build()
    )
    assert _inflate_with_dict(z_stream, b"hello ") == b"hello !"

    # preset_dict ignored for gzip and raw
    tokens: list[Token] = [BackRef(6, 6), ord("!")]
    for fmt in ("gzip", "raw"):
        with_dict = (
            ZBuilder(fmt=fmt)
            .set_preset_dict(b"hello ")
            .add_fixed_block(tokens, final=True)
            .build()
        )
        without = ZBuilder(fmt=fmt).add_fixed_block(tokens, final=True).build()
        assert with_dict == without


def test_zbuilder_checksum_override_and_simulation() -> None:
    # Non-canonical length 258 with explicit checksum data
    stream = (
        ZBuilder(fmt="zlib")
        .add_fixed_block(
            [ord("A"), Symbol(284, extra_bits=5, extra_value=31, dist_code=0)], final=True
        )
        .set_checksum_data(b"A" * 259)
        .build()
    )
    assert zlib.decompress(stream) == b"A" * 259

    custom = ZBuilder(b"abc", fmt="zlib").set_checksum_data(b"xyz").build()
    assert struct.unpack_from(">I", custom, len(custom) - 4)[0] == zlib.adler32(b"xyz")

    raw_framed = (
        ZBuilder(b"hi", fmt="zlib").set_zlib_header(b"\xAA\xBB").set_zlib_trailer(b"\xCC").build()
    )
    assert raw_framed.startswith(b"\xAA\xBB") and raw_framed.endswith(b"\xCC")


# -- Blog-post PoCs & README quick start --


def test_blog_post_examples_work() -> None:
    """All four published blog-post PoC snippets execute verbatim."""
    hello = (
        ZBuilder(fmt="zlib")
        .add_stored_block(b"hello ", final=False)
        .add_fixed_block([Literal(ord("A")), BackRef(3, 1)], final=False)
        .add_dynamic_block([Literal(ord("!"))], final=True)
        .build()
    )
    assert zlib.decompress(hello) == b"hello AAAA!"

    lit_852 = bits_from_histogram((0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 1, 2))
    dist_592 = bits_from_histogram((0, 1, 1, 1, 1, 0, 0, 1, 9, 9, 1, 1, 1, 1, 1, 2))
    poc_2005_1849 = (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            [Literal(0x41), BackRef(3, 1)],
            lit_lengths=lit_852,
            dist_lengths=dist_592,
            final=True,
        )
        .build()
    )
    assert zlib.decompress(poc_2005_1849, RAW_WBITS) == b"AAAA"

    lit_854 = bits_from_histogram((0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 231, 49, 1, 0, 3, 2))
    dist_594 = bits_from_histogram((0, 1, 1, 1, 0, 0, 0, 11, 9, 1, 1, 1, 1, 0, 3, 2))
    poc_pkzip = (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            [Literal(0x41), BackRef(3, 1)],
            lit_lengths=lit_854,
            dist_lengths=dist_594,
            hlit_override=31,
            hdist_override=31,
            final=True,
        )
        .build()
    )
    assert poc_pkzip == SCENARIOS["pkzip_max_huffman_table"].generate()

    poc_2026_28920 = (
        ZBuilder(fmt="raw")
        .add_fixed_block(
            [Literal(ord("1"))] * 4097 + [BackRef(258, 32768)] * 15 + [Literal(ord("2"))] * 21,
            final=True,
        )
        .build()
    )
    assert len(poc_2026_28920) == 4168


def test_readme_quickstart_snippets(project_dir: Path) -> None:
    """Execute the Quick start Python block from README.md directly."""
    readme_text = (project_dir / "README.md").read_text(encoding="utf-8")
    match = re.search(r"## Quick start\s+```python\n(.*?)\n```", readme_text, re.DOTALL)
    assert match is not None, "Quick start Python snippet not found in README.md"
    ns: dict[str, object] = {}
    exec(compile(match.group(1), "README.md", "exec"), ns)  # noqa: S102
    assert isinstance(ns["data"], bytes) and zlib.decompress(ns["data"]) == b"hello AAAA!"
    assert isinstance(ns["gz"], bytes) and gzip.decompress(ns["gz"]) == b"hello ZForge!"
    assert isinstance(ns["bad"], bytes) and (ns["bad"][0] >> 4) == 15
    assert struct.unpack_from(">I", ns["bad"], len(ns["bad"]) - 4)[0] == 0xDEADBEEF
