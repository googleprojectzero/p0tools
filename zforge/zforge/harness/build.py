#!/usr/bin/env python3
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

"""Fetch and build ZForge C11 decoder harnesses (ASan+UBSan and Linux MSan)."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
HARNESS_SRC = HARNESS_DIR / "harness.c"
BUILD_DIR = HARNESS_DIR / "build"
DEPS_DIR = HARNESS_DIR / "deps"

HOST_OS = platform.system()
HOST_ARCH = platform.machine()

COMMON_CFLAGS = ["-fno-omit-frame-pointer", "-g1", "-O1"]
SAN_FLAGS = {
    "asan": [
        "-fsanitize=address,undefined",
        "-fno-sanitize=function",
        "-fno-sanitize-recover=address,undefined",
    ],
    "msan": ["-fsanitize=memory", "-fsanitize-memory-track-origins=2"],
}

ZLIB_INFLATE_SRCS = ["adler32.c", "crc32.c", "inflate.c", "inftrees.c", "inffast.c", "zutil.c"]


@dataclass(frozen=True)
class DecoderSpec:
    repo_name: str
    url: str
    commit: str
    sanitizers: tuple[str, ...]
    flavor: str


TARGETS: dict[str, DecoderSpec] = {
    "zlib-1.4.0.1": DecoderSpec(
        "zlib",
        "https://github.com/madler/zlib.git",
        "a28e8d5acad59823917e4e556a87584a803ac15e",
        ("asan",),
        "zlib",
    ),
    "apple-zlib-100.120.1": DecoderSpec(
        "apple-zlib",
        "https://github.com/apple-oss-distributions/zlib.git",
        "3dbd11404a18ac1d6ed3ca9c1d6a01d049bf8674",  # patched
        ("asan", "msan"),
        "apple",
    ),
    "apple-zlib-100": DecoderSpec(
        "apple-zlib",
        "https://github.com/apple-oss-distributions/zlib.git",
        "06673bf7cb4066003fd14a0b87085c05739fc4ac",  # vulnerable to CVE-2026-28920
        ("asan", "msan"),
        "apple",
    ),
    "chromium-zlib-1.4": DecoderSpec(
        "chromium-zlib",
        "https://chromium.googlesource.com/chromium/src/third_party/zlib.git",
        "6c58acf8b576ffb36af94ff5eedded7a0f3edb66",
        ("asan",),
        "chromium",
    ),
}


def ensure_source(spec: DecoderSpec, src_dir: Path | None) -> Path:
    """Checkout ``spec.commit`` into ``deps/src/<repo>@<sha12>`` (cached across runs)."""
    dst = DEPS_DIR / "src" / f"{spec.repo_name}@{spec.commit[:12]}"
    if (dst / ".git").exists():
        head = subprocess.run(
            ["git", "-C", str(dst), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if head.returncode == 0 and head.stdout.strip().lower() == spec.commit:
            return dst

    shutil.rmtree(dst, ignore_errors=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src_dir is not None:
        local = src_dir / spec.repo_name
        print(f"==> Checking out {spec.repo_name} @ {spec.commit[:12]} from {local}")
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(local), str(dst)], check=True)
    else:
        print(f"==> Fetching {spec.repo_name} @ {spec.commit[:12]} from {spec.url}")
        dst.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dst), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(dst), "remote", "add", "origin", spec.url], check=True)
        fetch = subprocess.run(
            ["git", "-C", str(dst), "fetch", "-q", "--depth", "1", "origin", spec.commit],
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if fetch.returncode != 0:
            subprocess.run(["git", "-C", str(dst), "fetch", "-q", "--tags", "origin"], check=True)
    subprocess.run(["git", "-C", str(dst), "checkout", "-q", "--detach", spec.commit], check=True)
    return dst


def _recipe(
    spec: DecoderSpec, src: Path, san: str
) -> tuple[list[Path], list[str], Path, list[str]]:
    if spec.flavor == "zlib":
        srcs = [src / f for f in ZLIB_INFLATE_SRCS]
        cflags = ["-Wno-deprecated-non-prototype", "-DZ_HAVE_UNISTD_H", f"-I{src}"]
        return srcs, cflags, src, []

    if spec.flavor == "apple":
        zdir, addon = src / "zlib", src / "AddOn"
        if not (zdir / "zconf.h").is_file():
            shutil.copyfile(zdir / "zconf.in.h", zdir / "zconf.h")
        cflags = [
            "-Wno-deprecated-non-prototype",
            "-DINFFAST_OPT",
            "-DZ_ALLOC_WRAPPER=0",
            "-DZ_HAVE_UNISTD_H=1",
            "-include", "stdint.h",
            "-include", "unistd.h",
            f"-I{zdir}",
            f"-I{addon}",
            "-include", str(zdir / "zutil.h"),
            "-include", str(addon / "zopt_defs.h"),
        ]
        link_flags = ["-fno-sanitize=alignment,shift-base"] if san == "asan" else []
        cflags.extend(link_flags)
        if HOST_OS != "Darwin":
            cflags.append("-D__API_AVAILABLE(...)=")
        if HOST_ARCH in ("x86_64", "amd64"):
            cflags.append("-mssse3")
        elif HOST_ARCH in ("aarch64", "arm64") and HOST_OS != "Darwin":
            cflags.append("-D__arm64__=1")
        srcs = [
            *(zdir / f for f in ZLIB_INFLATE_SRCS if f != "inffast.c"),
            addon / "zopt_inffast.c",
        ]
        return srcs, cflags, zdir, link_flags

    # Chromium zlib + SIMD optimizations (uses contrib/optimizations/inflate.c)
    rel = [
        *[f for f in ZLIB_INFLATE_SRCS if f != "inflate.c"],
        "cpu_features.c",
        "contrib/optimizations/inffast_chunk.c",
        "contrib/optimizations/inflate.c",
    ]
    cflags = [
        "-Wno-deprecated-non-prototype",
        "-Wno-incompatible-pointer-types",
        "-DZLIB_IMPLEMENTATION",
        "-pthread",
        f"-I{src}",
    ]
    link_flags = ["-pthread"]
    if san == "asan":
        cflags.append("-fno-sanitize=alignment")
        link_flags.append("-fno-sanitize=alignment")
    if HOST_ARCH in ("x86_64", "amd64"):
        cflags.extend([
            "-DADLER32_SIMD_SSSE3", "-DX86_NOT_WINDOWS", "-DINFLATE_CHUNK_SIMD_SSE2",
            "-DINFLATE_CHUNK_READ_64LE", "-DCRC32_SIMD_SSE42_PCLMUL",
            "-mssse3", "-msse4.2", "-mpclmul",
        ])
        rel.extend(["adler32_simd.c", "crc32_simd.c", "crc_folding.c"])
    elif HOST_ARCH in ("aarch64", "arm64"):
        cflags.extend([
            "-DADLER32_SIMD_NEON", "-DINFLATE_CHUNK_SIMD_NEON", "-DINFLATE_CHUNK_READ_64LE",
            "-DCRC32_ARMV8_CRC32",
            "-DARMV8_OS_LINUX" if HOST_OS == "Linux" else "-DARMV8_OS_MACOS",
        ])
        if HOST_OS == "Linux":
            cflags.append("-march=armv8-a+crc")
        rel.extend(["adler32_simd.c", "crc32_simd.c"])
    return [src / f for f in rel], cflags, src, link_flags


def build_target(
    name: str, spec: DecoderSpec, *, cc: str, src_dir: Path | None, jobs: int
) -> list[Path]:
    src = ensure_source(spec, src_dir)
    built: list[Path] = []
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    for san in spec.sanitizers:
        if san == "msan" and HOST_OS != "Linux":
            print(f"==> Skipping {name} ({san}: Linux only)")
            continue
        print(f"==> Building {name} ({san})")
        srcs, extra_cflags, inc_dir, link_flags = _recipe(spec, src, san)
        cflags = [*COMMON_CFLAGS, *SAN_FLAGS[san], "-fPIC", *extra_cflags]
        with tempfile.TemporaryDirectory() as tmp:
            objs = [Path(tmp) / f"{i:02d}_{s.stem}.o" for i, s in enumerate(srcs)]

            def compile_one(source: Path, obj: Path) -> None:
                subprocess.run([cc, *cflags, "-c", str(source), "-o", str(obj)], check=True)

            with ThreadPoolExecutor(max_workers=jobs) as pool:
                list(pool.map(compile_one, srcs, objs))
            for suffix, wbits in (("", []), ("-raw", ["-DINFLATE_WBITS=-15"])):
                out_bin = BUILD_DIR / f"harness-{name}{suffix}-{san}"
                subprocess.run(
                    [
                        cc, "-std=c11", *COMMON_CFLAGS, "-Wall", "-Wextra", *SAN_FLAGS[san],
                        *link_flags, *wbits, f"-I{inc_dir}", str(HARNESS_SRC), *map(str, objs),
                        "-o", str(out_bin),
                    ],
                    check=True,
                )
                built.append(out_bin)
    return built


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build ZForge C11 decoder harnesses.")
    parser.add_argument("targets", nargs="*", choices=list(TARGETS), help="Targets (default: all)")
    parser.add_argument("--src-dir", type=Path, help="Offline directory with pre-cloned repos")
    parser.add_argument("--jobs", "-j", type=int, default=os.cpu_count() or 4, help="Parallel jobs")
    parser.add_argument("--clean", action="store_true", help="Remove build/ and deps/")
    args = parser.parse_args(argv)

    if args.clean:
        for path in (BUILD_DIR, DEPS_DIR):
            shutil.rmtree(path, ignore_errors=True)
        print("Cleaned harness build artifacts.")
        return 0

    cc = os.environ.get("CC", "clang")
    selected = args.targets or list(TARGETS)
    src_dir = args.src_dir.resolve() if args.src_dir else None
    all_bins: list[Path] = []
    for name in selected:
        all_bins.extend(build_target(name, TARGETS[name], cc=cc, src_dir=src_dir, jobs=args.jobs))

    print(f"\nBuilt {len(all_bins)} harness(es) in {BUILD_DIR}:")
    for binary in all_bins:
        print(f"  {binary.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
