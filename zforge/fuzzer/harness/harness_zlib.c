/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Sanitizer and AFL++ persistent harness for zlib-compatible decoders.
 *
 * Streams output in 4 KiB heap chunks with exact-size heap input buffers in
 * both zlib/gzip auto-detect (`wbits = 15 + 32`, with concatenated gzip via
 * `inflateReset2`) and raw DEFLATE (`wbits = -15`). Under MSan, poisons the
 * output buffer before each `inflate()` and verifies produced bytes.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef ZFORGE_AFL
#include <unistd.h>
#endif

#if !defined(__APPLE__) && !defined(__API_AVAILABLE)
#define __API_AVAILABLE(...)
#endif
#include <zlib.h>

#if defined(__SANITIZE_MEMORY__)
#define HAS_MSAN 1
#elif defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define HAS_MSAN 1
#endif
#endif

#ifdef HAS_MSAN
#include <sanitizer/msan_interface.h>
#endif

#define OUT_CHUNK 4096U
#define MAX_OUT_BYTES (4ULL << 20)
#define MAX_IN_BYTES (4ULL << 20)
#define MAX_GZIP_MEMBERS 64U

static void run_inflate(const uint8_t *buf, size_t len, int wbits) {
    z_stream s;
    memset(&s, 0, sizeof(s));
    if (inflateInit2(&s, wbits) != Z_OK) return;

    /* Exact-size heap output buffer so even 1-byte OOB writes trip ASan. */
    uint8_t *out = (uint8_t *)malloc(OUT_CHUNK);
    if (!out) {
        inflateEnd(&s);
        return;
    }

    s.next_in = (Bytef *)buf;
    s.avail_in = (uInt)len;
    uint64_t total = 0;
    unsigned members = 0;
    uInt member_start_in = s.avail_in;

    for (;;) {
#ifdef HAS_MSAN
        __msan_poison(out, OUT_CHUNK);
#endif
        uInt in_before = s.avail_in;
        s.next_out = out;
        s.avail_out = OUT_CHUNK;
        int rc = inflate(&s, Z_NO_FLUSH);

        if (s.avail_out > OUT_CHUNK || s.avail_in > in_before) abort();
        size_t produced = OUT_CHUNK - (size_t)s.avail_out;
        if (produced > 0) {
#ifdef HAS_MSAN
            __msan_check_mem_is_initialized(out, produced);
#endif
            total += produced;
        }

        if (rc == Z_STREAM_END) {
            if (wbits == (15 + 32) && s.avail_in < member_start_in && s.avail_in >= 10 &&
                s.next_in[0] == 0x1F && s.next_in[1] == 0x8B &&
                ++members < MAX_GZIP_MEMBERS && total < MAX_OUT_BYTES &&
                inflateReset2(&s, wbits) == Z_OK) {
                member_start_in = s.avail_in;
                continue;
            }
            break;
        }
        if (rc != Z_OK || total >= MAX_OUT_BYTES || (s.avail_in == in_before && produced == 0)) {
            break;
        }
    }

    free(out);
    inflateEnd(&s);
}

static void fuzz_one(const uint8_t *buf, size_t len) {
    if (len == 0 || len > MAX_IN_BYTES) return;
    /* Exact-size heap copy so SIMD overreads hit the ASan redzone. */
    uint8_t *in = (uint8_t *)malloc(len);
    if (!in) return;
    memcpy(in, buf, len);
    run_inflate(in, len, 15 + 32);
    run_inflate(in, len, -15);
    free(in);
}

#ifdef ZFORGE_AFL
__AFL_FUZZ_INIT();

int main(void) {
    __AFL_INIT();
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(100000)) {
        unsigned int len = __AFL_FUZZ_TESTCASE_LEN;
        fuzz_one(buf, (size_t)len);
    }
    return 0;
}
#else
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
        return 1;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        fprintf(stderr, "error: could not open %s\n", argv[1]);
        return 1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 1;
    }
    long sz = ftell(fp);
    if (sz <= 0) {
        fclose(fp);
        return sz < 0 ? 1 : 0;
    }
    rewind(fp);
    size_t len = (size_t)sz > MAX_IN_BYTES ? (size_t)MAX_IN_BYTES : (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) {
        fclose(fp);
        return 1;
    }
    size_t got = fread(buf, 1, len, fp);
    fclose(fp);
    fuzz_one(buf, got);
    free(buf);
    return 0;
}
#endif
