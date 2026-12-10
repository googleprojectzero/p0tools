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
 * Minimal ZForge zlib/gzip/raw-DEFLATE harness (4096-byte streaming chunks).
 * Exit codes: 0 = decoded, 1 = rejected, 2 = I/O or OOM error.
 */
#if !defined(__APPLE__) && !defined(__API_AVAILABLE)
#define __API_AVAILABLE(...)
#endif
#include <zlib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __has_feature
#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define HAS_MSAN 1
#endif
#endif

#ifndef INFLATE_WBITS
#define INFLATE_WBITS (15 + 32)
#endif

#define OUT_BUF_SIZE 4096

static unsigned char *read_all(FILE *fp, size_t *out_len) {
    size_t cap = 4096, len = 0;
    unsigned char *buf = malloc(cap);
    if (!buf) return NULL;
    for (;;) {
        if (len == cap) {
            cap *= 2;
            unsigned char *grown = realloc(buf, cap);
            if (!grown) { free(buf); return NULL; }
            buf = grown;
        }
        size_t n = fread(buf + len, 1, cap - len, fp);
        len += n;
        if (n == 0) {
            if (ferror(fp)) { free(buf); return NULL; }
            break;
        }
    }
    /* Shrink to exact size so ASan places its redzone right at buf + len. */
    unsigned char *exact = realloc(buf, len ? len : 1);
    *out_len = len;
    return exact ? exact : buf;
}

int main(int argc, char **argv) {
    FILE *fp = argc > 1 ? fopen(argv[1], "rb") : stdin;
    if (!fp) { perror("fopen"); return 2; }

    size_t input_len = 0;
    unsigned char *input = read_all(fp, &input_len);
    if (fp != stdin) fclose(fp);
    if (!input) return 2;
    if (input_len == 0) { free(input); return 1; }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, INFLATE_WBITS) != Z_OK) { free(input); return 2; }
    strm.next_in = input;
    strm.avail_in = (uInt)input_len;

    int is_gzip = (INFLATE_WBITS > 0 && input_len >= 2 &&
                   input[0] == 0x1F && input[1] == 0x8B);
    unsigned char out[OUT_BUF_SIZE];
    int retval = 1;
    for (;;) {
        strm.next_out = out;
        strm.avail_out = sizeof(out);
#ifdef HAS_MSAN
        __msan_poison(out, sizeof(out));
#endif
        int ret = inflate(&strm, Z_NO_FLUSH);
#ifdef HAS_MSAN
        size_t produced = sizeof(out) - strm.avail_out;
        if (produced > 0) __msan_check_mem_is_initialized(out, produced);
#endif
        if (ret == Z_STREAM_END) {
            if (is_gzip && strm.avail_in >= 2 &&
                strm.next_in[0] == 0x1F && strm.next_in[1] == 0x8B) {
                if (inflateReset(&strm) != Z_OK) break;
                continue;
            }
            retval = 0;
            break;
        }
        if (ret != Z_OK || (strm.avail_in == 0 && strm.avail_out > 0)) break;
    }

    inflateEnd(&strm);
    free(input);
    return retval;
}
