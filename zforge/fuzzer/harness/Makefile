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

# Builds standalone sanitizer (`asan`, `msan`) and AFL++ persistent (`afl-*`)
# harnesses from `harness_zlib.c`. Override `APPLE_*_DIR` to point to
# directories containing `zlib.h` and `libz.a`. MSan targets are Linux-only.

ifneq ($(filter default undefined,$(origin CC)),)
  CC := clang
endif
AFL_CLANG ?= afl-clang-fast
OUT_DIR   ?= build

APPLE_ASAN_DIR     ?= $(OUT_DIR)/libs/apple-zlib-asan/zlib
APPLE_MSAN_DIR     ?= $(OUT_DIR)/libs/apple-zlib-msan/zlib
APPLE_AFL_ASAN_DIR ?= $(OUT_DIR)/libs/apple-zlib-afl-asan/zlib
APPLE_AFL_MSAN_DIR ?= $(OUT_DIR)/libs/apple-zlib-afl-msan/zlib

COMMON := -std=c11 -Wall -Wextra -g1 -O1 -fno-omit-frame-pointer
ASAN   := -fsanitize=address,undefined -fno-sanitize=alignment,shift-base,function -fno-sanitize-recover=address,undefined
MSAN   := -fsanitize=memory -fsanitize-memory-track-origins=2

.PHONY: all asan msan afl-asan afl-msan clean

all: asan
asan: $(OUT_DIR)/harness-apple-zlib-asan
msan: $(OUT_DIR)/harness-apple-zlib-msan
afl-asan: $(OUT_DIR)/afl-apple-smallbuf-asan
afl-msan: $(OUT_DIR)/afl-apple-smallbuf-msan

$(OUT_DIR)/harness-apple-zlib-asan: harness_zlib.c $(APPLE_ASAN_DIR)/libz.a | $(OUT_DIR)
	$(CC) $(COMMON) $(ASAN) -I$(APPLE_ASAN_DIR) -o $@ $< $(APPLE_ASAN_DIR)/libz.a

$(OUT_DIR)/harness-apple-zlib-msan: harness_zlib.c $(APPLE_MSAN_DIR)/libz.a | $(OUT_DIR)
	$(CC) $(COMMON) $(MSAN) -I$(APPLE_MSAN_DIR) -o $@ $< $(APPLE_MSAN_DIR)/libz.a

$(OUT_DIR)/afl-apple-smallbuf-asan: harness_zlib.c $(APPLE_AFL_ASAN_DIR)/libz.a | $(OUT_DIR)
	AFL_USE_ASAN=1 $(AFL_CLANG) $(COMMON) -DZFORGE_AFL $(ASAN) -I$(APPLE_AFL_ASAN_DIR) -o $@ $< $(APPLE_AFL_ASAN_DIR)/libz.a

$(OUT_DIR)/afl-apple-smallbuf-msan: harness_zlib.c $(APPLE_AFL_MSAN_DIR)/libz.a | $(OUT_DIR)
	AFL_USE_MSAN=1 $(AFL_CLANG) $(COMMON) -DZFORGE_AFL -fsanitize-memory-track-origins=2 -I$(APPLE_AFL_MSAN_DIR) -o $@ $< $(APPLE_AFL_MSAN_DIR)/libz.a

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

clean:
	rm -f $(OUT_DIR)/harness-apple-zlib-asan $(OUT_DIR)/harness-apple-zlib-msan \
	      $(OUT_DIR)/afl-apple-smallbuf-asan $(OUT_DIR)/afl-apple-smallbuf-msan
