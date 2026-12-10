// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Integration tests exercising `DeflateIL` lowering against compiled `apple-zlib`
//! sanitizer harnesses.
//!
//! Run explicitly with:
//!   ZFORGE_FUZZ_HARNESS_DIR=/path/to/harnesses cargo test --test il_bug_triggers -- --ignored

use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use zforge_fuzz::{
    il::{lower::lower, BlockContent, BlockIL, DeflateIL, StreamEnvelope, TokenIL},
    sanitizer,
};

fn harness_path(name: &str) -> PathBuf {
    let base = std::env::var_os("ZFORGE_FUZZ_HARNESS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("harness/build"));
    base.join(name)
}

fn run_harness(name: &str, bytes: &[u8]) -> (Option<i32>, String) {
    let path = harness_path(name);
    assert!(
        path.exists(),
        "harness not found at {} (set ZFORGE_FUZZ_HARNESS_DIR)",
        path.display()
    );

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "zforge_bug_trigger_{}_{id}.bin",
        std::process::id()
    ));
    std::fs::write(&tmp, bytes).expect("write temp input");

    let output = std::process::Command::new(&path)
        .arg(&tmp)
        .env("MSAN_OPTIONS", sanitizer::MSAN_OPTIONS)
        .env("ASAN_OPTIONS", sanitizer::ASAN_OPTIONS)
        .env("UBSAN_OPTIONS", sanitizer::UBSAN_OPTIONS)
        .output()
        .expect("spawn harness");
    let _ = std::fs::remove_file(&tmp);

    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (output.status.code(), stderr)
}

/// Sliding-window past-`whave` back-reference pattern (CVE-2026-28920):
/// under 4 KiB output-chunk streaming, 4,097 literals force a 32 KiB lazy window
/// with `whave = 4096`, followed by repeated max-distance refs and trailing
/// literals to stay inside `inflate_fast`.
fn window_distance_past_whave() -> DeflateIL {
    let mut tokens = vec![TokenIL::Literal(b'1'); 4097];
    tokens.extend(std::iter::repeat_n(
        TokenIL::Reference {
            length: 258,
            distance: 32768,
        },
        15,
    ));
    tokens.extend(std::iter::repeat_n(TokenIL::Literal(b'2'), 21));
    DeflateIL::raw(vec![BlockIL {
        bfinal: true,
        content: BlockContent::fixed(tokens),
    }])
}

#[test]
fn test_window_distance_past_whave_lowers_and_simulates() {
    let il = window_distance_past_whave();
    let bytes = lower(&il);
    assert!(bytes.len() > 4000);
    let out = il.decompressed_data();
    assert_eq!(out.len(), 4097 + 15 * 258 + 21);
    assert!(out[..4097].iter().all(|&b| b == b'1'));
    assert!(out[4097..4097 + 15 * 258].iter().all(|&b| b == 0));
    assert!(out[4097 + 15 * 258..].iter().all(|&b| b == b'2'));
}

#[test]
#[ignore = "requires compiled harness in ZFORGE_FUZZ_HARNESS_DIR or harness/build"]
fn test_apple_asan_harness_clean_on_valid_streams() {
    for env in [
        StreamEnvelope::Raw,
        StreamEnvelope::default_zlib(),
        StreamEnvelope::default_gzip(),
    ] {
        let il = DeflateIL::with_envelope(
            env,
            vec![BlockIL {
                bfinal: true,
                content: BlockContent::stored(b"hello apple-zlib".to_vec()),
            }],
        );
        let (code, stderr) = run_harness("harness-apple-zlib-asan", &lower(&il));
        assert_eq!(code, Some(0), "unexpected exit {code:?}: {stderr}");
    }
}

#[test]
#[ignore = "requires compiled harness in ZFORGE_FUZZ_HARNESS_DIR or harness/build"]
fn test_apple_patched_rejects_past_whave_without_crash() {
    let (code, stderr) = run_harness(
        "harness-apple-zlib-asan",
        &lower(&window_distance_past_whave()),
    );
    assert_eq!(
        code,
        Some(0),
        "unexpected harness crash/abort ({code:?}): {stderr}"
    );
}
