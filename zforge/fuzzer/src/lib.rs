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

//! `DeflateIL` — IL-based coverage-guided fuzzer and external mutator for
//! DEFLATE, zlib, and gzip decoders.

pub mod checksum;
pub mod constants;
pub mod generator;
pub mod huffman;
pub mod il;
pub mod input;
pub mod mutators;
pub mod util;

pub use crate::{
    il::{
        lift::lift_auto, lower::lower, BlockContent, BlockIL, CodeLengthOp, DeflateIL,
        GzipExtraSubfield, OutputFormat, StreamEnvelope, TokenIL,
    },
    input::DeflateInput,
    mutators::DeflateMutator,
};

/// Sanitizer crash detection via a distinctive exit code (`86`) so LibAFL's
/// forkserver distinguishes sanitizer aborts from ordinary non-zero exits.
pub mod sanitizer {
    pub const EXIT_CODE: i32 = 86;
    pub const MSAN_OPTIONS: &str = "exitcode=86:halt_on_error=1:symbolize=0";
    pub const ASAN_OPTIONS: &str = "exitcode=86:halt_on_error=1:detect_leaks=0:symbolize=0";
    pub const UBSAN_OPTIONS: &str = "exitcode=86:halt_on_error=1:symbolize=0";
}
