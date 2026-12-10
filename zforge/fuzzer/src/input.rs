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

//! LibAFL [`libafl::inputs::Input`] wrapper for [`DeflateIL`].

use std::path::Path;

use libafl::inputs::{HasTargetBytes, Input};
use libafl_bolts::{ownedref::OwnedSlice, HasLen};
use serde::{Deserialize, Serialize};

use crate::il::{
    lift::{lift_auto, lift_gzip, lift_raw, lift_zlib},
    lower::lower,
    DeflateIL, OutputFormat,
};

/// Structured `DeflateIL` input persisted as canonical wire bytes (also loads RON seeds).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeflateInput {
    pub il: DeflateIL,
}

impl DeflateInput {
    pub fn new(il: DeflateIL) -> Self {
        Self { il }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        lower(&self.il)
    }

    /// Decode either a RON `DeflateInput` or a wire stream via the lifter for `fmt`.
    pub fn from_bytes_with_format(bytes: &[u8], fmt: OutputFormat) -> Option<Self> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if let Ok(parsed) = ron::from_str::<Self>(text) {
                return Some(parsed);
            }
        }
        let il = match fmt {
            OutputFormat::Auto => lift_auto(bytes),
            OutputFormat::Raw => lift_raw(bytes),
            OutputFormat::Zlib => lift_zlib(bytes),
            OutputFormat::Gzip => lift_gzip(bytes),
        }?;
        Some(Self::new(il))
    }

    pub fn from_file_with_format<P: AsRef<Path>>(
        path: P,
        fmt: OutputFormat,
    ) -> Result<Self, libafl::Error> {
        let raw = std::fs::read(path)?;
        Self::from_bytes_with_format(&raw, fmt)
            .ok_or_else(|| libafl::Error::serialize("input is neither valid RON nor DEFLATE"))
    }
}

/// Write `bytes` to `path` via a sibling temp file + rename so concurrent readers
/// never see a partial file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".zforge.tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

impl Input for DeflateInput {
    fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), libafl::Error> {
        write_atomic(path.as_ref(), &self.to_bytes())?;
        Ok(())
    }

    fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, libafl::Error> {
        Self::from_file_with_format(path, OutputFormat::Auto)
    }
}

impl HasTargetBytes for DeflateInput {
    fn target_bytes(&self) -> OwnedSlice<'_, u8> {
        OwnedSlice::from(self.to_bytes())
    }
}

impl HasLen for DeflateInput {
    fn len(&self) -> usize {
        self.il.blocks.len().max(1)
    }
}
