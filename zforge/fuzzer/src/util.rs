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

//! Small RNG and mutation helpers.

use std::num::NonZeroUsize;

use libafl_bolts::rands::Rand;

#[inline]
pub fn rand_below<R: Rand>(rng: &mut R, n: usize) -> usize {
    rng.below(NonZeroUsize::new(n).expect("rand_below called with 0"))
}

pub fn shuffle_slice<T, R: Rand>(rng: &mut R, slice: &mut [T]) {
    for i in (1..slice.len()).rev() {
        let j = rand_below(rng, i + 1);
        slice.swap(i, j);
    }
}

#[inline]
pub(crate) fn set_if_changed<T: PartialEq>(slot: &mut T, val: T) -> bool {
    if *slot == val {
        false
    } else {
        *slot = val;
        true
    }
}

#[inline]
pub(crate) fn toggle_opt<T>(slot: &mut Option<T>, f: impl FnOnce() -> T) {
    *slot = if slot.is_some() { None } else { Some(f()) };
}
