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

//! Top-level composite `DeflateIL` mutator.

mod block;
mod envelope;
mod huffman;

use std::borrow::Cow;

use libafl::{
    corpus::CorpusId,
    mutators::{MutationResult, Mutator},
    state::HasRand,
    Error,
};
use libafl_bolts::{rands::Rand, Named};

use crate::{
    il::{DeflateIL, OutputFormat, StreamEnvelope},
    input::DeflateInput,
    util::rand_below,
};

use self::{
    block::{apply_block_mutator, NUM_BLOCK_MUTATORS},
    envelope::mutate_envelope,
};

/// Composite IL-level mutator selecting from structural `DeflateIL` mutations.
#[derive(Clone, Copy, Debug)]
pub struct DeflateMutator {
    format: OutputFormat,
}

impl DeflateMutator {
    pub fn new(format: OutputFormat) -> Self {
        Self { format }
    }

    fn mutate_once<R: Rand>(&self, rng: &mut R, il: &mut DeflateIL) -> bool {
        let format_changed = il.enforce_format(self.format);
        let count = il.member_count();
        if count > 1 && rand_below(rng, 3) == 0 {
            let member = il.member_mut(rand_below(rng, count - 1) + 1);
            let total = NUM_BLOCK_MUTATORS
                + usize::from(matches!(member.envelope, StreamEnvelope::Gzip { .. }));
            for _ in 0..4 {
                let idx = rand_below(rng, total);
                let changed = if idx < NUM_BLOCK_MUTATORS {
                    apply_block_mutator(idx, rng, member)
                } else {
                    mutate_envelope(rng, member, OutputFormat::Gzip, false)
                };
                if changed {
                    return true;
                }
            }
            return format_changed;
        }

        for _ in 0..4 {
            let use_envelope = if self.format == OutputFormat::Raw {
                rand_below(rng, 100) == 0
            } else {
                rand_below(rng, NUM_BLOCK_MUTATORS + 1) == NUM_BLOCK_MUTATORS
            };
            let changed = if use_envelope {
                mutate_envelope(rng, il, self.format, true)
            } else {
                apply_block_mutator(rand_below(rng, NUM_BLOCK_MUTATORS), rng, il)
            };
            if changed {
                return true;
            }
        }
        format_changed
    }
}

impl Named for DeflateMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("DeflateMutator");
        &NAME
    }
}

impl<S: HasRand> Mutator<DeflateInput, S> for DeflateMutator {
    fn mutate(&mut self, state: &mut S, input: &mut DeflateInput) -> Result<MutationResult, Error> {
        let rng = state.rand_mut();
        let rounds = rand_below(rng, 4) + 1;
        let mut mutated = false;
        for _ in 0..rounds {
            mutated |= self.mutate_once(rng, &mut input.il);
        }
        Ok(if mutated {
            MutationResult::Mutated
        } else {
            MutationResult::Skipped
        })
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}
