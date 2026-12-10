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

//! Standalone CLI `DeflateIL` external mutator (`--input <in> --output <out>`).

use std::{path::PathBuf, process::ExitCode};

use clap::Parser;
use libafl::{
    mutators::Mutator,
    state::{HasRand, NopState},
};
use libafl_bolts::rands::Rand;
use zforge_fuzz::{generator, input::write_atomic, DeflateInput, DeflateMutator, OutputFormat};

#[derive(Parser, Debug)]
#[command(
    name = "zforge-mutator",
    version,
    about = "Standalone DeflateIL external mutator for coverage-guided fuzzers"
)]
struct Args {
    /// Input sample file path (wire DEFLATE/zlib/gzip or RON DeflateIL).
    #[arg(short = 'i', long)]
    input: PathBuf,

    /// Output mutated wire file path.
    #[arg(short = 'o', long)]
    output: PathBuf,

    /// Output framing format (`auto` mutates across raw, zlib, and gzip).
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Auto)]
    format: OutputFormat,

    /// Optional deterministic RNG seed.
    #[arg(long)]
    seed: Option<u64>,
}

fn run_mutator(args: Args) -> Result<(), libafl::Error> {
    let mut state = NopState::<DeflateInput>::new();
    if let Some(seed) = args.seed {
        state.rand_mut().set_seed(seed);
    }
    let mut input =
        DeflateInput::from_file_with_format(&args.input, args.format).unwrap_or_else(|_| {
            DeflateInput::new(generator::generate_with_format(
                state.rand_mut(),
                args.format,
            ))
        });
    let mut mutator = DeflateMutator::new(args.format);
    let _ = mutator.mutate(&mut state, &mut input)?;
    write_atomic(&args.output, &input.to_bytes())?;
    Ok(())
}

fn main() -> ExitCode {
    match run_mutator(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Mutator error: {err}");
            ExitCode::FAILURE
        }
    }
}
