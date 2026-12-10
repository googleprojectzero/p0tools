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

//! Standalone LibAFL coverage-guided `DeflateIL` fuzzer (`zforge-fuzz`).

use std::{
    borrow::Cow,
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::Parser;
use libafl::{
    corpus::{Corpus, InMemoryCorpus, OnDiskCorpus, Testcase},
    events::SimpleEventManager,
    executors::{forkserver::ForkserverExecutor, ExitKind, StdChildArgs},
    feedback_and_fast,
    feedbacks::{CrashFeedback, Feedback, MaxMapFeedback, StateInitializer},
    fuzzer::{Evaluator, Fuzzer, StdFuzzer},
    monitors::SimpleMonitor,
    observers::{HitcountsMapObserver, StdMapObserver},
    schedulers::RandScheduler,
    stages::{OptionalStage, StdMutationalStage, SyncFromDiskStage},
    state::{HasCorpus, HasRand, StdState},
};
use libafl_bolts::{
    rands::StdRand,
    shmem::{ShMem, ShMemProvider, UnixShMemProvider},
    tuples::tuple_list,
    AsSliceMut, Named, StdTargetArgs,
};
use zforge_fuzz::{
    generator, input::write_atomic, sanitizer, DeflateInput, DeflateMutator, OutputFormat,
};

const SYNC_INTERVAL: Duration = Duration::from_secs(300);

/// Persists interesting inputs as canonical raw wire bytes on disk while keeping
/// live `DeflateIL` trees in `InMemoryCorpus` (no `.metadata`/lockfile dotfiles).
struct WireSaveFeedback {
    dir_path: PathBuf,
    next_id: usize,
}

impl WireSaveFeedback {
    fn new(dir_path: impl Into<PathBuf>) -> Self {
        Self {
            dir_path: dir_path.into(),
            next_id: 0,
        }
    }
}

impl Named for WireSaveFeedback {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("WireSaveFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for WireSaveFeedback {}

impl<EM, OT, S> Feedback<EM, DeflateInput, OT, S> for WireSaveFeedback {
    fn is_interesting(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        _input: &DeflateInput,
        _observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, libafl::Error> {
        Ok(true)
    }

    fn append_metadata(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        _observers: &OT,
        testcase: &mut Testcase<DeflateInput>,
    ) -> Result<(), libafl::Error> {
        if let Some(input) = testcase.input() {
            let wire = input.to_bytes();
            let mut hasher = DefaultHasher::new();
            wire.hash(&mut hasher);
            let id = self.next_id;
            self.next_id += 1;
            let name = format!("id_{id:06}_{:016x}", hasher.finish());
            let path = self.dir_path.join(&name);
            write_atomic(&path, &wire)?;
            *testcase.filename_mut() = Some(name);
            *testcase.file_path_mut() = Some(path);
        }
        Ok(())
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "zforge-fuzz",
    version,
    about = "DeflateIL coverage-guided fuzzer for DEFLATE / zlib / gzip decoders"
)]
struct Args {
    /// Path to the AFL++-instrumented persistent/deferred forkserver harness binary.
    #[arg(short = 'x', long)]
    executable: PathBuf,

    /// Optional directory to periodically sync new corpus entries from (every 300s).
    #[arg(long)]
    sync_in: Option<PathBuf>,

    /// Corpus output directory.
    #[arg(short = 'o', long, default_value = "corpus")]
    corpus: PathBuf,

    /// Crash output directory.
    #[arg(short = 'c', long, default_value = "crashes")]
    crashes: PathBuf,

    /// Optional seed directory (wire or RON files are lifted into DeflateIL).
    #[arg(short = 's', long)]
    seeds: Option<PathBuf>,

    /// Output envelope format (`auto` mutates across raw, zlib, and gzip).
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Auto)]
    format: OutputFormat,

    /// Execution timeout in milliseconds.
    #[arg(short = 't', long, default_value_t = 1000)]
    timeout_ms: u64,

    /// Number of generated initial seed programs.
    #[arg(long, default_value_t = 100)]
    gen_seeds: usize,

    /// Shared-memory coverage map size.
    #[arg(long, default_value_t = 65536)]
    map_size: usize,
}

fn load_input(path: &Path, fmt: OutputFormat) -> Result<DeflateInput, libafl::Error> {
    if path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        || !path.is_file()
    {
        return Err(libafl::Error::invalid_input("skipped"));
    }
    let mut inp = DeflateInput::from_file_with_format(path, fmt)?;
    inp.il.enforce_format(fmt);
    Ok(inp)
}

fn main() -> ExitCode {
    let args = Args::parse();
    println!("ZForge DeflateIL fuzzer starting...");
    println!("  executable: {}", args.executable.display());
    println!("  format:     {:?}", args.format);
    println!("  corpus:     {}", args.corpus.display());
    println!("  crashes:    {}", args.crashes.display());
    println!("  timeout:    {}ms", args.timeout_ms);

    match run_fuzzer(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Fuzzer error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_fuzzer(args: Args) -> Result<(), libafl::Error> {
    std::fs::create_dir_all(&args.corpus)?;
    std::fs::create_dir_all(&args.crashes)?;
    let fmt = args.format;

    let mut shmem_provider = UnixShMemProvider::new()?;
    let mut shmem = shmem_provider.new_shmem(args.map_size)?;
    // SAFETY: Publishes the shmem identifier before spawning the forkserver child.
    unsafe { shmem.write_to_env("__AFL_SHM_ID")? };
    let shmem_buf = shmem.as_slice_mut();

    // SAFETY: `shmem_buf` borrows from `shmem`, which outlives `executor`.
    let edges_observer =
        unsafe { HitcountsMapObserver::new(StdMapObserver::new("shared_mem", shmem_buf)) };

    let mut feedback = feedback_and_fast!(
        MaxMapFeedback::new(&edges_observer),
        WireSaveFeedback::new(&args.corpus)
    );
    let mut objective = CrashFeedback::new();

    let mut state = StdState::new(
        StdRand::new(),
        InMemoryCorpus::<DeflateInput>::new(),
        OnDiskCorpus::no_meta(&args.crashes)?,
        &mut feedback,
        &mut objective,
    )?;

    let mut mgr = SimpleEventManager::new(SimpleMonitor::new(|s| println!("{s}")));
    let mut fuzzer = StdFuzzer::new(RandScheduler::new(), feedback, objective);

    let mut executor = ForkserverExecutor::builder()
        .program(&args.executable)
        .env("MSAN_OPTIONS", sanitizer::MSAN_OPTIONS)
        .env("ASAN_OPTIONS", sanitizer::ASAN_OPTIONS)
        .env("UBSAN_OPTIONS", sanitizer::UBSAN_OPTIONS)
        .crash_exitcode(sanitizer::EXIT_CODE as i8)
        .shmem_provider(&mut shmem_provider)
        .coverage_map_size(args.map_size)
        // Avoids a LibAFL 0.15.4 panic on 0-byte lowered inputs (e.g. header-only seeds).
        .min_input_size(0)
        .is_persistent(true)
        .is_deferred_frksrv(true)
        .timeout(Duration::from_millis(args.timeout_ms))
        .build(tuple_list!(edges_observer))?;

    let mut evaluated = 0usize;
    for mut il in generator::seed_templates() {
        il.enforce_format(fmt);
        fuzzer.evaluate_input(&mut state, &mut executor, &mut mgr, &DeflateInput::new(il))?;
        evaluated += 1;
    }
    for _ in 0..args.gen_seeds {
        let inp = DeflateInput::new(generator::generate_with_format(state.rand_mut(), fmt));
        fuzzer.evaluate_input(&mut state, &mut executor, &mut mgr, &inp)?;
        evaluated += 1;
    }
    if let Some(seed_dir) = &args.seeds {
        for entry in std::fs::read_dir(seed_dir)? {
            if let Ok(inp) = load_input(&entry?.path(), fmt) {
                fuzzer.evaluate_input(&mut state, &mut executor, &mut mgr, &inp)?;
                evaluated += 1;
            }
        }
    }
    println!(
        "Evaluated {evaluated} initial inputs; corpus size after seeding: {}",
        state.corpus().count()
    );

    let sync_stage = OptionalStage::new(args.sync_in.map(|dir| {
        tuple_list!(SyncFromDiskStage::new(
            vec![dir],
            move |_: &mut _, _: &mut _, path: &Path| {
                load_input(path, fmt).map_err(|e| libafl::Error::invalid_input(e.to_string()))
            },
            SYNC_INTERVAL,
            "deflate",
        ))
    }));
    let mut stages = tuple_list!(
        sync_stage,
        StdMutationalStage::new(DeflateMutator::new(fmt))
    );

    println!("Starting fuzzing loop...");
    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
    Ok(())
}
