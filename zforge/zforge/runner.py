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

"""Simple scenario runner and CLI (``run_scenarios.py`` / ``zforge-scenarios``)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .scenarios import SCENARIOS, ScenarioSpec

DEFAULT_TIMEOUT_SEC = 20.0


@dataclass(frozen=True, slots=True)
class RunResult:
    """Outcome of running one scenario against one compiled harness."""

    name: str
    harness: str
    outcome: str
    expected: str | None = None
    detail: str = ""
    elapsed_ms: float = 0.0

    @property
    def passed(self) -> bool:
        if self.outcome in ("missing", "timeout", "error"):
            return False
        if self.expected is None:
            return True
        if self.expected == "crash":
            return self.outcome in ("msan", "asan", "ubsan", "crash")
        return self.outcome == self.expected


def discover_harnesses(project_dir: Path) -> dict[str, Path]:
    """Return executable ``harness-*`` binaries keyed by filename."""
    dirs: list[Path] = []
    if env_dir := os.getenv("ZFORGE_HARNESS_DIR"):
        dirs.append(Path(env_dir))
    dirs.append(project_dir / "zforge" / "harness" / "build")

    found: dict[str, Path] = {}
    for directory in dirs:
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if (
                entry.is_file()
                and entry.name.startswith("harness-")
                and os.access(entry, os.X_OK)
                and entry.name not in found
            ):
                found[entry.name] = entry.resolve()
    return found


def _harness_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:symbolize=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1:abort_on_error=1")
    env.setdefault("MSAN_OPTIONS", "abort_on_error=1:symbolize=1")
    return env


def _sanitizer_summary(stderr: bytes) -> str:
    lines = stderr.decode("utf-8", errors="replace").splitlines()
    for line in lines:
        if line.startswith("SUMMARY:"):
            return line.split(":", 2)[-1].strip()
    for line in lines:
        if "ERROR:" in line or "WARNING:" in line or ": runtime error: " in line:
            return line.strip()[:200]
    return ""


def _classify_outcome(stderr: bytes, returncode: int) -> tuple[str, str]:
    if b"MemorySanitizer:" in stderr:
        return "msan", _sanitizer_summary(stderr)
    if b"AddressSanitizer:" in stderr:
        return "asan", _sanitizer_summary(stderr)
    if b"UndefinedBehaviorSanitizer:" in stderr or b": runtime error: " in stderr:
        return "ubsan", _sanitizer_summary(stderr)
    if returncode < 0 or returncode >= 128 or returncode in (66, 77):
        return "crash", f"exit/signal {returncode}"
    if returncode == 0:
        return "ok", ""
    if returncode == 1:
        return "reject", ""
    return "error", f"unexpected exit code {returncode}"


def run_harness(
    data: bytes,
    harness_path: Path,
    *,
    name: str = "<adhoc>",
    expected: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> RunResult:
    """Feed ``data`` via stdin to ``harness_path`` and classify the outcome."""
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [str(harness_path)],
            input=data,
            capture_output=True,
            timeout=timeout,
            env=_harness_env(),
        )
        outcome, detail = _classify_outcome(proc.stderr, proc.returncode)
    except subprocess.TimeoutExpired:
        outcome, detail = "timeout", f">{timeout:.1f}s"
    elapsed = (time.perf_counter() - start) * 1000.0
    return RunResult(name, harness_path.name, outcome, expected, detail, elapsed)


def run_scenario(
    spec: ScenarioSpec,
    harnesses: dict[str, Path],
    *,
    harness_override: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> RunResult:
    """Generate ``spec`` bytes and execute against its harness (or ``harness_override``)."""
    target = harness_override or (harnesses.get(spec.harness) if spec.harness else None)
    if target is None:
        harness_name = spec.harness or ""
        return RunResult(
            spec.name,
            harness_name,
            "missing",
            spec.expected,
            detail=f"harness not found: {harness_name}",
        )
    return run_harness(
        spec.generate(), target, name=spec.name, expected=spec.expected, timeout=timeout
    )


def main() -> int:
    """Parse ``sys.argv`` and execute the ``run_scenarios.py`` / ``zforge-scenarios`` CLI."""
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Run or export ZForge test scenarios.")
    parser.add_argument("--list", action="store_true", help="List available scenarios")
    parser.add_argument("--scenario", metavar="NAME", help="Select a single scenario by name")
    parser.add_argument("--harness", metavar="NAME_OR_PATH", help="Override target harness binary")
    parser.add_argument("--dump", action="store_true", help="Write raw scenario bytes to stdout")
    parser.add_argument("--export-dir", metavar="DIR", help="Export all .zlib scenario files")
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Timeout in seconds (default 20)"
    )
    args = parser.parse_args()

    harnesses = discover_harnesses(root)
    if args.scenario is not None:
        if args.scenario not in SCENARIOS:
            print(f"error: unknown scenario {args.scenario!r}", file=sys.stderr)
            return 1
        selected = {args.scenario: SCENARIOS[args.scenario]}
    else:
        selected = dict(SCENARIOS)

    if args.list:
        print(f"{'SCENARIO':<38s} {'HARNESS':<38s} {'EXPECTED':<8s} DESCRIPTION")
        print("-" * 127)
        for name, spec in selected.items():
            h = spec.harness or ("export-only" if spec.export_only else "-")
            print(f"{name:<38s} {h:<38s} {spec.expected or '-':<8s} {spec.description}")
        print(f"\nTotal: {len(selected)} scenario(s), {len(harnesses)} compiled harness(es).")
        return 0

    if args.dump:
        if args.scenario is None:
            print("error: --dump requires --scenario NAME", file=sys.stderr)
            return 1
        sys.stdout.buffer.write(SCENARIOS[args.scenario].generate())
        sys.stdout.buffer.flush()
        return 0

    if args.export_dir is not None:
        out_dir = Path(args.export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, spec in selected.items():
            (out_dir / f"{name}.zlib").write_bytes(spec.generate())
        print(f"Exported {len(selected)} scenario(s) to {out_dir}")
        return 0

    override: Path | None = None
    if args.harness is not None:
        override = harnesses.get(args.harness) or (
            Path(args.harness).resolve() if Path(args.harness).is_file() else None
        )
        if override is None:
            print(f"error: harness not found: {args.harness!r}", file=sys.stderr)
            return 1

    runnable, skipped, skipped_msan = [], 0, 0
    for spec in selected.values():
        if override is None and (spec.export_only or spec.harness is None):
            skipped += 1
        elif (
            args.scenario is None
            and override is None
            and sys.platform != "linux"
            and spec.harness
            and spec.harness.endswith("-msan")
            and spec.harness not in harnesses
        ):
            skipped_msan += 1
        else:
            runnable.append(spec)

    if not runnable:
        print(f"No runnable scenarios ({skipped} export-only; pass --harness NAME to run them).")
        return 0

    failed = 0
    for spec in runnable:
        res = run_scenario(spec, harnesses, harness_override=override, timeout=args.timeout)
        if res.passed:
            status = "PASS"
        else:
            status = f"FAIL(expected={res.expected})" if res.expected else "FAIL"
            failed += 1
        detail = f"  [{res.detail}]" if res.detail else ""
        print(
            f"{res.name:<38s} {res.harness:<38s} {res.outcome:<7s} "
            f"({res.elapsed_ms:5.1f}ms) {status}{detail}"
        )

    msan_note = f", {skipped_msan} Linux-only MSan skipped" if skipped_msan else ""
    print(
        f"\nSummary: {len(runnable)} run, {skipped} export-only{msan_note}, "
        f"{len(runnable) - failed} passed, {failed} failed."
    )
    if not harnesses and override is None and failed:
        print("Hint: run 'python3 zforge/harness/build.py' or set ZFORGE_HARNESS_DIR.")
    return 1 if failed else 0
