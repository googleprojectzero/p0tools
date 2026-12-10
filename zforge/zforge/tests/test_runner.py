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

"""Unit and live harness integration tests for ``zforge.runner``."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from zforge import ZBuilder
from zforge.runner import RunResult, discover_harnesses, main, run_harness, run_scenario
from zforge.scenarios import SCENARIOS, ScenarioSpec

RUNNABLE_SPECS = [spec for spec in SCENARIOS.values() if spec.harness is not None]


def _write_fake_harness(path: Path, exit_code: int = 0, stderr: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["#!/bin/sh"]
    if stderr:
        escaped = stderr.replace("'", "'\\''")
        lines.append(f"printf '%s\\n' '{escaped}' >&2")
    lines.append(f"exit {exit_code}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_discover_harnesses_prioritizes_env_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_dir = tmp_path / "env"
    proj_bin = tmp_path / "proj" / "zforge" / "harness" / "build"
    _write_fake_harness(env_dir / "harness-shared")
    _write_fake_harness(proj_bin / "harness-shared")
    _write_fake_harness(proj_bin / "harness-proj-only")
    (proj_bin / "harness-nonexec").write_text("x", encoding="utf-8")

    monkeypatch.setenv("ZFORGE_HARNESS_DIR", str(env_dir))
    found = discover_harnesses(tmp_path / "proj")
    assert set(found) == {"harness-shared", "harness-proj-only"}
    assert found["harness-shared"] == (env_dir / "harness-shared").resolve()


@pytest.mark.parametrize(
    ("exit_code", "stderr", "expected_outcome", "detail_substr"),
    [
        (0, "", "ok", ""),
        (1, "", "reject", ""),
        (
            1,
            "WARNING: MemorySanitizer: uninit\nSUMMARY: MemorySanitizer: uninit in foo",
            "msan",
            "uninit in foo",
        ),
        (
            134,
            "ERROR: AddressSanitizer: oob\nSUMMARY: AddressSanitizer: oob in bar",
            "asan",
            "oob in bar",
        ),
        (1, "inflate.c:42: runtime error: overflow", "ubsan", "runtime error: overflow"),
        (139, "", "crash", "139"),
        (2, "", "error", "unexpected exit code 2"),
    ],
)
def test_run_harness_classifies_outcomes(
    tmp_path: Path, exit_code: int, stderr: str, expected_outcome: str, detail_substr: str
) -> None:
    binary = _write_fake_harness(tmp_path / "harness-fake", exit_code=exit_code, stderr=stderr)
    res = run_harness(b"payload", binary, name="case", expected=expected_outcome)
    assert res.outcome == expected_outcome
    assert res.passed is (expected_outcome != "error")
    assert detail_substr in res.detail


def test_run_harness_timeout_and_result_passed(tmp_path: Path) -> None:
    slow = tmp_path / "harness-slow"
    slow.write_text("#!/bin/sh\nsleep 2\n", encoding="utf-8")
    slow.chmod(0o755)
    assert run_harness(b"x", slow, timeout=0.05).outcome == "timeout"

    assert RunResult("n", "h", "msan", "crash").passed
    assert not RunResult("n", "h", "asan", "msan").passed
    assert RunResult("n", "h", "ok", None).passed
    assert not RunResult("n", "h", "missing", None).passed


def test_cli_export_and_dump_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsysbinary: pytest.CaptureFixture[bytes],
) -> None:
    export_dir = tmp_path / "seeds"
    monkeypatch.delenv("ZFORGE_HARNESS_DIR", raising=False)
    monkeypatch.setattr(sys, "argv", ["zforge-scenarios", "--export-dir", str(export_dir)])
    assert main() == 0
    assert {p.name for p in export_dir.iterdir()} == {f"{n}.zlib" for n in SCENARIOS}
    capsysbinary.readouterr()

    expected = ZBuilder(fmt="zlib").add_fixed_block([ord("A")], final=True).build()
    monkeypatch.setattr(sys, "argv", ["zforge-scenarios", "--scenario", "minimal_zlib", "--dump"])
    assert main() == 0
    assert capsysbinary.readouterr().out == expected


@pytest.mark.harness
@pytest.mark.parametrize("spec", RUNNABLE_SPECS, ids=[spec.name for spec in RUNNABLE_SPECS])
def test_runnable_scenario_matches_expected_on_compiled_harness(
    spec: ScenarioSpec, compiled_harnesses: dict[str, Path]
) -> None:
    assert spec.harness is not None
    if spec.harness not in compiled_harnesses:
        pytest.skip(f"Harness {spec.harness} not built on this host")
    result = run_scenario(spec, compiled_harnesses)
    assert result.passed, (
        f"{spec.name} on {spec.harness}: expected {spec.expected!r}, "
        f"got {result.outcome!r} ({result.detail})"
    )
