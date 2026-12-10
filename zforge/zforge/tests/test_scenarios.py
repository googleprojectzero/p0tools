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

"""Unit tests for the curated ZForge scenario corpus and golden SHA-256 digests."""

from __future__ import annotations

import gzip
import hashlib
import json
import zlib
from pathlib import Path

import pytest

from zforge.scenarios import SCENARIOS, scenario

_GOLDEN_PATH = Path(__file__).parent / "data" / "scenario_sha256.json"
_GOLDEN_DIGESTS: dict[str, str] = json.loads(_GOLDEN_PATH.read_text(encoding="utf-8"))


def _cases(expected: str) -> list[tuple[str, int]]:
    return [
        (spec.name, -15 if "raw" in (spec.harness or "") else 15 + 32)
        for spec in sorted(SCENARIOS.values(), key=lambda s: s.name)
        if spec.expected == expected
    ]


_VALID_CASES = _cases("ok")
_REJECT_CASES = _cases("reject")


def test_scenario_registry_invariants() -> None:
    assert set(SCENARIOS) == set(_GOLDEN_DIGESTS)
    for spec in SCENARIOS.values():
        assert spec.name == spec.generate.__name__
        assert (spec.harness is not None) != spec.export_only

    with pytest.raises(ValueError):
        scenario(name="bad_conflict", harness="h", export_only=True)
    with pytest.raises(ValueError):
        scenario(name="minimal_zlib")(lambda: b"dup")


@pytest.mark.parametrize("name", sorted(_GOLDEN_DIGESTS))
def test_scenario_bytes_match_golden(name: str) -> None:
    assert hashlib.sha256(SCENARIOS[name].generate()).hexdigest() == _GOLDEN_DIGESTS[name]


@pytest.mark.parametrize(("name", "wbits"), _VALID_CASES, ids=[n for n, _ in _VALID_CASES])
def test_expected_ok_scenario_decodes_with_stdlib(name: str, wbits: int) -> None:
    stream = SCENARIOS[name].generate()
    # gzip.decompress verifies all members (e.g. gzip_multimember), unlike zlib.decompress(.., 47).
    out = (
        gzip.decompress(stream)
        if name == "minimal_gzip" or name.startswith("gzip_")
        else zlib.decompress(stream, wbits)
    )
    assert len(out) > 0


@pytest.mark.parametrize(("name", "wbits"), _REJECT_CASES, ids=[n for n, _ in _REJECT_CASES])
def test_expected_reject_scenario_fails_in_stdlib(name: str, wbits: int) -> None:
    with pytest.raises(zlib.error):
        zlib.decompress(SCENARIOS[name].generate(), wbits)
