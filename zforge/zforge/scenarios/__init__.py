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

"""Curated 60-scenario corpus and ``@scenario`` registration decorator."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

ScenarioFn = Callable[[], bytes]


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Metadata and generator function for one registered scenario."""

    name: str
    generate: ScenarioFn
    description: str = ""
    harness: str | None = None
    expected: str | None = None
    export_only: bool = False


SCENARIOS: dict[str, ScenarioSpec] = {}


def scenario(
    *,
    name: str,
    harness: str | None = None,
    expected: str | None = None,
    export_only: bool = False,
) -> Callable[[ScenarioFn], ScenarioFn]:
    """Register a named ``() -> bytes`` scenario and return it unchanged."""
    if export_only and (harness is not None or expected is not None):
        raise ValueError(f"Scenario {name}: export_only cannot be combined with harness/expected")

    def decorator(func: ScenarioFn) -> ScenarioFn:
        if name in SCENARIOS:
            raise ValueError(f"Duplicate scenario name {name!r}")
        doc = (func.__doc__ or "").strip().partition("\n")[0]
        SCENARIOS[name] = ScenarioSpec(name, func, doc, harness, expected, export_only)
        return func

    return decorator


from . import scenarios as _corpus  # noqa: E402, F401
