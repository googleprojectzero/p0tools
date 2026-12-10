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

"""Shared pytest fixtures for ZForge unit and harness integration tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from zforge.runner import discover_harnesses


@pytest.fixture(scope="session")
def project_dir() -> Path:
    return Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def compiled_harnesses(project_dir: Path) -> dict[str, Path]:
    harnesses = discover_harnesses(project_dir)
    if not harnesses:
        pytest.skip("Compiled harnesses not built in source-only checkout")
    return harnesses
