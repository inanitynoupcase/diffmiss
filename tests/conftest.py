"""Shared pytest fixtures for diffmiss tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.helpers import run_git


@pytest.fixture()
def temp_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    run_git(repo, "init", "-b", "main")
    return repo
