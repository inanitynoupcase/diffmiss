"""Git fixture helpers for diffmiss tests."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def run_git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def write_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def commit_all(repo: Path, message: str = "update") -> str:
    run_git(repo, "add", "-A")
    run_git(
        repo,
        "-c",
        "user.name=TestRunner",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-m",
        message,
    )
    return run_git(repo, "rev-parse", "HEAD").strip()
