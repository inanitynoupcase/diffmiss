"""CLI, exit code precedence (3 > 2 > 1 > 0, usage 64), JSON, SARIF, review.md, shallow clone tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from diffmiss.cli import compute_exit_code, main
from diffmiss.models import Finding, GitBlindSpots, Policy, Report, Stamp
from tests.helpers import commit_all, run_git, write_file


def _dummy_report(*, complete: bool = True, findings: list[Finding] | None = None) -> Report:
    return Report(
        schema_version="diffmiss/v1",
        repo="r",
        complete=complete,
        incomplete_reasons=[] if complete else ["incomplete"],
        changed_files_count=1,
        elapsed_ms=1.0,
        caller_scan_ms=0.0,
        hint=None,
        policy=Policy(active=False, source="none", policy_hash="none"),
        blind_spots=GitBlindSpots(),
        findings=findings or [],
        suppressed_count=0,
        stamp=Stamp("abcd1234", "sum", "a", "a", "b", "none", "0", complete, 6, "0.1.0"),
    )


def test_exit_code_precedence_and_argparse_usage_64():
    breach = Finding("DENIED_PATH", "breach", "high", "d", "a.py", 1, "x", "m", "r")
    review = Finding("SILENT_SIBLING", "review", "high", "s", "a.py", 2, "x", "m", "r")
    assert compute_exit_code(_dummy_report(complete=False, findings=[breach])) == 3
    assert compute_exit_code(_dummy_report(complete=True, findings=[breach, review])) == 2
    assert compute_exit_code(_dummy_report(complete=True, findings=[review])) == 0
    assert compute_exit_code(_dummy_report(complete=True, findings=[review]), fail_on="review") == 1

    with pytest.raises(SystemExit) as exc:
        main(["check", "--unknown-flag"])
    assert exc.value.code == 64


def test_clean_repo_hint_json_sarif_review_md_and_init(temp_repo: Path, capsys):
    write_file(temp_repo / "app.py", "def f(x):\n    return int(x)\n")
    commit_all(temp_repo, "init")

    # Clean worktree gives hint and exit 0
    rc_clean = main(["check", "--repo", str(temp_repo)])
    assert rc_clean == 0
    out_clean = capsys.readouterr().out
    assert "No local changes against HEAD" in out_clean

    # init creates starter .reviewscope
    assert main(["init", "--repo", str(temp_repo)]) == 0
    assert (temp_repo / ".reviewscope").is_file()

    # Commit another change violating silent fallback + verify JSON / SARIF / review.md
    write_file(
        temp_repo / "app.py",
        "def f(x):\n    try:\n        return int(x)\n    except Exception:\n        return 0\n",
    )
    commit_all(temp_repo, "add silent fallback")

    json_path = temp_repo / "out.json"
    sarif_path = temp_repo / "out.sarif"
    md_path = temp_repo / "review.md"

    rc_json = main(
        [
            "check",
            "--repo",
            str(temp_repo),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--format",
            "json",
            "--out",
            str(json_path),
            "--review-md",
            str(md_path),
            "--fail-on",
            "review",
        ]
    )
    assert rc_json == 1
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "diffmiss/v1"
    assert data["complete"] is True
    assert any(f["rule_id"] == "SILENT_FALLBACK" for f in data["findings"])
    assert "Audit Stamp" in md_path.read_text(encoding="utf-8")

    rc_sarif = main(
        [
            "check",
            "--repo",
            str(temp_repo),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--format",
            "sarif",
            "--out",
            str(sarif_path),
        ]
    )
    assert rc_sarif == 0
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "diffmiss"


def test_shallow_clone_missing_base_exits_3(tmp_path: Path):
    origin = tmp_path / "origin"
    origin.mkdir()
    run_git(origin, "init", "-b", "main")
    write_file(origin / "m.py", "def a():\n    return 1\n")
    commit_all(origin, "c1")
    write_file(origin / "m.py", "def a():\n    return 2\n")
    commit_all(origin, "c2")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", origin.as_uri(), str(shallow)],
        check=True,
        capture_output=True,
    )
    rc = main(["check", "--repo", str(shallow), "--base", "HEAD~1", "--head", "HEAD"])
    assert rc == 3
