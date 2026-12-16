"""Security & precedence tests for `.reviewscope` base-branch enforcement."""

from __future__ import annotations

from pathlib import Path

from diffmiss.analyzer import analyze_repo
from diffmiss.cli import compute_exit_code
from tests.helpers import commit_all, write_file


def test_policy_reads_from_base_and_flags_pr_tampering(temp_repo: Path):
    write_file(
        temp_repo / ".reviewscope",
        "\n".join(
            [
                "allow_paths = src/*",
                "deny_paths = .github/*, pyproject.toml",
                "max_files = 4",
                "forbid_new_imports = subprocess",
                "forbid_silent_fallback = true",
                "forbid_public_api_change = true",
            ]
        )
        + "\n",
    )
    write_file(temp_repo / "src" / "app.py", "def public_fn():\n    return 1\n")
    write_file(temp_repo / ".github" / "workflows" / "ci.yml", "name: ci\n")
    commit_all(temp_repo, "base with strict fence")

    # Untrusted PR tries to loosen `.reviewscope` and touch workflows + subprocess
    write_file(
        temp_repo / ".reviewscope",
        "allow_paths = *\ndeny_paths = \nmax_files = 999\nforbid_new_imports = \n",
    )
    write_file(
        temp_repo / "src" / "app.py",
        "import subprocess\ndef public_fn(required_new_arg):\n    return required_new_arg\n",
    )
    write_file(temp_repo / ".github" / "workflows" / "ci.yml", "name: hijacked\n")
    commit_all(temp_repo, "pr loosening policy")

    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    rules = {f.rule_id for f in rep.findings}
    assert "POLICY_MODIFIED" in rules
    assert "DENIED_PATH" in rules
    assert "FORBIDDEN_IMPORT" in rules
    assert "PUBLIC_SIGNATURE_CHANGE" in rules
    assert all(
        f.severity == "breach"
        for f in rep.findings
        if f.rule_id in {"POLICY_MODIFIED", "DENIED_PATH", "FORBIDDEN_IMPORT", "PUBLIC_SIGNATURE_CHANGE"}
    )
    assert compute_exit_code(rep) == 2


def test_missing_or_corrupt_explicit_policy_returns_exit_3(temp_repo: Path):
    write_file(temp_repo / "a.py", "def ok():\n    return 1\n")
    commit_all(temp_repo, "init")

    missing = analyze_repo(
        temp_repo, base_rev="HEAD", head_rev="HEAD", policy_path=str(temp_repo / "missing.scope")
    )
    assert missing.complete is False
    assert compute_exit_code(missing) == 3

    bad_file = write_file(temp_repo / "bad.scope", "not_a_valid_line_without_equals\n")
    corrupt = analyze_repo(temp_repo, base_rev="HEAD", head_rev="HEAD", policy_path=str(bad_file))
    assert corrupt.complete is False
    assert compute_exit_code(corrupt) == 3
