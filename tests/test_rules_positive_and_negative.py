"""Positive catches + near-miss negative controls for every diffmiss rule."""

from __future__ import annotations

from pathlib import Path

from diffmiss.analyzer import analyze_repo
from tests.helpers import commit_all, run_git, write_file

# --- 1. 3WAY_BLIND_SPOT ---------------------------------------------------


def test_blind_spot_catches_untracked_and_partial_staged_and_skips_in_ci(temp_repo: Path):
    write_file(temp_repo / "pkg" / "mod.py", "def f(x):\n    return x\n")
    commit_all(temp_repo, "init")

    # Create partially staged MM file + untracked file in touched dir
    write_file(temp_repo / "pkg" / "mod.py", "def f(x):\n    return x + 1\n")
    run_git(temp_repo, "add", "pkg/mod.py")
    write_file(temp_repo / "pkg" / "mod.py", "def f(x):\n    return x + 2\n")
    write_file(temp_repo / "pkg" / "scratch.py", "print('leftover')\n")

    wt_report = analyze_repo(temp_repo, base_rev="HEAD", head_rev="WORKTREE")
    bs_findings = [f for f in wt_report.findings if f.rule_id == "3WAY_BLIND_SPOT"]
    assert len(bs_findings) == 2
    assert wt_report.blind_spots.skipped_reason is None

    # Commit-to-commit CI mode explicitly records skipped instead of faking clean
    ci_report = analyze_repo(temp_repo, base_rev="HEAD", head_rev="HEAD")
    assert ci_report.blind_spots.skipped_reason is not None
    assert "no local worktree" in ci_report.blind_spots.skipped_reason


# --- 2. SILENT_FALLBACK (effective continuation + negative controls) ------


def test_silent_fallback_catches_pass_fallthrough_and_suppress(temp_repo: Path):
    write_file(temp_repo / "mod.py", "def parse_a(s):\n    return float(s)\n")
    commit_all(temp_repo, "init")

    # New handler with `pass` before fallback return, plus handler-local `pass; return 0.0`
    # plus contextlib.suppress(Exception) before fallback return None
    write_file(
        temp_repo / "mod.py",
        "\n".join(
            [
                "from contextlib import suppress",
                "",
                "def parse_a(s):",
                "    try:",
                "        return float(s)",
                "    except Exception:",
                "        pass",
                "    return 0.0",
                "",
                "def parse_b(s):",
                "    try:",
                "        return float(s)",
                "    except Exception:",
                "        pass",
                "        return 0.0",
                "",
                "def parse_c(s):",
                "    with suppress(Exception):",
                "        return float(s)",
                "    return None",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "add silent fallbacks")
    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    fb = [f for f in rep.findings if f.rule_id == "SILENT_FALLBACK"]
    assert {f.symbol for f in fb} == {"parse_a", "parse_b", "parse_c"}


def test_silent_fallback_negative_controls_and_inline_suppression(temp_repo: Path):
    write_file(temp_repo / "mod.py", "import logging\nlog = logging.getLogger(__name__)\n")
    commit_all(temp_repo, "init")

    write_file(
        temp_repo / "mod.py",
        "\n".join(
            [
                "import logging",
                "log = logging.getLogger(__name__)",
                "",
                "class C:",
                "    def __exit__(self, *args):",
                "        try:",
                "            cleanup()",
                "        except Exception:",
                "            return False",
                "",
                "def import_optional():",
                "    try:",
                "        return load_opt()",
                "    except ImportError:",
                "        return None",
                "",
                "def logged_except(s):",
                "    try:",
                "        return float(s)",
                "    except Exception as exc:",
                "        log.warning('bad: %s', exc)",
                "        return 0.0",
                "",
                "def suppressed_line(s):",
                "    try:",
                "        return float(s)",
                "    except Exception:",
                "        return 0.0  # diffmiss: ignore[SILENT_FALLBACK]",
                "",
                "def suppressed_except_line(s):",
                "    try:",
                "        return float(s)",
                "    except Exception:  # diffmiss: ignore[SILENT_FALLBACK]",
                "        return 0.0",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "safe patterns + suppressed")
    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    fb = [f for f in rep.findings if f.rule_id == "SILENT_FALLBACK"]
    assert fb == []
    assert rep.suppressed_count == 2


# --- 3. SILENT_SIBLING (Mode A review + Mode B info + negative control) ---


def test_silent_sibling_mode_a_and_negative_control(temp_repo: Path):
    write_file(
        temp_repo / "billing.py",
        "\n".join(
            [
                "def parse_price(raw):",
                "    return float(raw)",
                "",
                "def parse_discount(raw):",
                "    return float(raw)",
                "",
                "def parse_already_safe(raw):",
                "    import math",
                "    val = float(raw)",
                "    return val if math.isfinite(val) else 0.0",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "init")

    write_file(
        temp_repo / "billing.py",
        "\n".join(
            [
                "import math",
                "",
                "def parse_price(raw):",
                "    if isinstance(raw, bool):",
                "        return 0.0",
                "    val = float(raw)",
                "    return val if math.isfinite(val) else 0.0",
                "",
                "def parse_discount(raw):",
                "    return float(raw)",
                "",
                "def parse_already_safe(raw):",
                "    import math",
                "    val = float(raw)",
                "    return val if math.isfinite(val) else 0.0",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "guard parse_price only")
    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    sibs = [f for f in rep.findings if f.rule_id == "SILENT_SIBLING"]
    assert [f.symbol for f in sibs] == ["parse_discount"]
    assert sibs[0].severity == "review"


def test_silent_sibling_mode_b_new_copy_without_guard(temp_repo: Path):
    write_file(
        temp_repo / "billing.py",
        "\n".join(
            [
                "import math",
                "def parse_price(raw):",
                "    val = float(raw)",
                "    return val if math.isfinite(val) else 0.0",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "init")

    write_file(
        temp_repo / "billing.py",
        "\n".join(
            [
                "import math",
                "def parse_price(raw):",
                "    val = float(raw)",
                "    return val if math.isfinite(val) else 0.0",
                "",
                "def parse_tax(raw):",
                "    return float(raw)",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "add parse_tax without guard")
    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    sibs = [f for f in rep.findings if f.rule_id == "SILENT_SIBLING"]
    assert len(sibs) == 1
    assert sibs[0].symbol == "parse_tax"
    assert sibs[0].severity == "info"


# --- 4. DANGLING_CALLER (AST verification, comments/shadowing ignored, getattr possible) ---


def test_dangling_caller_ignores_comments_and_local_shadows_catches_real_and_getattr(temp_repo: Path):
    write_file(temp_repo / "core.py", "def legacy_clean(x):\n    return str(x).strip()\n")
    write_file(
        temp_repo / "real_caller.py",
        "from core import legacy_clean\n\ndef go(v):\n    return legacy_clean(v)\n",
    )
    write_file(
        temp_repo / "comment_only.py",
        "# legacy_clean in comment\nMSG = 'legacy_clean'\ndef legacy_clean():\n    return 1\n",
    )
    write_file(
        temp_repo / "dynamic_caller.py",
        "import core\ndef dyn(v):\n    return getattr(core, 'legacy_clean')(v)\n",
    )
    commit_all(temp_repo, "init")

    write_file(temp_repo / "core.py", "def clean_v2(x):\n    return str(x).strip()\n")
    commit_all(temp_repo, "remove legacy_clean")

    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    dangling = [f for f in rep.findings if f.rule_id == "DANGLING_CALLER"]
    assert len(dangling) == 1
    assert dangling[0].confidence == "high"
    callers_str = " ".join(dangling[0].external_callers)
    assert "real_caller.py" in callers_str
    assert "comment_only.py" not in callers_str
    assert dangling[0].blast_radius >= 1


# --- 5. WEAKENED_TEST (oracle drop + eval_files fixture exemption) --------


def test_weakened_test_catches_oracle_drop_and_ignores_zero_oracle_fixtures(temp_repo: Path):
    write_file(
        temp_repo / "tests" / "test_app.py",
        "def test_ok():\n    assert 1 == 1\n    assert 2 == 2\n",
    )
    write_file(
        temp_repo / "tests" / "eval_files" / "sample.py",
        "for x in items:\n    items.remove(x) # E001: 4\n    items.pop() # E001: 4\n",
    )
    commit_all(temp_repo, "init")

    # Drop an assertion in test_ok, AND add code WITHOUT assert to eval_files fixture
    write_file(
        temp_repo / "tests" / "test_app.py",
        "def test_ok():\n    assert 1 == 1\n",
    )
    write_file(
        temp_repo / "tests" / "eval_files" / "sample.py",
        "for x in items:\n"
        "    items.remove(x) # E001: 4\n"
        "    items.pop() # E001: 4\n"
        "    items.clear() # E001: 4\n",
    )
    commit_all(temp_repo, "weaken test_ok and extend eval fixture")

    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    wt = [f for f in rep.findings if f.rule_id == "WEAKENED_TEST"]
    assert len(wt) == 1
    assert wt[0].file == "tests/test_app.py"
    assert wt[0].symbol == "test_ok"


def test_shifted_preexisting_fallback_and_cross_class_int_do_not_false_positive(temp_repo: Path):
    write_file(
        temp_repo / "svc.py",
        "\n".join(
            [
                "def top_fn(n):",
                "    return int(n)",
                "",
                "class Worker:",
                "    def fmt(self, secs):",
                "        return int(secs)",
                "",
                "def legacy_reader():",
                "    try:",
                "        return load_something()",
                "    except Exception:",
                "        return None",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "init")

    # Add blank lines shifting legacy_reader down, and add max() clamp inside top_fn only.
    write_file(
        temp_repo / "svc.py",
        "\n".join(
            [
                "# header comment 1",
                "# header comment 2",
                "def top_fn(n):",
                "    return max(0, int(n))",
                "",
                "class Worker:",
                "    def fmt(self, secs):",
                "        return int(secs)",
                "",
                "def legacy_reader():",
                "    try:",
                "        return load_something()",
                "    except Exception:",
                "        return None",
                "",
            ]
        ),
    )
    commit_all(temp_repo, "shift lines and clamp top_fn")

    rep = analyze_repo(temp_repo, base_rev="HEAD~1", head_rev="HEAD")
    assert [f for f in rep.findings if f.rule_id == "SILENT_FALLBACK"] == []
    assert [f for f in rep.findings if f.rule_id == "SILENT_SIBLING"] == []
