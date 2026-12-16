"""Command-line interface for diffmiss with strict exit code precedence (3 > 2 > 1 > 0, usage 64)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_repo
from .models import Report
from .policy import render_starter_policy
from .render import render_json, render_review_md, render_sarif, render_text


class _UsageArgumentParser(argparse.ArgumentParser):
    """Override argparse exit code 2 -> 64 (EX_USAGE) so usage errors never clash with exit 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(64)


def compute_exit_code(report: Report, *, fail_on: str | None = None) -> int:
    """Precedence: incomplete (3) > fence breach (2) > --fail-on threshold (1) > clean/advisory (0)."""
    if not report.complete:
        return 3
    if any(f.severity == "breach" for f in report.findings):
        return 2
    if fail_on:
        if fail_on == "breach" and any(f.severity == "breach" for f in report.findings):
            return 1
        if fail_on == "review" and any(f.severity in {"breach", "review"} for f in report.findings):
            return 1
        if fail_on in {"finding", "info"} and report.findings:
            return 1
    return 0


def _build_parser() -> _UsageArgumentParser:
    parser = _UsageArgumentParser(
        prog="diffmiss",
        description=(
            "Find what your diff missed "
            "(3-way blind spots, silent siblings, callers, tests, fence)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", parser_class=_UsageArgumentParser)

    chk = sub.add_parser("check", help="Audit a git diff or working tree")
    chk.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    chk.add_argument("--base", default="HEAD", help="Base git ref/commit (default: HEAD)")
    chk.add_argument("--head", default="WORKTREE", help="Head git ref or WORKTREE (default: WORKTREE)")
    chk.add_argument("--staged", action="store_true", help="Inspect staged index against --base")
    chk.add_argument("--policy", default="", help="Optional path to .reviewscope file")
    chk.add_argument(
        "--no-merge-base", action="store_true", help="Compare base directly without git merge-base"
    )
    chk.add_argument("--format", default="text", choices=["text", "json", "sarif"], help="Stdout format")
    chk.add_argument("--out", default="", help="Write primary output to file instead of stdout")
    chk.add_argument("--review-md", default="", help="Also write blast-radius review.md hand-back file")
    chk.add_argument(
        "--fail-on",
        default="",
        choices=["", "breach", "review", "finding", "info"],
        help="Exit 1 when matched findings appear",
    )
    chk.add_argument(
        "--max-grep-files", type=int, default=200, help="Cap for candidate caller AST verification"
    )

    init_p = sub.add_parser("init", help="Write a starter .reviewscope policy file")
    init_p.add_argument("--repo", default=".", help="Target repository directory")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing .reviewscope")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    # Default to `check` if no subcommand is given and arg isn't help/version/init/check
    if not raw_args or (raw_args[0] not in {"check", "init", "-h", "--help", "--version"}):
        raw_args = ["check", *raw_args]
    args = parser.parse_args(raw_args)

    if args.command == "init":
        target = Path(args.repo).resolve() / ".reviewscope"
        if target.exists() and not args.force:
            sys.stderr.write(f"Already exists: {target} (use --force to overwrite)\n")
            return 64
        target.write_text(render_starter_policy(), encoding="utf-8")
        sys.stdout.write(f"Created {target}\n")
        return 0

    report = analyze_repo(
        args.repo,
        base_rev=args.base,
        head_rev=args.head,
        staged=args.staged,
        policy_path=args.policy or None,
        use_merge_base=not args.no_merge_base,
        max_grep_files=args.max_grep_files,
    )

    if args.format == "json":
        primary = render_json(report)
    elif args.format == "sarif":
        primary = render_sarif(report)
    else:
        primary = render_text(report)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(primary + "\n", encoding="utf-8")
    else:
        sys.stdout.write(primary + "\n")

    if args.review_md:
        md_p = Path(args.review_md)
        md_p.parent.mkdir(parents=True, exist_ok=True)
        md_p.write_text(render_review_md(report), encoding="utf-8")

    return compute_exit_code(report, fail_on=args.fail_on or None)
