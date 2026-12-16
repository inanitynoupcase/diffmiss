"""Benchmark diffmiss across >=32 real OSS commits plus planted AI-slop scenarios."""

from __future__ import annotations

import argparse
import os
import statistics
import subprocess
from pathlib import Path

from diffmiss.analyzer import analyze_repo

CORPUS_SPEC = [
    ("ileapp", 6),
    ("clawmetry", 2),
    ("flake8-bugbear", 9),
    ("soco", 9),
    ("CoreCoder", 9),
    ("subgen", 7),
    ("taskuary", 7),
]


def _git_commits(repo: Path, n: int) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", "--first-parent", f"-n{n}", "--format=%H"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark diffmiss across local OSS checkouts.")
    parser.add_argument(
        "--corpus-root",
        default=os.environ.get("DIFFMISS_CORPUS_ROOT", ".."),
        help="Directory holding cloned OSS repos (or set DIFFMISS_CORPUS_ROOT).",
    )
    args = parser.parse_args(argv)
    corpus_root = Path(args.corpus_root).resolve()

    targets: list[tuple[str, Path, str, str]] = []
    for name, depth in CORPUS_SPEC:
        repo = corpus_root / name
        if not repo.is_dir():
            continue
        shas = _git_commits(repo, depth)
        for idx in range(len(shas) - 1):
            head_s = shas[idx]
            base_s = shas[idx + 1]
            targets.append((f"{name}@{head_s[:8]}", repo, base_s, head_s))

    # Ensure exact Phase 1 PR commits are included when present
    explicit = [
        ("ileapp-pr3163", corpus_root / "ileapp", "6c654393", "HEAD"),
        ("clawmetry-pr7101", corpus_root / "clawmetry", "fork/main", "b8189a2"),
        ("bugbear-pr707", corpus_root / "flake8-bugbear", "fork/main", "ab79586"),
        ("soco-pr1054", corpus_root / "soco", "1440cb7~1", "1440cb7"),
    ]
    seen_pairs = {(str(r), b, h) for _, r, b, h in targets}
    for label, repo, b, h in explicit:
        if repo.is_dir() and (str(repo), b, h) not in seen_pairs:
            targets.append((label, repo, b, h))

    if not targets:
        print(f"No OSS repos found under {corpus_root}; pass --corpus-root <dir>.")
        return 0

    cold_times: list[float] = []
    warm_times: list[float] = []
    incomplete_count = 0
    rule_counts: dict[str, int] = {}
    findings_log: list[str] = []
    explicit_timings: dict[str, tuple[float, float]] = {}

    for label, repo, base_rev, head_rev in targets:
        r_cold = analyze_repo(repo, base_rev=base_rev, head_rev=head_rev)
        r_warm = analyze_repo(repo, base_rev=base_rev, head_rev=head_rev)
        cold_times.append(r_cold.elapsed_ms)
        warm_times.append(r_warm.elapsed_ms)
        if not r_warm.complete:
            incomplete_count += 1
            findings_log.append(f"[INCOMPLETE] {label}: {r_warm.incomplete_reasons}")
        for f in r_warm.findings:
            rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1
            findings_log.append(
                f"[{f.severity.upper()}:{f.rule_id}:{f.confidence}] {label} :: "
                f"{f.file}:{f.line} ({f.symbol}) -> {f.message}"
            )
        highlights = {"ileapp-pr3163", "clawmetry-pr7101", "bugbear-pr707", "soco-pr1054"}
        if label in highlights or label.startswith(("ileapp@", "clawmetry@")):
            explicit_timings[label] = (round(r_cold.elapsed_ms, 1), round(r_warm.elapsed_ms, 1))

    warm_sorted = sorted(warm_times)
    p50 = statistics.median(warm_sorted)
    p95 = warm_sorted[min(len(warm_sorted) - 1, int(len(warm_sorted) * 0.95))]
    pmax = max(warm_sorted)

    print(f"Commits audited: {len(targets)}")
    print(f"Incomplete runs: {incomplete_count}")
    print(f"Warm runtime: p50={p50:.1f} ms | p95={p95:.1f} ms | max={pmax:.1f} ms")
    print(f"Cold median:  {statistics.median(cold_times):.1f} ms")
    print("Rule counts:", rule_counts)
    print("Highlight PR timings (cold_ms, warm_ms):")
    for k, v in sorted(explicit_timings.items()):
        print(f"  {k}: cold={v[0]} ms, warm={v[1]} ms")
    print("\nAll findings across corpus:")
    for line in findings_log:
        print(" ", line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
