# diffmiss

**Find what your diff missed.** Zero-dependency Python 3.11+ local & CI auditor for off-diff blind spots, unpatched sibling bugs, dangling external callers, weakened test suites, silent exception fallbacks, and base-enforced `.reviewscope` intent fences.

`git diff` only shows changed lines (`+`/`-`). AI coding agents and fast PRs routinely leave defects *around* the hunk:

1. **Three-way Git blind spots (`3WAY_BLIND_SPOT`)** — untracked files left in edited directories or partial-staged (`MM`/`AM`) edits hidden between `HEAD`, index, and worktree.
2. **Untouched sibling bugs (`SILENT_SIBLING`)** — a patch guards `parse_price()` against `NaN`/`bool` while an equivalent `parse_discount()` twin in the same module keeps calling raw `float()`.
3. **Dangling external callers (`DANGLING_CALLER`)** — a helper is deleted or breaks its signature while untouched files elsewhere in the repository still import or call it (verified via `git grep` + Python AST; comments/strings ignored).
4. **Weakened test oracles (`WEAKENED_TEST`)** — matched test functions drop assertions/`pytest.raises` or add `skip`/`xfail`, while zero-oracle fixture suites (such as `# E001` eval files) are classified as fixtures instead of emitting false positives.
5. **Diff-relative silent fallbacks (`SILENT_FALLBACK`)** — newly added/widened broad `except Exception` / `contextlib.suppress(Exception)` blocks whose effective continuation immediately falls back to `return None` / `0` / `[]` without logging or re-raising.
6. **Base-enforced Intent Fence (`.reviewscope`)** — loaded strictly from `--base` (so an untrusted PR cannot widen its own fence) to quarantine out-of-scope paths, denied workflow/dependency edits, forbidden imports (`subprocess`, `ctypes`, `pickle`), public API deletions, or `.reviewscope` tampering (`POLICY_MODIFIED`).

---

## Install & Quick Start

Requires Python 3.11+ and `git` in `PATH`. Zero third-party runtime dependencies.

```bash
pip install diffmiss
# or run without installing globally:
uvx diffmiss check
```

Audit local uncommitted work + 3-way index/worktree blind spots:

```bash
diffmiss check
```

Audit a branch or PR against `origin/main`, writing `review.md` and SARIF 2.1.0:

```bash
diffmiss check --base origin/main --head HEAD --review-md review.md --format sarif --out diffmiss.sarif
```

Create a starter `.reviewscope` policy on your default branch:

```bash
diffmiss init
```

Inline suppression on a verified intentional fallback:

```python
except Exception:
    return 0.0  # diffmiss: ignore[SILENT_FALLBACK]
```

---

## Exit Codes & Precedence

`argparse` usage errors override default exit `2` to exit **`64`** (`EX_USAGE`) so CLI typos never masquerade as policy breaches:

| Exit Code | Meaning |
|---|---|
| `3` | Incomplete scan (missing/shallow history, failed `git merge-base`, syntax error, missing/corrupt `--policy`, or capped grep) |
| `2` | Active `.reviewscope` Intent Fence breach |
| `1` | Matched finding under explicit `--fail-on review` or `--fail-on finding` |
| `0` | Clean, or non-blocking `review` / `info` advisories only |
| `64` | Invalid CLI arguments (`EX_USAGE`) |

Precedence: **`3 > 2 > 1 > 0`**.

---

## Local Git Hook & GitHub Action

Run locally in `.git/hooks/pre-commit` (note: frameworks that stash unstaged worktree edits hide `MM` 3-way blind spots, so a direct git hook preserves full 3-way visibility):

```sh
#!/bin/sh
diffmiss check --staged --fail-on breach
```

Run on pull requests with minimal `contents: read` permission (writes `review.md` to `$GITHUB_STEP_SUMMARY` before exiting):

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: inanitynoupcase/diffmiss@v0.1.0
```

In commit-to-commit CI mode, `3WAY_BLIND_SPOT` explicitly reports `skipped: no local worktree` rather than claiming clean, and every Audit Stamp (`sha256[:16]`) states exact rule count, base/head SHAs, policy hash, and `complete=true|false` — an audit ledger, never a rubber-stamp approval.

---

## Empirical Corpus Benchmark (`scripts/benchmark_corpus.py`)

Audited **46 real commits** across 7 public Python OSS repositories (`ileapp`, `clawmetry`, `flake8-bugbear`, `soco`, `CoreCoder`, `subgen`, `taskuary`), including repos up to **1,915 Python files** (`clawmetry`) and **1,146 Python files** (`iLEAPP`), using `git cat-file --batch` + single `git grep -l -w -F`:

| Metric | Observed Result |
|---|---|
| Real OSS commits audited | **46** (`0` incomplete runs) |
| Cold median / Warm **p50** / Warm **p95** / Max | `211.1 ms` / **`203.6 ms`** / **`425.9 ms`** / `685.9 ms` |
| `clawmetry#7101` (`1,915` `.py` files) | `140.6 ms` cold / **`138.7 ms`** warm |
| `iLEAPP#3163` (`1,146` `.py` files) | `235.8 ms` cold / **`222.2 ms`** warm |
| `flake8-bugbear#707` (comment eval fixtures) | `257.4 ms` cold / `251.9 ms` warm (**0** false positives) |
| `soco#1054` | `163.6 ms` cold / `158.5 ms` warm (**0** false positives) |
| Total findings across 46 real commits | `6` total (`0.13` / PR): `2` `LEFTOVER_TODO` (`FIXME`), `4` `SILENT_SIBLING`, **`0`** `SILENT_FALLBACK` FP, **`0`** `WEAKENED_TEST` FP, **`0`** `DANGLING_CALLER` FP |
| Planted 6-failure AI-slop test suite (`tests/`) | **6 / 6 caught** (`3WAY_BLIND_SPOT`, `SILENT_SIBLING`, `SILENT_FALLBACK` + `FORBIDDEN_IMPORT`, `WEAKENED_TEST`, `DENIED_PATH`, `DANGLING_CALLER` + `PUBLIC_SYMBOL_DELETED`) |

---

## Scope Limits

- Python AST inspection targets `.py` files; non-Python files are covered by path fence rules and `3WAY_BLIND_SPOT`.
- Dynamic dispatch (`getattr`, string plugin registries, runtime decorators) cannot be proven absent statically and is reported at `info` / `possible` confidence where detected rather than blocking.
- A clean `diffmiss` stamp proves the checked rules passed for that exact `(merge_base, head, policy, worktree_status)` snapshot; it does not substitute for executing your test suite.

## License

[MIT](LICENSE)
