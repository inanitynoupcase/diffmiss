"""Fast zero-dependency Git layer using merge-base, single git grep, and cat-file --batch."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .models import GitBlindSpots

_GIT_ENV = {
    **os.environ,
    "GIT_TERMINAL_PROMPT": "0",
    "GCM_INTERACTIVE": "never",
    "LC_ALL": "C.UTF-8",
}

_NUMSTAT_RE = re.compile(r"^(-|\d+)\t(-|\d+)\t(.+)$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffEntry:
    path: str
    status: str  # A | M | D | R | T | U
    old_path: str | None
    additions: int
    deletions: int


def run_git_bytes(
    repo: Path, args: list[str], input_bytes: bytes | None = None
) -> tuple[int, bytes, str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotepath=false", *args],
        input=input_bytes,
        capture_output=True,
        env=_GIT_ENV,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace").strip()


def run_git_text(repo: Path, args: list[str]) -> tuple[int, str, str]:
    rc, out, err = run_git_bytes(repo, args)
    return rc, out.decode("utf-8", errors="replace"), err


def rev_exists(repo: Path, rev: str) -> str | None:
    rc, out, _ = run_git_text(repo, ["rev-parse", "--verify", f"{rev}^{{commit}}"])
    return out.strip() if rc == 0 else None


def resolve_base_head(
    repo: Path,
    base_rev: str,
    head_rev: str,
    *,
    staged: bool = False,
    use_merge_base: bool = True,
) -> tuple[str | None, str | None, str | None, list[str]]:
    """Return (base_sha, merge_base_sha, effective_head, incomplete_reasons)."""
    reasons: list[str] = []
    if not (repo / ".git").exists():
        rc, _, _ = run_git_text(repo, ["rev-parse", "--git-dir"])
        if rc != 0:
            return None, None, None, [f"Not a git repository: {repo}"]

    base_sha = rev_exists(repo, base_rev)
    if base_sha is None:
        return (
            None,
            None,
            None,
            [f"Cannot resolve base revision '{base_rev}' (shallow clone or unknown ref)."],
        )

    head_upper = head_rev.upper()
    if staged:
        return base_sha, base_sha, "STAGED", reasons
    if head_upper == "WORKTREE":
        head_cur = rev_exists(repo, "HEAD")
        if head_cur is None:
            return base_sha, base_sha, "WORKTREE", reasons
        if use_merge_base and base_sha != head_cur:
            rc, mb_out, err = run_git_text(repo, ["merge-base", base_sha, head_cur])
            if rc != 0 or not mb_out.strip():
                reasons.append(
                    f"git merge-base failed for {base_rev}..HEAD ({err or 'shallow history'})."
                )
                return base_sha, base_sha, "WORKTREE", reasons
            return base_sha, mb_out.strip(), "WORKTREE", reasons
        return base_sha, base_sha, "WORKTREE", reasons

    head_sha = rev_exists(repo, head_rev)
    if head_sha is None:
        return base_sha, None, None, [f"Cannot resolve head revision '{head_rev}'."]

    if use_merge_base:
        rc, mb_out, err = run_git_text(repo, ["merge-base", base_sha, head_sha])
        if rc != 0 or not mb_out.strip():
            reasons.append(
                f"git merge-base failed for {base_rev}..{head_rev} "
                f"({err or 'shallow clone lacks common ancestor'})."
            )
            return base_sha, base_sha, head_sha, reasons
        return base_sha, mb_out.strip(), head_sha, reasons

    return base_sha, base_sha, head_sha, reasons


def collect_diff_entries(repo: Path, merge_base: str, effective_head: str) -> list[DiffEntry]:
    if effective_head == "STAGED":
        stat_args = ["diff", "--cached", "--numstat", "-M", merge_base]
        name_args = ["diff", "--cached", "--name-status", "-M", merge_base]
    elif effective_head == "WORKTREE":
        stat_args = ["diff", "--numstat", "-M", merge_base]
        name_args = ["diff", "--name-status", "-M", merge_base]
    else:
        stat_args = ["diff", "--numstat", "-M", merge_base, effective_head]
        name_args = ["diff", "--name-status", "-M", merge_base, effective_head]

    _, stat_out, _ = run_git_text(repo, stat_args)
    _, name_out, _ = run_git_text(repo, name_args)

    stats: dict[str, tuple[int, int]] = {}
    for line in stat_out.splitlines():
        m = _NUMSTAT_RE.match(line)
        if not m:
            continue
        add = int(m.group(1)) if m.group(1).isdigit() else 0
        dele = int(m.group(2)) if m.group(2).isdigit() else 0
        raw_p = m.group(3)
        if " => " in raw_p:
            # Handle rename format `{old => new}/file` or `old => new`
            if "{" in raw_p and "}" in raw_p:
                raw_p = re.sub(r"\{[^}]* => ([^}]*)\}", r"\1", raw_p).replace("//", "/")
            else:
                raw_p = raw_p.split(" => ", 1)[1]
        stats[raw_p.replace("\\", "/")] = (add, dele)

    entries: list[DiffEntry] = []
    for line in name_out.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        status = cols[0][0]
        if status == "R" and len(cols) >= 3:
            old_p = cols[1].replace("\\", "/")
            path = cols[2].replace("\\", "/")
        else:
            old_p = None
            path = cols[-1].replace("\\", "/")
        add, dele = stats.get(path, (0, 0))
        entries.append(
            DiffEntry(path=path, status=status, old_path=old_p, additions=add, deletions=dele)
        )
    return entries


def collect_added_lines(repo: Path, merge_base: str, effective_head: str) -> dict[str, set[int]]:
    if effective_head == "STAGED":
        args = ["diff", "--cached", "-U0", "-M", merge_base]
    elif effective_head == "WORKTREE":
        args = ["diff", "-U0", "-M", merge_base]
    else:
        args = ["diff", "-U0", "-M", merge_base, effective_head]

    _, diff_out, _ = run_git_text(repo, args)
    added: dict[str, set[int]] = {}
    cur_file: str | None = None
    for line in diff_out.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip().replace("\\", "/")
            added.setdefault(cur_file, set())
        elif line.startswith("+++ /dev/null"):
            cur_file = None
        elif cur_file is not None and line.startswith("@@ "):
            hm = _HUNK_RE.match(line)
            if hm:
                start = int(hm.group(1))
                count = int(hm.group(2)) if hm.group(2) is not None else 1
                if count > 0:
                    added[cur_file].update(range(start, start + count))
    return added


def read_blobs_batch(repo: Path, specs: dict[str, str]) -> dict[str, str]:
    """Read multiple git object specs (`rev:path` or `:path`) in ONE cat-file --batch call."""
    if not specs:
        return {}
    keys = list(specs.keys())
    payload = ("\n".join(specs[k] for k in keys) + "\n").encode("utf-8")
    rc, raw, _ = run_git_bytes(repo, ["cat-file", "--batch"], input_bytes=payload)
    if rc != 0:
        return {}

    out: dict[str, str] = {}
    pos = 0
    total = len(raw)
    for key in keys:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        header = raw[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        parts = header.rsplit(" ", 2)
        if len(parts) == 3 and parts[1] == "blob" and parts[2].isdigit():
            size = int(parts[2])
            blob = raw[pos : pos + size]
            pos += size
            if pos < total and raw[pos : pos + 1] == b"\n":
                pos += 1
            out[key] = blob.decode("utf-8", errors="replace")
        # missing/ambiguous entries consume just the header line
    return out


def collect_blind_spots(
    repo: Path,
    touched_paths: list[str],
    effective_head: str,
) -> GitBlindSpots:
    if effective_head not in {"WORKTREE", "STAGED"}:
        return GitBlindSpots(
            skipped_reason="no local worktree in commit-to-commit mode",
            status_hash="ci-no-worktree",
        )
    rc, out, _ = run_git_text(repo, ["status", "--porcelain=v1", "-uall"])
    if rc != 0:
        return GitBlindSpots(skipped_reason="git status failed")

    raw_lines = [ln for ln in out.splitlines() if ln.strip()]
    digest = hashlib.sha256("\n".join(sorted(raw_lines)).encode("utf-8", errors="replace")).hexdigest()[
        :12
    ]
    touched_set = {p.replace("\\", "/") for p in touched_paths}
    touched_dirs = {Path(p).parent.as_posix() for p in touched_set}

    untracked_nearby: list[str] = []
    partial_staged: list[str] = []
    unstaged_on_touched: list[str] = []

    for line in raw_lines:
        if len(line) < 4:
            continue
        xy = line[:2]
        rel = line[3:].strip().strip('"').replace("\\", "/")
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1]
        parent = Path(rel).parent.as_posix()
        if xy == "??":
            if parent in touched_dirs or rel in touched_set:
                untracked_nearby.append(rel)
        elif xy[0] != " " and xy[1] != " ":
            partial_staged.append(f"{xy} {rel}")
        elif rel in touched_set and xy[1] != " ":
            unstaged_on_touched.append(f"{xy} {rel}")

    return GitBlindSpots(
        untracked_nearby=sorted(untracked_nearby),
        partial_staged=sorted(partial_staged),
        unstaged_on_touched=sorted(unstaged_on_touched),
        skipped_reason=None,
        status_hash=digest,
    )


def grep_caller_candidates(
    repo: Path,
    target_rev: str,
    names: list[str],
    *,
    exclude_files: set[str],
    max_files: int = 200,
) -> tuple[list[str], bool, str | None]:
    """Use ONE git grep -l -w -F call across *.py files to find caller candidates quickly."""
    if not names:
        return [], False, None

    cmd = ["grep", "-l", "-w", "-F"]
    for name in names:
        cmd.extend(["-e", name])
    if target_rev == "WORKTREE":
        cmd.append("--untracked")
    elif target_rev == "STAGED":
        cmd.append("--cached")
    else:
        cmd.append(target_rev)
    cmd.extend(["--", "*.py"])

    rc, out, err = run_git_text(repo, cmd)
    if rc == 1:
        return [], False, None
    if rc > 1:
        return [], True, f"git grep failed (rc={rc}): {err or 'unknown error'}"

    prefix = "" if target_rev in {"WORKTREE", "STAGED"} else f"{target_rev}:"
    candidates: list[str] = []
    for line in out.splitlines():
        rel = line.strip()
        if prefix and rel.startswith(prefix):
            rel = rel[len(prefix) :]
        rel = rel.replace("\\", "/")
        if rel and rel not in exclude_files:
            candidates.append(rel)

    candidates = sorted(dict.fromkeys(candidates))
    if len(candidates) > max_files:
        return (
            candidates[:max_files],
            True,
            f"caller scan capped at {max_files} of {len(candidates)} candidate files",
        )
    return candidates, False, None
