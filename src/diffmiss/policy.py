"""Policy loader for `.reviewscope`: reads from `--base` revision (never untrusted PR HEAD)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .git_io import run_git_text
from .models import Policy

_DEFAULT_FORBIDDEN_IMPORTS = frozenset({"subprocess", "ctypes", "pickle", "telnetlib", "ftplib"})
_DEFAULT_DENY = [".github/*", "pyproject.toml", "setup.py", "setup.cfg", "package.json", "*.lock"]


def _parse_list(val: str) -> list[str]:
    cleaned = val.strip().strip("[]")
    out: list[str] = []
    for item in cleaned.split(","):
        cleaned_item = item.strip().strip("\"'")
        if cleaned_item:
            out.append(cleaned_item.replace("\\", "/"))
    return out


def parse_policy_text(text: str, *, source: str, active: bool = True) -> tuple[Policy, str | None]:
    allow: list[str] = []
    deny: list[str] = list(_DEFAULT_DENY)
    max_files: int | None = None
    forbid_imports = set(_DEFAULT_FORBIDDEN_IMPORTS)
    forbid_silent = True
    forbid_api = True

    for lno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            return (
                Policy(active=False, source=source, policy_hash="invalid"),
                f"Malformed line {lno} in {source}: expected `key = value`.",
            )
        k, v = [p.strip() for p in line.split("=", 1)]
        kl = k.lower()
        if kl == "allow_paths":
            allow = _parse_list(v)
        elif kl == "deny_paths":
            deny = _parse_list(v)
        elif kl == "max_files":
            if not v.isdigit():
                return (
                    Policy(active=False, source=source, policy_hash="invalid"),
                    f"Malformed max_files on line {lno} in {source}: `{v}`.",
                )
            max_files = int(v)
        elif kl == "forbid_new_imports":
            forbid_imports = set(_parse_list(v))
        elif kl == "forbid_silent_fallback":
            forbid_silent = v.lower() in {"1", "true", "yes"}
        elif kl == "forbid_public_api_change":
            forbid_api = v.lower() in {"1", "true", "yes"}
        else:
            return (
                Policy(active=False, source=source, policy_hash="invalid"),
                f"Unknown key `{k}` on line {lno} in {source}.",
            )

    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]
    return (
        Policy(
            active=active,
            source=source,
            policy_hash=digest,
            allow_globs=allow or ["*"],
            deny_globs=deny,
            max_files=max_files,
            forbid_new_imports=forbid_imports,
            forbid_silent_fallback=forbid_silent,
            forbid_public_api_change=forbid_api,
        ),
        None,
    )


def load_policy(
    repo: Path,
    *,
    base_sha: str,
    policy_path: str | None = None,
) -> tuple[Policy, str | None]:
    """Load policy from explicit `--policy` file or from `<base_sha>:.reviewscope` (trusted base!)."""
    if policy_path:
        p = Path(policy_path)
        if not p.is_file():
            return (
                Policy(active=False, source=policy_path, policy_hash="missing"),
                f"Explicit policy file not found: {policy_path}",
            )
        txt = p.read_text(encoding="utf-8", errors="replace")
        return parse_policy_text(txt, source=str(p), active=True)

    # Read `.reviewscope` from base_sha so an untrusted PR branch cannot loosen its own fence
    rc, base_txt, _ = run_git_text(repo, ["show", f"{base_sha}:.reviewscope"])
    if rc == 0 and base_txt.strip():
        return parse_policy_text(base_txt, source=f"{base_sha[:8]}:.reviewscope", active=True)

    # Fallback: if initializing locally and uncommitted .reviewscope doesn't exist in base_sha,
    # stay INACTIVE by default (fence runs non-blocking review advisories only).
    return (
        Policy(
            active=False,
            source="default-advisory",
            policy_hash="none",
            allow_globs=["*"],
            deny_globs=[".github/*", "pyproject.toml", "setup.py", "package.json", "*.lock"],
            max_files=None,
            forbid_new_imports=set(_DEFAULT_FORBIDDEN_IMPORTS),
            forbid_silent_fallback=True,
            forbid_public_api_change=True,
        ),
        None,
    )


def render_starter_policy() -> str:
    return "\n".join(
        [
            "# diffmiss Intent Fence (.reviewscope)",
            "# Committed to your default branch so CI validates PRs against base-branch bounds.",
            "allow_paths = src/*, tests/*",
            "deny_paths = .github/*, pyproject.toml, setup.py, package.json, *.lock",
            "max_files = 12",
            "forbid_new_imports = subprocess, ctypes, pickle",
            "forbid_silent_fallback = true",
            "forbid_public_api_change = true",
            "",
        ]
    )
