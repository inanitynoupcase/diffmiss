"""Core typed data models for diffmiss."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ExceptInfo:
    lineno: int
    types: tuple[str, ...]
    is_broad: bool
    has_suppress: bool = False
    reads_bound_name: bool = False
    is_silent_fallback: bool = False
    fallback_detail: str = ""
    fallback_lineno: int = 0


@dataclass
class SymbolInfo:
    qualname: str
    name: str
    module_qual: str
    kind: str  # func | async_func | method | class
    lineno: int
    end_lineno: int
    params: list[tuple[str, bool]]  # (name, has_default)
    vararg: str | None
    kwarg: str | None
    oracles: int
    skips: int
    guards: dict[str, set[str]]  # sink_tag -> set of guard tags protecting it
    unguarded_sinks: dict[str, list[int]]  # float_call | int_call | json_loads | dict_get -> lines
    calls: set[str]
    excepts: list[ExceptInfo] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)

    @property
    def sig_text(self) -> str:
        parts = [f"{n}=..." if d else n for n, d in self.params]
        if self.vararg:
            parts.append(f"*{self.vararg}")
        if self.kwarg:
            parts.append(f"**{self.kwarg}")
        return f"({', '.join(parts)})"

    @property
    def required_params(self) -> list[str]:
        return [n for n, d in self.params if not d]


@dataclass
class FileAst:
    imports: dict[str, list[int]]  # imported module/symbol -> lines
    symbols: dict[str, SymbolInfo]
    fixture_markers: int
    total_oracles: int
    total_skips: int
    parse_error: str | None = None


@dataclass
class ChangedFile:
    path: str
    status: str  # A | M | D | R | T | U
    old_path: str | None
    additions: int
    deletions: int
    before_text: str
    after_text: str
    added_lines: set[int] = field(default_factory=set)
    before_ast: FileAst | None = None
    after_ast: FileAst | None = None
    is_test: bool = False
    is_fixture: bool = False
    is_doc: bool = False
    is_config: bool = False
    added_todos: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class GitBlindSpots:
    untracked_nearby: list[str] = field(default_factory=list)
    partial_staged: list[str] = field(default_factory=list)
    unstaged_on_touched: list[str] = field(default_factory=list)
    skipped_reason: str | None = None
    status_hash: str = "000000000000"


@dataclass
class Policy:
    active: bool
    source: str
    policy_hash: str
    allow_globs: list[str] = field(default_factory=list)
    deny_globs: list[str] = field(default_factory=list)
    max_files: int | None = None
    forbid_new_imports: set[str] = field(default_factory=set)
    forbid_silent_fallback: bool = True
    forbid_public_api_change: bool = True


@dataclass
class Finding:
    rule_id: str
    severity: str  # breach | review | info
    confidence: str  # high | possible
    title: str
    file: str
    line: int
    symbol: str
    message: str
    remedy: str
    blast_radius: int = 0
    external_callers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Stamp:
    digest: str
    summary: str
    base_rev: str
    merge_base: str
    head_rev: str
    policy_hash: str
    status_hash: str
    complete: bool
    rules_checked: int
    tool_version: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    schema_version: str
    repo: str
    complete: bool
    incomplete_reasons: list[str]
    changed_files_count: int
    elapsed_ms: float
    caller_scan_ms: float
    hint: str | None
    policy: Policy
    blind_spots: GitBlindSpots
    findings: list[Finding]
    suppressed_count: int
    stamp: Stamp

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "repo": self.repo,
            "complete": self.complete,
            "incomplete_reasons": self.incomplete_reasons,
            "changed_files_count": self.changed_files_count,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "caller_scan_ms": round(self.caller_scan_ms, 2),
            "hint": self.hint,
            "policy": {
                "active": self.policy.active,
                "source": self.policy.source,
                "policy_hash": self.policy.policy_hash,
            },
            "blind_spots": asdict(self.blind_spots),
            "suppressed_count": self.suppressed_count,
            "findings": [f.to_dict() for f in self.findings],
            "stamp": self.stamp.to_dict(),
        }
