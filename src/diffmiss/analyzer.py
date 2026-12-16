"""Single-pass off-diff analyzer combining Negative Space, Silent Fallback, Callers, Tests, and Fence."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
from pathlib import Path

from . import __version__
from .git_io import (
    collect_added_lines,
    collect_blind_spots,
    collect_diff_entries,
    grep_caller_candidates,
    read_blobs_batch,
    resolve_base_head,
)
from .models import ChangedFile, Finding, GitBlindSpots, Policy, Report, Stamp, SymbolInfo
from .policy import load_policy
from .py_ast import extract_suppressions, parse_file_ast, verify_callers_in_file

_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b", re.IGNORECASE)
_COMMON_METHOD_STOP = frozenset(
    {
        "get",
        "set",
        "run",
        "main",
        "init",
        "setup",
        "teardown",
        "parse",
        "load",
        "save",
        "read",
        "write",
        "close",
        "open",
        "clear",
        "update",
        "visit",
        "check",
        "validate",
    }
)


def _classify_path(path: str) -> tuple[bool, bool, bool]:
    low = path.lower().replace("\\", "/")
    parts = low.split("/")
    name = parts[-1]
    is_test = (
        "tests" in parts
        or "test" in parts
        or name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )
    is_doc = (
        low.endswith((".md", ".rst", ".txt"))
        or "docs/" in low
        or "article/" in low
        or name.startswith("changelog")
    )
    is_config = (
        low.startswith(".github/")
        or name
        in {
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "package.json",
            "package-lock.json",
            "uv.lock",
            "requirements.txt",
            "tox.ini",
            ".pre-commit-config.yaml",
        }
        or low.endswith((".yml", ".yaml", ".toml", ".ini", ".lock"))
    )
    return is_test, is_doc, is_config


def _match_globs(path: str, globs: list[str]) -> bool:
    norm = path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    for g in globs:
        if g == "*":
            return True
        if g.endswith("/*") and norm.startswith(g[:-1]):
            return True
        if fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(name, g):
            return True
    return False


def _name_stem(name: str) -> str:
    clean = name.lstrip("_")
    return clean.split("_", 1)[0] if "_" in clean else clean


def _short(sha: str | None) -> str:
    if not sha:
        return "unknown"
    return sha if sha in {"WORKTREE", "STAGED"} else sha[:12]


def analyze_repo(
    repo_path: str | Path = ".",
    *,
    base_rev: str = "HEAD",
    head_rev: str = "WORKTREE",
    staged: bool = False,
    policy_path: str | None = None,
    use_merge_base: bool = True,
    max_grep_files: int = 200,
) -> Report:
    t0 = time.perf_counter()
    root = Path(repo_path).resolve()

    base_sha, merge_base, effective_head, incomplete_reasons = resolve_base_head(
        root,
        base_rev,
        head_rev,
        staged=staged,
        use_merge_base=use_merge_base,
    )
    if base_sha is None or merge_base is None or effective_head is None:
        empty_policy = Policy(active=False, source="unavailable", policy_hash="none")
        empty_bs = GitBlindSpots(skipped_reason="repository range unavailable")
        elapsed = (time.perf_counter() - t0) * 1000.0
        stamp = Stamp(
            digest=hashlib.sha256(f"{root}|{base_rev}|{head_rev}|incomplete".encode()).hexdigest()[:16],
            summary=f"0 rules checked at {base_rev}..{head_rev} (complete=false, policy=none)",
            base_rev=base_rev,
            merge_base="unknown",
            head_rev=head_rev,
            policy_hash="none",
            status_hash="none",
            complete=False,
            rules_checked=0,
            tool_version=__version__,
        )
        return Report(
            schema_version="diffmiss/v1",
            repo=root.name,
            complete=False,
            incomplete_reasons=incomplete_reasons,
            changed_files_count=0,
            elapsed_ms=elapsed,
            caller_scan_ms=0.0,
            hint=None,
            policy=empty_policy,
            blind_spots=empty_bs,
            findings=[],
            suppressed_count=0,
            stamp=stamp,
        )

    policy, policy_err = load_policy(root, base_sha=base_sha, policy_path=policy_path)
    if policy_err:
        incomplete_reasons.append(policy_err)

    entries = collect_diff_entries(root, merge_base, effective_head)
    added_lines_map = collect_added_lines(root, merge_base, effective_head)
    touched_paths = [e.path for e in entries]
    blind_spots = collect_blind_spots(root, touched_paths, effective_head)

    # Batch-read all before/after Python (or .reviewscope) blobs in ONE cat-file call
    blob_specs: dict[str, str] = {}
    for e in entries:
        if e.path.endswith(".py") or e.path == ".reviewscope":
            if e.status != "A":
                blob_specs[f"B:{e.path}"] = f"{merge_base}:{e.old_path or e.path}"
            if e.status != "D":
                if effective_head == "STAGED":
                    blob_specs[f"A:{e.path}"] = f":{e.path}"
                elif effective_head != "WORKTREE":
                    blob_specs[f"A:{e.path}"] = f"{effective_head}:{e.path}"

    blobs = read_blobs_batch(root, blob_specs)
    changed_files: list[ChangedFile] = []
    suppressions_by_file: dict[str, dict[int, set[str]]] = {}

    for e in entries:
        b_text = blobs.get(f"B:{e.path}", "")
        if e.status == "D":
            a_text = ""
        elif effective_head == "WORKTREE":
            p_disk = root / e.path
            a_text = p_disk.read_text(encoding="utf-8", errors="replace") if p_disk.is_file() else ""
        else:
            a_text = blobs.get(f"A:{e.path}", "")

        is_test, is_doc, is_config = _classify_path(e.path)
        added_lines = added_lines_map.get(e.path, set())

        added_todos: list[tuple[int, str]] = []
        if e.path.endswith(".py") and a_text:
            suppressions_by_file[e.path] = extract_suppressions(a_text)
            lines_a = a_text.splitlines()
            for lno in sorted(added_lines):
                if 1 <= lno <= len(lines_a) and _TODO_RE.search(lines_a[lno - 1]):
                    # Only flag actual comments with TODO/FIXME
                    if "#" in lines_a[lno - 1]:
                        added_todos.append((lno, lines_a[lno - 1].strip()[:100]))

        b_ast = parse_file_ast(b_text, e.path) if e.path.endswith(".py") else None
        a_ast = parse_file_ast(a_text, e.path) if e.path.endswith(".py") else None
        if a_ast and a_ast.parse_error:
            incomplete_reasons.append(f"SyntaxError in {e.path}: {a_ast.parse_error}")

        is_fixture = False
        if is_test and b_ast and a_ast and b_ast.total_oracles == 0 and a_ast.total_oracles == 0:
            is_fixture = True

        changed_files.append(
            ChangedFile(
                path=e.path,
                status=e.status,
                old_path=e.old_path,
                additions=e.additions,
                deletions=e.deletions,
                before_text=b_text,
                after_text=a_text,
                added_lines=added_lines,
                before_ast=b_ast,
                after_ast=a_ast,
                is_test=is_test,
                is_fixture=is_fixture,
                is_doc=is_doc,
                is_config=is_config,
                added_todos=added_todos,
            )
        )

    findings: list[Finding] = []
    extra_suppress_lines: dict[
        int, set[int]
    ] = {}  # id(finding) -> extra line numbers checked for inline ignore

    # 1. Three-way git blind spots (WORKTREE / STAGED only)
    if blind_spots.untracked_nearby:
        findings.append(
            Finding(
                rule_id="3WAY_BLIND_SPOT",
                severity="review",
                confidence="high",
                title="Untracked file(s) inside touched directory",
                file=blind_spots.untracked_nearby[0],
                line=1,
                symbol="<worktree>",
                message=f"Untracked adjacent to diff: {', '.join(blind_spots.untracked_nearby[:6])}",
                remedy="Stage intended files or delete local scratch files.",
            )
        )
    if blind_spots.partial_staged:
        first_file = blind_spots.partial_staged[0].split(" ", 1)[-1]
        findings.append(
            Finding(
                rule_id="3WAY_BLIND_SPOT",
                severity="review",
                confidence="high",
                title="Partially staged edits (HEAD != index != worktree)",
                file=first_file,
                line=1,
                symbol="<index>",
                message=f"Split staged/unstaged state: {', '.join(blind_spots.partial_staged[:6])}",
                remedy="Reconcile staged index vs worktree before committing or trusting test runs.",
            )
        )

    # 2. Diff-relative Silent Fallback + Weakened Tests + Silent Sibling + Intent Fence
    broken_bindings: dict[
        str, tuple[str, int, str, str]
    ] = {}  # bare_name -> (file, line, qualname, mod_qual)
    still_defined_modules: dict[str, set[str]] = {}
    for cf in changed_files:
        if cf.after_ast:
            for sym in cf.after_ast.symbols.values():
                still_defined_modules.setdefault(sym.name, set()).add(sym.module_qual)

    if policy.active and policy.max_files is not None and len(changed_files) > policy.max_files:
        findings.append(
            Finding(
                rule_id="MAX_FILES_EXCEEDED",
                severity="breach",
                confidence="high",
                title="Diff exceeds .reviewscope max_files limit",
                file=changed_files[0].path if changed_files else ".reviewscope",
                line=1,
                symbol="<policy>",
                message=f"Changed {len(changed_files)} file(s), ceiling is {policy.max_files}.",
                remedy=f"Split PR or stay within <= {policy.max_files} files.",
            )
        )

    for cf in changed_files:
        # PR attempting to mutate .reviewscope itself
        if cf.path == ".reviewscope" and not policy_path:
            sev = "breach" if policy.active else "review"
            findings.append(
                Finding(
                    rule_id="POLICY_MODIFIED",
                    severity=sev,
                    confidence="high",
                    title="Diff edits .reviewscope fence policy",
                    file=".reviewscope",
                    line=1,
                    symbol="<policy>",
                    message=(
                        "Policy enforced from base revision; edits to .reviewscope "
                        "require maintainer review."
                    ),
                    remedy=(
                        "Keep .reviewscope unchanged in feature PRs or review policy separately."
                    ),
                )
            )

        if policy.active:
            if _match_globs(cf.path, policy.deny_globs):
                findings.append(
                    Finding(
                        rule_id="DENIED_PATH",
                        severity="breach",
                        confidence="high",
                        title="Denied path modified",
                        file=cf.path,
                        line=1,
                        symbol="<fence>",
                        message=f"`{cf.path}` matches denied pattern in {policy.source}.",
                        remedy=f"Revert changes to `{cf.path}` unless explicitly approved.",
                    )
                )
            elif not _match_globs(cf.path, policy.allow_globs):
                findings.append(
                    Finding(
                        rule_id="OUT_OF_FENCE",
                        severity="breach",
                        confidence="high",
                        title="Out-of-fence path modified",
                        file=cf.path,
                        line=1,
                        symbol="<fence>",
                        message=f"`{cf.path}` is outside allow_paths ({', '.join(policy.allow_globs)}).",
                        remedy=f"Revert `{cf.path}` or update base `.reviewscope`.",
                    )
                )

        if cf.before_ast is None or cf.after_ast is None:
            continue

        b_ast = cf.before_ast
        a_ast = cf.after_ast

        # Forbidden newly added imports
        b_imp = set(b_ast.imports.keys())
        for imp_name, lines in sorted(a_ast.imports.items()):
            root_mod = imp_name.split(".", 1)[0]
            if imp_name not in b_imp and (
                imp_name in policy.forbid_new_imports or root_mod in policy.forbid_new_imports
            ):
                sev = "breach" if policy.active else "review"
                lno = lines[0] if lines else 1
                findings.append(
                    Finding(
                        rule_id="FORBIDDEN_IMPORT",
                        severity=sev,
                        confidence="high",
                        title=f"Restricted import `{imp_name}` added",
                        file=cf.path,
                        line=lno,
                        symbol=imp_name,
                        message=f"Newly imported restricted module `{imp_name}`.",
                        remedy=f"Remove `{imp_name}` or justify execution boundary at {cf.path}:{lno}.",
                    )
                )

        # Leftover TODO/FIXME markers in added Python comment lines
        for lno, todo_line in cf.added_todos:
            findings.append(
                Finding(
                    rule_id="LEFTOVER_TODO",
                    severity="review",
                    confidence="high",
                    title="Unfinished TODO/FIXME comment added",
                    file=cf.path,
                    line=lno,
                    symbol="<comment>",
                    message=todo_line,
                    remedy=f"Resolve or track marker before shipping ({cf.path}:{lno}).",
                )
            )

        # Weakened tests (oracle decrease per matched test function / file, or added skip/xfail)
        if cf.is_test:
            weakened_fn = False
            for qname, b_sym in sorted(b_ast.symbols.items()):
                a_sym = a_ast.symbols.get(qname)
                if b_sym.oracles > 0 and a_sym is not None and a_sym.oracles < b_sym.oracles:
                    weakened_fn = True
                    findings.append(
                        Finding(
                            rule_id="WEAKENED_TEST",
                            severity="review",
                            confidence="high",
                            title=f"Oracles removed in `{qname}`",
                            file=cf.path,
                            line=a_sym.lineno,
                            symbol=qname,
                            message=(
                                f"Oracle count dropped {b_sym.oracles} -> {a_sym.oracles} "
                                f"(delta {a_sym.oracles - b_sym.oracles})."
                            ),
                            remedy=f"Restore removed assertions/raises checks in `{qname}`.",
                        )
                    )
            if (
                not weakened_fn
                and not cf.is_fixture
                and b_ast.total_oracles > 0
                and a_ast.total_oracles < b_ast.total_oracles
            ):
                findings.append(
                    Finding(
                        rule_id="WEAKENED_TEST",
                        severity="review",
                        confidence="high",
                        title="Test file oracle count decreased",
                        file=cf.path,
                        line=1,
                        symbol="<module>",
                        message=f"Total oracles dropped {b_ast.total_oracles} -> {a_ast.total_oracles}.",
                        remedy="Restore deleted test assertions or document intentional deprecation.",
                    )
                )
            if (
                cf.is_fixture
                and b_ast.fixture_markers > 0
                and a_ast.fixture_markers < b_ast.fixture_markers
            ):
                findings.append(
                    Finding(
                        rule_id="WEAKENED_TEST",
                        severity="review",
                        confidence="high",
                        title="Eval fixture expectation markers removed",
                        file=cf.path,
                        line=1,
                        symbol="<fixture>",
                        message=(
                            f"Expectation markers dropped {b_ast.fixture_markers} -> "
                            f"{a_ast.fixture_markers}."
                        ),
                        remedy="Restore deleted fixture expectation comment markers.",
                    )
                )
            if a_ast.total_skips > b_ast.total_skips:
                findings.append(
                    Finding(
                        rule_id="WEAKENED_TEST",
                        severity="review",
                        confidence="high",
                        title="New skip/xfail marker added to tests",
                        file=cf.path,
                        line=1,
                        symbol="<tests>",
                        message=(
                            f"Skip/xfail count increased {b_ast.total_skips} -> "
                            f"{a_ast.total_skips}."
                        ),
                        remedy="Avoid hiding failures behind newly skipped tests.",
                    )
                )
            continue

        # Production Python checks: SILENT_FALLBACK, SILENT_SIBLING, PUBLIC API + caller candidates
        for qname, a_sym in sorted(a_ast.symbols.items()):
            b_sym = b_ast.symbols.get(qname)
            if a_sym.kind == "class":
                continue

            # Diff-relative SILENT_FALLBACK (compare signature + detail, ignore line shifts)
            prev_silent_sigs = {
                (e.types, e.fallback_detail)
                for e in (b_sym.excepts if b_sym else [])
                if e.is_silent_fallback
            }
            for ex in a_sym.excepts:
                if not ex.is_silent_fallback:
                    continue
                line_in_diff = ex.lineno in cf.added_lines or ex.fallback_lineno in cf.added_lines
                if line_in_diff or (ex.types, ex.fallback_detail) not in prev_silent_sigs:
                    sev = "breach" if (policy.active and policy.forbid_silent_fallback) else "review"
                    f_obj = Finding(
                        rule_id="SILENT_FALLBACK",
                        severity=sev,
                        confidence="high",
                        title=f"Broad exception silently falls back in `{qname}`",
                        file=cf.path,
                        line=ex.lineno,
                        symbol=qname,
                        message=f"{ex.fallback_detail} without raise, log, or reading bound exception.",
                        remedy=f"Narrow exception type or log/re-raise at {cf.path}:{ex.lineno}.",
                    )
                    findings.append(f_obj)
                    extra_suppress_lines[id(f_obj)] = {ex.lineno, ex.fallback_lineno, a_sym.lineno}

            # Collect breaking signature changes for DANGLING_CALLER & Policy
            if b_sym is not None and b_sym.params != a_sym.params:
                if policy.active and policy.forbid_public_api_change and not a_sym.name.startswith("_"):
                    findings.append(
                        Finding(
                            rule_id="PUBLIC_SIGNATURE_CHANGE",
                            severity="breach",
                            confidence="high",
                            title=f"Public signature changed on `{qname}`",
                            file=cf.path,
                            line=a_sym.lineno,
                            symbol=qname,
                            message=f"{b_sym.sig_text} -> {a_sym.sig_text}.",
                            remedy="Preserve backward compatibility or add default values.",
                        )
                    )
                if (
                    len(a_sym.required_params) > len(b_sym.required_params)
                    or (len(b_sym.required_params) > len(a_sym.required_params) and not a_sym.vararg)
                ) and a_sym.name not in _COMMON_METHOD_STOP:
                    broken_bindings[a_sym.name] = (
                        cf.path,
                        a_sym.lineno,
                        qname,
                        a_sym.module_qual,
                    )

        # Deleted production symbols -> Fence & DANGLING_CALLER candidates
        for qname, b_sym in sorted(b_ast.symbols.items()):
            if qname not in a_ast.symbols:
                if policy.active and policy.forbid_public_api_change and not b_sym.name.startswith("_"):
                    findings.append(
                        Finding(
                            rule_id="PUBLIC_SYMBOL_DELETED",
                            severity="breach",
                            confidence="high",
                            title=f"Public symbol `{qname}` deleted",
                            file=cf.path,
                            line=b_sym.lineno,
                            symbol=qname,
                            message=f"Removed `{qname}{b_sym.sig_text}`.",
                            remedy=f"Restore `{qname}` or explicitly update policy/migration notes.",
                        )
                    )
                if not b_sym.name.startswith("__") and (
                    b_sym.kind != "method" or b_sym.name not in _COMMON_METHOD_STOP
                ):
                    broken_bindings[b_sym.name] = (
                        cf.path,
                        b_sym.lineno,
                        qname,
                        b_sym.module_qual,
                    )

        # SILENT_SIBLING Mode A (pre-diff unguarded pair in same scope, diff guards only one side)
        # and Mode B (info: added function misses guard held by same-scope stem-similar sibling)
        unchanged_syms: list[tuple[SymbolInfo, SymbolInfo]] = []
        for qn, a_sym in a_ast.symbols.items():
            if a_sym.kind == "class":
                continue
            b_sym = b_ast.symbols.get(qn)
            if b_sym is None:
                continue
            lines_span = set(range(a_sym.lineno, a_sym.end_lineno + 1))
            if not (lines_span & cf.added_lines):
                unchanged_syms.append((b_sym, a_sym))

        def _parent_scope(q: str) -> str:
            return q.rsplit(".", 1)[0] if "." in q else ""

        seen_siblings: set[str] = set()
        for qn, a_sym in sorted(a_ast.symbols.items()):
            b_sym = b_ast.symbols.get(qn)
            if b_sym is None or a_sym.kind == "class":
                continue
            src_scope = _parent_scope(qn)
            for sink, new_guards in a_sym.guards.items():
                old_guards = b_sym.guards.get(sink, set())
                gained = new_guards - old_guards
                if not gained or sink not in b_sym.unguarded_sinks:
                    continue
                for _b_sib, a_sib in unchanged_syms:
                    if _parent_scope(a_sib.qualname) != src_scope:
                        continue
                    if a_sib.qualname in seen_siblings:
                        continue
                    if sink in a_sib.unguarded_sinks and not a_sib.guards.get(sink):
                        seen_siblings.add(a_sib.qualname)
                        sline = a_sib.unguarded_sinks[sink][0]
                        findings.append(
                            Finding(
                                rule_id="SILENT_SIBLING",
                                severity="review",
                                confidence="high",
                                title=f"Untouched sibling `{a_sib.qualname}` lacks `{sink}` guard",
                                file=cf.path,
                                line=sline,
                                symbol=a_sib.qualname,
                                message=(
                                    f"`{qn}` gained guard {sorted(gained)} over `{sink}`, while"
                                    f" untouched twin `{a_sib.qualname}` calls `{sink}` at L{sline}."
                                ),
                                remedy=f"Apply matching {sorted(gained)} guard to `{a_sib.qualname}`.",
                            )
                        )

        # Mode B (info): newly added function contains unguarded sink guarded in same-scope sibling
        for qn, a_sym in sorted(a_ast.symbols.items()):
            if a_sym.kind == "class" or qn in b_ast.symbols:
                continue
            src_scope = _parent_scope(qn)
            for sink, lines in a_sym.unguarded_sinks.items():
                if a_sym.guards.get(sink):
                    continue
                for _b_sib, ex_sib in unchanged_syms:
                    if _parent_scope(ex_sib.qualname) != src_scope:
                        continue
                    if ex_sib.guards.get(sink) and _name_stem(ex_sib.name) == _name_stem(a_sym.name):
                        findings.append(
                            Finding(
                                rule_id="SILENT_SIBLING",
                                severity="info",
                                confidence="possible",
                                title=f"New function `{qn}` skips guard present in `{ex_sib.qualname}`",
                                file=cf.path,
                                line=lines[0],
                                symbol=qn,
                                message=(
                                    f"New `{qn}` calls `{sink}` at L{lines[0]} without "
                                    f"{sorted(ex_sib.guards[sink])} used by `{ex_sib.qualname}`."
                                ),
                                remedy=(
                                    f"Check if `{qn}` needs the same "
                                    f"{sorted(ex_sib.guards[sink])} guard."
                                ),
                            )
                        )
                        break

    # 3. Fast single `git grep` + AST verification for DANGLING_CALLER
    t_caller0 = time.perf_counter()
    if broken_bindings:
        # Never treat deleted symbol as "still defined" in the same file it was deleted from;
        # `still_defined_modules` comes from `after_ast` of changed files.
        target_rev = "WORKTREE" if effective_head == "WORKTREE" else effective_head
        candidate_files, grep_capped, grep_err = grep_caller_candidates(
            root,
            target_rev,
            sorted(broken_bindings.keys()),
            exclude_files={cf.path for cf in changed_files},
            max_files=max_grep_files,
        )
        if grep_err:
            incomplete_reasons.append(grep_err)

        # Read candidate caller files cleanly
        caller_texts: dict[str, str] = {}
        if candidate_files:
            if target_rev == "WORKTREE":
                for rel in candidate_files:
                    p = root / rel
                    if p.is_file():
                        caller_texts[rel] = p.read_text(encoding="utf-8", errors="replace")
            else:
                specs = {
                    rel: (f":{rel}" if target_rev == "STAGED" else f"{target_rev}:{rel}")
                    for rel in candidate_files
                }
                caller_texts = read_blobs_batch(root, specs)

        deleted_target_mods = {sym: info[3] for sym, info in broken_bindings.items()}
        refs_by_sym: dict[str, list[tuple[str, int, str]]] = {}
        for rel, ctext in caller_texts.items():
            hits = verify_callers_in_file(
                ctext,
                rel,
                deleted_target_mods,
                defining_modules=still_defined_modules,
            )
            for sym, lno, conf in hits:
                refs_by_sym.setdefault(sym, []).append((rel, lno, conf))

        for sym, hit_list in sorted(refs_by_sym.items()):
            def_file, def_line, qname, _mod_qual = broken_bindings[sym]
            high_hits = [h for h in hit_list if h[2] == "high"]
            chosen = high_hits if high_hits else hit_list
            conf = "high" if high_hits else "possible"
            caller_locs = [f"{r}:{ln}" for r, ln, _c in chosen[:8]]
            findings.append(
                Finding(
                    rule_id="DANGLING_CALLER",
                    severity="review" if conf == "high" else "info",
                    confidence=conf,
                    title=f"External caller(s) still reference changed/deleted `{qname}`",
                    file=def_file,
                    line=def_line,
                    symbol=qname,
                    message=f"Verified outside diff ({len(chosen)} hit(s)): {', '.join(caller_locs)}",
                    remedy=(
                        f"Update callers in {', '.join(caller_locs[:3])} to match `{qname}`."
                    ),
                    blast_radius=len({h[0] for h in chosen}),
                    external_callers=caller_locs,
                )
            )

    caller_scan_ms = (time.perf_counter() - t_caller0) * 1000.0

    # Inline `# diffmiss: ignore[RULE]` filtering
    kept_findings: list[Finding] = []
    suppressed_count = 0
    for f in findings:
        file_sup = suppressions_by_file.get(f.file, {})
        check_lines = {f.line} | extra_suppress_lines.get(id(f), set())
        matched_rules: set[str] = set()
        for ln in check_lines:
            matched_rules.update(file_sup.get(ln, set()))
        if "*" in matched_rules or f.rule_id.upper() in matched_rules:
            suppressed_count += 1
        else:
            kept_findings.append(f)

    # Sort by blast radius & severity (P5 reading order)
    sev_order = {"breach": 0, "review": 1, "info": 2}
    conf_order = {"high": 0, "possible": 1}
    kept_findings.sort(
        key=lambda f: (
            sev_order.get(f.severity, 9),
            -f.blast_radius,
            conf_order.get(f.confidence, 9),
            f.file,
            f.line,
        )
    )

    complete = len(incomplete_reasons) == 0
    hint: str | None = None
    if not changed_files and not kept_findings:
        if effective_head == "WORKTREE" and base_rev == "HEAD":
            hint = "No local changes against HEAD. Try: diffmiss check --base origin/main --head HEAD"
        else:
            hint = f"No changes between {_short(merge_base)} and {_short(effective_head)}."

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    rules_checked = 6
    stamp_payload = {
        "merge_base": merge_base,
        "head": effective_head,
        "version": __version__,
        "policy": policy.policy_hash,
        "status": blind_spots.status_hash,
        "complete": complete,
        "findings": [f.to_dict() for f in kept_findings],
    }
    digest = hashlib.sha256(json.dumps(stamp_payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    summary = (
        f"{rules_checked} rules checked at {_short(merge_base)}..{_short(effective_head)} "
        f"(complete={str(complete).lower()}, policy={policy.policy_hash})"
    )
    stamp = Stamp(
        digest=digest,
        summary=summary,
        base_rev=_short(base_sha),
        merge_base=_short(merge_base),
        head_rev=_short(effective_head),
        policy_hash=policy.policy_hash,
        status_hash=blind_spots.status_hash,
        complete=complete,
        rules_checked=rules_checked,
        tool_version=__version__,
    )

    return Report(
        schema_version="diffmiss/v1",
        repo=root.name,
        complete=complete,
        incomplete_reasons=incomplete_reasons,
        changed_files_count=len(changed_files),
        elapsed_ms=elapsed_ms,
        caller_scan_ms=caller_scan_ms,
        hint=hint,
        policy=policy,
        blind_spots=blind_spots,
        findings=kept_findings,
        suppressed_count=suppressed_count,
        stamp=stamp,
    )
