"""Python AST parser for oracles, silent fallbacks, sibling guards, and caller verification."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path
from typing import Any

from .models import ExceptInfo, FileAst, SymbolInfo

_INLINE_IGNORE_RE = re.compile(r"#\s*diffmiss:\s*ignore(?:\[([^\]]+)\])?", re.IGNORECASE)
_FIXTURE_MARKER_RE = re.compile(r"#\s*[A-Z]{1,4}\d{2,4}\b")

_SINK_EXEMPT_RECEIVERS = frozenset({"os.environ", "environ", "request.args", "request.headers"})
_SILENT_EXCEPT_EXEMPT_FUNCS = frozenset({"__del__", "__exit__", "__aexit__"})
_EXEMPT_EXC_TYPES = frozenset({"ImportError", "ModuleNotFoundError", "StopIteration"})
_BROAD_EXC_TYPES = frozenset({"Exception", "BaseException"})


def extract_suppressions(text: str) -> dict[int, set[str]]:
    """Map lines with `# diffmiss: ignore[...]` comments to rule IDs (`*` = all)."""
    suppressed: dict[int, set[str]] = {}
    for lno, line in enumerate(text.splitlines(), 1):
        m = _INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        raw_rules = m.group(1)
        if not raw_rules:
            suppressed[lno] = {"*"}
        else:
            rules = {r.strip().upper() for r in raw_rules.split(",") if r.strip()}
            suppressed[lno] = rules or {"*"}
    return suppressed


def _expr_name(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _expr_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _safe_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _strip_noop_stmts(stmts: list[ast.stmt]) -> list[ast.stmt]:
    return [
        s
        for s in stmts
        if not isinstance(s, ast.Pass)
        and not _is_docstring_stmt(s)
        and not (
            isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis
        )
    ]


def _is_fallback_value(expr: ast.expr | None, param_names: set[str]) -> bool:
    if expr is None:
        return True
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, (ast.List, ast.Dict, ast.Tuple, ast.Set)) and not (
        getattr(expr, "elts", None) or getattr(expr, "keys", None)
    ):
        return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "set"
        and not expr.args
    ):
        return True
    if isinstance(expr, ast.Name) and expr.id in param_names:
        return True
    if (
        isinstance(expr, ast.UnaryOp)
        and isinstance(expr.op, (ast.UAdd, ast.USub))
        and isinstance(expr.operand, ast.Constant)
    ):
        return True
    return False


def _body_has_observability_or_raise(stmts: list[ast.stmt], exc_var: str | None) -> tuple[bool, bool]:
    """Return (has_raise_or_log, reads_bound_name)."""
    has_signal = False
    reads_var = False
    for node in stmts:
        for child in ast.walk(node):
            if isinstance(child, ast.Raise):
                has_signal = True
            elif (
                isinstance(child, ast.Name)
                and exc_var
                and child.id == exc_var
                and isinstance(child.ctx, ast.Load)
            ):
                reads_var = True
            elif isinstance(child, ast.Call):
                cname = _expr_name(child.func).lower()
                if any(
                    tok in cname
                    for tok in ("log", "warn", "error", "exception", "print", "stderr", "abort")
                ):
                    has_signal = True
    return has_signal, reads_var


def _has_call(stmts: list[ast.stmt]) -> bool:
    return any(isinstance(n, ast.Call) for s in stmts for n in ast.walk(s))


def _first_terminal_return(stmts: list[ast.stmt]) -> ast.Return | None:
    meaningful = _strip_noop_stmts(stmts)
    for stmt in meaningful:
        if isinstance(stmt, ast.Return):
            return stmt
        # Do not guess past branching, loops, or explicit exits
        if isinstance(
            stmt,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.With,
                ast.AsyncWith,
                ast.Try,
                ast.Raise,
                ast.Break,
                ast.Continue,
            ),
        ):
            return None
    return None


def _handler_types(handler: ast.ExceptHandler) -> tuple[tuple[str, ...], bool]:
    if handler.type is None:
        return (), True
    if isinstance(handler.type, ast.Tuple):
        ts = tuple(_expr_name(e) or _safe_unparse(e) for e in handler.type.elts)
        return ts, any(t in _BROAD_EXC_TYPES for t in ts)
    t = _expr_name(handler.type) or _safe_unparse(handler.type)
    return ((t,) if t else ()), (t in _BROAD_EXC_TYPES)


def _extract_params(
    args: ast.arguments,
) -> tuple[list[tuple[str, bool]], str | None, str | None, set[str]]:
    pos_args = list(args.posonlyargs) + list(args.args)
    n_pos = len(pos_args)
    n_def = len(args.defaults)
    first_def = n_pos - n_def
    params: list[tuple[str, bool]] = []
    default_param_names: set[str] = set()
    for idx, arg in enumerate(pos_args):
        has_def = idx >= first_def
        params.append((arg.arg, has_def))
        if has_def:
            default_param_names.add(arg.arg)
    for arg, kw_def in zip(args.kwonlyargs, args.kw_defaults, strict=False):
        has_def = kw_def is not None
        params.append((arg.arg, has_def))
        if has_def:
            default_param_names.add(arg.arg)
    vararg = args.vararg.arg if args.vararg else None
    kwarg = args.kwarg.arg if args.kwarg else None
    return params, vararg, kwarg, default_param_names


class _BodyScanner(ast.NodeVisitor):
    """Inspect one function/method body (excluding nested function/class defs)."""

    def __init__(self, func_name: str, default_params: set[str]) -> None:
        self.func_name = func_name
        self.default_params = default_params
        self.oracles = 0
        self.skips = 0
        self.guards: dict[str, set[str]] = {}
        self.unguarded_sinks: dict[str, list[int]] = {}
        self.calls: set[str] = set()
        self.excepts: list[ExceptInfo] = []
        self._func_guards: set[str] = set()
        self._try_depth = 0
        self._in_finally = False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def _inspect_stmt_list(self, stmts: list[ast.stmt]) -> None:
        exempt_func = self.func_name in _SILENT_EXCEPT_EXEMPT_FUNCS
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, (ast.Try,)) or type(stmt).__name__ == "TryStar":
                self._inspect_try(stmt, next_stmts=stmts[idx + 1 :], exempt_func=exempt_func)
            elif isinstance(stmt, ast.With) and self._is_suppress_exception(stmt):
                self._inspect_suppress_with(stmt, next_stmts=stmts[idx + 1 :], exempt_func=exempt_func)
            else:
                self.visit(stmt)

    def _is_suppress_exception(self, node: ast.With) -> bool:
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                cname = _expr_name(item.context_expr.func)
                if cname in {"suppress", "contextlib.suppress"}:
                    for arg in item.context_expr.args:
                        aname = _expr_name(arg)
                        if aname in _BROAD_EXC_TYPES:
                            return True
        return False

    def _inspect_suppress_with(
        self, node: ast.With, *, next_stmts: list[ast.stmt], exempt_func: bool
    ) -> None:
        has_call = _has_call(node.body)
        self._try_depth += 1
        self._inspect_stmt_list(node.body)
        self._try_depth -= 1
        if exempt_func or self._in_finally or not has_call:
            return
        next_ret = _first_terminal_return(next_stmts)
        if next_ret is not None and _is_fallback_value(next_ret.value, self.default_params):
            self.excepts.append(
                ExceptInfo(
                    lineno=node.lineno,
                    types=("suppress(Exception)",),
                    is_broad=True,
                    has_suppress=True,
                    is_silent_fallback=True,
                    fallback_detail=(
                        f"suppresses exception and returns "
                        f"{_safe_unparse(next_ret.value) or 'None'}"
                    ),
                    fallback_lineno=next_ret.lineno,
                )
            )

    def _inspect_try(self, node: Any, *, next_stmts: list[ast.stmt], exempt_func: bool) -> None:
        self._func_guards.add("try_guard")
        has_call = _has_call(node.body)
        self._try_depth += 1
        self._inspect_stmt_list(node.body)
        self._try_depth -= 1

        next_ret = _first_terminal_return(next_stmts)
        for handler in node.handlers:
            types, is_broad = _handler_types(handler)
            has_signal, reads_var = _body_has_observability_or_raise(handler.body, handler.name)
            stripped = _strip_noop_stmts(handler.body)
            is_silent_fb = False
            fb_detail = ""
            fb_lno = handler.lineno

            if (
                is_broad
                and not exempt_func
                and not self._in_finally
                and has_call
                and not set(types) & _EXEMPT_EXC_TYPES
                and not has_signal
                and not reads_var
            ):
                ret_in_handler = _first_terminal_return(handler.body)
                if ret_in_handler is not None and _is_fallback_value(
                    ret_in_handler.value, self.default_params
                ):
                    is_silent_fb = True
                    fb_lno = ret_in_handler.lineno
                    exc_label = ", ".join(types) or "bare except"
                    fb_val = _safe_unparse(ret_in_handler.value) or "None"
                    fb_detail = f"catches {exc_label} and returns {fb_val}"
                elif (
                    not stripped
                    and next_ret is not None
                    and _is_fallback_value(next_ret.value, self.default_params)
                ):
                    is_silent_fb = True
                    fb_lno = next_ret.lineno
                    exc_label = ", ".join(types) or "bare except"
                    fb_val = _safe_unparse(next_ret.value) or "None"
                    fb_detail = f"falls through {exc_label} to fallback return {fb_val}"

            self.excepts.append(
                ExceptInfo(
                    lineno=handler.lineno,
                    types=types,
                    is_broad=is_broad,
                    reads_bound_name=reads_var,
                    is_silent_fallback=is_silent_fb,
                    fallback_detail=fb_detail,
                    fallback_lineno=fb_lno,
                )
            )
            self._inspect_stmt_list(handler.body)

        self._inspect_stmt_list(node.orelse)
        old_fin = self._in_finally
        self._in_finally = True
        self._inspect_stmt_list(node.finalbody)
        self._in_finally = old_fin

    def visit_Try(self, node: ast.Try) -> None:
        self._inspect_try(node, next_stmts=[], exempt_func=self.func_name in _SILENT_EXCEPT_EXEMPT_FUNCS)

    def visit_TryStar(self, node: Any) -> None:
        self._inspect_try(node, next_stmts=[], exempt_func=self.func_name in _SILENT_EXCEPT_EXEMPT_FUNCS)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        self._inspect_stmt_list(node.body)
        self._inspect_stmt_list(node.orelse)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._inspect_stmt_list(node.body)
        self._inspect_stmt_list(node.orelse)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._inspect_stmt_list(node.body)
        self._inspect_stmt_list(node.orelse)

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        self._inspect_stmt_list(node.body)
        self._inspect_stmt_list(node.orelse)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
        self._inspect_stmt_list(node.body)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
        self._inspect_stmt_list(node.body)

    def visit_Assert(self, node: ast.Assert) -> None:
        self.oracles += 1
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        cname = _expr_name(node.func)
        leaf = cname.rsplit(".", 1)[-1]
        if cname:
            self.calls.add(leaf)

        # Test oracle & skip detection
        if (
            leaf.startswith("assert")
            or cname in {"pytest.raises", "pytest.warns", "pytest.fail"}
            or leaf in {"assert_match", "fail"}
        ):
            self.oracles += 1
        if (
            leaf in {"skipTest", "skip", "xfail"}
            or "pytest.mark.skip" in cname
            or "pytest.mark.xfail" in cname
        ):
            self.skips += 1

        # Guard tagging
        if leaf == "isfinite":
            self._func_guards.add("finite")
        elif leaf == "isinstance":
            arg_txt = " ".join(_safe_unparse(a) for a in node.args[1:])
            if "bool" in arg_txt:
                self._func_guards.add("bool_guard")
            if any(t in arg_txt for t in ("dict", "list", "str", "int", "float", "tuple")):
                self._func_guards.add("type_guard")
        elif leaf == "max":
            self._func_guards.add("clamp")
        elif leaf.startswith(("_finite", "_safe_", "_clamp", "_nonneg", "_pos_", "_text")):
            self._func_guards.add("helper_guard")

        # Sink tracking (used by SILENT_SIBLING)
        if self._try_depth == 0:
            if leaf == "float" and node.args:
                self.unguarded_sinks.setdefault("float_call", []).append(node.lineno)
            elif leaf == "int" and node.args:
                self.unguarded_sinks.setdefault("int_call", []).append(node.lineno)
            elif cname == "json.loads" and node.args:
                self.unguarded_sinks.setdefault("json_loads", []).append(node.lineno)
            elif leaf == "get" and isinstance(node.func, ast.Attribute):
                recv = _expr_name(node.func.value)
                if recv and recv not in _SINK_EXEMPT_RECEIVERS:
                    self.unguarded_sinks.setdefault("dict_get", []).append(node.lineno)

        self.generic_visit(node)

    def finalize_guards(self) -> dict[str, set[str]]:
        """Map sink categories protected by the guards observed in this function."""
        protected: dict[str, set[str]] = {}
        fg = self._func_guards
        if fg & {"finite", "bool_guard", "helper_guard", "try_guard"}:
            protected["float_call"] = set(fg & {"finite", "bool_guard", "helper_guard", "try_guard"})
        if fg & {"clamp", "helper_guard", "try_guard"}:
            protected["int_call"] = set(fg & {"clamp", "helper_guard", "try_guard"})
        if fg & {"try_guard", "helper_guard"}:
            protected["json_loads"] = set(fg & {"try_guard", "helper_guard"})
        if fg & {"type_guard", "try_guard", "helper_guard"}:
            protected["dict_get"] = set(fg & {"type_guard", "helper_guard", "try_guard"})
        return protected


def _count_fixture_markers(text: str) -> int:
    count = 0
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT and _FIXTURE_MARKER_RE.search(tok.string):
                count += 1
    except (tokenize.TokenError, IndentationError):
        return 0
    return count


def _count_top_skips_and_asserts(node: ast.AST) -> tuple[int, int]:
    oracles = 0
    skips = 0
    for n in ast.walk(node):
        if isinstance(n, ast.Assert):
            oracles += 1
        elif isinstance(n, ast.Call):
            cname = _expr_name(n.func)
            leaf = cname.rsplit(".", 1)[-1]
            if leaf.startswith("assert") or cname in {"pytest.raises", "pytest.warns"}:
                oracles += 1
            if (
                leaf in {"skipTest", "skip", "xfail"}
                or "pytest.mark.skip" in cname
                or "pytest.mark.xfail" in cname
            ):
                skips += 1
    return oracles, skips


def _module_qual_from_path(rel_path: str) -> str:
    parts = list(Path(rel_path).with_suffix("").parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def parse_file_ast(text: str, rel_path: str = "") -> FileAst:
    if not text.strip():
        return FileAst(imports={}, symbols={}, fixture_markers=0, total_oracles=0, total_skips=0)
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return FileAst(
            imports={},
            symbols={},
            fixture_markers=0,
            total_oracles=0,
            total_skips=0,
            parse_error=f"{exc.msg} (L{exc.lineno})",
        )

    mod_qual = _module_qual_from_path(rel_path)
    imports: dict[str, list[int]] = {}
    symbols: dict[str, SymbolInfo] = {}
    total_oracles = 0
    total_skips = 0

    def inspect_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str, kind: str) -> SymbolInfo:
        nonlocal total_oracles, total_skips
        params, vararg, kwarg, def_names = _extract_params(fn.args)
        scanner = _BodyScanner(fn.name, def_names)
        scanner._inspect_stmt_list(fn.body)
        decs = [_safe_unparse(d) for d in fn.decorator_list]
        dec_txt = " ".join(decs).lower()
        dec_skips = 1 if ("skip" in dec_txt or "xfail" in dec_txt) else 0
        total_oracles += scanner.oracles
        total_skips += scanner.skips + dec_skips
        end_lno = getattr(fn, "end_lineno", fn.lineno) or fn.lineno
        return SymbolInfo(
            qualname=qualname,
            name=fn.name,
            module_qual=mod_qual,
            kind=kind,
            lineno=fn.lineno,
            end_lineno=end_lno,
            params=params,
            vararg=vararg,
            kwarg=kwarg,
            oracles=scanner.oracles,
            skips=scanner.skips + dec_skips,
            guards=scanner.finalize_guards(),
            unguarded_sinks=scanner.unguarded_sinks,
            calls=scanner.calls,
            excepts=scanner.excepts,
            decorators=decs,
        )

    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                imports.setdefault(alias.name, []).append(stmt.lineno)
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for alias in stmt.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                imports.setdefault(full, []).append(stmt.lineno)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "async_func" if isinstance(stmt, ast.AsyncFunctionDef) else "func"
            symbols[stmt.name] = inspect_fn(stmt, stmt.name, kind)
        elif isinstance(stmt, ast.ClassDef):
            end_c = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
            dec_txt = " ".join(_safe_unparse(d) for d in stmt.decorator_list).lower()
            if "skip" in dec_txt or "xfail" in dec_txt:
                total_skips += 1
            symbols[stmt.name] = SymbolInfo(
                qualname=stmt.name,
                name=stmt.name,
                module_qual=mod_qual,
                kind="class",
                lineno=stmt.lineno,
                end_lineno=end_c,
                params=[],
                vararg=None,
                kwarg=None,
                oracles=0,
                skips=0,
                guards={},
                unguarded_sinks={},
                calls=set(),
            )
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qname = f"{stmt.name}.{item.name}"
                    symbols[qname] = inspect_fn(item, qname, "method")
        else:
            o, s = _count_top_skips_and_asserts(stmt)
            total_oracles += o
            total_skips += s

    return FileAst(
        imports=imports,
        symbols=symbols,
        fixture_markers=_count_fixture_markers(text),
        total_oracles=total_oracles,
        total_skips=total_skips,
    )


def verify_callers_in_file(
    caller_text: str,
    caller_path: str,
    deleted_targets: dict[str, str],  # bare_symbol_name -> defining module_qual ("" if any)
    *,
    defining_modules: dict[str, set[str]],  # symbol_name -> all known defining modules still defining it
) -> list[tuple[str, int, str]]:
    """Verify real AST references to removed/broken bindings.

    Returns [(symbol_name, lineno, confidence)], where confidence is 'high' or 'possible'.
    Comments and strings are ignored except dynamic getattr/__all__/import*.
    """
    try:
        tree = ast.parse(caller_text)
    except SyntaxError:
        return []

    target_names = set(deleted_targets.keys())
    if not target_names:
        return []

    imported_bindings: dict[str, tuple[str, str]] = {}  # local_name -> (module, orig_name)
    star_imports_from_target: set[str] = set()
    local_defs: set[str] = set()

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            local_defs.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    local_defs.add(t.id)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    for sym, src_mod in deleted_targets.items():
                        if src_mod and (
                            mod == src_mod or mod.endswith(f".{src_mod}") or src_mod.endswith(f".{mod}")
                        ):
                            star_imports_from_target.add(sym)
                else:
                    local_name = alias.asname or alias.name
                    imported_bindings[local_name] = (mod, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imported_bindings[local_name] = (alias.name, "")

    hits: list[tuple[str, int, str]] = []
    seen_sym_line: set[tuple[str, int, str]] = set()

    def record(sym: str, lineno: int, conf: str) -> None:
        k = (sym, lineno, conf)
        if k not in seen_sym_line:
            seen_sym_line.add(k)
            hits.append(k)

    # Check direct ImportFrom binding to the target module
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name in target_names:
                    src_mod = deleted_targets[alias.name]
                    mod_matches = (
                        not src_mod
                        or mod == src_mod
                        or src_mod.endswith(f".{mod}")
                        or mod.endswith(f".{src_mod}")
                    )
                    if mod_matches:
                        record(alias.name, node.lineno, "high")
        elif isinstance(node, ast.Call):
            cname = _expr_name(node.func)
            # Direct call `sym(...)` or `alias(...)`
            if isinstance(node.func, ast.Name):
                lname = node.func.id
                if lname in imported_bindings:
                    from_mod, orig = imported_bindings[lname]
                    if orig in target_names:
                        src_mod = deleted_targets[orig]
                        if not src_mod or from_mod == src_mod or src_mod.endswith(f".{from_mod}"):
                            record(orig, node.lineno, "high")
                elif lname in target_names and lname not in local_defs:
                    # Only flag bare call if symbol isn't still defined in another imported mod
                    still_defined = defining_modules.get(lname, set())
                    if not still_defined or lname in star_imports_from_target:
                        record(lname, node.lineno, "high")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in target_names:
                sym = node.func.attr
                recv = _expr_name(node.func.value)
                src_mod = deleted_targets[sym]
                leaf_mod = src_mod.rsplit(".", 1)[-1] if src_mod else ""
                imports_src_mod = any(
                    not src_mod or m == src_mod or src_mod.endswith(f".{m}") or m.endswith(f".{src_mod}")
                    for m, _orig in imported_bindings.values()
                )
                if leaf_mod and (recv == leaf_mod or recv.endswith(f".{leaf_mod}") or src_mod == recv):
                    record(sym, node.lineno, "high")
                elif (
                    imports_src_mod
                    and sym not in local_defs
                    and (recv in {"self", "cls"} or not defining_modules.get(sym))
                ):
                    record(sym, node.lineno, "possible")
            elif cname == "getattr" and len(node.args) >= 2:
                arg1 = node.args[1]
                if (
                    isinstance(arg1, ast.Constant)
                    and isinstance(arg1.value, str)
                    and arg1.value in target_names
                ):
                    record(arg1.value, node.lineno, "possible")

    # __all__ dynamic export string check
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets
        ):
            if isinstance(node.value, (ast.List, ast.Tuple)):
                for elt in node.value.elts:
                    if (
                        isinstance(elt, ast.Constant)
                        and isinstance(elt.value, str)
                        and elt.value in target_names
                    ):
                        record(elt.value, elt.lineno, "possible")

    return hits
