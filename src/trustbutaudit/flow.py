"""PD001 and PD002: personal data reaching a log call or an AI model call.

This is the fallback chosen in docs/decisions/0001-opengrep-taint.md: a
Python ``ast`` detector that follows personal data inside one function body
(and the module top level). Scanned code is parsed only; it is never imported
or run.

How it works:

* Sources are reads of a field the personal data index found: ``x.phone``,
  ``x["phone"]`` and ``getattr(x, "phone")``. Classes cannot be resolved
  without running code, so a field is matched by name only. When several
  classes have a field of that name, the entry with the highest confidence is
  used.
* Data is followed through assignments, ``+=``, f-strings, ``%``,
  ``.format()``, ``+``, ``str()``/``repr()``, list/dict/tuple/set literals,
  keyword arguments and method calls on a value that holds personal data.
  Assigning a value without personal data to a name clears it.
* A call to a function listed in ``sanitizers`` (matched on the last dotted
  part of its name) returns a value without personal data.
* Sinks: ``print`` and logger methods for PD001; OpenAI, Anthropic, LiteLLM
  and LangChain calls for PD002.

Known limits (state these in the README):

* **Calls into other functions are not followed.** Data passed to a helper
  that logs it is not found, and nested functions do not see the variables of
  the function around them.
* A call's result holds personal data only for string builders (``str``,
  ``repr``, ``format``, ``json.dumps``, ``.format()``, ``.join()``) and for
  methods called on a value that holds personal data (``c.phone.strip()``).
  Other calls give a clean result, even when personal data went in
  (``Customer.objects.get(email=c.email)``, ``send_sms(c.phone)``). So data
  returned unchanged by a helper we do not know is missed.
* Branches are merged: a name holds personal data after an ``if`` when any
  branch put it there. Loop bodies are read once.
* Personal data stored in an attribute (``self.x = c.phone``) is not followed.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from trustbutaudit.checks import CHECKS
from trustbutaudit.findings import CONFIDENCE_ORDER, Confidence, Finding, Location, TraceStep
from trustbutaudit.fingerprint import code_fingerprint
from trustbutaudit.personal_data import (
    MAX_FILE_BYTES,
    PersonalDataIndex,
    PersonalField,
    build_index,
    load_vocab,
    python_files,
)

LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
LOGGER_NAMES = frozenset({"log", "logger", "_log", "_logger", "logging", "structlog"})
# Calls that return a logger, so `logging.getLogger(__name__).info(...)` counts.
LOGGER_FACTORIES = frozenset({"getLogger", "get_logger"})
# Calls on a logger that return a logger, as in `structlog.get_logger().bind(...)`.
LOGGER_CHAIN = frozenset({"bind", "new", "opt"})
LITELLM_FUNCTIONS = frozenset({"completion", "acompletion"})
# Built-ins whose result holds no personal data.
NO_DATA_CALLS = frozenset(
    {"len", "bool", "isinstance", "issubclass", "type", "id", "callable", "hasattr", "hash"}
)
# Calls whose result is built from their arguments.
STRING_BUILDERS = frozenset({"str", "repr", "ascii", "format", "dumps", "join", "format_map"})
# Methods that put a value into the container they are called on.
CONTAINER_ADD = frozenset({"append", "extend", "add", "insert", "update", "appendleft"})
_NEWLINE = re.compile(r"\r\n|\r|\n")


@dataclass(frozen=True)
class _Taint:
    """Personal data held by a value: which field it came from and how it got here."""

    label: str
    category: str
    confidence: Confidence
    trace: tuple[TraceStep, ...]

    def step(self, path: str, line: int, note: str) -> _Taint:
        return replace(self, trace=(*self.trace, TraceStep(path, line, note)))


@dataclass(frozen=True)
class _Hit:
    check: str
    line: int
    end_line: int
    col: int
    function: str
    taint: _Taint
    sink: str


_State = dict[str, _Taint]


def _best(taints: list[_Taint | None]) -> _Taint | None:
    best: _Taint | None = None
    for t in taints:
        if t is not None and (
            best is None or CONFIDENCE_ORDER[t.confidence] > CONFIDENCE_ORDER[best.confidence]
        ):
            best = t
    return best


def _merge(a: _State, b: _State) -> _State:
    """After a branch: a name holds personal data if either side put it there."""
    merged = dict(a)
    for name, taint in b.items():
        merged.setdefault(name, taint)
    return merged


def _last_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _dotted(node: ast.expr) -> list[str]:
    """``a.b.c`` -> ``["a", "b", "c"]``; a base that is not a name becomes ``""``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "")
    return parts[::-1]


def _loggerish(name: str) -> bool:
    # Names ending in "_log" or "logger" count; a bare "...log" suffix does not,
    # to keep out names such as "catalog" and "dialog".
    low = name.lower()
    return low in LOGGER_NAMES or low.endswith(("logger", "_log"))


def _calls(node: ast.AST) -> Iterator[ast.Call]:
    """Every call inside an expression, not entering lambdas (their own scope)."""
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Lambda):
            continue
        if isinstance(current, ast.Call):
            yield current
        stack.extend(ast.iter_child_nodes(current))


def _own_exprs(stmt: ast.stmt) -> list[ast.expr]:
    """The expressions of a statement itself, not of the statements nested in it."""
    out: list[ast.expr] = []
    for _, value in ast.iter_fields(stmt):
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, ast.expr):
                out.append(item)
            elif isinstance(item, ast.withitem):
                out.append(item.context_expr)
    return out


class _FileScan:
    def __init__(
        self,
        path: str,
        tree: ast.Module,
        fields: dict[str, PersonalField],
        sanitizers: frozenset[str],
    ) -> None:
        self.path = path
        self.tree = tree
        self.fields = fields
        self.sanitizers = sanitizers
        self.hits: list[_Hit] = []
        self.litellm_modules: set[str] = {"litellm"}
        self.litellm_functions: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "litellm":
                        self.litellm_modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "litellm":
                for alias in node.names:
                    if alias.name in LITELLM_FUNCTIONS:
                        self.litellm_functions[alias.asname or alias.name] = alias.name

    def run(self) -> list[_Hit]:
        self.block(self.tree.body, {}, "")
        for node in ast.walk(self.tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                self.block(node.body, {}, node.name)
        return self.hits

    # --- statements -------------------------------------------------------

    def block(self, body: list[ast.stmt], state: _State, function: str) -> None:
        for stmt in body:
            self.stmt(stmt, state, function)

    def branches(self, bodies: list[list[ast.stmt]], state: _State, function: str) -> None:
        """Run each body from the same start, then merge the results into `state`."""
        merged: _State | None = None
        for body in bodies:
            copy = dict(state)
            self.block(body, copy, function)
            merged = copy if merged is None else _merge(merged, copy)
        if merged is not None:
            state.clear()
            state.update(merged)

    def stmt(self, stmt: ast.stmt, state: _State, function: str) -> None:
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            return  # functions are scanned on their own; see run()
        exprs = _own_exprs(stmt)
        for expr in exprs:
            for call in _calls(expr):
                self.check_sink(call, state, function)
        for expr in exprs:
            for node in ast.walk(expr):
                if isinstance(node, ast.NamedExpr):
                    self.bind(node.target, self.taint(node.value, state), state, node.lineno)
        line = stmt.lineno
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self.assign(target, stmt.value, state, line)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self.assign(stmt.target, stmt.value, state, line)
        elif isinstance(stmt, ast.AugAssign):
            added = self.taint(stmt.value, state)
            if isinstance(stmt.target, ast.Name):
                if stmt.target.id not in state and added is not None:
                    self.bind(stmt.target, added, state, line)
            elif added is not None:
                self.bind(stmt.target, added, state, line)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            self.container_add(stmt.value, state)
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    state.pop(target.id, None)
        elif isinstance(stmt, ast.For | ast.AsyncFor):
            self.bind(stmt.target, self.taint(stmt.iter, state), state, line)
            self.branches([stmt.body, []], state, function)
            self.block(stmt.orelse, state, function)
        elif isinstance(stmt, ast.While):
            self.branches([stmt.body, []], state, function)
            self.block(stmt.orelse, state, function)
        elif isinstance(stmt, ast.If):
            self.branches([stmt.body, stmt.orelse], state, function)
        elif isinstance(stmt, ast.With | ast.AsyncWith):
            for item in stmt.items:
                if item.optional_vars is not None:
                    taint = self.taint(item.context_expr, state)
                    self.bind(item.optional_vars, taint, state, line)
            self.block(stmt.body, state, function)
        elif isinstance(stmt, ast.Try | ast.TryStar):
            self.block(stmt.body, state, function)
            self.branches([[], *[h.body for h in stmt.handlers]], state, function)
            self.block(stmt.orelse, state, function)
            self.block(stmt.finalbody, state, function)
        elif isinstance(stmt, ast.Match):
            self.branches([[], *[case.body for case in stmt.cases]], state, function)

    def assign(self, target: ast.expr, value: ast.expr, state: _State, line: int) -> None:
        pairs = (
            isinstance(target, ast.Tuple | ast.List)
            and isinstance(value, ast.Tuple | ast.List)
            and len(target.elts) == len(value.elts)
            and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
        )
        if pairs:
            assert isinstance(target, ast.Tuple | ast.List)
            assert isinstance(value, ast.Tuple | ast.List)
            for t, v in zip(target.elts, value.elts, strict=True):
                self.bind(t, self.taint(v, state), state, line)
        else:
            self.bind(target, self.taint(value, state), state, line)

    def bind(self, target: ast.expr, taint: _Taint | None, state: _State, line: int) -> None:
        if isinstance(target, ast.Name):
            if taint is None:
                state.pop(target.id, None)
            else:
                state[target.id] = taint.step(self.path, line, f"assigned to {target.id}")
        elif isinstance(target, ast.Tuple | ast.List):
            for elt in target.elts:
                self.bind(elt.value if isinstance(elt, ast.Starred) else elt, taint, state, line)
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.value, ast.Name)
            and taint is not None
        ):
            # d["k"] = value: the container now holds personal data. Never cleared here.
            name = target.value.id
            state[name] = taint.step(self.path, line, f"stored in {name}")

    def container_add(self, call: ast.Call, state: _State) -> None:
        func = call.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr in CONTAINER_ADD
            and isinstance(func.value, ast.Name)
        ):
            return
        added = _best([self.taint(a, state) for a in call.args])
        name = func.value.id
        if added is not None and name not in state:
            state[name] = added.step(self.path, call.lineno, f"added to {name}")

    # --- expressions ------------------------------------------------------

    def source(self, field: str, line: int) -> _Taint:
        entry = self.fields[field]
        label = f"{entry.class_name}.{entry.field}"
        step = TraceStep(self.path, line, f"reads {label}")
        return _Taint(label, entry.category, entry.confidence, (step,))

    def is_field_key(self, node: ast.expr) -> str | None:
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in self.fields
        ):
            return node.value
        return None

    def taint(self, node: ast.expr, state: _State) -> _Taint | None:
        if isinstance(node, ast.Name):
            return state.get(node.id)
        if isinstance(node, ast.Attribute):
            if node.attr in self.fields:
                return self.source(node.attr, node.lineno)
            return self.taint(node.value, state)
        if isinstance(node, ast.Subscript):
            key = self.is_field_key(node.slice)
            if key is not None:
                return self.source(key, node.lineno)
            return self.taint(node.value, state)
        if isinstance(node, ast.Call):
            return self.call_taint(node, state)
        if isinstance(node, ast.Compare | ast.Lambda | ast.Constant):
            return None  # a comparison gives True or False, not the data
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return None
        if isinstance(node, ast.IfExp):
            return _best([self.taint(node.body, state), self.taint(node.orelse, state)])
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            parts += [g.iter for g in node.generators]
            return _best([self.taint(p, state) for p in parts])
        # BinOp, BoolOp, f-strings, containers, Starred, Await, NamedExpr, ...
        return _best(
            [self.taint(c, state) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)]
        )

    def call_taint(self, call: ast.Call, state: _State) -> _Taint | None:
        name = _last_name(call.func)
        if name in self.sanitizers or name in NO_DATA_CALLS:
            return None
        if name == "getattr" and len(call.args) >= 2:
            key = self.is_field_key(call.args[1])
            if key is not None:
                return self.source(key, call.lineno)
        # Calls are not followed into the function. Only string builders pass
        # their arguments on; a method on a value with personal data passes it on.
        parts: list[_Taint | None] = []
        if isinstance(call.func, ast.Attribute):
            parts.append(self.taint(call.func.value, state))
        if name in STRING_BUILDERS:
            parts += [self.taint(a, state) for a in call.args]
            parts += [self.taint(k.value, state) for k in call.keywords]
        return _best(parts)

    # --- sinks ------------------------------------------------------------

    def is_logger(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Call):
            name = _last_name(node.func)
            if name in LOGGER_FACTORIES:
                return True
            if name in LOGGER_CHAIN and isinstance(node.func, ast.Attribute):
                return self.is_logger(node.func.value)
            return False
        name = _last_name(node)
        return name is not None and _loggerish(name)

    def sink(self, call: ast.Call) -> tuple[str, str] | None:
        func = call.func
        if isinstance(func, ast.Name):
            if func.id == "print":
                return ("PD001", "print")
            if func.id in self.litellm_functions:
                return ("PD002", f"litellm.{self.litellm_functions[func.id]}")
            return None
        if not isinstance(func, ast.Attribute):
            return None
        if func.attr in LOG_METHODS and self.is_logger(func.value):
            return ("PD001", f"{_last_name(func.value) or 'logger'}.{func.attr}")
        parts = _dotted(func)
        label = ".".join(p for p in parts if p)
        if parts[-3:] == ["chat", "completions", "create"]:
            return ("PD002", label)
        # `messages.create` is Anthropic, but Twilio's SMS client has the same
        # shape; sending personal data to Twilio is worth a look too.
        if parts[-2:] in (["responses", "create"], ["messages", "create"]):
            return ("PD002", label)
        if len(parts) == 2 and parts[0] in self.litellm_modules and parts[1] in LITELLM_FUNCTIONS:
            return ("PD002", label)
        # LangChain chat models. Any receiver is accepted, so other libraries'
        # `.invoke()` (graphs, tools, remote functions) can be false positives;
        # CHECKS keeps PD002 at medium confidence for this reason.
        if func.attr in ("invoke", "ainvoke"):
            return ("PD002", label)
        return None

    def check_sink(self, call: ast.Call, state: _State, function: str) -> None:
        found = self.sink(call)
        if found is None:
            return
        args = [a.value if isinstance(a, ast.Starred) else a for a in call.args]
        args += [k.value for k in call.keywords]
        taint = _best([self.taint(a, state) for a in args])
        if taint is None:
            return
        check, label = found
        end = call.end_lineno or call.lineno
        self.hits.append(_Hit(check, call.lineno, end, call.col_offset, function, taint, label))


def _field_map(index: PersonalDataIndex) -> dict[str, PersonalField]:
    fields: dict[str, PersonalField] = {}
    for entry in index.fields:
        old = fields.get(entry.field)
        if old is None or CONFIDENCE_ORDER[entry.confidence] > CONFIDENCE_ORDER[old.confidence]:
            fields[entry.field] = entry
    return fields


def _lower(a: Confidence, b: Confidence) -> Confidence:
    return a if CONFIDENCE_ORDER[a] <= CONFIDENCE_ORDER[b] else b


def _findings(path: str, lines: list[str], hits: list[_Hit]) -> list[Finding]:
    seen: Counter[tuple[str, str, str, str]] = Counter()
    out: list[Finding] = []
    for hit in sorted(hits, key=lambda h: (h.line, h.col, h.check)):
        info = CHECKS[hit.check]
        text = lines[hit.line - 1] if 0 < hit.line <= len(lines) else ""
        key = (hit.check, path, hit.function, "".join(text.split()))
        occurrence = seen[key]
        seen[key] += 1
        trace = [*hit.taint.trace, TraceStep(path, hit.line, f"passed to {hit.sink}")]
        out.append(
            Finding(
                id=hit.check,
                check_version=info.version,
                fingerprint=code_fingerprint(hit.check, path, hit.function, text, occurrence),
                title=info.title,
                category=info.category,
                severity=info.severity,
                confidence=_lower(info.confidence, hit.taint.confidence),
                location=Location(path, hit.line, hit.end_line),
                trace=trace,
                data_categories=[hit.taint.category],
                message=info.message,
                fix=info.fix,
                sources=[f"trustbutaudit:{hit.check}"],
                review_points=[],
            )
        )
    return out


def detect(
    index: PersonalDataIndex, sanitizers: list[str], root: Path, exclude: list[str]
) -> list[Finding]:
    """PD001 and PD002 findings for the Python files under `root`."""
    return detect_with_incomplete(index, sanitizers, root, exclude)[0]


def detect_with_incomplete(
    index: PersonalDataIndex, sanitizers: list[str], root: Path, exclude: list[str]
) -> tuple[list[Finding], list[tuple[str, str]]]:
    """Findings, plus the files that parsed but could not be checked, with a reason.

    Files the index would skip are skipped here too. Files that cannot be read
    or parsed are skipped silently; the index already lists them as not parsed.
    """
    fields = _field_map(index)
    if not fields:
        return [], []
    names = frozenset(s.rsplit(".", 1)[-1] for s in sanitizers)
    findings: list[Finding] = []
    incomplete: list[tuple[str, str]] = []
    for path, rel in python_files(root, exclude):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
            tree = ast.parse(data)
        except RecursionError:
            incomplete.append((rel, "too deeply nested to check"))
            continue
        except (SyntaxError, ValueError, MemoryError, OSError):
            continue
        try:
            hits = _FileScan(rel, tree, fields, names).run()
        except RecursionError:
            incomplete.append((rel, "too deeply nested to check"))
            continue
        lines = _NEWLINE.split(data.decode("utf-8-sig", errors="replace"))
        findings.extend(_findings(rel, lines, hits))
    return findings, incomplete


def main(argv: list[str] | None = None) -> int:
    """``python -m trustbutaudit.flow CONFIG``: scan and write findings as JSON.

    CONFIG is a JSON object with ``root``, ``output``, ``sanitizers``,
    ``exclude``, ``extra`` (``{"Class.field": "category"}``) and ``ignore``.
    """
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m trustbutaudit.flow CONFIG.json", file=sys.stderr)
        return 2
    config = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    root = Path(config["root"])
    exclude = list(config.get("exclude", []))
    index = build_index(
        root,
        load_vocab(),
        dict(config.get("extra", {})),
        set(config.get("ignore", [])),
        exclude,
    )
    findings, incomplete = detect_with_incomplete(
        index, list(config.get("sanitizers", [])), root, exclude
    )
    Path(config["output"]).write_text(
        json.dumps(
            {
                "findings": [f.to_dict() for f in findings],
                "incomplete": [list(item) for item in incomplete],
                "not_parsed": [list(item) for item in index.not_parsed],
                "model_classes": index.model_classes,
                "personal_fields": len(index.fields),
            }
        ),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
