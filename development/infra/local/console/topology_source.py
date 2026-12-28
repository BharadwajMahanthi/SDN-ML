"""Translate a small, data-only subset of Python syntax into a Netlab design.

There is no interpreter or object namespace. Even a syntactically valid
Python program must fit the declaration grammar and its expansion budget.
"""

import ast
import io
import tokenize
import warnings
from collections.abc import Callable

from annulon_netlab import Network
from lab_runner import MAX_NODES

# Keep parsing and expansion bounded independently of native graph limits.
MAX_SOURCE = 8192
MAX_TOKENS = 1600
MAX_STEPS = 512


def _value(expr: ast.expr, names: dict):
    if isinstance(expr, ast.Constant):
        if (
            type(expr.value) is str
            and len(expr.value) <= 64
            and expr.value.isprintable()
        ):
            return expr.value
        if type(expr.value) is bool or (
            type(expr.value) is int and 0 <= expr.value <= 65535
        ):
            return expr.value
    if isinstance(expr, ast.Name) and expr.id in names:
        return names[expr.id]
    if isinstance(expr, ast.List) and len(expr.elts) <= 64:
        values = [
            _value(v, names)
            for v in expr.elts
            if isinstance(v, (ast.Constant, ast.Name))
        ]
        if len(values) == len(expr.elts) and all(type(v) is int for v in values):
            return values
    if isinstance(expr, ast.JoinedStr):
        parts = []
        for part in expr.values:
            if isinstance(part, ast.Constant):
                parts.append(_value(part, names))
            elif (
                isinstance(part, ast.FormattedValue)
                and isinstance(part.value, ast.Name)
                and part.conversion == -1
                and part.format_spec is None
            ):
                parts.append(str(_value(part.value, names)))
            else:
                raise ValueError("Use simple variable names inside braces.")
        result = "".join(parts)
        if len(result) <= 64:
            return result
    raise ValueError(
        "Use literals, device variables, integer lists or simple f-strings."
    )


class _Declarations:
    def __init__(self):
        self.net = Network()
        self.remaining = MAX_STEPS
        self.operations: dict[str, Callable] = {
            "add_host": self.net.add_host,
            "add_switch": self.net.add_switch,
            "add_router": self.net.add_router,
            "equip": self.net.equip,
            "add_link": self.net.add_link,
            "interface": self.net.interface,
            "route": self.net.route,
            "set_link": self.net.set_link,
        }

    def _call(self, expr: ast.Call, names: dict):
        fn = expr.func
        if not (
            isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id == "net"
            and fn.attr in self.operations
        ):
            raise ValueError("Only net topology declarations are supported.")
        args = [_value(v, names) for v in expr.args]
        kwargs = {k.arg: _value(k.value, names) for k in expr.keywords}
        if None in kwargs or len(kwargs) != len(expr.keywords):
            raise ValueError("Use distinct named arguments.")
        try:
            return self.operations[fn.attr](*args, **kwargs)
        except TypeError as error:
            raise ValueError(f"Check the arguments to net.{fn.attr}.") from error

    def _loop(self, stmt: ast.For, names: dict, depth: int):
        call = stmt.iter
        if not (
            depth < 3
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id not in ("net", "range")
            and isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "range"
            and 1 <= len(call.args) <= 2
            and not call.keywords
            and not stmt.orelse
        ):
            raise ValueError(
                "Use for i in range(start, stop), at most three levels deep."
            )
        args = [_value(arg, names) for arg in call.args]
        if (
            not all(type(v) is int for v in args)
            or not 1 <= len(range(*args)) <= MAX_NODES
        ):
            raise ValueError("Use a range with 1–64 steps.")
        for i in range(*args):
            names[stmt.target.id] = i
            self.apply(stmt.body, names, depth + 1)

    def apply(self, body: list[ast.stmt], names: dict, depth: int = 0):
        for stmt in body:
            self.remaining -= 1
            if self.remaining < 0:
                raise ValueError("Expansion exceeds 512 steps.")
            try:
                if isinstance(stmt, ast.For):
                    self._loop(stmt, names, depth)
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    self._call(stmt.value, names)
                elif (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and stmt.targets[0].id not in ("net", "range")
                ):
                    value = (
                        self._call(stmt.value, names)
                        if isinstance(stmt.value, ast.Call)
                        else _value(stmt.value, names)
                    )
                    if type(value) not in (str, int):
                        raise ValueError("Assign only device IDs, strings or integers.")
                    names[stmt.targets[0].id] = value
                else:
                    raise ValueError(
                        "Expected a net declaration, assignment or range loop."
                    )
            except ValueError as exc:
                if isinstance(stmt, ast.For) and str(exc).startswith("Line "):
                    raise
                raise ValueError(f"Line {stmt.lineno} · {exc}") from exc


def build_network(source: str) -> Network:
    if (
        type(source) is not str
        or not source.strip()
        or len(source.encode("utf-8")) > MAX_SOURCE
    ):
        raise ValueError("Enter up to 8 KiB of network declarations.")
    try:
        for i, _ in enumerate(tokenize.generate_tokens(io.StringIO(source).readline)):
            if i >= MAX_TOKENS:
                raise ValueError("Too many tokens in topology source.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            module = ast.parse(source)
    except (tokenize.TokenError, SyntaxError, SyntaxWarning, RecursionError) as exc:
        raise ValueError(
            f"Check syntax near line {getattr(exc, 'lineno', None) or 1}."
        ) from exc
    if not module.body:
        raise ValueError("Enter at least one network declaration.")
    builder = _Declarations()
    builder.apply(module.body, {})
    return builder.net
