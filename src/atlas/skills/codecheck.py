"""Defence-in-depth checks for reviewed tools. This is not a sandbox."""

from __future__ import annotations

import ast
import unicodedata

MAX_CODE_BYTES = 64 * 1024
ALLOWED_IMPORTS = frozenset(
    "json re math datetime dataclasses typing itertools functools collections "
    "string textwrap decimal statistics base64 hashlib urllib.parse csv".split()
)
BANNED_NAMES = frozenset(
    "open exec eval compile __import__ globals locals vars __builtins__".split()
)
_REFLECTION = frozenset({"getattr", "setattr", "delattr"})


def normalize_source(source: str) -> str:
    return source.replace("\r\n", "\n")


def _normal(name: str) -> str:
    return unicodedata.normalize("NFKC", name)


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def check_code(source: str) -> list[str]:
    """Return plain problems, never source excerpts from syntax errors."""
    if not isinstance(source, str):
        return ["line 1: tool.py must be text"]
    try:
        size = len(source.encode("utf-8"))
    except UnicodeError:
        return ["line 1: tool.py must be valid UTF-8 text"]
    if size > MAX_CODE_BYTES:
        return ["line 1: tool.py exceeds 64 KB (too large or too complex)"]
    source = normalize_source(source)
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [f"line {exc.lineno or 1}: invalid Python syntax or expression too complex"]
    except (RecursionError, MemoryError):
        return ["line 1: Python source is too complex"]
    problems: list[str] = []

    def problem(node: ast.AST, text: str) -> None:
        problems.append(f"line {getattr(node, 'lineno', 1)}: {text}")

    runs = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "run"
    ]
    if len(runs) != 1:
        problems.append(
            "line 1: define exactly one def run(ctx, **args) or run(ctx, named_args)"
        )
    else:
        run = runs[0]
        args = run.args
        positional = args.posonlyargs + args.args
        if (
            not positional or positional[0].arg != "ctx" or args.vararg
            or len(args.defaults) >= len(positional)
        ):
            problem(run, "run must take ctx first, followed by named arguments or **args")
    # ast.walk uses a queue, so a deep tree does not recurse in our checker.
    safe_reflection_names: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and _normal(node.func.id) in _REFLECTION
        ):
            attr = node.args[1] if len(node.args) > 1 else None
            if not isinstance(attr, ast.Constant) or not isinstance(attr.value, str):
                problem(node, "attribute helpers need a literal attribute name")
            elif _dunder(_normal(attr.value)):
                problem(node, "dunder attributes are not allowed")
            safe_reflection_names.add(id(node.func))
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    problem(node, f"import {alias.name} is not allowed; use ctx for access")
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in ALLOWED_IMPORTS:
                problem(node, "import source is not allowed (relative imports are forbidden)")
        elif isinstance(node, ast.alias):
            # An imported builtin can otherwise be hidden behind an innocent alias.
            if _normal(node.name) in BANNED_NAMES or _dunder(_normal(node.name)):
                problem(node, "importing builtins or dunder names is not allowed")
        elif isinstance(node, ast.Global):
            problem(node, "global statements are not allowed")
        elif isinstance(node, ast.Attribute) and _dunder(_normal(node.attr)):
            problem(node, "dunder attributes are not allowed")
        if isinstance(node, ast.Name):
            name = _normal(node.id)
            if name in BANNED_NAMES:
                problem(node, f"{name} is not allowed")
            elif name in _REFLECTION and id(node) not in safe_reflection_names:
                problem(node, "attribute helpers cannot be aliased or passed as values")
    return problems
