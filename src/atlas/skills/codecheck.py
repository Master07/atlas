"""Defence-in-depth checks for reviewed tools. This is not a sandbox."""

from __future__ import annotations

import ast
import importlib
from functools import lru_cache
from types import ModuleType
import unicodedata

MAX_CODE_BYTES = 64 * 1024
ALLOWED_IMPORTS = frozenset(
    "json re math datetime dataclasses typing itertools functools collections "
    "string textwrap decimal statistics base64 hashlib urllib.parse csv".split()
)
BANNED_NAMES = frozenset(
    "open exec eval compile __import__ globals locals vars __builtins__ breakpoint help input exit quit".split()
)
_FORMATTING = frozenset({"format", "format_map", "Formatter"})
# Attribute names that would reach a module granting file, network, process,
# interpreter or introspection access if some object held a reference to it.
# Deliberately a list of dangerous modules, not every stdlib name: that would
# also reject everyday methods such as dict.copy() and datetime.time().
_FORBIDDEN_MODULE_ATTRS = frozenset(
    "os posix nt posixpath ntpath sys subprocess inspect importlib builtins io socket ssl selectors select "
    "shutil pathlib glob tempfile fileinput ctypes pickle marshal shelve dbm sqlite3 multiprocessing "
    "threading _thread concurrent signal asyncio gc types code codeop pty tty termios fcntl msvcrt winreg "
    "mmap resource http urllib ftplib smtplib imaplib poplib telnetlib socketserver xmlrpc webbrowser runpy "
    "pdb bdb traceback linecache tracemalloc sysconfig site zipimport pkgutil platform getpass pwd grp "
    "faulthandler weakref atexit".split()
) - {name.split(".")[0] for name in ALLOWED_IMPORTS} - {"urllib"}
_REFLECTION = frozenset({"getattr", "setattr", "delattr"})
# The ctx interface a tool is meant to use. ctx.http shares its name with a dangerous module, so the
# dangerous-module attribute rule exempts exactly these attributes on the name `ctx` itself (not on aliases).
_CTX_API = frozenset({"http", "fs", "shell", "log"})
# Frame, code, traceback, generator and coroutine internals: frames expose
# f_builtins and f_globals, which reach every builtin (open, __import__).
_INTROSPECTION_PREFIXES = ("gi_", "cr_", "ag_", "f_", "tb_", "co_")


def normalize_source(source: str) -> str:
    return source.replace("\r\n", "\n")


def _normal(name: str) -> str:
    return unicodedata.normalize("NFKC", name)


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


@lru_cache(maxsize=None)
def _module_members(module_name: str) -> frozenset[str]:
    """Inspect only explicitly allowed modules, without importing their members."""
    if module_name == "urllib":
        return frozenset({"parse"})
    assert module_name in ALLOWED_IMPORTS
    module = importlib.import_module(module_name)
    return frozenset(
        name for name, value in vars(module).items()
        if not name.startswith("_") and not isinstance(value, ModuleType)
    )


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
    # Bindings are reserved across all scopes: shadowing one would make a
    # syntactic module check ambiguous. No user code is imported or executed.
    nodes = list(ast.walk(tree))
    bindings: set[str] = set()
    modules: dict[str, str] = {}

    def bind(node: ast.AST, name: str, module: str | None = None) -> None:
        name = _normal(name)
        if name in bindings:
            problem(node, f"import-bound name {name} cannot be rebound")
        bindings.add(name)
        if module is not None:
            modules[name] = module

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                module = alias.name if alias.asname else alias.name.split(".")[0]
                bind(node, alias.asname or module, module)
                if alias.name not in ALLOWED_IMPORTS:
                    problem(node, f"import {alias.name} is not allowed; use ctx for access")
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in ALLOWED_IMPORTS:
                problem(node, "import source is not allowed (relative imports are forbidden)")
            else:
                for alias in node.names:
                    if alias.name not in _module_members(node.module):
                        problem(node, f"{node.module}.{alias.name} is not an allowed module member")
            for alias in node.names:
                bind(node, alias.asname or alias.name)

    def module_of(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return modules.get(_normal(node.id))
        # The only permitted module-valued member is urllib.parse.
        if (isinstance(node, ast.Attribute) and node.attr == "parse"
                and isinstance(node.value, ast.Name)
                and modules.get(_normal(node.value.id)) == "urllib"):
            return "urllib.parse"
        return None

    def check_attribute(node: ast.AST, attr: str, target: ast.AST) -> None:
        attr = _normal(attr)
        if _dunder(attr):
            problem(node, "dunder attributes are not allowed")
        if attr.startswith(_INTROSPECTION_PREFIXES):
            problem(node, f"attribute {attr} is not allowed (frame and code introspection)")
        if attr in BANNED_NAMES:
            problem(node, f"attribute {attr} is not allowed")
        if attr in _FORMATTING:
            problem(node, f"attribute {attr} is not allowed (string formatting walks attributes)")
        on_ctx = isinstance(target, ast.Name) and _normal(target.id) == "ctx" and attr in _CTX_API
        if attr in _FORBIDDEN_MODULE_ATTRS and not on_ctx:
            problem(node, f"attribute {attr} names a forbidden standard-library module")
        module = module_of(target)
        if module is not None and (
            module not in ALLOWED_IMPORTS and module != "urllib"
            or attr not in _module_members(module)
        ):
            problem(node, f"{module}.{attr} is not an allowed module member")

    # ast.walk uses a queue, so a deep tree does not recurse in our checker.
    safe_reflection_names: set[int] = set()
    module_uses: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Attribute):
            check_attribute(node, node.attr, node.value)
            module_uses.add(id(node.value))
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and _normal(node.func.id) in _REFLECTION
        ):
            attr = node.args[1] if len(node.args) > 1 else None
            if not isinstance(attr, ast.Constant) or not isinstance(attr.value, str):
                problem(node, "attribute helpers need a literal attribute name")
            elif node.args:
                target = node.args[0]
                check_attribute(node, attr.value, target)
                # Reflection may return a member, but never the submodule itself.
                if module_of(target) == "urllib" and attr.value == "parse":
                    problem(node, "module references cannot be aliased or passed as values")
                module_uses.add(id(target))
            safe_reflection_names.add(id(node.func))

    for node in nodes:
        rebound: list[str] = []
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            rebound.append(node.id)
        elif isinstance(node, ast.arg):
            rebound.append(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound.append(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            rebound.append(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            rebound.append(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            rebound.append(node.rest)
        elif isinstance(node, ast.Nonlocal):
            rebound.extend(node.names)
        for name in rebound:
            if _normal(name) in bindings:
                problem(node, f"import-bound name {name} cannot be rebound")
        if module_of(node) is not None and isinstance(node, (ast.Name, ast.Attribute)):
            if id(node) not in module_uses:
                problem(node, "module references cannot be aliased or passed as values")
        if isinstance(node, ast.alias):
            # An imported builtin can otherwise be hidden behind an innocent alias.
            if _normal(node.name) in BANNED_NAMES or _dunder(_normal(node.name)):
                problem(node, "importing builtins or dunder names is not allowed")
            if _normal(node.name) in _FORMATTING:
                problem(node, f"importing {node.name} is not allowed")
        elif isinstance(node, ast.Global):
            problem(node, "global statements are not allowed")
        if isinstance(node, ast.Name):
            name = _normal(node.id)
            if name in BANNED_NAMES:
                problem(node, f"{name} is not allowed")
            elif name in _REFLECTION and id(node) not in safe_reflection_names:
                problem(node, "attribute helpers cannot be aliased or passed as values")
    return problems
