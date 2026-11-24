"""B1 guard: every text I/O call in src/ names its encoding.

Windows defaults to the ANSI code page (cp1252), so a bare ``read_text()`` /
``open(..., "a")`` / ``subprocess.run(..., text=True)`` crashes on characters
like ``→`` that the daily memory note contains. This test parses src/ and
fails on any such call that does not pass ``encoding=``.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "atlas"

_PATH_TEXT_METHODS = {"read_text", "write_text"}
_SUBPROCESS_FUNCS = {"run", "Popen", "check_output", "check_call", "call"}
_TEMPFILE_FUNCS = {"NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"}


def _kw(call: ast.Call, name: str) -> ast.keyword | None:
    return next((k for k in call.keywords if k.arg == name), None)


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _open_mode(call: ast.Call, positional_index: int) -> str | None:
    """The literal mode of an open() call, "r" when omitted, None when not a literal."""
    kw = _kw(call, "mode")
    node = kw.value if kw else (call.args[positional_index] if len(call.args) > positional_index else None)
    if node is None:
        return "r"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _needs_encoding(call: ast.Call) -> str | None:
    """A description of the call when it is text I/O without encoding=, else None."""
    if _kw(call, "encoding") is not None:
        return None
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in _PATH_TEXT_METHODS:
        return f".{func.attr}()"
    # builtin open(path, mode) / Path.open(mode)
    if isinstance(func, ast.Name) and func.id == "open":
        mode = _open_mode(call, 1)
        if mode is None or "b" not in mode:
            return "open()"
    if isinstance(func, ast.Attribute) and func.attr in _TEMPFILE_FUNCS:
        mode = _open_mode(call, 0)
        if mode is not None and mode != "r" and "b" not in mode:
            return f"tempfile.{func.attr}()"
        return None
    if isinstance(func, ast.Attribute) and func.attr == "open":
        owner = func.value
        # skip os.open / webbrowser.open / Image.open and similar module-level opens
        if isinstance(owner, ast.Name) and owner.id in {"os", "webbrowser", "Image", "tarfile", "zipfile", "gzip"}:
            return None
        if isinstance(owner, ast.Name) and owner.id in {"io", "codecs"}:
            mode = _open_mode(call, 1)
            return None if mode is not None and "b" in mode else f"{owner.id}.open()"
        mode = _open_mode(call, 0)
        if mode is None or "b" not in mode:
            return ".open()"
    if isinstance(func, ast.Attribute) and func.attr in _SUBPROCESS_FUNCS:
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id == "subprocess":
            if _is_true(_kw(call, "text") and _kw(call, "text").value) or _is_true(
                _kw(call, "universal_newlines") and _kw(call, "universal_newlines").value
            ):
                return f"subprocess.{func.attr}(text=True)"
    return None


def _offenders() -> list[str]:
    out = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                what = _needs_encoding(node)
                if what:
                    out.append(f"{path.relative_to(SRC.parent).as_posix()}:{node.lineno} {what}")
    return out


def test_all_text_io_in_src_passes_an_encoding() -> None:
    offenders = _offenders()
    assert not offenders, "text I/O without encoding= (breaks on Windows cp1252):\n" + "\n".join(offenders)


def test_guard_catches_the_patterns_it_claims_to() -> None:
    samples = {
        "p.read_text()": True,
        "p.write_text(s)": True,
        "p.open('a')": True,
        "open(f, 'w')": True,
        "open(f)": True,
        "subprocess.run(a, text=True)": True,
        "subprocess.Popen(a, universal_newlines=True)": True,
        "tempfile.NamedTemporaryFile('w', suffix='.js')": True,
        "io.open(f, 'w')": True,
        "tempfile.NamedTemporaryFile()": False,  # default mode is w+b
        "tempfile.NamedTemporaryFile('w', encoding='utf-8')": False,
        "io.open(f, 'rb')": False,
        "p.read_text(encoding='utf-8')": False,
        "open(f, 'rb')": False,
        "p.open('a+b')": False,
        "os.open(f, 0)": False,
        "webbrowser.open(u)": False,
        "subprocess.run(a)": False,
        "subprocess.run(a, text=True, encoding='utf-8', errors='replace')": False,
    }
    for src, expected in samples.items():
        call = ast.parse(src, mode="eval").body
        assert isinstance(call, ast.Call)
        assert (_needs_encoding(call) is not None) is expected, src
