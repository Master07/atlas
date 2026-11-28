"""Offline regressions for imported-module traversal in reviewed tool code."""
import pytest

from atlas.skills.codecheck import check_code

REPROS = [
    'import dataclasses\ndef run(ctx):\n    return dataclasses.inspect.os.getcwd()',
    'import typing\ndef run(ctx):\n    return str(typing.sys.modules)',
    'from dataclasses import inspect\ndef run(ctx):\n    return inspect.os.getcwd()',
    "def run(ctx):\n    return '{0.__globals__}'.format(run)",
    'def run(ctx):\n    breakpoint()',
]


@pytest.mark.parametrize('source', REPROS, ids=['dataclasses-inspect', 'typing-sys', 'from-inspect', 'format-globals', 'breakpoint'])
def test_exact_traversal_repros(source):
    assert check_code(source)


@pytest.mark.parametrize('body', [
    'return re.sys', 'return json.decoder.re', "return getattr(x, 'format')",
    'x = json; return x.decoder', 'return x.os', 'return x.socket',
    "return getattr(x, 'sys')", "return getattr(json, 'decoder')",
    "return '{}'.format_map(x)", 'return string.Formatter()',
    "return getattr(x, 'format_map')", "return getattr(x, 'Formatter')",
    'help()', 'input()', 'exit()', 'quit()',
])
def test_traversal_and_formatting_rejected(body):
    assert check_code('import json, re, string\ndef run(ctx):\n    ' + body)


@pytest.mark.parametrize('statement', [
    'json = 1', 'del json', 'for json in []: pass',
    'def f(json): pass', 'def f(**json): pass', 'def f(*json): pass',
    'def f(*, json): pass', 'def f(json, /): pass', 'f = lambda json: 1',
    '[json for json in []]', '(json := 1)', 'json += 1',
    'with ctx as json: pass', 'try:\n pass\nexcept Exception as json:\n pass',
    'def json(): pass', 'class json: pass', 'import re as json',
    'from math import sqrt as json', 'match ctx:\n case {"x": json}: pass',
])
def test_import_bindings_cannot_be_rebound(statement):
    assert check_code('import json\ndef run(ctx): pass\n' + statement)


@pytest.mark.parametrize('body', ['return json', 'return f(json)', 'return [json]', 'return getattr(json, "loads")("{}") if False else json'])
def test_module_values_cannot_escape_binding(body):
    assert check_code('import json\ndef run(ctx):\n    ' + body)


@pytest.mark.parametrize('source', [
    'import urllib.parse\ndef run(ctx): return urllib.request',
    'import urllib.parse as p\ndef run(ctx): return p.sys',
    'from json import decoder\ndef run(ctx): pass',
    'from json import *\ndef run(ctx): pass',
    'import json\ndef run(ctx): return json.not_a_public_name',
    'import json\ndef run(ctx): return getattr(json, "not_a_public_name")',
])
def test_module_attribute_allowlists(source):
    assert check_code(source)


def test_allowed_aliases_and_reflection():
    assert check_code('import json as os\ndef run(ctx): return os.loads("{}")') == []
    assert check_code('import urllib.parse as p\ndef run(ctx): return p.urlencode({"a": 1})') == []
    assert check_code('import urllib.parse\ndef run(ctx): return urllib.parse.urlencode({"a": 1})') == []
    assert check_code('from json import loads as decode\ndef run(ctx): return decode("{}")') == []
    assert check_code('import json\ndef run(ctx): return getattr(json, "loads")("{}")') == []


def test_decimal_spending_tool():
    assert check_code('''import csv
import collections
import decimal
def run(ctx, path):
    rows = csv.DictReader(ctx.fs.read(path).splitlines())
    totals = collections.defaultdict(decimal.Decimal)
    for row in rows:
        totals[row['category']] += decimal.Decimal(row['amount'])
    return '\\n'.join(f'{category}: {total:.2f}' for category, total in totals.items())
''') == []


@pytest.mark.parametrize('source', [
    'from string import Formatter as F\ndef run(ctx): return F()',
    'import json\ndef run(ctx): return json._default_encoder',
    'from json import _default_encoder\ndef run(ctx): pass',
    'import urllib.parse\ndef run(ctx): return urllib.parse',
    'import urllib.parse\ndef run(ctx): return getattr(urllib, "parse")',
    'from json import loads\ndef run(ctx, loads): pass',
])
def test_additional_binding_and_member_escapes(source):
    assert check_code(source)


@pytest.mark.parametrize('module', ['os', 'sys', 'inspect', 'subprocess', 'importlib', 'builtins', 'io', 'socket', 'pathlib', 'ctypes', 'pickle', 'threading'])
def test_forbidden_stdlib_attributes(module):
    assert check_code(f'def run(ctx): return ctx.{module}')
    assert check_code(f'def run(ctx): return getattr(ctx, "{module}")')


@pytest.mark.parametrize("source", [
    "def run(ctx):\n    d = {'a': 1}\n    return str(d.copy())\n",
    "import datetime\ndef run(ctx):\n    return str(datetime.datetime(2026, 1, 1, 9, 30).time())\n",
    "import csv\ndef run(ctx, text: str):\n    return str(len([r.copy() for r in csv.DictReader(text.splitlines())]))\n",
    "def run(ctx, m):\n    return m.string + m.random + m.calendar\n",
])
def test_everyday_method_names_that_match_harmless_modules_pass(source):
    assert check_code(source) == []


@pytest.mark.parametrize("attr", ["os", "sys", "inspect", "subprocess", "importlib", "builtins", "socket", "io",
                                  "pathlib", "shutil", "ctypes", "pickle", "gc", "types", "traceback"])
def test_attributes_named_after_dangerous_modules_are_rejected(attr):
    assert any("forbidden standard-library module" in p for p in check_code(f"def run(ctx, x):\n    return x.{attr}\n"))


# F4: frame, code and traceback objects reach every builtin (reviewer finding, reproduced by the lead).
FRAME_ESCAPES = [
    "def run(ctx):\n    def g():\n        yield 1\n    gen = g()\n    next(gen)\n"
    "    return gen.gi_frame.f_builtins['__import__']('os').getcwd()\n",
    "def run(ctx):\n    def g():\n        yield 1\n    return getattr(g().gi_frame, 'f_builtins')\n",
    "def run(ctx):\n    async def a():\n        pass\n    return a().cr_frame.f_globals\n",
    "def run(ctx):\n    async def a():\n        yield 1\n    return a().ag_frame.f_locals\n",
    "def run(ctx, e):\n    return e.tb_frame.f_back\n",
    "def run(ctx):\n    def f():\n        pass\n    return f.gi_code or f.co_consts\n",
    "def run(ctx, obj):\n    return getattr(obj, 'open')\n",
    "def run(ctx, obj):\n    return getattr(obj, 'eval')\n",
]


@pytest.mark.parametrize("source", FRAME_ESCAPES)
def test_frame_code_and_traceback_introspection_is_rejected(source):
    assert check_code(source)


# Every ctx API a tool is meant to use must pass the checker. ctx.http was rejected because "http" is on the
# dangerous-module attribute list (found in the lead's demo: no tool could use the network).
@pytest.mark.parametrize("call", [
    'ctx.http.get("http://127.0.0.1:1/x")', 'ctx.http.post("http://127.0.0.1:1/x", "data")',
    'ctx.fs.read("a")', 'ctx.fs.list("a")', 'ctx.fs.write("a", "b")', 'ctx.shell.run(["ls"])', 'ctx.log("x")',
])
def test_every_ctx_api_passes_the_checker(call):
    assert check_code(f"def run(ctx):\n    return str({call})\n") == []


@pytest.mark.parametrize("source", [
    "def run(ctx, x):\n    return x.http\n",
    "def run(ctx):\n    c = ctx\n    return c.http.__class__\n",
    "def run(ctx):\n    return ctx.http.__dict__\n",
    "def run(ctx):\n    return ctx.os\n",
])
def test_the_ctx_exemption_is_exact(source):
    assert check_code(source)
