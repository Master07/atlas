import io
from types import SimpleNamespace
import pytest
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from typer.testing import CliRunner
from atlas import cli
from atlas.approvals import Confirmation
from atlas.providers.errors import register_secret, reset_known_secrets
from test_k6_cli_model_errors import _isolate

SECRET = 'sk-' + 'd'*48

@pytest.fixture(autouse=True)
def registered():
    reset_known_secrets()
    register_secret(SECRET)
    yield
    reset_known_secrets()

@pytest.mark.parametrize('kind', ['panel', 'diff', 'table', 'markdown'])
def test_renderable_guard(kind):
    stream = io.StringIO()
    console = cli.SecretSafeConsole(file=stream, width=300)
    if kind == 'panel':
        value = Panel(Text(SECRET), title=SECRET)
    elif kind == 'markdown':
        value = Markdown('`' + SECRET + '`')
    elif kind == 'diff':
        value = Panel(Text(cli._skill_diff('before', SECRET, 'demo', 2)), title='Diff')
    else:
        value = Table(title=SECRET)
        value.add_column('name')
        value.add_row(Text(SECRET))
    console.print(value)
    assert SECRET not in stream.getvalue()
    assert '*'*8 in stream.getvalue()


def test_teach_actual_approval_preview(tmp_path, monkeypatch):
    _isolate(monkeypatch, tmp_path)
    class Agent:
        def __init__(self, *a, **k): pass
        def new_session(self): pass
        def end_session(self): pass
        def run(self, text, **kwargs):
            # teach installs this callback just before invoking run.
            self.confirm_detail_fn(Confirmation('skill_propose', 'Allow?', {}, 'review', preview=SECRET))
            return 'finished'
    monkeypatch.setattr(cli, 'Agent', Agent)
    monkeypatch.setattr(cli, 'build_client', lambda *a, **k: object())
    result = CliRunner().invoke(cli.app, ['teach'], input='Demo\nn\n', env={'COLUMNS':'300'})
    assert result.exit_code == 0, result.exception
    assert 'Proposed skill' in result.output
    assert SECRET not in result.output
    assert '*'*8 in result.output


def test_guard_masks_before_rich_wraps_and_does_not_mutate():
    value = Panel(Text(SECRET), title=SECRET, width=20)
    stream = io.StringIO()
    cli.SecretSafeConsole(file=stream, width=20).print(value)
    assert 'dddddddd' not in stream.getvalue()
    assert value.renderable.plain == SECRET


def test_unknown_renderable_is_rejected():
    class Unknown:
        def __rich_console__(self, console, options):
            yield SECRET
    # Masking now happens on Rich's rendered buffer, so even a renderable this module
    # has never seen is checked after it renders (it used to be refused outright).
    stream = io.StringIO()
    cli.SecretSafeConsole(file=stream).print(Unknown())
    assert 'dddddddd' not in stream.getvalue() and '*' in stream.getvalue()
