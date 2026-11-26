import datetime
import pytest
from typer.testing import CliRunner
from atlas import cli
from atlas.config import load_settings
from atlas.providers.errors import GENERIC_ERROR_MESSAGE
from test_k6_cli_model_errors import _isolate

@pytest.mark.parametrize('command', ['teach', 'skills', 'maintain-memory', 'triage'])
def test_unexpected_cli_failure(command, tmp_path, monkeypatch, caplog):
    _isolate(monkeypatch, tmp_path)
    secret = 'sk-' + 'e'*48
    class Client:
        def chat(self, *a, **k):
            raise RuntimeError(secret)
    monkeypatch.setattr(cli, 'build_client', lambda *a, **k: Client())
    settings = load_settings()
    if command == 'skills':
        from atlas.skills.model import build_skill
        from atlas.skills.store import SkillStore
        SkillStore(settings).save(build_skill('demo', 'A demo.', 'Body.'))
        args = ['skills', 'test', 'demo']
    elif command == 'maintain-memory':
        settings.memory_dir.mkdir(parents=True, exist_ok=True)
        (settings.memory_dir / f'{datetime.date.today().isoformat()}.md').write_text('did stuff')
        args = [command]
    else:
        args = ['triage', 'report'] if command == 'triage' else ['teach']
    result = CliRunner().invoke(cli.app, args, input='A test skill\n', env={'COLUMNS': '400'})
    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert GENERIC_ERROR_MESSAGE in ' '.join(result.output.split())
    assert 'RuntimeError' in caplog.text
    for i in range(len(secret)-7):
        assert secret[i:i+8] not in result.output + caplog.text
    assert 'Traceback' not in result.output
