"""Real loopback server and isolated Chromium contexts. No provider/network services."""
import os
from pathlib import Path
import socket
import re
from threading import Condition, Event, Thread
from types import SimpleNamespace

import pytest
import uvicorn
from playwright.sync_api import expect, sync_playwright

from atlas.config import Settings
from atlas.interfaces import web
from .fake_model import ScriptedModel

# Resolve before tests/conftest.py replaces HOME. Never write to this cache.
_BROWSER_CACHE = (Path(os.environ['PLAYWRIGHT_BROWSERS_PATH'])
                  if os.environ.get('PLAYWRIGHT_BROWSERS_PATH')
                  else Path.home() / ('Library/Caches/ms-playwright' if os.sys.platform == 'darwin'
                                      else '.cache/ms-playwright'))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    setattr(item, 'rep_' + call.when, outcome.get_result())


@pytest.fixture
def cockpit(tmp_path, monkeypatch):
    monkeypatch.setenv('PYTHON_KEYRING_BACKEND', 'keyring.backends.null.Keyring')
    import atlas.secrets
    from keyring.backends.null import Keyring
    monkeypatch.setattr(atlas.secrets, '_keyring', lambda: Keyring())
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'e2e-local-token-never-render-this')
    monkeypatch.setenv('OPENAI_API_KEY', 'sk-e2e-planted-never-render-this')
    workspace, state, repo = (tmp_path / n for n in ('workspace', 'state', 'repo'))
    for path in (workspace, state, repo):
        path.mkdir()
    monkeypatch.chdir(repo)
    settings = Settings(workspace=workspace, state_dir=state, memory_autolog=False)
    model = ScriptedModel()
    monkeypatch.setattr(web, 'build_client', lambda *a, **kw: model)
    ready = Event()
    errors = []

    class Server(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets)
            ready.set()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        settings.web.port = port
        app = web.build_app(settings)
        changed = Condition()
        publish = app.state.broker.on_event
        release = app.state.sessions.release

        def approval_event(*args, **kwargs):
            publish(*args, **kwargs)
            with changed:
                changed.notify_all()

        def release_session(sid):
            release(sid)
            with changed:
                changed.notify_all()

        app.state.broker.on_event = approval_event
        monkeypatch.setattr(app.state.sessions, 'release', release_session)
        server = Server(uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning'))

        def serve():
            try:
                server.run(sockets=[sock])
            except BaseException as exc:
                errors.append(exc)
                ready.set()

        thread = Thread(target=serve, name='cockpit-e2e')
        thread.start()
        try:
            assert ready.wait(10), 'uvicorn did not start'
            assert not errors, errors
            assert server.started
            yield SimpleNamespace(app=app, base=f'http://127.0.0.1:{port}',
                                  token=app.state.auth.token, workspace=workspace,
                                  state_dir=state, repo=repo, settings=settings,
                                  model=model, script=model.script)
        finally:
            model.release()
            def runners_stopped():
                for approval in app.state.broker.list_pending():
                    app.state.broker.resolve(approval['id'], 'deny')
                with app.state.sessions.lock:
                    return not any(e['busy'] for e in app.state.sessions.runners.values())
            try:
                with changed:
                    assert changed.wait_for(runners_stopped, timeout=10), 'Agent workers did not stop'
            finally:
                server.should_exit = True
                thread.join(10)
                assert not thread.is_alive(), 'uvicorn did not stop'


@pytest.fixture
def expected_http_errors():
    """Only intentional HTTP failures; JS errors and CSP errors are never exempt."""
    return set()


@pytest.fixture
def page(cockpit, request, monkeypatch, expected_http_errors):
    monkeypatch.setenv('PLAYWRIGHT_BROWSERS_PATH', str(_BROWSER_CACHE))
    with sync_playwright() as pw:
        # A fake microphone and a fake permission prompt, so the voice test can record without a
        # real device (phase 8). A test that never records simply ignores them.
        browser = pw.chromium.launch(
            headless=os.environ.get('ATLAS_E2E_HEADED') != '1',
            args=['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'])
        context = browser.new_context()
        context.tracing.start(screenshots=True, snapshots=True, sources=True)
        # No outbound traffic, even if a regression inserts a remote asset.
        context.route('**/*', lambda route: route.continue_() if
                      route.request.url.startswith(cockpit.base + '/') else route.abort())
        page = context.new_page()
        errors = []
        csp = []
        context.expose_binding('__report_csp', lambda source, report: csp.append(report))
        page.on('pageerror', lambda error: errors.append(str(error)))
        def console(msg):
            # Chromium also labels deliberately-tested HTTP 401/409 responses as
            # console errors. Exempt only their exact URL/status diagnostics.
            status = re.fullmatch(
                r'Failed to load resource: the server responded with a status of (\d+) \(.*\)', msg.text)
            if status:
                url, code = msg.location.get('url') or '', int(status[1])
                # An entry ending in '*' exempts every URL with that prefix (e.g. every
                # /api/ call answering 401 after a deliberate token rotation).
                if (url, code) in expected_http_errors or any(
                        u.endswith('*') and url.startswith(u[:-1]) and c == code
                        for u, c in expected_http_errors):
                    return
            if msg.type == 'error' or 'content security policy' in msg.text.lower():
                errors.append(msg.text)
        page.on('console', console)
        page.add_init_script("""window.__csp = [];
          document.addEventListener('securitypolicyviolation', e =>
            { const report = e.violatedDirective + ': ' + e.blockedURI;
              window.__csp.push(report); window.__report_csp(report); });""")
        try:
            yield page
            assert not csp, f'CSP violations: {csp}'
            assert errors == [], f'Browser errors: {errors}'
        finally:
            failed = bool(errors or csp) or any(getattr(request.node, 'rep_' + phase, None) and
                         getattr(request.node, 'rep_' + phase).failed for phase in ('setup', 'call'))
            if failed:
                traces = Path(request.config.rootpath) / 'test-results'
                traces.mkdir(exist_ok=True)
                trace_name = re.sub(r'[^A-Za-z0-9_.-]', '_', request.node.name)[:180]
                context.tracing.stop(path=str(traces / (trace_name + '.zip')))
            else:
                context.tracing.stop()
            context.close()
            browser.close()


@pytest.fixture
def login(cockpit):
    def open_login(page):
        page.goto(cockpit.base + '/#token=' + cockpit.token)
        expect(page.get_by_role('navigation', name='Main')).to_be_visible()
    return open_login


def new_session(page, text=None):
    before = page.url
    page.get_by_role('button', name='New conversation', exact=True).click()
    # Wait for the *new* session's URL: when a session is already open, the composer is enabled
    # before the new one exists, and typing then would go into the old session.
    page.wait_for_url(lambda url: '#chat/' in url and url != before)
    expect(page.get_by_label('Message Atlas')).to_be_enabled()
    if text:
        page.get_by_label('Message Atlas').fill(text)
        page.get_by_role('button', name='Send', exact=True).click()
    return page.url.split('#chat/')[1]
