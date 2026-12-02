"""Parent-side capability boundary for reviewed level-3 tools; no registration."""
from __future__ import annotations

import contextvars
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

if os.name != 'nt':
    # Resolve the extension in the parent; preexec_fn must not take import locks.
    import resource

from ..providers.errors import mask_everything, report_unexpected
from ..safety.policy import decide, _is_within
from ..taint import flags
from ..tools import streaming
from ..tools.base import get_tool, invoke
from ..tools.paths import workspace_args, http_url_error
from .manifest import parse_manifest

TOOLHOST = Path(__file__).with_name('toolhost.py').resolve()
WALL_SECONDS = 30
LINE_BYTES = 1024 * 1024
OUTPUT_BYTES = 2 * 1024 * 1024
MEMORY_BYTES = 512 * 1024 * 1024
RESULT_CHARS = 64 * 1024


def report_sandbox(**metadata):
    """Machine-readable status for S4/audit adapters, without changing string results."""
    import logging
    logging.getLogger('atlas').info('tool runner %s', json.dumps(metadata))


from .runner_sandbox import sandbox_command


def _darwin_memory(pid):
    # Parent only: never load ctypes into the tool interpreter.
    import ctypes
    lib = ctypes.CDLL('/usr/lib/libproc.dylib')
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    data = (ctypes.c_uint64 * 16)()
    if lib.proc_pidinfo(pid, 4, 0, data, ctypes.sizeof(data)) != 96:
        raise OSError('cannot inspect child memory for resource limit')
    return data[0], data[1]


def _limits(memory_ceiling=MEMORY_BYTES):
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_AS, (memory_ceiling, memory_ceiling))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


STOPPED = 'STOPPED by you.'


class _Clock:
    """The 30 s wall clock. It stops while the user is being asked to approve a ctx call, so the time a
    person takes to answer (in a background task, possibly hours) doesn't count against the tool."""

    def __init__(self, seconds):
        self._lock = threading.Lock()
        self._at = time.monotonic() + seconds
        self._frozen = None  # seconds left, while paused
        self._pauses = 0

    def left(self):
        with self._lock:
            return self._frozen if self._pauses else self._at - time.monotonic()

    def pause(self):
        with self._lock:
            if not self._pauses:
                self._frozen = self._at - time.monotonic()
            self._pauses += 1

    def resume(self):
        with self._lock:
            self._pauses -= 1
            if not self._pauses:
                self._at = time.monotonic() + self._frozen
                self._frozen = None


def _get_or_stop(replies, deadline, user_stop):
    """A reply from the ctx worker, ('stopped', None) on Stop, or queue.Empty at the deadline."""
    while True:
        if user_stop is not None and user_stop.is_set():
            return 'stopped', None
        remaining = deadline.left()
        if remaining <= 0:
            raise queue.Empty
        try:
            return replies.get(timeout=max(.01, min(remaining, .1)))
        except queue.Empty:
            continue


def _stop(proc):
    if os.name != 'nt':
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # Some embedding sandboxes deny killpg even for our own session.
            if proc.poll() is None:
                proc.kill()
    elif proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _cap(text):
    text = mask_everything(text)
    return text if len(text) <= RESULT_CHARS else text[:RESULT_CHARS - 30] + '\n[truncated: output limit]'


def _request(message, permissions, settings, confirm, session_id, record, deadline):
    if not isinstance(deadline, _Clock):  # a plain monotonic time
        deadline = _Clock(deadline - time.monotonic())
    if not isinstance(message, dict) or set(message) != {'op', 'args'}:
        raise ValueError('invalid request shape')
    op, args = message['op'], message['args']
    schemas = {
        'http.get': ({'url': str}, {}), 'http.post': ({'url': str, 'data': str}, {}),
        'fs.read': ({'path': str}, {}), 'fs.list': ({'path': str}, {}),
        'fs.write': ({'path': str, 'content': str}, {'overwrite': bool}),
        'shell.run': ({'argv': list}, {}), 'log': ({'text': str}, {}),
    }
    if not isinstance(op, str) or op not in schemas or not isinstance(args, dict):
        raise ValueError('unknown operation or arguments')
    required, optional = schemas[op]
    if set(args) - set(required) - set(optional) or set(required) - set(args):
        raise ValueError('invalid argument keys')
    if any(type(v) is not (required | optional)[k] for k, v in args.items()):
        raise ValueError('invalid argument types')
    if op == 'log':
        import logging
        logging.getLogger('atlas').info('tool log: %s', _cap(args['text']))
        return ''
    name = {'http.get': 'web_fetch', 'http.post': 'web_fetch', 'fs.read': 'fs_read',
            'fs.list': 'fs_list', 'fs.write': 'fs_write', 'shell.run': 'shell_run'}[op]
    tool = get_tool(name)
    if tool is None:
        raise ValueError('operation unavailable')
    if op == 'shell.run':
        from .runtime import quote_shell_value
        from ..platform import effective_platform
        argv = args['argv']
        if not argv or any(type(a) is not str or not a for a in argv):
            raise ValueError('shell argv must contain nonempty strings')
        # A bare, exact program; no path or shell syntax can masquerade as one.
        if argv[0] not in permissions['programs']:
            return 'DENIED by manifest: program'
        args = {'command': ' '.join([argv[0], *(quote_shell_value(a, effective_platform()) for a in argv[1:])]),
                'timeout': max(1, int(deadline.left()))}
    args = workspace_args(name, args, settings.workspace)

    def authorize(url_args):
        if name == 'web_fetch':
            if http_url_error(url_args['url']):
                return 'DENIED invalid HTTP URL'
            if (urlsplit(url_args['url']).hostname or '').lower().rstrip('.') not in {
                    h.lower().rstrip('.') for h in permissions['hosts']}:
                return 'DENIED by manifest: host'
        elif name.startswith('fs_'):
            key = 'write_paths' if name == 'fs_write' else 'read_paths'
            roots = [Path(workspace_args(name, {'path': p}, settings.workspace)['path']).expanduser()
                     for p in permissions[key]]
            if not _is_within(Path(url_args['path']).expanduser(), roots):
                return 'DENIED by manifest: path'
        decision, reason = decide(tool, url_args, settings)
        if decision == 'deny':
            from ..lifecycle.triggers import note_blocked
            note_blocked(settings, name)  # trigger B (L1) counts refusals inside learned tools too
            return 'DENIED by policy: ' + reason
        taint = flags(url_args, record)
        # Match model-call confirmation semantics; tainted safe calls also require review.
        if decision == 'ask' or taint['tainted']:
            operations = {'fs.read': 'read a file', 'fs.write': 'write a file',
                          'fs.list': 'list a folder', 'http.get': 'fetch a page',
                          'http.post': 'send data', 'shell.run': 'run a program'}
            in_workspace = False
            if name.startswith('fs_'):
                resolved = Path(url_args['path']).expanduser().resolve()
                try:
                    target = resolved.relative_to(settings.workspace.resolve()).as_posix()
                    in_workspace = True
                except ValueError:
                    target = str(resolved)
            elif name == 'web_fetch':
                # The full address: a path or query can carry data, so the user must see all of it.
                target = url_args['url']
            else:
                target = url_args['command']
            # What a write would store, or what a POST would send.
            content = url_args.get('content', '') or url_args.get('data', '')
            # This is an internal transport, not display text. Do not mask the
            # absolute parent before deriving the workspace-relative target.
            preview = json.dumps({'tool': name, 'args': url_args, 'reason': reason,
                                  'operation': operations[op], 'target': target,
                                  'in_workspace': in_workspace, 'content': mask_everything(content)[:2000],
                                  'content_truncated': len(content) > 2000,
                                  'session_id': session_id, **taint})
            deadline.pause()  # the person's thinking time isn't the tool's running time
            try:
                approved = confirm(preview)
            finally:
                deadline.resume()
            if not approved:
                return 'Tool not approved (declined or blocked by policy).'
        if deadline.left() <= 0:
            return 'ERROR wall clock limit exceeded'
        from ..lifecycle.suspension import is_suspended, message
        if is_suspended(settings):  # suspended while it waited for the answer (L1): the operation doesn't run
            return 'STOPPED before this ran: ' + message(settings).rstrip('.') + '.'
        from ..tools.streaming import current
        call = current()
        if call is not None and call.stop.is_set():
            return 'STOPPED before this ran: stopped by you.'
        return None

    denied = authorize(args)
    if denied:
        return denied
    if name == 'web_fetch':
        from ..tools.web import runner_fetch
        return runner_fetch(args['url'], method='POST' if op == 'http.post' else 'GET',
                            data=args.get('data', ''), authorize=authorize,
                            timeout=max(.01, deadline.left()))
    return invoke(tool, args)


class ToolRunResult(str):
    """A normal string result carrying the native sandbox report for S4."""
    def __new__(cls, text, status):
        value = super().__new__(cls, text)
        value.os_sandbox = status['os_sandbox']
        value.os_sandbox_reason = status['reason']
        return value


def run_tool(settings, skill, args, *, confirm, session_id) -> str:
    status = {'os_sandbox': 'off', 'reason': 'child was not started'}
    from ..browser.actions import using_settings
    # Shell commands the tool asks for (ctx.shell) follow these settings, sandbox mode included.
    with using_settings(settings):
        result = _run_tool(settings, skill, args, confirm=confirm, session_id=session_id, _status=status)
    return ToolRunResult(result, status)


def _run_tool(settings, skill, args, *, confirm, session_id, _status) -> str:
    """Run raw source with manifest enforcement, independently of the static checker.

    `confirm(question) -> bool` is the same callback used for ordinary tool calls.
    Sandbox status is reported through `report_sandbox` for the future S4 adapter.
    """
    from ..tools import files, shell, web  # register existing operations, no new tools
    try:
        permissions = parse_manifest(skill.manifest.encode('utf-8'))
        if not isinstance(args, dict):
            return 'ERROR tool arguments must be an object'
        startup = {'source': skill.code, 'args': args, 'manifest': permissions}
        first = json.dumps(startup, ensure_ascii=True).encode('utf-8') + b'\n'
        if len(first) > LINE_BYTES:
            return 'ERROR startup line exceeds 1 MB limit'
    except Exception as exc:
        return 'ERROR ' + report_unexpected(exc, 'tool runner inputs')
    with tempfile.TemporaryDirectory(prefix='atlas-tool-') as folder:
        cwd = Path(folder).resolve()
        command, sandbox, reason = sandbox_command([sys.executable, '-I', '-S', str(TOOLHOST)], cwd)
        _status.update(os_sandbox=sandbox, reason=reason)
        report_sandbox(**_status)
        env = {'SYSTEMROOT': os.environ['SYSTEMROOT']} if os.name == 'nt' and 'SYSTEMROOT' in os.environ else {}
        proc = None
        job = None
        stderr = bytearray()
        threads = []
        deadline = _Clock(WALL_SECONDS)
        call = streaming.current()
        user_stop = call.stop if call is not None else None
        events = queue.Queue(maxsize=8)
        stop = threading.Event()
        overflow = threading.Event()
        memory_exceeded = threading.Event()
        ready = threading.Event()

        def emit(value):
            while not stop.is_set():
                try:
                    events.put(value, timeout=.05)
                    return
                except queue.Full:
                    pass

        try:
            from functools import partial
            # Darwin reserves a very large nonresident runtime address range.
            # Bound growth from that baseline, then tighten after child startup.
            ceiling = _darwin_memory(os.getpid())[0] + MEMORY_BYTES if sys.platform == 'darwin' else MEMORY_BYTES
            options = {'start_new_session': True, 'preexec_fn': partial(_limits, ceiling)} if os.name != 'nt' else {'creationflags': 0x00000004}
            proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
            if os.name == 'nt':
                from .runner_windows import Job
                job = Job(proc)

            def watch_memory():
                if sys.platform != 'darwin':
                    return
                inspection_failures = 0
                while not stop.wait(.01):
                    if not ready.is_set():
                        continue  # only the fixed trusted bootstrap can run yet
                    try:
                        _, resident = _darwin_memory(proc.pid)
                        inspection_failures = 0
                    except OSError:
                        if proc.poll() is not None:
                            return
                        inspection_failures += 1
                        if inspection_failures < 3:
                            continue  # libproc can race the process's final exit
                        emit(('error', 'memory monitor unavailable'))
                        _stop(proc)
                        return
                    if resident > MEMORY_BYTES:
                        memory_exceeded.set()
                        _stop(proc)
                        return

            def read_stdout():
                total = 0
                while not stop.is_set():
                    try:
                        line = proc.stdout.readline(LINE_BYTES + 1)
                    except (OSError, ValueError):
                        return  # cleanup closed the pipe while this thread was scheduled
                    if not line:
                        emit(('eof', None))
                        return
                    total += len(line)
                    if total > OUTPUT_BYTES:
                        overflow.set()
                        emit(('error', 'stdout limit exceeded (2 MB)'))
                        return
                    if len(line) > LINE_BYTES:
                        emit(('error', 'protocol line limit exceeded (1 MB)'))
                        return
                    emit(('line', line))

            def read_stderr():
                while True:
                    try:
                        block = proc.stderr.read(4096)
                    except (OSError, ValueError):
                        return  # cleanup may close the drained stream concurrently
                    if not block:
                        return
                    stderr.extend(block)
                    del stderr[:-16384]

            def write_first():
                try:
                    if not ready.wait(max(.01, deadline.left())):
                        return
                    proc.stdin.write(first)
                    proc.stdin.flush()
                except (OSError, ValueError):
                    emit(('error', 'child exited during startup'))

            for fn in (read_stdout, read_stderr, write_first, watch_memory):
                thread = threading.Thread(target=fn, daemon=True)
                threads.append(thread)
                thread.start()
            count, record = 0, ''
            while True:
                if user_stop is not None and user_stop.is_set():
                    return STOPPED  # the cleanup below kills the child's process group
                if memory_exceeded.is_set():
                    return 'ERROR memory limit exceeded (512 MB)'
                remaining = deadline.left()
                if remaining <= 0:
                    return 'ERROR wall clock limit exceeded (30 s)'
                try:
                    kind, payload = events.get(timeout=min(remaining, .1))
                except queue.Empty:
                    continue
                if kind == 'eof':
                    if memory_exceeded.is_set():
                        return 'ERROR memory limit exceeded (512 MB)'
                    return ('ERROR OS sandbox failed to start or child exited before result' if sandbox == 'on' and not ready.is_set()
                            else 'ERROR child exited before result (CPU or memory limit, or closed pipe)')
                if kind == 'error':
                    return 'ERROR ' + payload
                if overflow.is_set():
                    return 'ERROR stdout limit exceeded (2 MB)'
                try:
                    message = json.loads(payload.decode('utf-8'))
                except (ValueError, UnicodeError, RecursionError):
                    return 'ERROR malformed JSON from child'
                if message == {'ready': True} and not ready.is_set():
                    if sys.platform == 'darwin':
                        startup['memory_ceiling'] = _darwin_memory(proc.pid)[0] + MEMORY_BYTES
                        first = json.dumps(startup, ensure_ascii=True).encode('utf-8') + b'\n'
                    ready.set()
                    continue
                if not ready.is_set():
                    return 'ERROR child startup protocol failed'
                if isinstance(message, dict) and set(message) == {'result'} and isinstance(message['result'], str):
                    return _cap(message['result'])
                if isinstance(message, dict) and set(message) == {'error'}:
                    # Error type and id are untrusted too; log through the shared masker.
                    detail = message['error']
                    error_type = detail.get('type', '') if isinstance(detail, dict) else ''
                    if error_type == 'MemoryError':
                        return 'ERROR memory limit exceeded (512 MB)'
                    return 'ERROR ' + report_unexpected(RuntimeError(_cap(json.dumps(detail))), 'tool child')
                count += 1
                if count > 200:
                    return 'ERROR ctx call limit exceeded (200)'
                replies = queue.Queue(maxsize=1)

                def serve(request=message, prior=record):
                    try:
                        value = _request(request, permissions, settings, confirm, session_id, prior, deadline)
                        replies.put(('ok', _cap(value)))
                    except Exception as exc:
                        replies.put(('error', 'ERROR invalid ctx request: ' + report_unexpected(exc, 'tool RPC')))

                # A copy of this context: a ctx.shell call streams to this tool call's live
                # output, and sees its Stop, like any other command.
                worker = threading.Thread(target=contextvars.copy_context().run, args=(serve,), daemon=True)
                worker.start()
                try:
                    status, result = _get_or_stop(replies, deadline, user_stop)
                except queue.Empty:
                    return 'ERROR wall clock limit exceeded (30 s)'
                if status == 'stopped':
                    return STOPPED
                if status == 'error':
                    return result
                if message.get('op') in ('http.get', 'http.post', 'fs.read', 'fs.list', 'shell.run'):
                    record = (record + result)[-65536:]
                sent = queue.Queue(maxsize=1)

                def send_reply(reply=result):
                    try:
                        proc.stdin.write((json.dumps({'result': reply}, ensure_ascii=True) + '\n').encode('utf-8'))
                        proc.stdin.flush()
                        sent.put(True)
                    except (OSError, ValueError):
                        sent.put(False)

                writer = threading.Thread(target=send_reply, daemon=True)
                threads.append(writer)
                writer.start()
                try:
                    if not sent.get(timeout=max(.01, deadline.left())):
                        return 'ERROR child exited mid-request'
                except queue.Empty:
                    return 'ERROR wall clock limit exceeded (30 s)'
        except Exception as exc:
            label = 'OS sandbox failed to start' if sandbox == 'on' else 'child failed to start'
            return 'ERROR ' + label + ': ' + report_unexpected(exc, 'tool runner')
        finally:
            stop.set()
            if proc is not None:
                _stop(proc)
                if job is not None:
                    job.close()
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try:
                        stream.close()
                    except OSError:
                        pass
                for thread in threads:
                    thread.join(timeout=.5)
            if stderr:
                report_unexpected(RuntimeError(mask_everything(stderr.decode('utf-8', errors='replace'))), 'tool child stderr (last 16 KB)')
            elif proc is not None and not ready.is_set() and proc.returncode not in (None, 0):
                # A sandbox that kills the child at startup leaves no stderr; the exit code or signal is the clue.
                report_unexpected(RuntimeError(f'tool child ended before it was ready: exit code {proc.returncode}'),
                                  'tool runner (' + sandbox + ' sandbox)')


def run_enabled_tool(settings, name, args, *, confirm, session_id):
    from .store import SkillStore
    from .model import SkillError
    from .runtime import coerce_inputs
    from ..platform import effective_platform

    store = SkillStore(settings)
    try:
        skill = store.load(name)  # re-runs the S1 checker on current disk contents
        if skill.kind != 'tool':
            return 'ERROR requested skill is not a level-3 tool'
        if not store.is_enabled(name):
            return 'ERROR tool is disabled'
        if skill.platforms is not None and effective_platform() not in skill.platforms:
            return 'ERROR tool is not available on this platform'
        values = coerce_inputs(skill, args)
    except (SkillError, OSError) as exc:
        return 'ERROR ' + report_unexpected(exc, 'load enabled tool')
    return run_tool(settings, skill, values, confirm=confirm, session_id=session_id)
