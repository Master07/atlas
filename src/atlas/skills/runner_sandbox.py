"""Native sandbox commands. A selected sandbox is never retried unsandboxed."""
import json
import os
from pathlib import Path
import shutil
import sys


def sandbox_command(command, cwd):
    if sys.platform == 'darwin':
        executable = Path(command[0]).resolve()
        host = Path(command[-1]).resolve()
        # System libraries only. Since macOS 13 the shared library cache can sit in the OS cryptex
        # (/System/Volumes/Preboot/Cryptexes/OS, also seen as /System/Cryptexes/OS); without it Python
        # can be killed at startup (SIGTRAP), as on GitHub's macOS runners.
        reads = {str(Path(sys.base_prefix).resolve()), str(Path(sys.prefix).resolve()), '/System/Library', '/usr/lib',
                 '/Library/Apple/System/Library', '/private/var/db/dyld', str(executable.parent),
                 '/System/Volumes/Preboot/Cryptexes/OS', '/System/Cryptexes/OS'}
        real_cwd = Path(os.path.realpath(cwd))
        # Python resolves its own location at startup, which reads each parent
        # folder of the interpreter, the venv and its cwd. Allow those folders
        # themselves (literal), never what's inside them, plus metadata lookups.
        # Side effect, recorded as a known limit: names in those folders can be
        # listed at the OS level; the audit hook still refuses os.listdir.
        parents = set()
        for anchor in (executable, Path(os.path.realpath(sys.base_prefix)), Path(os.path.realpath(sys.prefix)),
                       host, real_cwd):
            parents.update(str(x) for x in anchor.parents)
        clauses = ['(version 1)', '(deny default)', '(allow sysctl-read)', '(allow file-read-metadata)',
                   '(allow process-exec (literal ' + json.dumps(str(executable)) + '))']
        # The python.org framework build (GitHub's macOS runners) starts a second program from its
        # launcher: Resources/Python.app/Contents/MacOS/Python. Allow running that one file, nothing else.
        app = Path(sys.base_prefix).resolve() / 'Resources' / 'Python.app' / 'Contents' / 'MacOS' / 'Python'
        if app.is_file():
            clauses.append('(allow process-exec (literal ' + json.dumps(str(app)) + '))')
        # What the framework build asks for while starting (named by the system's sandbox log on GitHub's
        # macOS runners): locale and timezone files, the dtrace stub device and the notification service.
        clauses += ['(allow file-read* (subpath "/usr/share/locale"))',
                    '(allow file-read* (subpath "/private/var/db/timezone"))',
                    '(allow file-read* file-write-data (literal "/dev/dtracehelper"))',
                    '(allow mach-lookup (global-name "com.apple.system.notification_center"))',
                    '(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))']
        clauses.extend('(allow file-read* (subpath ' + json.dumps(p) + '))' for p in sorted(reads))
        clauses += ['(allow file-read* (literal ' + json.dumps(str(host)) + '))',
                    '(allow file-read* (literal ' + json.dumps(str(Path(command[0]).absolute())) + '))',
                    '(allow file-read* (literal ' + json.dumps(str(Path(command[0]).parent.parent / 'pyvenv.cfg')) + '))',
                    '(allow file-read* file-write* (subpath ' + json.dumps(str(real_cwd)) + '))',
                    '(allow file-read* file-write* (literal "/dev/null") (literal "/dev/stdin") (literal "/dev/stdout") (literal "/dev/stderr") (regex #"^/dev/fd/[012]$"))']
        clauses.extend('(allow file-read* (literal ' + json.dumps(p) + '))' for p in sorted(parents))
        # sandbox-exec receives the fixed interpreter path; no process-fork or
        # process-exec permission for shells, and no network permission at all.
        return ['/usr/bin/sandbox-exec', '-p', '\n'.join(clauses), *command], 'on', 'macOS deny-by-default sandbox-exec'
    if sys.platform.startswith('linux'):
        binary = shutil.which('bwrap')
        if binary:
            # Mask homes and temp after the read-only system mount. /proc is
            # private to the PID namespace; /dev supplies only standard devices.
            args = [binary, '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                    '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
            masked = ['/tmp']
            for home in ('/home', '/root'):
                if Path(home).exists():
                    args += ['--tmpfs', home]
                    masked.append(home)
            # Recreate the actual cwd after masking (without a host bind).
            # Python and the fixed host may themselves live below a masked
            # folder: uv installs Python under the user's home, and CI checks
            # the code out there too. Bind only these runtime inputs back,
            # read-only, never the workspace or anything else in a home.
            roots = set(masked) | {os.path.realpath(m) for m in masked}
            runtime = str(Path(command[0]).resolve())
            host = str(Path(command[-1]).resolve())
            bound = []
            for source in sorted({str(Path(sys.base_prefix).resolve()), runtime, host}, key=len):
                hidden = any(source.startswith(root + '/') for root in roots)
                if hidden and not any(source.startswith(b + '/') for b in bound):
                    args += ['--ro-bind', source, source]
                    bound.append(source)
            args += ['--dir', str(cwd), '--chdir', str(cwd), '--', runtime, *command[1:-1], host]
            return args, 'on', 'Linux bubblewrap private namespaces and read-only system'
        return command, 'unavailable', 'bubblewrap is not installed; interpreter boundary and resource limits only'
    if os.name == 'nt':
        return command, 'off', 'Windows Job object limits; no filesystem sandbox'
    return command, 'unavailable', 'no native sandbox adapter for this platform'
