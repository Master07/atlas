"""CI diagnostic (macOS only): start the tool host under the real sandbox profile, and if it dies,
record everything the same start-up touches without a sandbox, so the missing read can be named."""
import os, subprocess, sys, tempfile
from pathlib import Path

from atlas.skills.runner import TOOLHOST
from atlas.skills.runner_sandbox import sandbox_command

cwd = tempfile.mkdtemp()
command, state, reason = sandbox_command([sys.executable, '-I', '-S', str(TOOLHOST)], cwd)
print('sandbox:', state, reason)
child = subprocess.run(command, cwd=cwd, input=b'', capture_output=True, timeout=60)
print('exit code under the sandbox:', child.returncode, child.stderr[-300:])
# Which kind of permission is missing? Start again with one extra, broad allowance at a time.
extras = {'all file reads': '(allow file-read*)', 'mach lookups': '(allow mach-lookup)',
          'shared memory': '(allow ipc-posix-shm*)', 'signals': '(allow signal)', 'process info': '(allow process-info*)',
          'fork': '(allow process-fork)', 'file reads + mach + shm': '(allow file-read*)(allow mach*)(allow ipc*)',
          'everything but network and writes': '(allow file-read*)(allow mach*)(allow ipc*)(allow signal)(allow process*)(allow system*)(allow iokit*)'}
for name, extra in extras.items():
    profile = command[2] + '\n' + extra
    done = subprocess.run([command[0], '-p', profile, *command[3:]], cwd=cwd, input=b'', capture_output=True, timeout=60)
    print(f'with {name}: exit code {done.returncode}')
print('--- real profile ---')
print(command[2])
