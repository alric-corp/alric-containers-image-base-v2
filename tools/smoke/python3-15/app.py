"""Minimal stdlib-only consumer of the Factory Python 3.15 runtime: the dev member compiles it, the runtime runs it."""
import json
import os
import platform
import sys

numbers = [1, 2, 3, 4, 5]
result = sum(number * number for number in numbers)
if (sys.version_info[:2] != (3, 15) or os.getuid() != 10000 or os.getgid() != 10000 or result != 55
        or platform.system() != 'Linux' or platform.machine() not in ('aarch64', 'x86_64')):
    sys.exit('consumer result, identity, platform or Python minor differs')
print(json.dumps({
    'status': 'ok',
    'python_version': platform.python_version(),
    'python_executable': sys.executable,
    'implementation': platform.python_implementation(),
    'platform_system': platform.system(),
    'platform_machine': platform.machine(),
    'uid': os.getuid(),
    'gid': os.getgid(),
    'operation': {'name': 'sum_of_squares', 'input': numbers, 'result': result},
}, sort_keys=True))
