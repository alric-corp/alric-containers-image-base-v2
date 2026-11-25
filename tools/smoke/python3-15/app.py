"""Minimal stdlib-only consumer of the promoted Factory Python runtime."""
import json
import os
import platform
import sys

assert sys.version_info[:2] == (3, 15), sys.version
assert os.getuid() == 10000 and os.getgid() == 10000
assert platform.system() == 'Linux' and platform.machine() in ('aarch64', 'x86_64'), platform.platform()
numbers = [1, 2, 3, 4, 5]
result = sum(number * number for number in numbers)
assert result == 55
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
