"""``VerifierTools`` over local processes: KI-20 part 1, CL-14 §5.1 under the strict reading of L-20.

Each ``run`` starts one process, ``[*prefix, *call.arguments]``. The prefix of each tool is
fixed at construction: the absolute path of the pinned executable, possibly behind an
interpreter. The process gets:

- an environment built here from nothing: ``PATH`` from the construction; ``HOME`` and
  ``DOCKER_CONFIG`` pointing to a new, empty directory; ``AWS_EC2_METADATA_DISABLED=true``;
  and the call's secrets. Nothing is inherited from this process: with ``env``, the given
  mapping is used "instead of the default behavior of inheriting the current process'
  environment" (Python ``subprocess``). The AWS SDK of the tools honours
  ``AWS_EC2_METADATA_DISABLED`` (SDK for Go V2, AWS SDKs reference guide), so a call without
  credentials never falls back to an instance role;
- that same directory as working directory, so no ``.trivyignore`` or ``trivy.yaml`` of the
  operator applies;
- standard input from ``DEVNULL``: no secret goes through standard input;
- a hard timeout: "the child process will be killed and waited for" (``subprocess.run``),
  and the call raises ``ToolTimedOut``.

The directory never receives a secret: it only keeps the user's configuration away (strict
reading of L-20). After the process ends, the names it holds are reported in
``isolated_writes``, and the adapter concludes nothing when that list is not empty. Then
the directory is removed with its contents (``tempfile.TemporaryDirectory``).

What the mechanisms cover, and what they do not:

- Covered: arguments, the environment, standard input and the isolated directory, as built
  here.
- Not covered: a tool that writes elsewhere, such as its own temporary files or the
  database directory it is given; a grandchild process that outlives the kill of the
  child; the secret in this process's memory and in the child's environment during the
  call. The strict reading of L-20 states that last limit.
- Unix only.
"""
from pathlib import Path
import subprocess
import tempfile

from distroless_factory.adapters.verifier import (
    RESERVED_ENVIRONMENT, Tool, ToolCall, ToolCompletion, ToolTimedOut, ToolUnavailable,
)

DEFAULT_SEARCH_PATH = '/usr/bin:/bin'


class SubprocessVerifierTools:
    """VerifierTools that runs each pinned tool as a child process with a minimal environment."""

    __slots__ = ('_prefixes', '_search_path')

    def __init__(self, tools: tuple[tuple[Tool, tuple[str, ...]], ...], *,
                 search_path: str = DEFAULT_SEARCH_PATH) -> None:
        if not isinstance(tools, tuple) or not tools:
            raise TypeError('tools must be a non-empty tuple of (Tool, command prefix)')
        prefixes = {}
        for item in tools:
            if not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], Tool):
                raise TypeError(f'not a (Tool, command prefix) pair: {item!r}')
            tool, prefix = item
            if tool in prefixes:
                raise ValueError(f'{tool} is configured twice')
            if not isinstance(prefix, tuple) or not prefix or not all(
                    isinstance(part, str) and part and '\x00' not in part for part in prefix):
                raise ValueError(f'{tool}: the command prefix must be a non-empty tuple of text')
            if not Path(prefix[0]).is_absolute():
                raise ValueError(f'{tool}: the executable must be an absolute path')
            prefixes[tool] = prefix
        if not isinstance(search_path, str) or not search_path or '\x00' in search_path:
            raise ValueError('the search path must be non-empty text')
        self._prefixes = prefixes
        self._search_path = search_path

    def run(self, call: ToolCall) -> ToolCompletion:
        if not isinstance(call, ToolCall):
            raise TypeError(f'call must be a ToolCall, got {call!r}')
        prefix = self._prefixes.get(call.tool)
        if prefix is None:
            raise ToolUnavailable(f'{call.tool} is not configured')
        if RESERVED_ENVIRONMENT & set(call.secrets.names()):
            raise ValueError('a secret takes a name the transport sets')
        with tempfile.TemporaryDirectory(prefix='verifier-') as isolated:
            environment = {'PATH': self._search_path, 'HOME': isolated, 'DOCKER_CONFIG': isolated,
                           'AWS_EC2_METADATA_DISABLED': 'true', **dict(call.secrets.items())}
            completed = failure = None
            try:
                completed = subprocess.run([*prefix, *call.arguments], env=environment, cwd=isolated,
                                           stdin=subprocess.DEVNULL, capture_output=True,
                                           timeout=call.timeout_seconds, check=False, close_fds=True)
            except subprocess.TimeoutExpired:
                failure = ToolTimedOut(f'{call.tool} did not end within {call.timeout_seconds} s')
            except OSError:
                failure = ToolUnavailable(f'{call.tool} could not be started')
            finally:
                environment.clear()
            left = tuple(sorted(entry.name for entry in Path(isolated).iterdir()))
        # Raised outside the handler: the exception carries no context with the tool's output.
        if failure is not None:
            raise failure
        return ToolCompletion(completed.returncode, completed.stdout, completed.stderr, left)
