"""Runs hkdfguard-pipeline."""

from __future__ import annotations

import os
import selectors
import subprocess
import time
from collections.abc import Sequence
from typing import IO, Final

from hkdfguard.cryptoprovider.pipelineagent._errors import PipelineAgentError, PipelineToolError

_MAX_OUTPUT: Final = 2 << 20
"""More than the tool prints for any value: the longest it encrypts, in base64."""

_MAX_MESSAGE: Final = 8 << 10
"""The most of the tool's standard error kept."""

_CHUNK: Final = 64 << 10

_ENVIRONMENT: Final = ("PATH", "HOME", "LANG", "TZ")
"""All of this process's environment the tool is given: no credential is in it."""


def run(tool: str, command: str, arguments: Sequence[str | bytes], *, timeout: float, stdin: memoryview | None = None,
        own_process_group: bool = False) -> str:
    """Runs one of the tool's commands, with ``stdin`` as its standard input, and returns its standard
    output. No error quotes the arguments, which may name a secret.

    :param stdin: written to the pipe from where it lies, without a copy; ``None`` is an empty input
    :param own_process_group: keeps a terminal's Ctrl-C from reaching the tool
    :raises PipelineToolError: the tool failed
    :raises TimeoutError: it took over ``timeout`` seconds, and was killed
    :raises OSError: it couldn't be run: ``FileNotFoundError`` where it isn't there
    """
    environment = {name: value for name in _ENVIRONMENT if (value := os.environ.get(name)) is not None}
    # The tool's full path, no shell, and arguments this package makes.
    with subprocess.Popen([tool, command, *arguments], env=environment, bufsize=0,  # noqa: S603
                          stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          process_group=0 if own_process_group else None) as process:
        try:
            deadline = time.monotonic() + timeout
            output, message = _exchange(process, stdin, deadline)
            exit_code = process.wait(max(0.0, deadline - time.monotonic()))
        except (TimeoutError, subprocess.TimeoutExpired):
            process.kill()
            # Not chained: a TimeoutExpired quotes the arguments.
            raise TimeoutError(f"hkdfguard-pipeline {command} took over {timeout:g} seconds, and was killed.") from None
        except BaseException:
            process.kill()
            raise
    if exit_code != 0:
        text = " ".join(message[:_MAX_MESSAGE].decode("utf-8", "backslashreplace").removeprefix("error: ").split())
        raise PipelineToolError(command, exit_code, printable(text))
    if len(output) > _MAX_OUTPUT:
        raise PipelineAgentError(f"hkdfguard-pipeline {command} printed over {_MAX_OUTPUT} bytes.")
    return os.fsdecode(bytes(output))


def _exchange(process: subprocess.Popen[bytes], stdin: memoryview | None, deadline: float) -> tuple[bytearray, bytearray]:
    """Writes ``stdin`` and reads both outputs until the tool closes them, keeping a byte past each
    limit and dropping the rest, so the tool never blocks on a full pipe. Popen.communicate would keep
    everything."""
    assert process.stdout is not None and process.stderr is not None
    output, message = bytearray(), bytearray()
    kept: dict[IO[bytes], tuple[bytearray, int]] = {process.stdout: (output, _MAX_OUTPUT + 1), process.stderr: (message, _MAX_MESSAGE)}
    written = 0
    with selectors.DefaultSelector() as selector:
        for stream in kept:
            selector.register(stream, selectors.EVENT_READ)
        if process.stdin is not None:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            for key, _ in selector.select(remaining):
                if key.fileobj is process.stdin:
                    assert process.stdin is not None and stdin is not None
                    try:
                        with stdin[written:written + _CHUNK] as part:
                            written += os.write(key.fd, part)
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:  # it ended without reading it all: its exit code says why
                        written = len(stdin)
                    if written == len(stdin):
                        selector.unregister(process.stdin)
                        process.stdin.close()
                    continue
                stream = next(s for s in kept if s is key.fileobj)
                data = os.read(key.fd, _CHUNK)
                if not data:
                    selector.unregister(stream)
                    continue
                buffer, limit = kept[stream]
                buffer += data[:limit - len(buffer)]
    return output, message


def printable(text: str) -> str:
    """``text`` with every character a terminal or log wouldn't show as itself escaped."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)
