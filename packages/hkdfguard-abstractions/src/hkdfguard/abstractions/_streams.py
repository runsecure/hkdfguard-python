"""Where a pipeline writes to a process's standard input: a binary file-like object, or an asyncio stream."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from typing import Protocol


class BinaryDestination(Protocol):
    """A binary file-like object written to and flushed - .NET's ``Stream`` for the blocking
    pipeline writes: ``subprocess.Popen(..., stdin=subprocess.PIPE).stdin``, a file opened ``"wb"``,
    an ``io.BytesIO``. Only ``write`` and ``flush`` are called; it is never closed.

    A buffered object (Popen's default ``bufsize``, a file opened with buffering) copies what is
    written into a buffer of its own, which this library can't zero: for the key, open the pipe
    unbuffered (``bufsize=0``)."""

    def write(self, data: bytearray, /) -> object:
        """Writes ``data`` and returns how many bytes it took - all of them for a buffered writer; a
        blocking raw one (``bufsize=0``) may take part, when a signal interrupts it, and the rest is
        then written again (:func:`write_all`). Anything but an int means all of them."""
        ...

    def flush(self) -> object:
        """Hands on whatever ``write`` buffered."""
        ...


class AsyncBinaryDestination(Protocol):
    """An asyncio stream written to and drained - .NET's ``Stream`` for the asynchronous pipeline
    writes: an :class:`asyncio.StreamWriter`, such as
    ``(await asyncio.create_subprocess_exec(..., stdin=asyncio.subprocess.PIPE)).stdin``. Only
    ``write`` and ``drain`` are called; it is never closed.

    The transport behind the stream copies what is written into a buffer of its own until it is
    sent (on Windows, an immutable ``bytes``), which this library can't zero."""

    def write(self, data: bytearray, /) -> object:
        """Queues ``data`` for sending, all of it."""
        ...

    def drain(self) -> Awaitable[object]:
        """Waits until what is queued has been handed on - the flush."""
        ...


def write_all(destination: BinaryDestination, data: bytearray) -> None:
    """Writes all of ``data`` to ``destination``. A blocking raw stream - a pipe opened with
    ``bufsize=0``, as the key's should be - may write only part of a large ``data`` when a signal
    arrives, and say so in its count: the rest is written again until none is left. ``data`` itself
    goes to the first write, and views over it to any later one, so no copy of it is made here.

    :raises OSError: ``destination`` took none of what was left (a non-blocking stream that would
        block, or one that reports a write of nothing): what it was given is incomplete
    """
    count = destination.write(data)
    written = count if isinstance(count, int) and not isinstance(count, bool) else len(data)
    while written < len(data):
        count = destination.write(memoryview(data)[written:])  # type: ignore[arg-type]  # any buffer a stream writes
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            raise OSError(f"The destination took {written} of {len(data)} bytes and then none of the rest: what it was given is incomplete.")
        written += count


async def drain_all(destination: AsyncBinaryDestination) -> None:
    """Drains ``destination``, then waits until its transport has handed on everything queued -
    ``drain`` returns once less than the transport's high-water mark is queued, not none - so the
    caller can zero what it wrote: an event loop whose transport queues the caller's buffer by
    reference, rather than a copy, would otherwise send the zeros. A destination with no
    ``transport`` reporting its buffer, or a transport closing, is drained only."""
    await destination.drain()
    transport = getattr(destination, "transport", None)
    size = getattr(transport, "get_write_buffer_size", None)
    closing = getattr(transport, "is_closing", None)
    if not callable(size):
        return
    while size() > 0 and not (callable(closing) and closing()):
        await asyncio.sleep(0.001)
