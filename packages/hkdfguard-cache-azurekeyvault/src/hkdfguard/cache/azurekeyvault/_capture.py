"""The azure-core pipeline policy that takes a secret out of a Get Secret response before
SecretClient can turn it into a ``str``."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Final

from azure.core.exceptions import ResponseNotReadError
from azure.core.pipeline import PipelineRequest, PipelineResponse
from azure.core.pipeline.policies import HTTPPolicy
from azure.core.rest import HttpRequest, HttpResponse
from hkdfguard.abstractions import ArrayUtility, JsonReader, JsonToken, MalformedJsonError
from hkdfguard.cache import SecretJsonBody, SecretValueSink

CAPTURE_OPTION: Final = "hkdfguard_secret_capture"
"""The per-request keyword a fetch's :class:`Capture` travels under: passed to
``SecretClient.get_secret``, it reaches the pipeline as one of the request's context options, which
:class:`SecretCapturePolicy` takes out before anything can hand it to the transport."""

MAX_ERROR_BODY_LENGTH: Final = 64 * 1024
"""The most of a response other than a 200 that is read. A longer one isn't Key Vault's error."""


class Capture:
    """One fetch's sink, and whether its response reached it."""

    __slots__ = ("captured", "sink")

    def __init__(self, sink: SecretValueSink) -> None:
        if sink is None:
            raise TypeError("sink must not be None.")
        self.sink = sink
        self.captured = False
        """Whether a 200 response passed through the policy, so its value, if any, went to the sink."""


class SecretCapturePolicy(HTTPPolicy[HttpRequest, HttpResponse]):
    """Takes the secret out of a Get Secret response before SecretClient can turn it into a ``str``.
    Acts only on a request made with a :class:`Capture` under :data:`CAPTURE_OPTION`; every other
    request passes through untouched. Stateless: the capture travels in each request's own pipeline
    context, so one client can run any number of fetches at once, from any threads.

    A per-retry policy - after the retry policy, so it runs on every attempt - placed after any
    per-retry policy of the application's, so those see only the redacted body. For a capturing
    request it sets the context's ``stream`` option, so the transport hands the body over unread
    (requests doesn't read it into ``Response.content``, and azure-core doesn't buffer it) - which
    also makes azure-core's NetworkTraceLoggingPolicy, which sits closer to the network, log "Body is
    streamable" rather than the body, even with ``logging_enable``. A 200's body is then read,
    decompressed, through ``iter_bytes`` into :class:`SecretJsonBody`'s bytearray, its top-level
    ``value`` handed to the capture's sink (a JSON object's members as keys too), and the response's
    content replaced by the body with ``value`` blanked, which is what SecretClient deserializes.
    Any other status is read up to :data:`MAX_ERROR_BODY_LENGTH`, for SecretClient's error handling:
    Key Vault's own error, ``{"error":{...}}`` alone, is left as it came, and any other body is
    replaced by an error naming only the status, since the error SecretClient raises quotes the body.

    Not erased, because Python can't: each chunk ``iter_bytes`` yields is an immutable ``bytes``
    (made by urllib3, and by its decompressor for an encoded body) copied into the bytearray and then
    dropped, but never zeroed; a transport that buffers the body regardless hands it over as an
    immutable ``bytes``, which is read in place; and the HTTP stack's own buffers (TLS decryption,
    socket reads). Every bytearray this library makes is zeroed.
    """

    def send(self, request: PipelineRequest[HttpRequest]) -> PipelineResponse[HttpRequest, HttpResponse]:  # NOSONAR - a policy returns the response
        capture = _streamed(request)
        response = self.next.send(request)
        if capture is None:
            return response

        http_response = response.http_response
        if http_response.status_code != 200:
            _replace_content(http_response, _refusal_for_client(http_response))
            return response

        try:
            redacted = SecretJsonBody.capture(_body_of(http_response), capture.sink, "value")
        finally:
            http_response.close()
        _replace_content(http_response, redacted)
        capture.captured = True
        return response


def _streamed(request: PipelineRequest[HttpRequest]) -> Capture | None:
    # The request's capture, if it has one, its response then left unread by the transport. On the
    # first attempt the capture is moved out of the options, which the transport is handed as keyword
    # arguments, into the context itself, where every later attempt finds it.
    context = request.context
    capture = context.options.pop(CAPTURE_OPTION, None)
    if capture is not None:
        context[CAPTURE_OPTION] = capture
    else:
        capture = context.get(CAPTURE_OPTION)
    if capture is None:
        return None
    if not isinstance(capture, Capture):
        raise TypeError(f"{CAPTURE_OPTION} must be a Capture.")

    context.options["stream"] = True
    return capture


def _refusal_for_client(response: HttpResponse) -> bytes:
    # What SecretClient may see of a response that isn't a 200: azure-core's HttpResponseError appends
    # up to 2 KiB of the body to its message, which gets logged. Key Vault's own error passes as it
    # came, for its code and message; anything else - a hostile endpoint's 203 carrying the secret, a
    # proxy's page, a body over the limit - is replaced by an error naming only the status.
    buffer = bytearray(MAX_ERROR_BODY_LENGTH + 1)
    try:
        length = _read_up_to(_body_of(response), buffer)
        if length <= MAX_ERROR_BODY_LENGTH and _is_key_vault_error(buffer, length):
            return bytes(memoryview(buffer)[:length])
    finally:
        # Closed rather than drained: the rest of a body over the limit is never read.
        response.close()
        ArrayUtility.zero_memory(buffer)
    return (f'{{"error":{{"code":"ResponseWithheld","message":"HkdfGuard withheld the body of this {response.status_code} response'
            ' to a secret request: it wasn\'t a Key Vault error, and could hold the secret."}}').encode()


def _read_up_to(body: bytes | _ChunkReader, buffer: bytearray) -> int:
    # Fills buffer from body, and returns how much of it was filled; what doesn't fit isn't read.
    view = memoryview(buffer)
    if isinstance(body, bytes):
        length = min(len(body), len(view))
        view[:length] = memoryview(body)[:length]
        return length

    length = 0
    while length < len(view) and (read := body.readinto(view[length:])):
        length += read
    return length


def _is_key_vault_error(body: bytearray, length: int) -> bool:
    # Whether body[:length] is exactly {"error":{...}}, Key Vault's error shape: a single top-level
    # property, whose value is an object.
    reader = JsonReader(body, length)
    try:
        if not reader.read() or reader.token() is not JsonToken.START_OBJECT:
            return False
        if not reader.read() or reader.token() is not JsonToken.PROPERTY_NAME or not reader.value_text_equals("error"):
            return False
        if not reader.read() or reader.token() is not JsonToken.START_OBJECT:
            return False
        reader.skip()
        return reader.read() and reader.token() is JsonToken.END_OBJECT and not reader.read()
    except MalformedJsonError:
        return False


def _body_of(response: HttpResponse) -> bytes | _ChunkReader:
    # The body as the transport left it: already read, if it buffered the body regardless of the
    # stream option, else a reader over its chunks.
    try:
        return response.content
    except ResponseNotReadError:
        return _ChunkReader(response.iter_bytes())


def _replace_content(response: HttpResponse, body: bytes) -> None:
    # azure-core's rest responses, sync and async, hold what read() returned in _content, and
    # content, text() and json() read it from there.
    if not hasattr(response, "_content"):
        raise TypeError(f"{type(response).__name__} isn't an azure-core rest response, whose body the capture can replace.")
    response._content = body
    if "Content-Length" in response.headers:
        response.headers["Content-Length"] = str(len(body))
    # iter_bytes decompressed the body, so it is no longer encoded.
    response.headers.pop("Content-Encoding", None)


class _ChunkReader:
    """A :class:`hkdfguard.cache.ReadableBody` over the chunks ``HttpResponse.iter_bytes`` yields."""

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._chunks = chunks
        self._chunk = b""
        self._offset = 0

    def readinto(self, buffer: memoryview, /) -> int:
        while self._offset >= len(self._chunk):
            chunk = next(self._chunks, None)
            if chunk is None:
                self._chunk = b""
                return 0
            self._chunk, self._offset = chunk, 0

        count = min(len(buffer), len(self._chunk) - self._offset)
        buffer[:count] = memoryview(self._chunk)[self._offset:self._offset + count]
        self._offset += count
        return count
