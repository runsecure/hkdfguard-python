"""One :class:`ComponentTelemetry` per HkdfGuard component, and where their telemetry goes."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import ClassVar, Final

from hkdfguard.diagnostics._names import AttributeNames, EventNames, MetricNames
from hkdfguard.diagnostics._redact import quoted_names, redacted
from opentelemetry import metrics, trace
from opentelemetry.metrics import Counter, Meter, MeterProvider
from opentelemetry.trace import Span, Status, StatusCode, Tracer, TracerProvider
from opentelemetry.util.types import AttributeValue


class ComponentTelemetry:
    """One component's telemetry surface: a tracer and meter sharing the component's
    instrumentation scope name, a sensitive-logging toggle, and the helpers every operation calls.

    The tracer and meter are resolved from :class:`HkdfGuardTelemetry`'s providers on every call
    (the global ones unless overridden), so an SDK installed after import is still picked up.
    """

    def __init__(self, source_name: str, shared_flag_owner: ComponentTelemetry | None = None) -> None:
        self._source_name = source_name
        self._shared_flag_owner = shared_flag_owner
        self._sensitive_logging_enabled = False

    @property
    def source_name(self) -> str:
        """This component's instrumentation scope name, e.g. ``"HkdfGuard.Cache"``."""
        return self._source_name

    @property
    def tracer(self) -> Tracer:
        return trace.get_tracer(self._source_name, tracer_provider=HkdfGuardTelemetry.tracer_provider())

    @property
    def meter(self) -> Meter:
        return metrics.get_meter(self._source_name, meter_provider=HkdfGuardTelemetry.meter_provider())

    @property
    def sensitive_logging_enabled(self) -> bool:
        """When enabled, sensitive operations emit additional debug telemetry (lengths and
        identifiers). Raw key, plaintext, and ciphertext bytes are never logged regardless.
        Components built with a shared flag owner read and write that owner's flag."""
        if self._shared_flag_owner is not None:
            return self._shared_flag_owner.sensitive_logging_enabled
        return self._sensitive_logging_enabled

    @sensitive_logging_enabled.setter
    def sensitive_logging_enabled(self, enabled: bool) -> None:
        if self._shared_flag_owner is not None:
            self._shared_flag_owner.sensitive_logging_enabled = enabled
        else:
            self._sensitive_logging_enabled = enabled

    @contextmanager
    def start_span(self, name: str, names: Callable[[], Iterable[str]] | None = None) -> Iterator[Span]:
        """Starts a span under this component's tracer and makes it current for the ``with``
        block. An exception escaping the block is recorded on the span, which is marked as
        errored, and then re-raised as it is.

        :param names: returns every secret's name such an exception could quote, called only once
            there is one; the span shows it as :meth:`logged_error` does. ``None`` when no failure
            in the block names a secret.
        """
        with self.tracer.start_as_current_span(name, record_exception=False, set_status_on_exception=False) as span:
            try:
                yield span
            except Exception as exception:
                if names is not None or quoted_names(exception):
                    record_exception(span, self.logged_error(exception, *(names() if names is not None else ())))
                else:
                    record_exception(span, exception)
                raise

    def logged_error(self, error: BaseException, *names: str) -> BaseException:
        """``error`` as a failure log record or span may show it: ``error`` itself while this
        component's sensitive logging is on; otherwise an exception that is never raised, showing
        ``error``'s type and its message with every occurrence of each of ``names`` replaced by
        ``[redacted]``, so a failure never names a secret unless sensitive logging is on. Pass every
        name the failure could quote: the name looked up, and any secret or member name it involved;
        names :func:`quotes_names` noted on ``error`` are removed too.

        A name is matched ignoring ASCII case, as written, URL-escaped, and as Python's repr, Go's %q
        and JSON encoders escape it, wherever it appears - also inside a longer word, since a service
        may quote a name with something of its own attached (AWS Secrets Manager's ARNs end
        ``name-AbCdEf``). So a message can lose more than the name: ``db-password`` becomes
        ``db-[redacted]word`` for a secret named ``pass``. Only a name of one or two bytes is matched
        as a whole token - where neither neighbouring character is an ASCII letter, digit, ``-`` or
        ``_`` - because replacing it everywhere would leave nothing of the message to read.

        The result has no cause, context, notes or traceback: a handler that follows them would find
        the original message. Raise and catch ``error``; log and trace what this returns.
        """
        if self.sensitive_logging_enabled:
            return error
        return redacted(error, (*names, *quoted_names(error)))

    def log_sensitive_operation(self, span: Span | None, operation_name: str, details: Mapping[str, AttributeValue] | None = None) -> None:
        """Adds a fixed-name (:attr:`EventNames.SENSITIVE_OPERATION`) event to the span when
        sensitive logging is enabled and the span is recording. Only pass non-sensitive metadata
        (lengths, identifiers) as details - never key, plaintext, or ciphertext bytes."""
        if not self.sensitive_logging_enabled or span is None or not span.is_recording():
            return

        attributes: dict[str, AttributeValue] = {AttributeNames.OPERATION_NAME: operation_name}
        if details:
            attributes.update(details)
        span.add_event(EventNames.SENSITIVE_OPERATION, attributes)


def record_exception(span: Span | None, exception: BaseException) -> None:
    """Records an exception on the span and marks it as errored. A ``None`` span is ignored."""
    if span is None:
        return
    span.record_exception(exception)
    span.set_status(Status(StatusCode.ERROR, str(exception)))


class HkdfGuardTelemetry:
    """One :class:`ComponentTelemetry` per component. Root, Cache, DataProtection and
    EncryptedConfiguration share one sensitive-logging flag; CryptoProviderManaged keeps its own.

    Telemetry goes to OpenTelemetry's global providers unless :meth:`set_tracer_provider` /
    :meth:`set_meter_provider` name others. The global providers are proxies, so an application may
    install its SDK before or after HkdfGuard is first used.
    """

    ROOT: ClassVar[ComponentTelemetry] = ComponentTelemetry("HkdfGuard")
    CACHE: ClassVar[ComponentTelemetry] = ComponentTelemetry("HkdfGuard.Cache", ROOT)
    DATA_PROTECTION: ClassVar[ComponentTelemetry] = ComponentTelemetry("HkdfGuard.DataEncryptionKey", ROOT)
    ENCRYPTED_CONFIGURATION: ClassVar[ComponentTelemetry] = ComponentTelemetry("HkdfGuard.EncryptedConfiguration", ROOT)
    CRYPTO_PROVIDER_MANAGED: ClassVar[ComponentTelemetry] = ComponentTelemetry("HkdfGuard.CryptoProvider.Managed")

    _tracer_provider: ClassVar[TracerProvider | None] = None
    _meter_provider: ClassVar[MeterProvider | None] = None

    @classmethod
    def tracer_provider(cls) -> TracerProvider | None:
        """The tracer provider set with :meth:`set_tracer_provider`, or ``None`` for the global one."""
        return cls._tracer_provider

    @classmethod
    def set_tracer_provider(cls, provider: TracerProvider | None) -> None:
        """Sends every component's spans to ``provider``; ``None`` reverts to the global provider."""
        cls._tracer_provider = provider

    @classmethod
    def meter_provider(cls) -> MeterProvider | None:
        """The meter provider set with :meth:`set_meter_provider`, or ``None`` for the global one."""
        return cls._meter_provider

    @classmethod
    def set_meter_provider(cls, provider: MeterProvider | None) -> None:
        """Sends every component's metrics to ``provider``; ``None`` reverts to the global provider."""
        cls._meter_provider = provider
        CacheMetrics._forget()


class CacheMetrics:
    """Cache component instruments, on :attr:`HkdfGuardTelemetry.CACHE`'s meter. ``operations``
    counts every ProtectedCache add/add_or_update, every decrypt of a ProtectedCache or
    RemoteSecretCache, and every fetch a populating cache (a
    RemoteSecretCache, such as the AWS Secrets Manager, Azure Key Vault, Google Secret Manager and
    HashiCorp Vault secret caches) makes on a miss, tagged with :attr:`AttributeNames.OPERATION_NAME`
    (which :class:`SpanNames.Cache` constant ran) and :attr:`AttributeNames.RESULT` (``"success"`` or
    ``"error"``, or ``"not_found"`` for a fetch whose source, or a decrypt whose cache, has no such
    value). A lookup through a collection counts in the source that was asked, not again."""

    OPERATIONS_UNIT: Final = "{operation}"
    OPERATIONS_DESCRIPTION: Final = "Number of ProtectedCache operations, tagged by operation and result."

    _lock: ClassVar = threading.Lock()
    _operations: ClassVar[Counter | None] = None

    @classmethod
    def operations(cls) -> Counter:
        """The :attr:`MetricNames.Cache.OPERATIONS` counter."""
        with cls._lock:
            if cls._operations is None:
                cls._operations = HkdfGuardTelemetry.CACHE.meter.create_counter(
                    MetricNames.Cache.OPERATIONS, unit=cls.OPERATIONS_UNIT, description=cls.OPERATIONS_DESCRIPTION)
            return cls._operations

    @classmethod
    def _forget(cls) -> None:
        with cls._lock:
            cls._operations = None
