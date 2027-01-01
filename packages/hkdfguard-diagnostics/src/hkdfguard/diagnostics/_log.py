"""The log messages every HkdfGuard component shares, with the same event ids as every port."""

from __future__ import annotations

import logging
from enum import IntEnum
from typing import Final


class HkdfGuardEventId(IntEnum):
    """The event id of each :class:`HkdfGuardLog` entry - the same number in every port, as .NET's
    EventId. A log record carries it, as a plain ``int``, in its ``event.id`` attribute
    (:attr:`HkdfGuardLog.EVENT_ID_KEY`), read with ``getattr``; compare it with these members to
    filter on one entry."""

    SENSITIVE_OPERATION_LOGGED = 1
    OPERATION_FAILED = 2
    # 3-5 (the refresh loop's key refresh failed, key access suspended and resumed) and 11-13 (the
    # key-file age entries) were removed with what logged them; they are not reused.
    EPHEMERAL_KEY_ROTATED = 6
    EPHEMERAL_KEY_ROTATION_FAILED = 7
    EPHEMERAL_KEY_RETIRED = 8
    EPHEMERAL_KEY_RETIREMENT_FAILED = 9
    ENCRYPTION_BUDGET_WARNING = 10
    EPHEMERAL_KEY_ROTATION_STARTED = 14
    NATIVE_KEY_ACCESS_SUSPENDED = 15
    NATIVE_KEY_ACCESS_RESUMED = 16
    NATIVE_ENCRYPTION_LIMIT_REACHED = 17
    NATIVE_KEY_ROTATION_REQUIRED = 18
    NATIVE_PAYLOAD_EXPIRED = 19
    # 20 and 21 are Java's own. 22 is Java's and Python's; it was 13 in Python, a number .NET had used.
    BACKGROUND_TASK_TERMINATED = 22

    @property
    def event_name(self) -> str:
        """The event's name as .NET and every port write it: ``"OperationFailed"``."""
        return "".join(word.capitalize() for word in self.name.split("_"))


class HkdfGuardLog:
    """Shared log entries. Each carries its event id (:class:`HkdfGuardEventId`) and name as the
    ``event.id`` and ``event.name`` attributes of the log record (``extra``), so a structured handler can
    filter on it exactly as on a .NET EventId. A ``None`` logger is accepted and ignored.

    :meth:`sensitive_operation_logged` is only worth calling while sensitive logging is enabled;
    failures are always worth logging.
    """

    EVENT_ID_KEY: Final = "event.id"
    EVENT_NAME_KEY: Final = "event.name"

    @staticmethod
    def _log(logger: logging.Logger | None, level: int, event_id: HkdfGuardEventId, message: str, *args: object,
             exception: BaseException | None = None) -> None:
        if logger is None or not logger.isEnabledFor(level):
            return
        exc_info = (type(exception), exception, exception.__traceback__) if exception is not None else None
        logger.log(level, message, *args, exc_info=exc_info, stacklevel=3,
                   extra={HkdfGuardLog.EVENT_ID_KEY: int(event_id), HkdfGuardLog.EVENT_NAME_KEY: event_id.event_name})

    @staticmethod
    def sensitive_operation_logged(logger: logging.Logger | None, operation_name: str, name: str | None) -> None:
        """Debug: an operation completed, named for the value it touched."""
        HkdfGuardLog._log(logger, logging.DEBUG, HkdfGuardEventId.SENSITIVE_OPERATION_LOGGED, "%s completed for %s.", operation_name, name)

    @staticmethod
    def operation_failed(logger: logging.Logger | None, operation_name: str, exception: BaseException) -> None:
        """Error: an operation failed."""
        HkdfGuardLog._log(logger, logging.ERROR, HkdfGuardEventId.OPERATION_FAILED, "%s failed.", operation_name, exception=exception)

    @staticmethod
    def ephemeral_key_rotated(logger: logging.Logger | None, key_version: int) -> None:
        """Info: a rotation (scheduled or early) added a fresh ephemeral key, which is now current."""
        HkdfGuardLog._log(logger, logging.INFO, HkdfGuardEventId.EPHEMERAL_KEY_ROTATED, "Ephemeral key rotated: version %d is now current.",
                          key_version)

    @staticmethod
    def ephemeral_key_rotation_failed(logger: logging.Logger | None, key_version: int, exception: BaseException) -> None:
        """Error: a rotation (scheduled or early) could not add a new key; the current version stays in
        use, and the next interval, or the next refused encrypt, tries again."""
        HkdfGuardLog._log(logger, logging.ERROR, HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_FAILED,
                          "Ephemeral key rotation failed; version %d stays current until the next attempt.", key_version,
                          exception=exception)

    @staticmethod
    def ephemeral_key_retired(logger: logging.Logger | None, key_version: int) -> None:
        """Info: a superseded ephemeral key's retention ran out; it has been removed and closed."""
        HkdfGuardLog._log(logger, logging.INFO, HkdfGuardEventId.EPHEMERAL_KEY_RETIRED,
                          "Ephemeral key retired: version %d has been removed and its key zeroed; values encrypted under it no longer decrypt.",
                          key_version)

    @staticmethod
    def ephemeral_key_retirement_failed(logger: logging.Logger | None, key_version: int, exception: BaseException) -> None:
        """Error: a retired ephemeral key was removed from the ring but closing it failed."""
        HkdfGuardLog._log(logger, logging.ERROR, HkdfGuardEventId.EPHEMERAL_KEY_RETIREMENT_FAILED,
                          "Ephemeral key version %d was removed from the ring, but disposing it failed.", key_version, exception=exception)

    @staticmethod
    def encryption_budget_warning(logger: logging.Logger | None, encryption_count: int, encryption_limit: int) -> None:
        """Warning: a managed key crossed the warning threshold of its encryption budget; rotate it before the limit."""
        HkdfGuardLog._log(logger, logging.WARNING, HkdfGuardEventId.ENCRYPTION_BUDGET_WARNING,
                          "This key has performed %d encryptions of its %d limit; rotate it before the limit, when it stops encrypting.",
                          encryption_count, encryption_limit)

    @staticmethod
    def background_task_terminated(logger: logging.Logger | None, task_name: str, consequence: str, exception: BaseException) -> None:
        """Critical: a background task (such as the ephemeral key rotation) stopped unexpectedly and won't run again
        until the process restarts; ``consequence`` says what that means for key access."""
        HkdfGuardLog._log(logger, logging.CRITICAL, HkdfGuardEventId.BACKGROUND_TASK_TERMINATED,
                          "The %s stopped unexpectedly and will not run again until the process restarts. %s", task_name, consequence,
                          exception=exception)


    @staticmethod
    def ephemeral_key_rotation_started(logger: logging.Logger | None, key_version: int, reason: str) -> None:
        """Info: the current ephemeral key refused to encrypt - its encryption budget or the native
        policy's ``encrypt_max_age_seconds`` ran out - so an early rotation has started, ahead of the
        schedule. :meth:`ephemeral_key_rotated` or :meth:`ephemeral_key_rotation_failed` follows."""
        HkdfGuardLog._log(logger, logging.INFO, HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_STARTED,
                          "Early ephemeral key rotation started: version %d can no longer encrypt (%s).", key_version, reason)

    # 15-19: a native key's state, logged by hkdfguard.native's NativeCryptoProvider - once per
    # change, never per call. The native library audits each of these too (native §10).

    @staticmethod
    def native_key_access_suspended(logger: logging.Logger | None, key: str) -> None:
        """Critical: the native library suspended access to a key: it could not refresh it and its
        policy fails closed. Every call fails until a refresh succeeds."""
        HkdfGuardLog._log(logger, logging.CRITICAL, HkdfGuardEventId.NATIVE_KEY_ACCESS_SUSPENDED,
                          "Key access suspended for %s: the native library could not refresh it and its policy fails closed. "
                          "Calls fail until a refresh succeeds; see the native audit log.", key)

    @staticmethod
    def native_key_access_resumed(logger: logging.Logger | None, key: str) -> None:
        """Info: a call under a key the native library had suspended succeeded again."""
        HkdfGuardLog._log(logger, logging.INFO, HkdfGuardEventId.NATIVE_KEY_ACCESS_RESUMED, "Key access resumed for %s.", key)

    @staticmethod
    def native_encryption_limit_reached(logger: logging.Logger | None, key: str) -> None:
        """Error: a native key reached its encryption budget: it no longer encrypts, and still decrypts."""
        HkdfGuardLog._log(logger, logging.ERROR, HkdfGuardEventId.NATIVE_ENCRYPTION_LIMIT_REACHED,
                          "%s has reached its encryption limit: it no longer encrypts; values under it still decrypt.", key)

    @staticmethod
    def native_key_rotation_required(logger: logging.Logger | None, key: str, remedy: str) -> None:
        """Critical: a native key reached the policy's ``[payloads] encrypt_max_age_seconds``: it no
        longer encrypts, and still decrypts."""
        HkdfGuardLog._log(logger, logging.CRITICAL, HkdfGuardEventId.NATIVE_KEY_ROTATION_REQUIRED,
                          "%s has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. %s",
                          key, remedy)

    @staticmethod
    def native_payload_expired(logger: logging.Logger | None, key: str) -> None:
        """Critical: a native key is past the policy's ``[payloads] max_age_seconds``, or dated in the
        future: it neither encrypts nor decrypts."""
        HkdfGuardLog._log(logger, logging.CRITICAL, HkdfGuardEventId.NATIVE_PAYLOAD_EXPIRED,
                          "%s has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.",
                          key)
