"""L1: the certificate store's Windows calls go through kernel32 loaded from System32 only."""

from __future__ import annotations

import ctypes
from typing import Any

import pytest
from hkdfguard.options.certificate import _win32


def test_kernel32_is_loaded_from_system32_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def record(*args: Any, **kwargs: Any) -> object:
        calls.append((args, kwargs))
        return object()

    monkeypatch.setattr(ctypes, "WinDLL", record, raising=False)
    _win32.kernel32.__wrapped__()
    [(args, kwargs)] = calls
    assert args == ("kernel32.dll",)
    assert kwargs["winmode"] == _win32.LOAD_LIBRARY_SEARCH_SYSTEM32
