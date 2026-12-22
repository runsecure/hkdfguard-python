"""L1: TrustedFile's Windows checks call kernel32 loaded from System32 only, never by a search that
starts in python.exe's folder, where a planted copy would answer them."""

from __future__ import annotations

import ctypes
from typing import Any

import pytest
from hkdfguard.securefile import _win32


def test_kernel32_is_loaded_from_system32_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    class _Library:
        def __getattr__(self, name: str) -> Any:
            return type("_Function", (), {})()

    def record(*args: Any, **kwargs: Any) -> object:
        calls.append((args, kwargs))
        return _Library()

    monkeypatch.setattr(ctypes, "WinDLL", record, raising=False)
    _win32._kernel32.__wrapped__()
    [(args, kwargs)] = calls
    assert args == ("kernel32.dll",)
    assert kwargs["winmode"] == _win32.LOAD_LIBRARY_SEARCH_SYSTEM32
