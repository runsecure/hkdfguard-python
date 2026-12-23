"""NativeSessionMemory: the sizing and the working-set calls against a fake kernel32 everywhere, and
on Windows against this very process."""

from __future__ import annotations

import ctypes
import sys
from typing import Any

import pytest
from hkdfguard.native.interop import NativeSessionMemory

KIB = 1024
MIN_ENABLE, MIN_DISABLE, MAX_ENABLE, MAX_DISABLE = 0x1, 0x2, 0x4, 0x8


class FakeKernel32:
    """GetProcessWorkingSetSizeEx and SetProcessWorkingSetSizeEx over a scripted working set,
    refusing, as Windows does, a minimum above the maximum."""

    def __init__(self, minimum: int = 200 * KIB, maximum: int = 1380 * KIB, flags: int = 0, *, get_fails: bool = False,
                 set_fails_on: int | None = None) -> None:
        self.minimum, self.maximum, self.flags = minimum, maximum, flags
        self.get_fails = get_fails
        self.set_fails_on = set_fails_on
        self.sets: list[tuple[int, int, int]] = []

    def GetCurrentProcess(self) -> int:
        return -1

    def GetProcessWorkingSetSizeEx(self, process: int, minimum: Any, maximum: Any, flags: Any) -> int:
        assert process == -1
        if self.get_fails:
            return 0
        minimum._obj.value, maximum._obj.value, flags._obj.value = self.minimum, self.maximum, self.flags
        return 1

    def SetProcessWorkingSetSizeEx(self, process: int, minimum: int, maximum: int, flags: int) -> int:
        assert process == -1
        self.sets.append((minimum, maximum, flags))
        if len(self.sets) == self.set_fails_on or minimum > maximum:
            return 0
        self.minimum, self.maximum, self.flags = minimum, maximum, flags
        return 1


def test_a_session_locks_28_kib_and_the_process_4_kib_once() -> None:
    assert NativeSessionMemory.bytes_for(1) == 32 * KIB
    assert NativeSessionMemory.bytes_for(8) == 4 * KIB + 8 * 28 * KIB  # 228 KiB: the admin guide's default
    assert NativeSessionMemory.bytes_for(64) == 1796 * KIB  # the admin guide's ceiling for SessionMaxSessions


@pytest.mark.parametrize("sessions", [0, -1, 64 + 256 + 1])
def test_a_session_count_outside_the_policy_ceilings_is_refused(sessions: int) -> None:
    with pytest.raises(ValueError, match="sessions must be 1 to 320"):
        NativeSessionMemory.reserve(sessions, _kernel32=FakeKernel32(), _platform="win32")


@pytest.mark.parametrize("sessions", [True, 8.0, "8", None])
def test_a_session_count_that_isnt_an_int_is_refused(sessions: object) -> None:
    with pytest.raises(TypeError):
        NativeSessionMemory.reserve(sessions, _kernel32=FakeKernel32(), _platform="win32")  # type: ignore[arg-type]


def test_the_maximum_is_raised_first_then_the_minimum_both_soft() -> None:
    kernel32 = FakeKernel32(minimum=200 * KIB, maximum=210 * KIB)  # a maximum the raised minimum would pass
    NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")

    more = NativeSessionMemory.bytes_for(8)
    assert kernel32.sets == [(200 * KIB, 210 * KIB + more, MIN_DISABLE | MAX_DISABLE),
                             (200 * KIB + more, 210 * KIB + more, MIN_DISABLE | MAX_DISABLE)]
    assert (kernel32.minimum, kernel32.maximum) == (200 * KIB + more, 210 * KIB + more)


@pytest.mark.parametrize(("reported", "kept"), [
    (0, MIN_DISABLE | MAX_DISABLE),                                  # neither reported: Windows' soft default
    (MIN_DISABLE | MAX_DISABLE, MIN_DISABLE | MAX_DISABLE),
    (MIN_DISABLE | MAX_ENABLE, MIN_DISABLE | MAX_ENABLE),            # a hard maximum the process or its job set is kept
    (MIN_ENABLE | MAX_ENABLE, MIN_ENABLE | MAX_ENABLE),
    (MIN_ENABLE | MIN_DISABLE | MAX_ENABLE, MIN_DISABLE | MAX_ENABLE),  # both bits for one limit: soft
])
def test_each_limit_stays_hard_or_soft_as_it_was(reported: int, kept: int) -> None:
    kernel32 = FakeKernel32(flags=reported)
    NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")
    assert [flags for _, _, flags in kernel32.sets] == [kept, kept]


def test_each_call_adds_to_what_earlier_calls_reserved() -> None:
    kernel32 = FakeKernel32()
    NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")
    NativeSessionMemory.reserve(2, _kernel32=kernel32, _platform="win32")
    assert kernel32.minimum == 200 * KIB + NativeSessionMemory.bytes_for(8) + NativeSessionMemory.bytes_for(2)


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_elsewhere_nothing_is_called(platform: str) -> None:
    kernel32 = FakeKernel32(get_fails=True)
    NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform=platform)
    assert kernel32.sets == []


def test_elsewhere_the_count_is_still_checked() -> None:
    with pytest.raises(ValueError):
        NativeSessionMemory.reserve(0, _platform="linux")


def test_a_working_set_that_cant_be_read_is_an_os_error() -> None:
    kernel32 = FakeKernel32(get_fails=True)
    with pytest.raises(OSError, match="GetProcessWorkingSetSizeEx could not raise the working set"):
        NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")
    assert kernel32.sets == []


def test_a_refused_maximum_changes_nothing() -> None:
    kernel32 = FakeKernel32(set_fails_on=1)
    with pytest.raises(OSError, match="SetProcessWorkingSetSizeEx"):
        NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")
    assert (kernel32.minimum, kernel32.maximum) == (200 * KIB, 1380 * KIB)


def test_a_refused_minimum_puts_the_maximum_back() -> None:
    kernel32 = FakeKernel32(flags=0, set_fails_on=2)
    with pytest.raises(OSError, match="SetProcessWorkingSetSizeEx"):
        NativeSessionMemory.reserve(8, _kernel32=kernel32, _platform="win32")
    assert (kernel32.minimum, kernel32.maximum, kernel32.flags) == (200 * KIB, 1380 * KIB, 0)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only.")
def test_on_windows_this_processs_working_set_is_raised() -> None:
    from hkdfguard.native.interop._session_memory import _windows_kernel32

    kernel32 = _windows_kernel32()

    def working_set() -> tuple[int, int, int]:
        minimum, maximum, flags = ctypes.c_size_t(), ctypes.c_size_t(), ctypes.c_uint32()
        assert kernel32.GetProcessWorkingSetSizeEx(kernel32.GetCurrentProcess(), ctypes.byref(minimum), ctypes.byref(maximum),
                                                   ctypes.byref(flags))
        return minimum.value, maximum.value, flags.value

    before = working_set()
    NativeSessionMemory.reserve(1)
    after = working_set()
    more = NativeSessionMemory.bytes_for(1)
    assert after[:2] == (before[0] + more, before[1] + more)
    assert after[2] & (MIN_DISABLE | MAX_DISABLE) == MIN_DISABLE | MAX_DISABLE
