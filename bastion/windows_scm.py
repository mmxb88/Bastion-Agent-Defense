"""Candidate native SCM adapter, no installer, credentials or default worker."""
import ctypes
import math
from ctypes import wintypes
import os
import re
import sys
from threading import Event
from .service_lifecycle import ServiceLifecycle

START_PENDING, STOP_PENDING, RUNNING, STOPPED = 2, 3, 4, 1


def supervise(admit, shutdown, stop_event, report, *, idle=None, interval=30):
    """Report terminal failure on uncertainty; caller owns resource callbacks."""
    if idle is not None and (not callable(idle) or type(interval) not in (int, float)
                             or not math.isfinite(interval) or not .01 <= interval <= 300):
        raise ValueError('invalid idle monitoring configuration')
    lifecycle = ServiceLifecycle(admit, shutdown)
    exit_code = 1
    try:
        report(START_PENDING, 0)
        if not lifecycle.start():
            raise RuntimeError('admission did not reach running')
        if not stop_event.is_set():
            report(RUNNING, 0)
            if idle is None:
                stop_event.wait()
            else:
                while not stop_event.wait(interval):
                    if idle() is not True:
                        raise RuntimeError('idle verification refused')
        report(STOP_PENDING, 0)
        if lifecycle.stop() is not True or lifecycle.state != 'stopped':
            raise RuntimeError('shutdown did not complete')
        exit_code = 0
    except BaseException:
        if lifecycle.state == 'running':
            # Report the transition before cleanup even on idle failure.
            # SCM notification failure must never prevent resource cleanup.
            try:
                report(STOP_PENDING, 0)
            except BaseException:
                pass
            try:
                lifecycle.stop()
            except BaseException:
                pass
    report(STOPPED, exit_code)
    return exit_code


class PendingStatus:
    """Advance checkpoints only when an actual admission/shutdown stage finishes."""

    def __init__(self, wait_hint_ms=120000):
        if type(wait_hint_ms) is not int or not 1000 <= wait_hint_ms <= 180000:
            raise ValueError('invalid SCM wait hint')
        self.wait_hint_ms = wait_hint_ms
        self.state = None
        self.checkpoint = 0

    def report(self, state, code):
        self.state = state
        self.checkpoint = int(state in (START_PENDING, STOP_PENDING))
        return self.values(code)

    def progress(self):
        if self.state not in (START_PENDING, STOP_PENDING):
            return None
        self.checkpoint += 1
        return self.values(0)

    def values(self, code):
        pending = self.state in (START_PENDING, STOP_PENDING)
        return (0x10, self.state, int(self.state == RUNNING),
                1066 if code else 0, code, self.checkpoint,
                self.wait_hint_ms if pending else 0)


def run_scm(name, admit, shutdown, *, bind_progress=None, idle=None, interval=30):
    """Own-process SCM entry; call from the main thread of a dedicated host.

    Callbacks must have bounded admission/shutdown and own partial cleanup.
    No registration, service account provisioning or process token changes.
    """
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', name):
        raise ValueError('invalid service name')
    if not callable(admit) or not callable(shutdown):
        raise TypeError('callbacks required')
    if bind_progress is not None and not callable(bind_progress):
        raise TypeError('progress binder must be callable')
    if idle is not None and (not callable(idle) or type(interval) not in (int, float)
                             or not math.isfinite(interval) or not .01 <= interval <= 300):
        raise ValueError('invalid idle monitoring configuration')
    dword = wintypes.DWORD
    main_type = ctypes.WINFUNCTYPE(None, dword, ctypes.POINTER(wintypes.LPWSTR))
    handler_type = ctypes.WINFUNCTYPE(dword, dword, dword, ctypes.c_void_p, ctypes.c_void_p)

    class Status(ctypes.Structure):
        _fields_ = [(n, dword) for n in ('kind', 'state', 'controls', 'exit',
                                        'specific', 'checkpoint', 'wait_hint')]

    class Entry(ctypes.Structure):
        _fields_ = [('name', wintypes.LPWSTR), ('main', main_type)]

    api = ctypes.WinDLL('advapi32', use_last_error=True)
    register = api.RegisterServiceCtrlHandlerExW
    register.argtypes = [wintypes.LPCWSTR, handler_type, ctypes.c_void_p]
    register.restype = wintypes.HANDLE
    status = api.SetServiceStatus
    status.argtypes = [wintypes.HANDLE, ctypes.POINTER(Status)]
    status.restype = wintypes.BOOL
    dispatch = api.StartServiceCtrlDispatcherW
    dispatch.argtypes = [ctypes.POINTER(Entry)]
    dispatch.restype = wintypes.BOOL
    stop = Event()
    result = [1]

    @handler_type
    def handler(control, event_type, event_data, context):
        if control == 1:  # SERVICE_CONTROL_STOP
            stop.set()
            return 0
        return 0 if control == 4 else 120  # interrogate / not implemented

    @main_type
    def service_main(argc, argv):
        try:
            handle = register(name, handler, None)
            if not handle:
                return

            tracker = PendingStatus()

            def send(values):
                value = Status(*values)
                if not status(handle, ctypes.byref(value)):
                    raise ctypes.WinError(ctypes.get_last_error())

            def report(state, code):
                send(tracker.report(state, code))

            def progress():
                values = tracker.progress()
                if values is not None:
                    send(values)

            if bind_progress is not None:
                bind_progress(progress)
            result[0] = supervise(admit, shutdown, stop, report, idle=idle, interval=interval)
        except BaseException:
            result[0] = 1

    table = (Entry * 2)(Entry(name, service_main), Entry(None, main_type()))
    if not dispatch(table):
        raise ctypes.WinError(ctypes.get_last_error())
    return result[0]
