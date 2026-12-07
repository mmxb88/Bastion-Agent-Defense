"""Candidate native SCM adapter, no installer, credentials or default worker."""
import ctypes
from ctypes import wintypes
import os
import re
import sys
from threading import Event
from .service_lifecycle import ServiceLifecycle

START_PENDING, STOP_PENDING, RUNNING, STOPPED = 2, 3, 4, 1


def supervise(admit, shutdown, stop_event, report):
    """Report terminal failure on uncertainty; caller owns resource callbacks."""
    lifecycle = ServiceLifecycle(admit, shutdown)
    exit_code = 1
    try:
        report(START_PENDING, 0)
        if not lifecycle.start():
            raise RuntimeError('admission did not reach running')
        if not stop_event.is_set():
            report(RUNNING, 0)
            stop_event.wait()
        report(STOP_PENDING, 0)
        if lifecycle.stop() is not True or lifecycle.state != 'stopped':
            raise RuntimeError('shutdown did not complete')
        exit_code = 0
    except BaseException:
        if lifecycle.state == 'running':
            try:
                lifecycle.stop()
            except BaseException:
                pass
    report(STOPPED, exit_code)
    return exit_code


def run_scm(name, admit, shutdown):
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

            def report(state, code):
                pending = state in (START_PENDING, STOP_PENDING)
                value = Status(0x10, state, int(state == RUNNING),
                               1066 if code else 0, code,
                               int(pending), 30000 if pending else 0)
                if not status(handle, ctypes.byref(value)):
                    raise ctypes.WinError(ctypes.get_last_error())

            result[0] = supervise(admit, shutdown, stop, report)
        except BaseException:
            result[0] = 1

    table = (Entry * 2)(Entry(name, service_main), Entry(None, main_type()))
    if not dispatch(table):
        raise ctypes.WinError(ctypes.get_last_error())
    return result[0]
