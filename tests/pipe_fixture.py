"""Read one readiness line from an owned test child on Windows and POSIX."""
from threading import Event, Thread


def readiness_line(process, timeout=5):
    ready=Event()
    result=[]
    def read():
        try:
            result.append(process.stdout.readline())
        finally:
            ready.set()
    worker=Thread(target=read,daemon=True)
    worker.start()
    try:
        if not ready.wait(timeout):
            raise AssertionError('child not ready')
        if len(result)!=1 or not result[0]:
            raise AssertionError('child exited without readiness')
        return result[0]
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        raise
    finally:
        worker.join(5)
