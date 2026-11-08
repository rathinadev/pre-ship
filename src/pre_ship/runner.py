import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .errors import UserError

_active = set()
_lock = threading.Lock()


def _signal(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _kill(proc):
    _signal(proc)
    proc.communicate()


def terminate_all():
    with _lock:
        procs = list(_active)
    for proc in procs:
        _signal(proc)


def run(cmd, cwd=None, timeout=60, env=None):
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", start_new_session=True,
        )
    except FileNotFoundError:
        raise UserError(f"'{cmd[0]}' isn't installed on this machine.") from None
    with _lock:
        _active.add(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        raise UserError(f"'{cmd[0]}' took longer than {timeout} seconds and was stopped.") from None
    except BaseException:
        _kill(proc)
        raise
    finally:
        with _lock:
            _active.discard(proc)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


class Status:
    def __init__(self, names, stream=None, label="scanning"):
        self.label = label
        self.stream = stream or sys.stderr
        self.live = self.stream.isatty()
        self.started = {name: time.monotonic() for name in names}
        self.done = {}
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        if self.live:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self._thread:
            self._thread.join()
        if self.live:
            self.stream.write("\r\x1b[K")
            self.stream.flush()

    def finish(self, name):
        self.done[name] = time.monotonic() - self.started[name]

    def _loop(self):
        while not self._stop.wait(0.5):
            now = time.monotonic()
            parts = [
                f"{name} done {self.done[name]:.0f}s" if name in self.done else f"{name} {now - start:.0f}s"
                for name, start in self.started.items()
            ]
            self.stream.write(f"\r\x1b[K  {self.label}: " + " · ".join(parts))
            self.stream.flush()


def run_all(jobs, stream=None):
    results = {}
    with Status([name for name, _ in jobs], stream) as status, ThreadPoolExecutor(max_workers=len(jobs)) as pool:

        def work(name, job):
            try:
                return job()
            finally:
                status.finish(name)

        futures = {name: pool.submit(work, name, job) for name, job in jobs}
        try:
            for name, future in futures.items():
                results[name] = future.result()
        except KeyboardInterrupt:
            terminate_all()
            raise
    return results
