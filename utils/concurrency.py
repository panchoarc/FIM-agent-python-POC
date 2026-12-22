import heapq
import os
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path


def normalize_path(path: str | Path) -> str:
    """Normaliza sin resolver symlinks/junctions externos."""
    expanded = os.path.expandvars(os.path.expanduser(str(path)))
    abs_path = os.path.abspath(expanded)
    return os.path.normcase(abs_path) if os.name == "nt" else abs_path


class PathLockManager:
    def __init__(self):
        self._locks = weakref.WeakValueDictionary()
        self._guard = threading.Lock()

    @contextmanager
    def acquire(self, path: str):
        with self._guard:
            lock = self._locks.get(path)
            if lock is None:
                lock = threading.Lock()
                self._locks[path] = lock
        with lock:
            yield


class BoundedRetryQueue:
    """Cola prioritaria acotada para reintentar archivos temporalmente bloqueados."""

    def __init__(
        self,
        executor: ThreadPoolExecutor,
        callback,
        stop_event: threading.Event,
        max_size: int = 1000,
    ):
        self._heap: list[tuple[float, str, int, bool]] = []
        self._lock = threading.Lock()
        self._executor = executor
        self._callback = callback
        self._stop = stop_event
        self._max_size = max_size
        threading.Thread(
            target=self._run, name="FIM_RetryScheduler", daemon=True
        ).start()

    def schedule(self, delay: float, path: str, retry: int, ephemeral: bool) -> bool:
        with self._lock:
            if len(self._heap) >= self._max_size:
                return False
            heapq.heappush(
                self._heap, (time.monotonic() + delay, path, retry, ephemeral)
            )
            return True

    def _run(self):
        while not self._stop.wait(0.1):
            now = time.monotonic()
            ready: list[tuple[float, str, int, bool]] = []
            with self._lock:
                while self._heap and self._heap[0][0] <= now:
                    ready.append(heapq.heappop(self._heap))
            for _, path, retry, ephemeral in ready:
                if self._stop.is_set():
                    return
                try:
                    self._executor.submit(self._callback, path, retry, ephemeral)
                except RuntimeError:
                    return
