import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from watchdog.events import FileSystemEventHandler

from core.analyzer import FileInspector
from sinks.alerter import Alerter
from utils.concurrency import normalize_path
from utils.security import is_reparse_point


class DebouncedEventDispatcher(FileSystemEventHandler):
    """Planificador de eventos con protección OOM y reserva prioritaria garantizada para rutas críticas."""

    MAX_PENDING = 20000
    RESERVED_CRITICAL_SLOTS = 2000

    def __init__(
        self,
        executor: ThreadPoolExecutor,
        callback,
        inspector: FileInspector,
        exact_targets: frozenset[str],
        watched_dirs: frozenset[str],
        internal_files: frozenset[str],
        excluded_paths: frozenset[str],
        wait_sec: float,
        max_wait_sec: float,
        stop_event: threading.Event,
    ):
        self.executor = executor
        self.callback = callback
        self.inspector = inspector
        self.exact_targets = frozenset(os.path.normcase(p) for p in exact_targets)
        self.watched_dirs = frozenset(os.path.normcase(d) for d in watched_dirs)
        self.internal_files = frozenset(os.path.normcase(f) for f in internal_files)
        self.excluded_paths = frozenset(os.path.normcase(e) for e in excluded_paths)
        self.wait_sec = wait_sec
        self.max_wait_sec = max_wait_sec
        self.stop_event = stop_event

        self._state: dict[str, dict] = {}
        self._cond = threading.Condition()
        self._overflow_warned = False
        self._scheduler_thread = threading.Thread(
            target=self._run_scheduler, name="FIM_DebounceScheduler", daemon=True
        )
        self._scheduler_thread.start()

    @staticmethod
    def _strip_ntfs_ads(norm_path: str) -> str:
        if os.name == "nt" and len(norm_path) > 2 and ":" in norm_path[2:]:
            return norm_path[:2] + norm_path[2:].split(":", 1)[0]
        return norm_path

    @staticmethod
    def _matches_dir(norm_path: str, base_dir: str) -> bool:
        p_norm = os.path.normcase(norm_path)
        clean_dir = os.path.normcase(base_dir).rstrip(os.sep) or os.sep
        if p_norm == clean_dir:
            return True
        prefix = clean_dir if clean_dir == os.sep else clean_dir + os.sep
        return p_norm.startswith(prefix)

    def _is_user_excluded(self, norm_path: str) -> bool:
        if self.inspector.is_in_strict_dir(norm_path):
            return False
        return any(self._matches_dir(norm_path, ex) for ex in self.excluded_paths)

    def _in_scope(self, norm_path: str) -> bool:
        p_norm = os.path.normcase(norm_path)
        if p_norm in self.internal_files:
            return False
        if self._is_user_excluded(p_norm):
            return False
        return p_norm in self.exact_targets or any(
            self._matches_dir(p_norm, d) for d in self.watched_dirs
        )

    def _is_high_priority(self, norm_path: str) -> bool:
        p_norm = os.path.normcase(norm_path)
        return p_norm in self.exact_targets or self.inspector.is_in_strict_dir(p_norm)

    def _run_scheduler(self):
        while not self.stop_event.is_set():
            ready = []
            with self._cond:
                while not self._state and not self.stop_event.is_set():
                    self._cond.wait(timeout=1.0)

                if self.stop_event.is_set():
                    break

                now = time.monotonic()
                next_wake = now + self.wait_sec

                for path, meta in list(self._state.items()):
                    due = min(
                        meta["last_seen"] + self.wait_sec,
                        meta["first_seen"] + self.max_wait_sec,
                    )
                    if now >= due:
                        ready.append((path, meta["created"] and meta["deleted"]))
                        del self._state[path]
                    elif due < next_wake:
                        next_wake = due

                if (
                    len(self._state)
                    < (self.MAX_PENDING - self.RESERVED_CRITICAL_SLOTS) // 2
                ):
                    self._overflow_warned = False

                if not ready:
                    self._cond.wait(timeout=max(0.02, next_wake - time.monotonic()))

            for path, is_ephemeral in ready:
                if self.stop_event.is_set():
                    return
                try:
                    self.executor.submit(self.callback, path, 0, is_ephemeral)
                except RuntimeError:
                    return

    def _schedule_file(
        self, path_str: str, is_create: bool = False, is_delete: bool = False
    ):
        norm_path = self._strip_ntfs_ads(normalize_path(path_str))
        if not self._in_scope(norm_path):
            return
        is_critical = self._is_high_priority(norm_path)
        if (
            not self.inspector.is_in_strict_dir(norm_path)
            and os.path.splitext(norm_path)[1].lower() in self.inspector.excluded_exts
        ):
            return

        now = time.monotonic()
        emit_overflow = False

        with self._cond:
            meta = self._state.get(norm_path)
            if not meta:
                soft_limit = self.MAX_PENDING - self.RESERVED_CRITICAL_SLOTS
                cap = self.MAX_PENDING if is_critical else soft_limit
                if len(self._state) >= cap:
                    if not self._overflow_warned:
                        self._overflow_warned = True
                        emit_overflow = True
                    else:
                        return
                else:
                    self._state[norm_path] = {
                        "first_seen": now,
                        "last_seen": now,
                        "created": is_create,
                        "deleted": is_delete,
                    }
                    self._cond.notify()
            else:
                meta["last_seen"] = now
                if is_create:
                    meta["created"] = True
                if is_delete:
                    meta["deleted"] = True
                self._cond.notify()

        if emit_overflow:
            Alerter.emit(
                "EVENT_STORM_OVERFLOW",
                norm_path,
                {
                    "reason": "Pending queue reached throttle threshold; dropping non-critical noise"
                },
                severity="HIGH",
            )

    def _schedule_directory_tree(self, dir_path_str: str, is_create: bool = False):
        if is_reparse_point(dir_path_str):
            return
        norm_root = normalize_path(dir_path_str)
        if self._is_user_excluded(norm_root):
            return

        stack = [dir_path_str]
        while stack:
            current = stack.pop()
            if is_reparse_point(current):
                continue
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if entry.is_symlink() or is_reparse_point(entry.path):
                            continue
                        norm_entry = normalize_path(entry.path)
                        if self._is_user_excluded(norm_entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            self._schedule_file(entry.path, is_create=is_create)
            except OSError:
                pass

    def flush_all(self):
        with self._cond:
            items = list(self._state.items())
            self._state.clear()
            self._cond.notify_all()
        for path, meta in items:
            try:
                self.executor.submit(
                    self.callback, path, 0, meta["created"] and meta["deleted"]
                )
            except RuntimeError:
                break

    def on_created(self, event):
        if event.is_directory:
            self._schedule_directory_tree(event.src_path, is_create=True)
        else:
            self._schedule_file(event.src_path, is_create=True)

    def on_modified(self, event):
        if not event.is_directory:
            self._schedule_file(event.src_path)

    def on_deleted(self, event):
        if event.is_directory:
            norm_dir = normalize_path(event.src_path)
            if norm_dir in self.watched_dirs:
                Alerter.emit(
                    "WATCHED_DIRECTORY_DELETED",
                    norm_dir,
                    {"reason": "Root monitored directory removed"},
                    "CRITICAL",
                )
            elif self._in_scope(norm_dir):
                Alerter.emit(
                    "SUBDIRECTORY_DELETED",
                    norm_dir,
                    {"reason": "Monitored subdirectory removed"},
                    "HIGH",
                )
        else:
            self._schedule_file(event.src_path, is_delete=True)

    def on_moved(self, event):
        if event.is_directory:
            norm_src = normalize_path(event.src_path)
            if norm_src in self.watched_dirs:
                Alerter.emit(
                    "WATCHED_DIRECTORY_MOVED",
                    norm_src,
                    {"dest": event.dest_path},
                    "CRITICAL",
                )
            elif self._in_scope(norm_src):
                Alerter.emit(
                    "SUBDIRECTORY_MOVED",
                    norm_src,
                    {"dest": event.dest_path},
                    "HIGH",
                )
            self._schedule_directory_tree(event.dest_path, is_create=True)
        else:
            self._schedule_file(event.src_path, is_delete=True)
            self._schedule_file(event.dest_path, is_create=True)
