import hashlib
import json
import os
from pathlib import Path

from core.analyzer import FileInspector, FileLockedError
from core.attributor import ProcessAttributor
from core.evaluator import ChangeEvaluator
from sinks.alerter import Alerter
from sinks.database import BaselineDB
from utils.concurrency import BoundedRetryQueue, PathLockManager, normalize_path
from utils.security import is_reparse_point


class ReconciliationEngine:
    """Compara el estado actual del sistema de archivos contra la línea base criptográfica."""

    def __init__(
        self,
        db: BaselineDB,
        inspector: FileInspector,
        locks: PathLockManager,
        exact_targets: frozenset[str],
        watched_dirs: frozenset[str],
        internal_files: frozenset[str],
        excluded_paths: frozenset[str],
        max_retries: int,
    ):
        self.db = db
        self.inspector = inspector
        self.locks = locks
        self.exact_targets = frozenset(os.path.normcase(p) for p in exact_targets)
        self.watched_dirs = frozenset(os.path.normcase(d) for d in watched_dirs)
        self.internal_files = frozenset(os.path.normcase(f) for f in internal_files)
        self.excluded_paths = frozenset(os.path.normcase(e) for e in excluded_paths)
        self.max_retries = max_retries
        self.retry_queue: BoundedRetryQueue | None = None

    def attach_retry_queue(self, retry_queue: BoundedRetryQueue):
        self.retry_queue = retry_queue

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

    def handle_realtime_event(self, path: str, retry: int, ephemeral: bool):
        norm_path = normalize_path(path)
        if is_reparse_point(norm_path) or self._is_user_excluded(norm_path):
            return

        with self.locks.acquire(norm_path):
            prev = self.db.get(norm_path)
            try:
                curr = self.inspector.inspect(norm_path)
            except FileLockedError:
                if (
                    self.retry_queue
                    and retry < self.max_retries
                    and self.retry_queue.schedule(0.4, norm_path, retry + 1, ephemeral)
                ):
                    return
                Alerter.emit(
                    "FILE_LOCKED_TIMEOUT", norm_path, {"retries": retry}, "MEDIUM"
                )
                return

            if not prev and not curr and ephemeral:
                Alerter.emit(
                    "EPHEMERAL_FILE_ACTIVITY",
                    norm_path,
                    {
                        "attribution": ProcessAttributor.get_attribution(
                            norm_path, "FILE_CREATED"
                        )
                    },
                    "HIGH",
                )
            elif prev and not curr:
                try:
                    exists = Path(norm_path).exists()
                except PermissionError:
                    exists = True
                if not exists:
                    Alerter.emit(
                        "FILE_DELETED",
                        norm_path,
                        {
                            "previous_sha256": prev.sha256,
                            "attribution": ProcessAttributor.get_attribution(
                                norm_path, "FILE_DELETED"
                            ),
                        },
                        "HIGH",
                    )
                    self.db.delete(norm_path)
            elif not prev and curr:
                details = {
                    "sha256": curr.sha256,
                    "entropy": curr.entropy,
                    "ads": curr.ads_streams,
                    "attribution": ProcessAttributor.get_attribution(
                        norm_path, "FILE_CREATED"
                    ),
                }
                if curr.lines:
                    details["preview"] = curr.lines[:10]
                Alerter.emit(
                    "FILE_CREATED",
                    norm_path,
                    details,
                    "CRITICAL"
                    if curr.entropy > ChangeEvaluator.ENTROPY_THRESHOLD
                    else "HIGH",
                )
                self.db.upsert(norm_path, **curr.to_db_kwargs())
            elif prev and curr:
                changes, sev = ChangeEvaluator.evaluate(prev, curr)
                if changes:
                    changes["attribution"] = ProcessAttributor.get_attribution(
                        norm_path, "FILE_MODIFIED"
                    )
                    Alerter.emit("FILE_MODIFIED", norm_path, changes, sev)
                    self.db.upsert(norm_path, **curr.to_db_kwargs())

    def audit_and_reconcile(self, startup: bool = True):
        seen: set[str] = set()
        inaccessible_roots: set[str] = set()
        tracked_paths = self.db.get_all_tracked_paths()

        def check_file(norm_path: str, force_full_hash: bool = False):
            p_norm = normalize_path(norm_path)
            if (
                p_norm in self.internal_files
                or is_reparse_point(p_norm)
                or self._is_user_excluded(p_norm)
            ):
                return
            seen.add(p_norm)
            with self.locks.acquire(p_norm):
                prev = self.db.get(p_norm) if p_norm in tracked_paths else None
                try:
                    cached = None if force_full_hash else prev
                    data = self.inspector.inspect(p_norm, cached_meta=cached)
                except FileLockedError:
                    return
                if not data or data.unchanged:
                    return

                if not prev:
                    self.db.upsert(p_norm, **data.to_db_kwargs())
                    if not startup:
                        Alerter.emit(
                            "OFFLINE_FILE_CREATED",
                            p_norm,
                            {
                                "sha256": data.sha256,
                                "entropy": data.entropy,
                                "ads": data.ads_streams,
                            },
                            "HIGH",
                        )
                    return

                changes, sev = ChangeEvaluator.evaluate(prev, data)
                if changes:
                    Alerter.emit("OFFLINE_CHANGE_DETECTED", p_norm, changes, sev)
                    self.db.upsert(p_norm, **data.to_db_kwargs())

        for t in self.exact_targets:
            try:
                is_file = Path(t).is_file()
            except PermissionError:
                inaccessible_roots.add(normalize_path(t))
                continue
            if is_file and not is_reparse_point(t):
                check_file(t, force_full_hash=True)

        for d in self.watched_dirs:
            if is_reparse_point(d) or self._is_user_excluded(d):
                continue

            dir_ads = self.inspector.enumerate_ntfs_ads(d)
            dir_key = f"DIR_ADS::{d}"
            prev_dir = self.db.get(dir_key)
            ads_hash = hashlib.sha256(
                json.dumps(dir_ads, sort_keys=True).encode()
            ).hexdigest()

            if not prev_dir:
                if dir_ads:
                    self.db.upsert(
                        dir_key, ads_hash, 0, len(dir_ads), ads_streams=dir_ads
                    )
                    Alerter.emit(
                        "DIRECTORY_NTFS_ADS_DETECTED",
                        d,
                        {"ads_streams": dir_ads},
                        "CRITICAL",
                    )
            elif prev_dir.sha256 != ads_hash:
                Alerter.emit(
                    "DIRECTORY_NTFS_ADS_MODIFIED",
                    d,
                    {"before": prev_dir.ads_streams, "after": dir_ads},
                    "CRITICAL",
                )
                if dir_ads:
                    self.db.upsert(
                        dir_key, ads_hash, 0, len(dir_ads), ads_streams=dir_ads
                    )
                else:
                    self.db.delete(dir_key)

            stack = [d]
            while stack:
                curr_dir = stack.pop()
                if is_reparse_point(curr_dir):
                    continue
                norm_curr = normalize_path(curr_dir)
                if self._is_user_excluded(norm_curr):
                    continue
                try:
                    with os.scandir(curr_dir) as it:
                        for entry in it:
                            if entry.is_symlink() or is_reparse_point(entry.path):
                                continue
                            norm_entry = normalize_path(entry.path)
                            if self._is_user_excluded(norm_entry):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                check_file(norm_entry, force_full_hash=False)
                except PermissionError:
                    inaccessible_roots.add(norm_curr)
                except OSError:
                    pass

        for db_path in tracked_paths - seen:
            norm_db = normalize_path(db_path)
            if self._is_user_excluded(norm_db):
                continue
            if any(self._matches_dir(norm_db, bad) for bad in inaccessible_roots):
                continue
            if norm_db in self.exact_targets or any(
                self._matches_dir(norm_db, d) for d in self.watched_dirs
            ):
                with self.locks.acquire(norm_db):
                    prev = self.db.get(norm_db)
                    if not prev:
                        continue
                    try:
                        exists = Path(norm_db).exists()
                    except PermissionError:
                        exists = True
                    if not exists:
                        Alerter.emit(
                            "OFFLINE_FILE_DELETED",
                            norm_db,
                            {"previous_sha256": prev.sha256},
                            "HIGH",
                        )
                        self.db.delete(norm_db)
