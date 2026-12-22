import contextlib
import logging
import os
import platform
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from watchdog.observers import Observer

from collectors.file_watcher import DebouncedEventDispatcher
from collectors.sysmon_watcher import SysmonRegistryWatcher
from config.loader import RuntimeConfig
from core.analyzer import FileInspector
from core.reconciler import ReconciliationEngine
from core.updater import SecureAutoUpdater
from sinks.alerter import Alerter
from sinks.database import BaselineDB
from utils.concurrency import BoundedRetryQueue, PathLockManager
from utils.security import SecretManager, is_reparse_point


class FIMOrchestrator:
    """Orquesta el ciclo de vida de los recolectores, el motor de reconciliación y las salidas."""

    def __init__(
        self, runtime_cfg: RuntimeConfig, log: logging.Logger, verbose: bool = False
    ):
        self.runtime_cfg = runtime_cfg
        self.cfg = runtime_cfg.settings
        self.log = log
        self.verbose = verbose
        self._active_watches: dict = {}
        self._denied_logged: set[str] = set()

    def _sync_watches(self, observer: Observer, dispatcher: DebouncedEventDispatcher):
        for folder, rec in self.runtime_cfg.wd_paths.items():
            watch = self._active_watches.get(folder)
            exists = os.path.isdir(folder) and not is_reparse_point(folder)
            if not exists and watch is not None:
                with contextlib.suppress(OSError, KeyError, RuntimeError):
                    observer.unschedule(watch)
                del self._active_watches[folder]
            elif exists and watch is None:
                try:
                    os.listdir(folder)
                    self._active_watches[folder] = observer.schedule(
                        dispatcher, folder, recursive=rec
                    )
                    self._denied_logged.discard(folder)
                    self.log.info(f"Watching: {folder} (Recursive: {rec})")
                except PermissionError:
                    if folder not in self._denied_logged:
                        self._denied_logged.add(folder)
                        self.log.warning(f"Access denied: {folder}")

    def run(self, stop_event: threading.Event):
        secret_key = SecretManager.load_secret_key(self.cfg.secret_key_path)

        client_cert = (
            (self.cfg.syslog_client_cert, self.cfg.syslog_client_key)
            if self.cfg.syslog_client_cert and self.cfg.syslog_client_key
            else None
        )
        Alerter.configure(
            self.cfg.log_path,
            secret_key=secret_key,
            syslog_host=self.cfg.syslog_host,
            syslog_port=self.cfg.syslog_port,
            syslog_tls=self.cfg.syslog_tls,
            syslog_client_cert=client_cert,
            verbose=self.verbose,
        )

        db = BaselineDB(self.cfg.db_path, secret_key)
        inspector = FileInspector(
            self.runtime_cfg.exclusions, strict_dirs=self.runtime_cfg.strict_dirs
        )
        locks = PathLockManager()

        reconciler = ReconciliationEngine(
            db=db,
            inspector=inspector,
            locks=locks,
            exact_targets=self.runtime_cfg.exact_targets,
            watched_dirs=self.runtime_cfg.watched_dirs,
            internal_files=self.runtime_cfg.internal_files,
            excluded_paths=self.runtime_cfg.excluded_paths,
            max_retries=self.cfg.max_lock_retries,
        )

        executor = ThreadPoolExecutor(max_workers=self.cfg.workers)
        retry_queue = BoundedRetryQueue(
            executor, reconciler.handle_realtime_event, stop_event, max_size=1000
        )
        reconciler.attach_retry_queue(retry_queue)

        dispatcher = DebouncedEventDispatcher(
            executor=executor,
            callback=reconciler.handle_realtime_event,
            inspector=inspector,
            exact_targets=self.runtime_cfg.exact_targets,
            watched_dirs=self.runtime_cfg.watched_dirs,
            internal_files=self.runtime_cfg.internal_files,
            excluded_paths=self.runtime_cfg.excluded_paths,
            wait_sec=self.cfg.debounce_seconds,
            max_wait_sec=self.cfg.max_debounce_seconds,
            stop_event=stop_event,
        )

        sysmon_reg_watcher = SysmonRegistryWatcher()
        observer = Observer()

        try:
            self.log.info("Reconciling initial baseline...")
            reconciler.audit_and_reconcile(startup=True)

            if stop_event.is_set():
                return

            sysmon_reg_watcher.start(stop_event, self.log)
            self._sync_watches(observer, dispatcher)

            if not self._active_watches:
                self.log.error("No accessible paths to watch. Stopping engine cleanly.")
                return

            def maintenance_loop():
                scan_interval = max(60, int(self.cfg.scheduled_scan_hours * 3600))
                last_scan = time.monotonic()
                while not stop_event.wait(1.0):
                    try:
                        self._sync_watches(observer, dispatcher)
                        if time.monotonic() - last_scan >= scan_interval:
                            last_scan = time.monotonic()
                            reconciler.audit_and_reconcile(startup=False)
                            if self.cfg.syslog_host:
                                Alerter.emit(
                                    "AGENT_HEARTBEAT",
                                    platform.node(),
                                    {"status": "healthy"},
                                    "INFO",
                                )
                    except Exception as exc:
                        self.log.exception(
                            f"Error en ciclo de mantenimiento (reintentando): {exc}"
                        )

            threading.Thread(
                target=maintenance_loop, name="FIM_Maintenance", daemon=True
            ).start()

            if self.runtime_cfg.updater.enabled:
                updater = SecureAutoUpdater(
                    manifest_url=self.runtime_cfg.updater.manifest_url,
                    staging_dir=Path(self.cfg.db_path).resolve().parent,
                    trust_store_path=self.runtime_cfg.trust_store_path,
                    stop_event=stop_event,
                    log=self.log,
                    check_interval_hours=self.runtime_cfg.updater.check_interval_hours,
                    enabled=True,
                )

                if updater.enabled:

                    def updater_loop():
                        while not stop_event.wait(updater.check_interval_sec):
                            try:
                                updater.check_and_apply()
                            except Exception as exc:
                                self.log.warning(f"Auto-update check failed: {exc}")

                    threading.Thread(
                        target=updater_loop, name="FIM_AutoUpdater", daemon=True
                    ).start()

            observer.start()
            self.log.info("FIM Agent active.")
            while not stop_event.is_set():
                stop_event.wait(1.0)
        finally:
            self.log.info("Shutting down cleanly...")
            stop_event.set()
            if observer.is_alive():
                observer.stop()
            sysmon_reg_watcher.stop()
            dispatcher.flush_all()
            executor.shutdown(wait=True)
            if observer.is_alive():
                observer.join(timeout=5.0)
            Alerter.shutdown()
            db.close()
            self.log.info("FIM Agent stopped cleanly.")
