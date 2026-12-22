import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
import threading

from core.models import FileSnapshot
from sinks.alerter import Alerter
from utils.security import enforce_strict_permissions, ensure_secure_parent


class TamperedRecordError(Exception):
    pass


class BaselineDB:
    def __init__(self, db_path: str, secret_key: bytes):
        self.db_path = db_path
        ensure_secure_parent(db_path)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA cache_size = -2000;")
        self.conn.execute("PRAGMA temp_store = MEMORY;")
        self._protect_db_files()

        self.lock = threading.Lock()
        self.secret_key = secret_key
        self._init_schema()

    def _protect_db_files(self):
        for suffix in ("", "-wal", "-shm"):
            target = f"{self.db_path}{suffix}"
            if os.path.exists(target):
                enforce_strict_permissions(target)

    def _sign(self, *fields) -> str:
        payload = "|".join(str(f) for f in fields).encode("utf-8")
        return hmac.new(self.secret_key, payload, hashlib.sha256).hexdigest()

    def _init_schema(self):
        canary = hmac.new(self.secret_key, b"FIM_CANARY", hashlib.sha256).hexdigest()
        with self.lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS files (
                    path TEXT PRIMARY KEY, sha256 TEXT, permissions INTEGER,
                    size INTEGER, mtime_ns INTEGER, text_content TEXT,
                    ads_streams TEXT, hmac_signature TEXT
                );
                CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT);
            """)
            row = self.conn.execute(
                "SELECT value FROM metadata WHERE key = 'canary'"
            ).fetchone()
            if not row:
                self.conn.execute(
                    "INSERT INTO metadata VALUES ('canary', ?)", (canary,)
                )
            elif not hmac.compare_digest(row[0], canary):
                Alerter.emit(
                    "HMAC_KEY_MISMATCH",
                    self.db_path,
                    {"reason": "Key does not match DB"},
                    "CRITICAL",
                )
            self.conn.commit()
            self._protect_db_files()

    def _row_to_snapshot(self, path: str, row: tuple) -> FileSnapshot:
        sha256, perms, size, mtime_ns, text_json, ads_json, sig = row
        expected = self._sign(
            path, sha256, perms, size, mtime_ns, text_json, ads_json or ""
        )
        if not hmac.compare_digest(sig or "", expected):
            Alerter.emit(
                "DATABASE_TAMPERING_DETECTED",
                path,
                {"reason": "HMAC mismatch; record rejected"},
                "CRITICAL",
            )
            raise TamperedRecordError(path)

        return FileSnapshot(
            sha256=sha256,
            permissions=perms,
            size=size,
            mtime_ns=mtime_ns,
            lines=json.loads(text_json) if text_json else None,
            ads_streams=json.loads(ads_json) if ads_json else {},
        )

    def get(self, path: str) -> FileSnapshot | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT sha256, permissions, size, mtime_ns, text_content, ads_streams, hmac_signature FROM files WHERE path = ?",
                (path,),
            ).fetchone()
        if not row:
            return None
        try:
            return self._row_to_snapshot(path, row)
        except TamperedRecordError:
            return None

    def get_all_tracked_paths(self) -> set[str]:
        """Devuelve solo las rutas registradas para evitar picos de RAM en auditorías grandes."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT path FROM files WHERE path NOT LIKE 'REG::%' AND path NOT LIKE 'DIR_ADS::%'"
            ).fetchall()
        return {row[0] for row in rows}

    def get_all_file_snapshots(self) -> dict[str, FileSnapshot]:
        """Mantiene compatibilidad si otro módulo lo invoca, descartando filas alteradas."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT path, sha256, permissions, size, mtime_ns, text_content, ads_streams, hmac_signature "
                "FROM files WHERE path NOT LIKE 'REG::%' AND path NOT LIKE 'DIR_ADS::%'"
            ).fetchall()
        result: dict[str, FileSnapshot] = {}
        for row in rows:
            with contextlib.suppress(TamperedRecordError):
                result[row[0]] = self._row_to_snapshot(row[0], row[1:])
        return result

    def upsert(
        self,
        path: str,
        sha256: str,
        permissions: int,
        size: int,
        mtime_ns: int = 0,
        lines=None,
        ads_streams=None,
    ):
        text_json = json.dumps(lines, ensure_ascii=False) if lines is not None else ""
        ads_json = json.dumps(ads_streams, sort_keys=True) if ads_streams else ""
        sig = self._sign(path, sha256, permissions, size, mtime_ns, text_json, ads_json)

        with self.lock:
            self.conn.execute(
                """INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(path) DO UPDATE SET
                   sha256=excluded.sha256, permissions=excluded.permissions, size=excluded.size,
                   mtime_ns=excluded.mtime_ns, text_content=excluded.text_content,
                   ads_streams=excluded.ads_streams, hmac_signature=excluded.hmac_signature""",
                (path, sha256, permissions, size, mtime_ns, text_json, ads_json, sig),
            )
            self.conn.commit()
            self._protect_db_files()

    def delete(self, path: str):
        with self.lock:
            self.conn.execute("DELETE FROM files WHERE path = ?", (path,))
            self.conn.commit()

    def close(self):
        with self.lock:
            try:
                with contextlib.suppress(sqlite3.Error):
                    self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    self.conn.commit()
            finally:
                self.conn.close()
