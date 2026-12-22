import hashlib
import hmac
import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from utils.security import enforce_strict_permissions, ensure_secure_parent


class SecureRotatingHandler(RotatingFileHandler):
    def doRollover(self):
        super().doRollover()
        enforce_strict_permissions(self.baseFilename)
        for i in range(1, self.backupCount + 1):
            rotated = f"{self.baseFilename}.{i}"
            if os.path.exists(rotated):
                enforce_strict_permissions(rotated)


class Alerter:
    _logger = None
    _lock = threading.Lock()
    _log_path = "fim_alerts.jsonl"
    _secret_key: bytes = b""
    _syslog_target: tuple[str, int] | None = None
    _syslog_tls = False
    _syslog_client_cert: tuple[str, str] | None = None
    _last_chain_hash = "0" * 64
    _tamper_reason: str | None = None
    _verbose = False

    _net_queue: queue.Queue[tuple[dict, str]] = queue.Queue(maxsize=5000)
    _net_thread: threading.Thread | None = None
    _stop_event = threading.Event()
    _last_net_err_log = 0.0

    @classmethod
    def configure(
        cls,
        log_path: str,
        secret_key: bytes,
        syslog_host: str | None = None,
        syslog_port: int = 514,
        syslog_tls: bool = False,
        syslog_client_cert: tuple[str, str] | None = None,
        verbose: bool = False,
    ):
        cls._stop_event.clear()
        cls._log_path = log_path
        cls._secret_key = secret_key
        cls._syslog_tls = bool(syslog_tls)
        cls._syslog_client_cert = syslog_client_cert
        cls._verbose = verbose
        if syslog_host:
            cls._syslog_target = (syslog_host, int(syslog_port))
        ensure_secure_parent(log_path)
        cls._recover_last_chain_hash()

        if cls._syslog_target and (cls._net_thread is None or not cls._net_thread.is_alive()):
            cls._net_thread = threading.Thread(
                target=cls._network_worker, name="FIM_SyslogSender", daemon=True
            )
            cls._net_thread.start()

    @classmethod
    def shutdown(cls):
        cls._stop_event.set()
        if cls._net_thread is not None and cls._net_thread.is_alive():
            cls._net_thread.join(timeout=3.0)

    @classmethod
    def _compute_chain_mac(cls, payload: bytes) -> str:
        if cls._secret_key:
            return hmac.new(cls._secret_key, payload, hashlib.sha256).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def _recover_last_chain_hash(cls):
        path = Path(cls._log_path)
        if not path.exists() or path.stat().st_size == 0:
            return
        try:
            with open(path, "rb") as f:
                f.seek(max(0, path.stat().st_size - 8192))
                lines = f.read().decode("utf-8", errors="strict").strip().splitlines()
                for line in reversed(lines):
                    record = json.loads(line)
                    if "chain_hash" in record:
                        recorded_mac = record["chain_hash"]
                        unsigned = {
                            k: v for k, v in record.items() if k != "chain_hash"
                        }
                        expected_mac = cls._compute_chain_mac(
                            json.dumps(
                                unsigned, ensure_ascii=False, sort_keys=True
                            ).encode("utf-8")
                        )
                        if not hmac.compare_digest(recorded_mac, expected_mac):
                            cls._tamper_reason = (
                                "Last alert record failed HMAC-SHA256 verification"
                            )
                        cls._last_chain_hash = recorded_mac
                        return
            cls._tamper_reason = "Alert log non-empty but contains no valid chain_hash"
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            KeyError,
            TypeError,
        ) as e:
            cls._tamper_reason = f"Alert log tail corrupted or truncated: {e}"

    @classmethod
    def _initialize(cls):
        if cls._logger is not None:
            return
        logger = logging.getLogger("FIM_Alerter")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = SecureRotatingHandler(
            cls._log_path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        enforce_strict_permissions(cls._log_path)
        cls._logger = logger

        if cls._tamper_reason:
            reason = cls._tamper_reason
            cls._tamper_reason = None
            cls._write_alert(
                "LOG_TAMPERING_DETECTED", cls._log_path, {"reason": reason}, "CRITICAL"
            )

    @classmethod
    def _log_network_error(cls, err: Exception):
        now = time.monotonic()
        if now - cls._last_net_err_log >= 60.0:
            cls._last_net_err_log = now
            logging.getLogger("FIM_Agent").warning(
                f"Syslog delivery failed (alerts remain queued/saved locally): {err}"
            )

    @classmethod
    def _connect_tls(cls) -> ssl.SSLSocket:
        ctx = ssl.create_default_context()
        if cls._syslog_client_cert:
            ctx.load_cert_chain(*cls._syslog_client_cert)
        raw_sock = socket.create_connection(cls._syslog_target, timeout=3.0)
        return ctx.wrap_socket(raw_sock, server_hostname=cls._syslog_target[0])

    @classmethod
    def _network_worker(cls):
        tls_sock: ssl.SSLSocket | None = None
        backoff = 1.0

        while not cls._stop_event.is_set() or not cls._net_queue.empty():
            try:
                alert, json_line = cls._net_queue.get(timeout=0.3)
            except queue.Empty:
                continue

            msg = f"<134>FIM: {json_line}\n".encode()
            try:
                if cls._syslog_tls:
                    if tls_sock is None:
                        tls_sock = cls._connect_tls()
                    tls_sock.sendall(msg)
                else:
                    if len(msg) > 4096:
                        compact = {
                            **alert,
                            "details": {
                                "truncated": True,
                                "note": "Payload exceeded UDP limit; inspect local log",
                            },
                        }
                        msg = f"<134>FIM: {json.dumps(compact, ensure_ascii=False)}\n".encode()
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                        udp_sock.sendto(msg[:4096], cls._syslog_target)
                backoff = 1.0
            except OSError as e:
                cls._log_network_error(e)
                if tls_sock is not None:
                    try:
                        tls_sock.close()
                    except OSError:
                        pass
                    tls_sock = None
                if cls._stop_event.is_set():
                    break
                try:
                    cls._net_queue.put_nowait((alert, json_line))
                except queue.Full:
                    pass
                cls._stop_event.wait(backoff)
                backoff = min(30.0, backoff * 2.0)

        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass

    @classmethod
    def _write_alert(
        cls, event_type: str, target_path: str, details: dict, severity: str
    ):
        alert = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "severity": severity,
            "event": event_type,
            "target": target_path,
            "details": details,
            "prev_hash": cls._last_chain_hash,
        }
        payload = json.dumps(alert, ensure_ascii=False, sort_keys=True).encode("utf-8")
        cls._last_chain_hash = cls._compute_chain_mac(payload)
        alert["chain_hash"] = cls._last_chain_hash

        json_line = json.dumps(alert, ensure_ascii=False)
        cls._logger.info(json_line)

        if cls._verbose:
            print("".join(ch for ch in json_line if ch.isprintable()))

        if cls._syslog_target:
            try:
                cls._net_queue.put_nowait((alert, json_line))
            except queue.Full:
                cls._log_network_error(RuntimeError("Remote syslog queue full"))

    @classmethod
    def emit(
        cls, event_type: str, target_path: str, details: dict, severity: str = "HIGH"
    ):
        with cls._lock:
            cls._initialize()
            cls._write_alert(event_type, target_path, details, severity)
