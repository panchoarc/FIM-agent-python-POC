import os

_STATE_DIR = r"C:\ProgramData\FIM" if os.name == "nt" else "/var/lib/fim"

DEFAULT_CONFIG = {
    "debounce_seconds": 1.0,
    "max_debounce_seconds": 5.0,
    "db_path": os.path.join(_STATE_DIR, "fim_baseline.db"),
    "log_path": os.path.join(_STATE_DIR, "fim_alerts.jsonl"),
    "agent_log_path": os.path.join(_STATE_DIR, "fim_agent.log"),
    "secret_key_path": os.path.join(_STATE_DIR, "fim_secret.key"),
    "policy_path": "policy_os.yaml",
    "syslog_host": None,
    "syslog_port": 514,
    "syslog_tls": False,
    "syslog_client_cert": None,
    "syslog_client_key": None,
    "workers": 2,
    "scheduled_scan_hours": 4.0,
    "max_lock_retries": 5,
}

BASE_EXCLUSIONS = {
    ".tmp",
    ".log",
    ".jsonl",
    ".swp",
    ".lock",
    ".part",
    ".crdownload",
    ".db",
    ".db-journal",
    ".db-wal",
    ".db-shm",
}
