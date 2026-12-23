import os
import sys

os.environ["PYTHONSAFEPATH"] = "1"
_cwd = os.path.abspath(os.getcwd())
sys.path = [p for p in sys.path if p not in ("", ".") and os.path.abspath(p) != _cwd]

if not getattr(sys, "frozen", False) and "__compiled__" not in globals():
    _app_dir = os.path.dirname(os.path.abspath(__file__))
    if _app_dir not in sys.path:
        sys.path.insert(0, _app_dir)

import argparse
import logging
import platform
import shutil
import threading

import utils.security as sec_utils
from config.loader import validate_and_load_config
from core.attributor import ProcessAttributor
from core.orchestrator import FIMOrchestrator
from core.service import run_with_os_lifecycle
from sinks.alerter import SecureRotatingHandler
from utils.security import enforce_strict_permissions, ensure_secure_parent
from version import __version__


def setup_agent_logger(log_path: str, verbose: bool) -> logging.Logger:
    ensure_secure_parent(log_path)
    logger = logging.getLogger("FIM_Agent")
    logger.setLevel(logging.INFO)
    fh = SecureRotatingHandler(
        log_path, maxBytes=10 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)
    enforce_strict_permissions(log_path)
    if verbose:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(sh)
    return logger


def run_diagnostics(runtime_cfg, log: logging.Logger):
    log.info(f"OS: {platform.system()} ({platform.release()})")
    if platform.system() == "Windows":
        _, err = ProcessAttributor.query_sysmon_native(
            "*[System[(EventID=1)]]", max_events=1
        )
        log.info(f"Sysmon Native API: {err or 'OK'}")
    elif platform.system() == "Linux":
        log.info(f"auditd/ausearch: {'OK' if shutil.which('ausearch') else 'Missing'}")
    for folder in runtime_cfg.wd_paths:
        try:
            os.listdir(folder)
            log.info(f"Access OK: {folder}")
        except PermissionError:
            log.warning(f"Access Denied: {folder}")


def main():
    win_svc_cmds = {"install", "update", "remove", "start", "stop", "restart", "debug"}
    if sys.platform == "win32" and len(sys.argv) > 1 and sys.argv[1] in win_svc_cmds:
        run_with_os_lifecycle(lambda _: None, threading.Event(), force_console=False)
        return

    parser = argparse.ArgumentParser(description="Hardened Forensic FIM Agent")
    parser.add_argument(
        "--version", "-V", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--check", action="store_true", help="Run diagnostics and exit")
    parser.add_argument(
        "--verbose", action="store_true", help="Mirror alerts and logs to stdout"
    )
    parser.add_argument(
        "--dev",
        action="store_true",
        help="Use local ./.fim_dev/ state directory without locking file ACLs",
    )
    args = parser.parse_args()

    sec_utils.DEV_MODE = args.dev
    runtime_cfg = validate_and_load_config(dev_mode=args.dev)
    cfg = runtime_cfg.settings
    log = setup_agent_logger(cfg.agent_log_path, verbose=args.verbose or args.check)

    if args.dev:
        log.info(f"Running in DEV mode (state dir: {os.path.dirname(cfg.db_path)})")

    if args.check:
        run_diagnostics(runtime_cfg, log)
        sys.exit(0)

    orchestrator = FIMOrchestrator(runtime_cfg, log, verbose=args.verbose)
    stop_event = threading.Event()
    force_console = args.dev or args.verbose
    run_with_os_lifecycle(orchestrator.run, stop_event, force_console=force_console)


if __name__ == "__main__":
    main()
