import contextlib
import os
import platform
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator

from config.defaults import BASE_EXCLUSIONS, DEFAULT_CONFIG
from utils.concurrency import normalize_path
from utils.security import enforce_strict_permissions, is_reparse_point

_SYSTEM_USER_DIRS_WIN = {
    "public",
    "default",
    "default user",
    "all users",
    "desktop.ini",
}


class AgentSettings(BaseModel):
    debounce_seconds: float = Field(default=1.0, ge=0.1, le=60.0)
    max_debounce_seconds: float = Field(default=5.0, ge=0.5, le=300.0)
    db_path: str = DEFAULT_CONFIG["db_path"]
    log_path: str = DEFAULT_CONFIG["log_path"]
    agent_log_path: str = DEFAULT_CONFIG["agent_log_path"]
    secret_key_path: str = DEFAULT_CONFIG["secret_key_path"]
    policy_path: str = DEFAULT_CONFIG["policy_path"]
    syslog_host: str | None = None
    syslog_port: int = Field(default=514, ge=1, le=65535)
    syslog_tls: bool = False
    syslog_client_cert: str | None = None
    syslog_client_key: str | None = None
    workers: int = Field(default=2, ge=1, le=16)
    scheduled_scan_hours: float = Field(default=4.0, ge=0.05, le=168.0)
    max_lock_retries: int = Field(default=5, ge=1, le=20)

    @model_validator(mode="after")
    def validate_debounce_bounds(self) -> AgentSettings:
        self.max_debounce_seconds = max(
            self.max_debounce_seconds, self.debounce_seconds
        )
        return self


class UpdaterSettings(BaseModel):
    enabled: bool = False
    manifest_url: str = "https://github.com"
    check_interval_hours: float = Field(default=6.0, ge=0.1, le=168.0)


class OsPolicySection(BaseModel):
    strict_dirs: list[str] = Field(default_factory=list)
    critical_paths: list[str] = Field(default_factory=list)
    user_profile_subpaths: list[str] = Field(default_factory=list)


class PolicyYamlSchema(BaseModel):
    windows: OsPolicySection = Field(default_factory=OsPolicySection)
    linux: OsPolicySection = Field(default_factory=OsPolicySection)


class RootYamlSchema(BaseModel):
    agent: AgentSettings = Field(default_factory=AgentSettings)
    updater: UpdaterSettings = Field(default_factory=UpdaterSettings)
    extra_exclusions: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    custom_paths: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class RuntimeConfig:
    settings: AgentSettings
    updater: UpdaterSettings
    trust_store_path: Path
    exclusions: frozenset[str]
    excluded_paths: frozenset[str]
    strict_dirs: frozenset[str]
    exact_targets: frozenset[str]
    watched_dirs: frozenset[str]
    wd_paths: dict[str, bool]
    internal_files: frozenset[str]


def _discover_user_homes(sys_name: str) -> list[Path]:
    """Enumera los directorios raíz de todos los usuarios reales del equipo."""
    homes: list[Path] = []
    if sys_name == "Windows":
        users_root = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\Users")
        if users_root.is_dir():
            with contextlib.suppress(OSError):
                for entry in users_root.iterdir():
                    if (
                        entry.is_dir()
                        and not is_reparse_point(entry)
                        and entry.name.lower() not in _SYSTEM_USER_DIRS_WIN
                    ):
                        homes.append(entry)
    elif sys_name == "Linux":
        home_root = Path("/home")
        if home_root.is_dir():
            with contextlib.suppress(OSError):
                for entry in home_root.iterdir():
                    if entry.is_dir() and not is_reparse_point(entry):
                        homes.append(entry)
    elif sys_name == "Darwin":
        home_root = Path("/Users")
        if home_root.is_dir():
            with contextlib.suppress(OSError):
                for entry in home_root.iterdir():
                    if entry.is_dir() and not is_reparse_point(entry):
                        homes.append(entry)
    return homes


def _get_default_config_dir(dev_mode: bool) -> Path:
    """Resuelve la carpeta estándar de configuración según el SO o modo dev."""
    if dev_mode or not (getattr(sys, "frozen", False) or "__compiled__" in globals()):
        return Path(__file__).resolve().parent.parent

    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "FIMAgent"
    elif sys.platform == "darwin":
        return Path("/Library/Application Support/FIMAgent")
    else:
        return Path("/etc/fimagent")


def validate_and_load_config(
    yaml_path: str = "config.yaml", dev_mode: bool = False
) -> RuntimeConfig:
    base_dir = _get_default_config_dir(dev_mode)

    cfg_file = (
        Path(yaml_path) if Path(yaml_path).is_absolute() else base_dir / yaml_path
    )
    if cfg_file.exists() and not is_reparse_point(cfg_file):
        if not dev_mode:
            enforce_strict_permissions(cfg_file)
        raw_yaml = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
    else:
        raw_yaml = {}

    parsed = RootYamlSchema(**raw_yaml)
    settings = parsed.agent

    if dev_mode:
        dev_dir = base_dir / ".fim_dev"
        settings.db_path = str(dev_dir / "fim_baseline.db")
        settings.log_path = str(dev_dir / "fim_alerts.jsonl")
        settings.agent_log_path = str(dev_dir / "fim_agent.log")
        settings.secret_key_path = str(dev_dir / "fim_secret.key")

    raw_policy_path = Path(settings.policy_path)
    policy_file = (
        raw_policy_path if raw_policy_path.is_absolute() else base_dir / raw_policy_path
    )
    if not policy_file.exists() or is_reparse_point(policy_file):
        raise RuntimeError(
            f"Critical OS policy file missing or unsafe: {policy_file.resolve()}"
        )
    if not dev_mode:
        enforce_strict_permissions(policy_file)

    trust_store_file = policy_file.resolve().parent / "trust_store.json"
    if trust_store_file.exists() and not is_reparse_point(trust_store_file):
        if not dev_mode:
            enforce_strict_permissions(trust_store_file)

    raw_policy = yaml.safe_load(policy_file.read_text(encoding="utf-8")) or {}
    policy = PolicyYamlSchema(**raw_policy)

    sys_name = platform.system()
    os_policy = policy.windows if sys_name == "Windows" else policy.linux

    if not (
        os_policy.strict_dirs
        or os_policy.critical_paths
        or os_policy.user_profile_subpaths
    ):
        raise RuntimeError(
            f"OS policy for {sys_name} in {policy_file} is empty; refusing to start blind."
        )

    expanded_user_paths: list[str] = []
    for home in _discover_user_homes(sys_name):
        for rel in os_policy.user_profile_subpaths:
            expanded_user_paths.append(str(home / rel))

    exclusions = frozenset(
        BASE_EXCLUSIONS | {ext.lower() for ext in parsed.extra_exclusions}
    )

    user_excluded_paths = frozenset(
        normalize_path(os.path.expandvars(os.path.expanduser(p)))
        for p in parsed.excluded_paths
        if p and p.strip()
    )

    all_paths = list(
        dict.fromkeys(
            os_policy.strict_dirs
            + os_policy.critical_paths
            + expanded_user_paths
            + parsed.custom_paths
        )
    )

    if cfg_file.exists() and not is_reparse_point(cfg_file):
        all_paths.append(normalize_path(cfg_file))
    all_paths.append(normalize_path(policy_file))
    if trust_store_file.exists() and not is_reparse_point(trust_store_file):
        all_paths.append(normalize_path(trust_store_file))

    strict_dirs = frozenset(
        normalize_path(p)
        for p in os_policy.strict_dirs
        if Path(os.path.expandvars(os.path.expanduser(p))).exists()
    )

    exact_targets: set[str] = set()
    watched_dirs: set[str] = set()
    wd_paths: dict[str, bool] = {}

    for raw in all_paths:
        expanded = os.path.expandvars(os.path.expanduser(raw))
        p = Path(expanded)
        if not p.exists() or is_reparse_point(p):
            continue
        norm = normalize_path(p)
        if p.is_file():
            exact_targets.add(norm)
            wd_paths.setdefault(normalize_path(p.parent), False)
        elif p.is_dir():
            watched_dirs.add(norm)
            wd_paths[norm] = True

    exact_targets = {
        o
        for o in exact_targets
        if not any(
            o.startswith((d.rstrip(os.sep) or os.sep) + os.sep) for d in watched_dirs
        )
    }

    internal_files = frozenset(
        normalize_path(p)
        for p in (
            settings.db_path,
            f"{settings.db_path}-wal",
            f"{settings.db_path}-shm",
            settings.log_path,
            settings.agent_log_path,
            settings.secret_key_path,
        )
    )

    return RuntimeConfig(
        settings=settings,
        updater=parsed.updater,
        trust_store_path=trust_store_file,
        exclusions=exclusions,
        excluded_paths=user_excluded_paths,
        strict_dirs=strict_dirs,
        exact_targets=frozenset(exact_targets),
        watched_dirs=frozenset(watched_dirs),
        wd_paths=wd_paths,
        internal_files=internal_files,
    )
