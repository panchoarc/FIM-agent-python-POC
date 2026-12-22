import logging
import os
import secrets
from pathlib import Path

if os.name == "nt":
    import ctypes

    import ntsecuritycon
    import pywintypes
    import win32api
    import win32con
    import win32crypt
    import win32security

    _WIN_ERRORS: tuple[type[Exception], ...] = (OSError, pywintypes.error)
else:
    _WIN_ERRORS: tuple[type[Exception], ...] = (OSError,)

logger = logging.getLogger("FIM.Security")

DEV_MODE = False


def is_reparse_point(path: str | Path) -> bool:
    """Detecta symlinks y Directory Junctions en Windows y Linux."""
    p = str(path)
    if os.path.islink(p):
        return True
    if os.name == "nt":
        try:
            attrs = win32api.GetFileAttributes(p)
            return bool(attrs & win32con.FILE_ATTRIBUTE_REPARSE_POINT)
        except _WIN_ERRORS:
            return False
    return False


def is_elevated() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False


def enforce_strict_permissions(target_path: str | Path, is_dir: bool = False) -> None:
    """Aplica ACLs estrictas solo en producción y si el proceso corre elevado (Admin/SYSTEM/root)."""
    path_str = str(target_path)
    if DEV_MODE or not os.path.exists(path_str) or not is_elevated():
        return
    try:
        if os.name == "nt":
            dacl = win32security.ACL()
            flags = (
                (win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE)
                if is_dir
                else 0
            )
            for sid_str in ("S-1-5-18", "S-1-5-32-544"):
                sid = win32security.ConvertStringSidToSid(sid_str)
                dacl.AddAccessAllowedAceEx(
                    win32security.ACL_REVISION,
                    flags,
                    ntsecuritycon.FILE_ALL_ACCESS,
                    sid,
                )
            win32security.SetNamedSecurityInfo(
                path_str,
                win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION
                | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
        else:
            os.chmod(path_str, 0o700 if is_dir else 0o600)
    except _WIN_ERRORS as exc:
        logger.warning(f"No se pudieron aplicar permisos estrictos en {path_str}: {exc}")


def ensure_secure_parent(file_path: str | Path) -> None:
    """Crea la carpeta padre con ACLs estrictas ANTES de crear archivos sensibles."""
    parent = Path(file_path).resolve().parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    enforce_strict_permissions(parent, is_dir=True)


class SecretManager:
    @staticmethod
    def _protect(raw: bytes) -> bytes:
        if os.name == "nt":
            return win32crypt.CryptProtectData(
                raw, "FIM_HMAC_KEY", None, None, None, 0x04
            )
        return raw

    @staticmethod
    def _unprotect(blob: bytes) -> bytes:
        if os.name == "nt":
            _, raw = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
            return raw
        return blob.strip()

    @staticmethod
    def load_secret_key(key_file_path: str) -> bytes:
        ensure_secure_parent(key_file_path)
        key_path = Path(key_file_path)
        env_secret = os.environ.pop("FIM_SECRET_KEY", None)

        if env_secret and env_secret != "change-this-secret-key-in-prod":  # nosec B105
            raw = env_secret.strip().encode("utf-8")
            key_path.write_bytes(SecretManager._protect(raw))
            enforce_strict_permissions(key_path)
            return raw

        if key_path.exists():
            enforce_strict_permissions(key_path)
            blob = key_path.read_bytes()
            if blob:
                return SecretManager._unprotect(blob)

        raw = secrets.token_hex(32).encode("utf-8")
        key_path.write_bytes(SecretManager._protect(raw))
        enforce_strict_permissions(key_path)
        return raw
