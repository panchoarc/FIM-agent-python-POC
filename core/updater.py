import base64
import binascii
import hashlib
import hmac
import importlib.metadata
import json
import logging
import os
import platform
import re
import shutil
import ssl
import subprocess  # nosec
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from packaging.version import InvalidVersion, Version

from utils.security import (
    enforce_strict_permissions,
    ensure_secure_parent,
    is_reparse_point,
)

SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,120}$")


def get_current_version() -> str:
    try:
        return importlib.metadata.version("fim-python")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0"


def get_platform_key() -> str:
    sys_name = sys.platform
    machine = platform.machine().lower()
    arch = (
        "x86_64"
        if machine in ("x86_64", "amd64")
        else ("arm64" if machine in ("aarch64", "arm64") else machine)
    )

    if sys_name == "win32":
        return f"windows-{arch}"
    elif sys_name == "darwin":
        return f"darwin-{arch}"
    elif sys_name.startswith("linux"):
        pkg_type = "deb" if os.path.exists("/usr/bin/dpkg") else "rpm"
        return f"linux-{pkg_type}-{arch}"
    return f"{sys_name}-{arch}"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, validator):
        super().__init__()
        self._validator = validator

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._validator(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class SecureAutoUpdater:
    def __init__(
        self,
        manifest_url: str,
        staging_dir: Path,
        trust_store_path: Path,
        stop_event: threading.Event,
        log: logging.Logger,
        check_interval_hours: float = 6.0,
        enabled: bool = True,
    ):
        self.manifest_url = manifest_url
        self.base_staging_dir = staging_dir.resolve() / "updates"
        self.trust_store_path = trust_store_path
        self.stop_event = stop_event
        self.log = log
        self.check_interval_sec = max(300, int(check_interval_hours * 3600))
        self.enabled = enabled
        self.current_version = get_current_version()

        self.trusted_keys: dict[str, Ed25519PublicKey] = {}
        self.allowed_hosts: frozenset[str] = frozenset()

        if self.enabled and not self._load_external_trust_store():
            self.log.warning(
                "AutoUpdater disabled: trust_store.json is missing, improperly secured, or contains no valid Ed25519 keys."
            )
            self.enabled = False

        self._tls_ctx = ssl.create_default_context()
        self._tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._tls_ctx),
            _SafeRedirectHandler(self._validate_url),
        )

    def _load_external_trust_store(self) -> bool:
        if not self.trust_store_path.exists() or is_reparse_point(self.trust_store_path):
            return False
        enforce_strict_permissions(self.trust_store_path)
        try:
            data = json.loads(self.trust_store_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            self.log.error(f"Error leyendo trust_store.json: {exc}")
            return False

        hosts = data.get("allowed_hosts", [])
        if isinstance(hosts, list):
            self.allowed_hosts = frozenset(
                h.strip().lower() for h in hosts if isinstance(h, str) and h.strip()
            )

        raw_keys = data.get("trusted_public_keys", {})
        if isinstance(raw_keys, dict):
            for kid, val in raw_keys.items():
                if not isinstance(kid, str):
                    continue
                b64_val = val.get("public_key") if isinstance(val, dict) else val
                status = val.get("status", "active") if isinstance(val, dict) else "active"
                if status != "active" or not isinstance(b64_val, str):
                    continue
                try:
                    raw = base64.b64decode(b64_val, validate=True)
                    self.trusted_keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
                except (binascii.Error, ValueError) as exc:
                    self.log.error(
                        f"Llave pública inválida en trust_store[{kid}]: {exc}"
                    )

        return bool(self.trusted_keys) and bool(self.allowed_hosts)

    def _validate_url(self, url: str) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https":
            raise ValueError(f"Esquema inseguro rechazado: {parsed.scheme}")
        host = (parsed.hostname or "").lower()
        if host not in self.allowed_hosts:
            raise ValueError(f"Host no autorizado rechazado: {host}")

    def _cleanup_old_runs(self) -> None:
        if not self.base_staging_dir.exists() or is_reparse_point(self.base_staging_dir):
            return
        for entry in self.base_staging_dir.iterdir():
            if entry.is_dir() and entry.name.startswith("run_") and not is_reparse_point(entry):
                try:
                    shutil.rmtree(entry, ignore_errors=True)
                except OSError:
                    pass

    def _create_isolated_run_dir(self) -> Path:
        ensure_secure_parent(self.base_staging_dir / "sentinel")
        if is_reparse_point(self.base_staging_dir):
            raise RuntimeError("SECURITY: Symlink/Junction detectado en raíz de staging.")
        self.base_staging_dir.mkdir(parents=True, exist_ok=True)
        enforce_strict_permissions(self.base_staging_dir, is_dir=True)
        self._cleanup_old_runs()

        run_dir = Path(tempfile.mkdtemp(prefix="run_", dir=str(self.base_staging_dir)))
        enforce_strict_permissions(run_dir, is_dir=True)
        return run_dir

    def _verify_envelope(self, envelope: dict) -> dict | None:
        key_id = envelope.get("key_id")
        payload_str = envelope.get("payload")
        signature_b64 = envelope.get("signature")

        if (
            not isinstance(key_id, str)
            or not isinstance(payload_str, str)
            or not isinstance(signature_b64, str)
        ):
            self.log.warning("Manifiesto malformado.")
            return None

        pub_key = self.trusted_keys.get(key_id)
        if not pub_key:
            self.log.critical(f"SECURITY ALERT: unknown key_id : {key_id}")
            return None

        try:
            sig_bytes = base64.b64decode(signature_b64, validate=True)
            pub_key.verify(sig_bytes, payload_str.encode("utf-8"))
        except (InvalidSignature, binascii.Error, ValueError, TypeError) as exc:
            self.log.critical(
                f"SECURITY ALERT: Invalid Ed25519 signature ({key_id}): {exc}"
            )
            return None

        try:
            payload = json.loads(payload_str)
        except json.JSONDecodeError:
            self.log.critical("SECURITY ALERT: Corrupted JSON payload.")
            return None

        expires_at_str = payload.get("expires_at")
        if not isinstance(expires_at_str, str):
            self.log.critical("SECURITY ALERT: Manifest missing expiration date.")
            return None

        try:
            expires_at = datetime.fromisoformat(expires_at_str)
        except ValueError:
            self.log.critical("SECURITY ALERT: Invalid format for expires_at field.")
            return None

        if expires_at.tzinfo is None or datetime.now(UTC) > expires_at:
            self.log.critical("SECURITY ALERT: Expired manifest or missing UTC timezone.")
            return None

        return payload

    def _fetch_manifest(self) -> dict | None:
        self._validate_url(self.manifest_url)
        req = urllib.request.Request(
            self.manifest_url,
            headers={"User-Agent": f"FIMAgent/{self.current_version}"},
        )
        with self._opener.open(req, timeout=15) as resp:
            self._validate_url(resp.geturl())
            raw_data = resp.read(256 * 1024)
            if len(raw_data) >= 256 * 1024:
                raise ValueError("SECURITY ALERT: Manifest exceeds maximum allowed size.")
            envelope = json.loads(raw_data.decode("utf-8"))

        return self._verify_envelope(envelope)

    def _download_verified(
        self, url: str, expected_sha256: str, dest_file: Path
    ) -> bool:
        self._validate_url(url)
        sha256 = hashlib.sha256()
        req = urllib.request.Request(
            url, headers={"User-Agent": f"FIMAgent/{self.current_version}"}
        )

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = os.open(str(dest_file), flags, 0o600)
        file_obj = None
        try:
            file_obj = os.fdopen(fd, "wb")
            with file_obj, self._opener.open(req, timeout=180) as resp:
                self._validate_url(resp.geturl())
                total_bytes = 0
                max_bytes = 250 * 1024 * 1024
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise ValueError("Artifact exceeds the 250 MB limit.")
                    sha256.update(chunk)
                    file_obj.write(chunk)
        except Exception:
            if file_obj is None:
                os.close(fd)
            dest_file.unlink(missing_ok=True)
            raise

        enforce_strict_permissions(dest_file)
        return hmac.compare_digest(sha256.hexdigest().lower(), expected_sha256.lower())

    def check_and_apply(self) -> None:
        if not self.enabled:
            return

        try:
            manifest = self._fetch_manifest()
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            self.log.warning(f"Failed to fetch/validate update manifest: {exc}")
            return

        if not manifest:
            return

        try:
            remote_ver = Version(manifest.get("version", "0.0.0"))
            local_ver = Version(self.current_version)
        except InvalidVersion:
            self.log.warning("Invalid version in manifest.")
            return

        if remote_ver <= local_ver:
            return

        artifact = manifest.get("artifacts", {}).get(get_platform_key())
        if not artifact:
            return

        filename = artifact.get("filename", "")
        if not SAFE_FILENAME_RE.match(filename):
            self.log.critical(f"SECURITY ALERT: Suspicious name rejected: {filename}")
            return

        run_dir = self._create_isolated_run_dir()
        pkg_path = run_dir / filename

        try:
            is_valid = self._download_verified(artifact["url"], artifact["sha256"], pkg_path)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            self.log.warning(f"Error downloading update artifact: {exc}")
            return

        if not is_valid:
            self.log.critical("SECURITY ALERT: Invalid SHA-256 hash. Aborting.")
            pkg_path.unlink(missing_ok=True)
            return

        self.log.info(
            f"Artifact {filename} verified. Updating to v{remote_ver}..."
        )
        self._trigger_native_install(pkg_path, run_dir)

    def _trigger_native_install(self, pkg_path: Path, run_dir: Path) -> None:
        if sys.platform == "win32":
            sys32 = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"
            msiexec = str(sys32 / "msiexec.exe")
            log_msi = run_dir / "msi_update.log"
            cmd = [
                msiexec,
                "/i",
                str(pkg_path),
                "/qn",
                "/norestart",
                "/L*v",
                str(log_msi),
            ]
            subprocess.Popen(  # nosec B603
                cmd,
                shell=False,
                creationflags=0x00000008 | 0x00000200,
                close_fds=True,
            )
        elif sys.platform == "darwin":
            subprocess.Popen(  # nosec B603
                ["/usr/sbin/installer", "-pkg", str(pkg_path), "-target", "/"],
                shell=False,
                start_new_session=True,
                close_fds=True,
            )
        else:
            cmd = (
                ["/usr/bin/dpkg", "-i", str(pkg_path)]
                if pkg_path.suffix == ".deb"
                else ["/usr/bin/rpm", "-Uvh", "--replacepkgs", str(pkg_path)]
            )
            subprocess.Popen(  # nosec B603
                cmd,
                shell=False,
                start_new_session=True,
                close_fds=True,
            )
