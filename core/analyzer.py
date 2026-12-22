import contextlib
import hashlib
import io
import math
import os
import stat
from collections import Counter
from pathlib import Path

from core.models import FileSnapshot
from utils.security import is_reparse_point

if os.name == "nt":
    import msvcrt

    import pywintypes
    import win32con
    import win32file

    _ADS_ERRORS: tuple[type[Exception], ...] = (OSError, pywintypes.error)
else:
    _ADS_ERRORS: tuple[type[Exception], ...] = (OSError,)


class FileLockedError(Exception):
    pass


class FileInspector:
    """Extrae metadatos, hashes y entropía de archivos regulares sin seguir enlaces (CWE-59/CWE-362)."""

    def __init__(
        self,
        excluded_exts: frozenset[str] | set[str],
        strict_dirs: frozenset[str] | set[str] | None = None,
        max_mb: int = 100,
    ):
        self.excluded_exts = {ext.lower() for ext in excluded_exts}
        self.strict_dirs = strict_dirs or set()
        self.max_bytes = max_mb * 1024 * 1024

    def is_in_strict_dir(self, norm_path: str) -> bool:
        p_norm = os.path.normcase(norm_path)
        for d in self.strict_dirs:
            clean_d = os.path.normcase(d).rstrip(os.sep) or os.sep
            if p_norm == clean_d:
                return True
            prefix = clean_d if clean_d == os.sep else clean_d + os.sep
            if p_norm.startswith(prefix):
                return True
        return False

    @staticmethod
    def _open_regular_file_atomic(
        path_str: str,
    ) -> tuple[io.BufferedReader, os.stat_result]:
        """Abre un archivo regular de forma atómica sin seguir enlaces simbólicos ni bloquear en FIFOs."""
        if os.name == "nt":
            if is_reparse_point(path_str):
                raise FileNotFoundError(path_str)
            handle = win32file.CreateFile(
                path_str,
                win32con.GENERIC_READ,
                win32con.FILE_SHARE_READ | win32con.FILE_SHARE_DELETE,
                None,
                win32con.OPEN_EXISTING,
                win32con.FILE_FLAG_BACKUP_SEMANTICS
                | getattr(win32con, "FILE_FLAG_OPEN_REPARSE_POINT", 0x00200000),
                None,
            )
            try:
                info = win32file.GetFileInformationByHandle(handle)
                attrs = info[0]
                if (attrs & win32con.FILE_ATTRIBUTE_DIRECTORY) or (
                    attrs & win32con.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    raise FileNotFoundError(path_str)
                fd = msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)
            except Exception:
                handle.Close()
                raise
        else:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(path_str, flags)

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FileNotFoundError(path_str)
            return os.fdopen(fd, "rb"), st
        except Exception:
            os.close(fd)
            raise

    def enumerate_ntfs_ads(self, path_str: str) -> dict[str, str]:
        if os.name != "nt" or is_reparse_point(path_str):
            return {}
        streams: dict[str, str] = {}
        with contextlib.suppress(*_ADS_ERRORS):
            for stream_size, name in win32file.FindStreams(path_str):
                if name and name != "::$DATA":
                    try:
                        h = hashlib.sha256()
                        with open(f"{path_str}{name}", "rb") as f:
                            for chunk in iter(lambda: f.read(65536), b""):
                                h.update(chunk)
                        streams[name] = h.hexdigest()
                    except OSError:
                        streams[name] = f"UNREADABLE_{stream_size}"
        return streams

    @staticmethod
    def _sampled_hash_from_stream(f: io.BufferedReader, size: int) -> str:
        chunk = 1024 * 1024
        h = hashlib.sha256(str(size).encode())
        h.update(f.read(chunk))
        if size > chunk * 2:
            f.seek(size // 2)
            h.update(f.read(chunk))
        if size > chunk:
            f.seek(max(0, size - chunk))
            h.update(f.read(chunk))
        return f"SAMPLED:{h.hexdigest()}"

    def inspect(
        self, path_str: str, cached_meta: FileSnapshot | None = None
    ) -> FileSnapshot | None:
        path = Path(path_str)
        try:
            if (
                not self.is_in_strict_dir(path_str)
                and path.suffix.lower() in self.excluded_exts
            ):
                return None

            f, stats = self._open_regular_file_atomic(path_str)
            with f:
                size, mtime_ns, perms = stats.st_size, stats.st_mtime_ns, stats.st_mode
                ads = self.enumerate_ntfs_ads(path_str)

                if (
                    cached_meta
                    and cached_meta.size == size
                    and cached_meta.mtime_ns == mtime_ns
                    and cached_meta.permissions == perms
                    and cached_meta.ads_streams == ads
                ):
                    return FileSnapshot(
                        sha256=cached_meta.sha256,
                        permissions=perms,
                        size=size,
                        mtime_ns=mtime_ns,
                        ads_streams=ads,
                        unchanged=True,
                    )

                if size > self.max_bytes:
                    return FileSnapshot(
                        sha256=self._sampled_hash_from_stream(f, size),
                        entropy=0.0,
                        permissions=perms,
                        size=size,
                        mtime_ns=mtime_ns,
                        ads_streams=ads,
                        lines=None,
                    )

                if size <= 102400:
                    raw = f.read()
                    digest = hashlib.sha256(raw).hexdigest()
                    counts = Counter(raw)
                    entropy = (
                        -sum((c / size) * math.log2(c / size) for c in counts.values())
                        if size > 0
                        else 0.0
                    )
                    lines = None
                    if b"\x00" not in raw:
                        try:
                            lines = raw.decode("utf-8").splitlines()
                        except UnicodeDecodeError:
                            lines = None

                    return FileSnapshot(
                        sha256=digest,
                        entropy=round(entropy, 3),
                        permissions=perms,
                        size=size,
                        mtime_ns=mtime_ns,
                        ads_streams=ads,
                        lines=lines,
                    )

                h = hashlib.sha256()
                counts = Counter()
                for block in iter(lambda: f.read(65536), b""):
                    h.update(block)
                    counts.update(block)

                entropy = (
                    -sum((c / size) * math.log2(c / size) for c in counts.values())
                    if size > 0
                    else 0.0
                )
                return FileSnapshot(
                    sha256=h.hexdigest(),
                    entropy=round(entropy, 3),
                    permissions=perms,
                    size=size,
                    mtime_ns=mtime_ns,
                    ads_streams=ads,
                    lines=None,
                )
        except PermissionError as exc:
            if path.exists():
                raise FileLockedError(path_str) from exc
            return None
        except OSError as exc:
            if os.name == "nt" and getattr(exc, "winerror", None) in (32, 33):
                raise FileLockedError(path_str) from exc
            return None
