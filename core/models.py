from dataclasses import dataclass, field
from typing import Any


@dataclass
class FileSnapshot:
    sha256: str
    permissions: int
    size: int
    mtime_ns: int
    entropy: float = 0.0
    ads_streams: dict[str, str] = field(default_factory=dict)
    lines: list[str] | None = None
    unchanged: bool = False

    def to_db_kwargs(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "permissions": self.permissions,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "lines": self.lines,
            "ads_streams": self.ads_streams,
        }
