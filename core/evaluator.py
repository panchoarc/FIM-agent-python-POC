import difflib

from core.models import FileSnapshot


class ChangeEvaluator:
    """Evalúa diferencias entre dos instantáneas de archivo y determina su severidad."""

    ENTROPY_THRESHOLD = 7.5

    @staticmethod
    def generate_diff(before: list[str] | None, after: list[str] | None) -> list[str]:
        if before is None or after is None:
            return []
        return [
            line
            for line in difflib.unified_diff(before, after, lineterm="", n=0)
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
        ]

    @classmethod
    def evaluate(cls, prev: FileSnapshot, curr: FileSnapshot) -> tuple[dict, str]:
        changes: dict = {}
        if prev.sha256 != curr.sha256:
            changes["content"] = {"before": prev.sha256, "after": curr.sha256}
        if prev.permissions != curr.permissions:
            changes["permissions"] = {
                "before": oct(prev.permissions),
                "after": oct(curr.permissions),
            }
        if prev.ads_streams != curr.ads_streams:
            changes["ntfs_ads_streams"] = {
                "before": prev.ads_streams,
                "after": curr.ads_streams,
            }

        if changes:
            changes["entropy"] = curr.entropy
            changes["possible_encryption"] = curr.entropy > cls.ENTROPY_THRESHOLD
            if diff := cls.generate_diff(prev.lines, curr.lines):
                changes["line_diff"] = diff

        severity = "CRITICAL" if curr.entropy > cls.ENTROPY_THRESHOLD else "HIGH"
        return changes, severity
