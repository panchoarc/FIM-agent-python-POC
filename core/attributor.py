import contextlib
import os
import platform
import re
import shutil
import subprocess  # nosec B404
import threading
import time
from typing import ClassVar
from xml.sax.saxutils import escape as xml_escape  # nosec B406

import defusedxml.ElementTree as ET

if os.name == "nt":
    import pywintypes
    import win32evtlog

    _SYSMON_ERRORS: tuple[type[Exception], ...] = (
        pywintypes.error,
        ET.ParseError,
        OSError,
    )
    _HANDLE_ERRORS: tuple[type[Exception], ...] = (pywintypes.error, OSError)
else:
    _SYSMON_ERRORS: tuple[type[Exception], ...] = (ET.ParseError, OSError)
    _HANDLE_ERRORS: tuple[type[Exception], ...] = (OSError,)

class ProcessAttributor:
    _cache: ClassVar[dict[str, tuple[float, dict]]] = {}
    _lock = threading.Lock()
    _GUID_RE = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")
    _PID_RE = re.compile(r"^\d+$")

    @classmethod
    def get_attribution(cls, target: str, event_type: str = "FILE") -> dict:
        sys_name = platform.system()
        if sys_name == "Windows":
            return cls._correlate_windows(target, event_type)
        if sys_name == "Linux":
            return cls._correlate_linux(target)
        return {"status": "Unsupported OS"}

    @staticmethod
    def query_sysmon_native(
        xpath: str, max_events: int = 250
    ) -> tuple[list[dict], str | None]:
        if os.name != "nt":
            return [], "Not Windows"

        channel = "Microsoft-Windows-Sysmon/Operational"
        q_handle = None
        try:
            q_handle = win32evtlog.EvtQuery(
                channel,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                xpath,
            )
        except pywintypes.error as e:
            return (
                [],
                (
                    "Access denied to Sysmon (run as SYSTEM/Admin)"
                    if e.winerror == 5
                    else f"EvtQuery error {e.winerror}"
                ),
            )

        events: list[dict] = []
        handles = []
        try:
            handles = win32evtlog.EvtNext(q_handle, max_events, 1000, 0)
            for ev_h in handles:
                xml_str = win32evtlog.EvtRender(ev_h, win32evtlog.EvtRenderEventXml)
                root = ET.fromstring(xml_str)
                data: dict[str, str] = {}
                for elem in root.iter():
                    local_tag = elem.tag.split("}")[-1]
                    if local_tag == "EventID":
                        data["EventID"] = (elem.text or "").strip()
                    elif local_tag == "Data" and (name := elem.attrib.get("Name")):
                        data[name] = elem.text or ""
                events.append(data)
        except _SYSMON_ERRORS as e:
            return [], f"Sysmon render error: {e}"
        finally:
            for ev_h in handles:
                with contextlib.suppress(*_HANDLE_ERRORS):
                    win32evtlog.EvtClose(ev_h)
            if q_handle is not None:
                with contextlib.suppress(*_HANDLE_ERRORS):
                    win32evtlog.EvtClose(q_handle)

        return events, None

    @classmethod
    def get_process_info(cls, guid: str, pid: str) -> dict:
        now = time.time()
        with cls._lock:
            cls._cache = {k: v for k, v in cls._cache.items() if now - v[0] < 60.0}
            if guid in cls._cache:
                return cls._cache[guid][1]

        info = {
            "command_line": "Unknown",
            "parent_process": "Unknown",
            "hashes": "Unknown",
        }
        if guid and cls._GUID_RE.match(guid):
            safe_guid = xml_escape(guid.upper(), {"'": "&apos;"})
            xpath = f"*[System[(EventID=1)] and EventData[Data[@Name='ProcessGuid']='{safe_guid}']]"
        elif pid and cls._PID_RE.match(pid):
            xpath = f"*[System[(EventID=1)] and EventData[Data[@Name='ProcessId']='{int(pid)}']]"
        else:
            return info

        evs, _ = cls.query_sysmon_native(xpath, max_events=2)
        if evs:
            info = {
                "command_line": evs[0].get("CommandLine") or "Unknown",
                "parent_process": evs[0].get("ParentImage") or "Unknown",
                "hashes": evs[0].get("Hashes") or "Unknown",
            }
            if guid:
                with cls._lock:
                    cls._cache[guid] = (now, info)
        return info

    @classmethod
    def _correlate_windows(cls, target: str, event_type: str) -> dict:
        tf = "TimeCreated[timediff(@SystemTime) <= 300000]"
        if event_type == "REGISTRY_MODIFIED":
            xpath = f"*[System[(EventID=12 or EventID=13 or EventID=14) and {tf}]]"
            field = "TargetObject"
        else:
            xpath = f"*[System[(EventID=11 or EventID=23 or EventID=26) and {tf}]]"
            field = "TargetFilename"

        events, err = cls.query_sysmon_native(xpath, max_events=250)
        if err:
            return {"note": err}

        t_low = target.lower()
        match = next(
            (
                e
                for e in events
                if (
                    event_type == "REGISTRY_MODIFIED"
                    and (
                        e.get(field, "").lower().endswith(t_low)
                        or f"{t_low}\\" in e.get(field, "").lower()
                    )
                )
                or (
                    event_type != "REGISTRY_MODIFIED"
                    and e.get(field, "").lower() == t_low
                )
            ),
            None,
        )
        if not match:
            note = (
                "No Sysmon FileCreate event (file may have been appended in-place)"
                if event_type == "FILE_MODIFIED"
                else f"No recent Sysmon event for: {target}"
            )
            return {"note": note}

        proc_info = cls.get_process_info(
            match.get("ProcessGuid", ""), match.get("ProcessId", "")
        )
        return {
            "sysmon_id": match.get("EventID") or "Unknown",
            "mitre_rule": match.get("RuleName", ""),
            "user": match.get("User") or "Unknown",
            "process": match.get("Image") or "Unknown",
            "pid": match.get("ProcessId") or "Unknown",
            **proc_info,
        }

    @staticmethod
    def _correlate_linux(file_path: str) -> dict:
        ausearch_bin = shutil.which("ausearch")
        if not ausearch_bin or not os.path.isabs(file_path):
            return {"note": "ausearch unavailable or non-absolute path"}

        own_pid = str(os.getpid())
        try:
            res = subprocess.run(  # nosec B603
                [ausearch_bin, "-ts", "recent", "-f", "--", file_path],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                blocks = res.stdout.strip().split("----")
                for block in reversed(blocks):
                    pid_m = re.search(r"\bpid=(\d+)", block)
                    if pid_m and pid_m.group(1) == own_pid:
                        continue
                    if pid_m or re.search(r'exe="([^"]+)"', block):
                        return {
                            "auid": (
                                m.group(1)
                                if (m := re.search(r"\bauid=(\d+)", block))
                                else "Unknown"
                            ),
                            "process": (
                                m.group(1)
                                if (m := re.search(r'exe="([^"]+)"', block))
                                else "Unknown"
                            ),
                            "pid": pid_m.group(1) if pid_m else "Unknown",
                        }
        except (subprocess.SubprocessError, OSError):
            pass
        return {"note": "No external auditd records found"}
