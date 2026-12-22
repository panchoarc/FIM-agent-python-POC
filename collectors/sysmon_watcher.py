import contextlib
import os
import platform
import queue
import threading

import defusedxml.ElementTree as ET

from core.attributor import ProcessAttributor
from sinks.alerter import Alerter

if os.name == "nt":
    import pywintypes
    import win32evtlog


class SysmonRegistryWatcher:
    """Suscripción nativa en tiempo real (EvtSubscribe) desacoplada mediante cola interna."""

    CHANNEL = "Microsoft-Windows-Sysmon/Operational"
    XPATH_QUERY = "*[System[(EventID=11 or EventID=12 or EventID=13 or EventID=14)]]"

    def __init__(self, max_queue: int = 2000):
        self._subscription_handle = None
        self._event_queue: queue.Queue[str] = queue.Queue(maxsize=max_queue)
        self._worker_thread: threading.Thread | None = None
        self._stop_event: threading.Event | None = None

    @staticmethod
    def _parse_event_xml(xml_str: str) -> dict[str, str]:
        root = ET.fromstring(xml_str)
        data: dict[str, str] = {}
        for elem in root.iter():
            local_tag = elem.tag.split("}")[-1]
            if local_tag == "EventID":
                data["EventID"] = (elem.text or "").strip()
            elif local_tag == "Data" and (name := elem.attrib.get("Name")):
                data[name] = elem.text or ""
        return data

    def _on_sysmon_event(self, action: int, _context, event_handle) -> int:
        if action == win32evtlog.EvtSubscribeActionError:
            with contextlib.suppress(queue.Full):
                self._event_queue.put_nowait(f"__ERR__:{int(event_handle)}")
            return 0

        if action != win32evtlog.EvtSubscribeActionDeliver:
            return 0

        try:
            xml_str = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
            self._event_queue.put_nowait(xml_str)
        except (pywintypes.error, queue.Full):
            pass
        return 0

    def _worker_loop(self):
        while self._stop_event is not None and not self._stop_event.is_set():
            try:
                item = self._event_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            if item.startswith("__ERR__:"):
                Alerter.emit(
                    "SYSMON_SUBSCRIPTION_ERROR",
                    self.CHANNEL,
                    {"winerror": item.split(":", 1)[1]},
                    severity="HIGH",
                )
                continue

            try:
                ev = self._parse_event_xml(item)
                mitre_rule = (ev.get("RuleName") or "").strip()

                if not mitre_rule or mitre_rule == "-":
                    continue

                target_obj = ev.get("TargetObject") or "Unknown"
                proc_info = ProcessAttributor.get_process_info(
                    ev.get("ProcessGuid", ""), ev.get("ProcessId", "")
                )

                details = {
                    "sysmon_id": ev.get("EventID") or "Unknown",
                    "event_type": ev.get("EventType", ""),
                    "mitre_rule": mitre_rule,
                    "details_value": ev.get("Details", ""),
                    "user": ev.get("User") or "Unknown",
                    "process": ev.get("Image") or "Unknown",
                    "pid": ev.get("ProcessId") or "Unknown",
                    **proc_info,
                }

                Alerter.emit(
                    "REGISTRY_MODIFIED",
                    target_obj,
                    details,
                    severity="CRITICAL",
                )
            except (ET.ParseError, OSError, ValueError) as e:
                Alerter.emit(
                    "SYSMON_PARSE_ERROR",
                    self.CHANNEL,
                    {"error": str(e)},
                    severity="MEDIUM",
                )

    def start(self, stop_event: threading.Event, logger) -> bool:
        if platform.system() != "Windows":
            return False

        self._stop_event = stop_event
        try:
            self._subscription_handle = win32evtlog.EvtSubscribe(
                self.CHANNEL,
                win32evtlog.EvtSubscribeToFutureEvents,
                Query=self.XPATH_QUERY,
                Callback=self._on_sysmon_event,
            )
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name="FIM_SysmonWorker", daemon=True
            )
            self._worker_thread.start()
            logger.info(
                "Sysmon real-time Registry subscription active (MITRE-filtered EventID 12,13,14)."
            )
            return True
        except pywintypes.error as e:
            logger.warning(
                f"Sysmon EvtSubscribe unavailable (WinError {e.winerror}). "
                "Ensure Sysmon is installed and agent runs as Admin/SYSTEM."
            )
            return False

    def stop(self):
        if self._subscription_handle is not None:
            with contextlib.suppress(pywintypes.error, OSError):
                win32evtlog.EvtClose(self._subscription_handle)
            self._subscription_handle = None
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
