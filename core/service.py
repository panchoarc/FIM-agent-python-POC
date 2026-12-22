import contextlib
import signal
import sys
import threading
from collections.abc import Callable


def run_with_os_lifecycle(
    worker_fn: Callable[[threading.Event], None],
    stop_event: threading.Event,
    force_console: bool = False,
) -> None:
    """
    Abstrae el ciclo de vida del servicio según el sistema operativo:
    - Windows (sin argumentos de consola): integra con SCM vía pywin32 reportando SERVICE_RUNNING inmediato.
    - Linux / macOS / Consola (--dev, --check): maneja SIGINT/SIGTERM de systemd/launchd.
    """
    if sys.platform == "win32" and not force_console:
        import pywintypes
        import servicemanager
        import win32event
        import win32service
        import win32serviceutil

        class WindowsFIMService(win32serviceutil.ServiceFramework):
            _svc_name_ = "FIMAgent"
            _svc_display_name_ = "FIM Forensic Agent"
            _svc_description_ = (
                "Agente forense de monitoreo de integridad de archivos y eventos."
            )

            def __init__(self, args):
                super().__init__(args)
                self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)

            def SvcStop(self):
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                stop_event.set()
                win32event.SetEvent(self.hWaitStop)

            def SvcDoRun(self):
                self.ReportServiceStatus(win32service.SERVICE_RUNNING)
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
                try:
                    worker_fn(stop_event)
                finally:
                    self.ReportServiceStatus(win32service.SERVICE_STOPPED)

        if len(sys.argv) == 1:
            with contextlib.suppress(pywintypes.error):
                servicemanager.Initialize()
                servicemanager.PrepareToHostSingle(WindowsFIMService)
                servicemanager.StartServiceCtrlDispatcher()
                return
        else:
            win32serviceutil.HandleCommandLine(WindowsFIMService)
            return

    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    worker_fn(stop_event)
