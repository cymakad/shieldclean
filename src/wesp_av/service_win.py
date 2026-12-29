"""Real Windows service wrapper (optional, needs pywin32 + admin).

Install (elevated prompt, from the app folder):
    py -3 -m pip install pywin32
    set PYTHONPATH=%CD%\\src
    py -3 -m wesp_av.service_win install
    py -3 -m wesp_av.service_win start
Remove:
    py -3 -m wesp_av.service_win stop
    py -3 -m wesp_av.service_win remove

Runs as LocalSystem by default. That is powerful: only install from a
folder standard users cannot modify, or the service becomes a privilege-
escalation hole. For personal use the Task Scheduler route is safer.
"""
import sys

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError:
    servicemanager = None

if servicemanager is not None:
    from .service import MonitorService

    class ShieldCleanService(win32serviceutil.ServiceFramework):
        _svc_name_ = "ShieldCleanMonitor"
        _svc_display_name_ = "ShieldClean Monitor"
        _svc_description_ = "Watches Downloads/Desktop/Temp, quarantines known-bad files."

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.monitor = MonitorService(on_event=lambda m: None)

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.monitor.stop_event.set()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):
            servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                                  servicemanager.PYS_SERVICE_STARTED,
                                  (self._svc_name_, ""))
            self.monitor.run_forever()

    if __name__ == "__main__":
        win32serviceutil.HandleCommandLine(ShieldCleanService)
elif __name__ == "__main__":
    print("pywin32 not installed. Run: py -3 -m pip install pywin32")
    sys.exit(2)
