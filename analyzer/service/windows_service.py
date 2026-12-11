
# SYMPACT - Windows service wrapper (pywin32)
#
#   python -m analyzer.service.windows_service install   (elevated)
#   python -m analyzer.service.windows_service start
#
# Runs as LocalSystem in session 0, starts automatically (not delayed), and
# the Service Control Manager restarts it if it crashes. A crash must exit
# non-zero or the SCM will not treat it as a failure.

import subprocess
import sys
import threading

import servicemanager
import win32event
import win32evtlogutil
import win32service
import win32serviceutil

SERVICE_NAME = "SympactSvc"


class SympactService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = "SYMPACT USB Authenticator"
    _svc_description_ = ("Blocks new USB devices until an authorised user "
                         "approves them.")

    def __init__(self, args):
        super().__init__(args)
        self.stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self.stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.stop_handle)

    def SvcDoRun(self):
        from analyzer.service.main import run
        servicemanager.LogInfoMsg("SYMPACT service starting")
        try:
            run(self.stop_event)
        except Exception as error:
            servicemanager.LogErrorMsg(f"SYMPACT service crashed: {error}")
            sys.exit(1)  # non-zero so the SCM recovery actions fire


def post_install():
    """Auto-start, restart on failure, register the Event Log source."""
    subprocess.run(["sc.exe", "config", SERVICE_NAME, "start=", "auto"],
                   shell=False, check=False)
    subprocess.run(["sc.exe", "failure", SERVICE_NAME, "reset=", "86400",
                    "actions=", "restart/5000/restart/5000/restart/30000"],
                   shell=False, check=False)
    try:
        win32evtlogutil.AddSourceToRegistry(
            "SYMPACT", servicemanager.__file__, "Application")
    except Exception:
        pass


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SympactService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(SympactService)
        if sys.argv[1] == "install":
            post_install()
