
# SYMPACT - Desktop agent (tray icon + approval prompt)
#
#   python -m analyzer.agent.app
#
# Runs as the logged-in user. It never decides anything: it shows what the
# service reports and forwards the user's answer. Toasts are informational
# only, because anything a keyboard can reach (Win+N, Tab, Enter), an
# injected keystroke stream can reach too.

import sys
import threading

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QLabel,
    QMenu,
    QMessageBox,
    QStyle,
    QSystemTrayIcon,
)

from analyzer.agent.dialog import ApprovalDialog
from analyzer.service import client

POLL_MS = 1000


class ServiceBridge(QObject):
    """Runs IPC calls off the UI thread and reports back with signals."""

    pending_received = Signal(list)
    shield_prompts = Signal(list)
    anomaly = Signal(dict, dict)
    decision_result = Signal(str, dict)
    service_down = Signal(str)

    def __init__(self, send=client.request):
        super().__init__()
        self.send = send
        self.busy = threading.Lock()

    def _run(self, func):
        threading.Thread(target=func, daemon=True).start()

    def poll(self):
        if not self.busy.acquire(blocking=False):
            return

        def work():
            try:
                reply = self.send({"op": "pending"})
                self.pending_received.emit(reply.get("pending", []))
                self.shield_prompts.emit(reply.get("shield_prompts", []))
            except Exception as error:
                self.service_down.emit(str(error))
            finally:
                self.busy.release()
        self._run(work)

    def decide(self, pending_id, decision, code):
        def work():
            try:
                reply = self.send({"op": "decide", "id": pending_id,
                                   "decision": decision, "code": code})
            except Exception as error:
                reply = {"ok": False, "error": str(error)}
            self.decision_result.emit(pending_id, reply)
        self._run(work)


class ShieldPromptWindow(QLabel):
    """
    Shows what the HID shield is asking. It has nothing to click and takes no
    focus: the answer is typed on a keyboard, and the service reads it there.
    """

    def __init__(self):
        super().__init__(None, Qt.WindowStaysOnTopHint | Qt.Tool)
        self.setWindowTitle("SYMPACT: confirm a keyboard")
        self.setAttribute(Qt.WA_ShowWithoutActivating)
        self.setFocusPolicy(Qt.NoFocus)
        self.setTextFormat(Qt.PlainText)  # device names are untrusted
        self.setWordWrap(True)
        self.setMargin(16)
        self.setMinimumWidth(420)

    def update_prompts(self, prompts):
        self.setText("\n\n".join(client.prompt_text(p) for p in prompts))
        self.setVisible(bool(prompts))


class Agent(QObject):
    def __init__(self, app, bridge=None):
        super().__init__()
        self.app = app
        self.bridge = bridge or ServiceBridge()
        self.dialogs = {}
        self.service_ok = None

        icon = app.style().standardIcon(QStyle.SP_DriveNetIcon)
        self.tray = QSystemTrayIcon(QIcon(icon), app)
        self.tray.setToolTip("SYMPACT USB protection")
        menu = QMenu()
        status = QAction("Status", menu)
        status.triggered.connect(self.show_status)
        quit_action = QAction("Quit agent", menu)
        quit_action.triggered.connect(app.quit)
        menu.addAction(status)
        menu.addAction(quit_action)
        self.tray.setContextMenu(menu)
        self.tray.show()

        self.bridge.pending_received.connect(self.on_pending)
        self.shield_window = ShieldPromptWindow()
        self.bridge.shield_prompts.connect(self.shield_window.update_prompts)
        self.bridge.decision_result.connect(self.on_decision_result)
        self.bridge.service_down.connect(self.on_service_down)

        self.bridge.anomaly.connect(self.on_anomaly)
        self.watcher = None
        try:
            from analyzer.timing.watch import KeystrokeWatcher
            self.watcher = KeystrokeWatcher(
                lambda alarm, info: self.bridge.anomaly.emit(
                    alarm.as_dict(), dict(info)))
            self.watcher.start()
        except Exception:
            self.watcher = None  # e.g. no evdev permission on Linux

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.bridge.poll)
        self.timer.start(POLL_MS)
        self.bridge.poll()

    def notify(self, title, text):
        if QSystemTrayIcon.supportsMessages():
            self.tray.showMessage(title, text, QSystemTrayIcon.Information,
                                  5000)

    def on_pending(self, items):
        if self.service_ok is False:
            self.notify("SYMPACT", "Connected to the SYMPACT service.")
        self.service_ok = True
        current = {item["id"]: item for item in items}

        for pending_id, item in current.items():
            if pending_id in self.dialogs:
                continue
            dialog = ApprovalDialog(item)
            dialog.decided.connect(self.bridge.decide)
            dialog.finished.connect(
                lambda _r, pid=pending_id: self.dialogs.pop(pid, None))
            self.dialogs[pending_id] = dialog
            self.notify("SYMPACT", "A new USB device was blocked. "
                        "Answer in the SYMPACT window.")
            dialog.show()
            dialog.raise_()
            dialog.activateWindow()

        # Service timed it out or it was unplugged.
        for pending_id in list(self.dialogs):
            if pending_id not in current:
                dialog = self.dialogs.pop(pending_id)
                dialog.finished_once = True
                dialog.close()

    def on_decision_result(self, pending_id, reply):
        dialog = self.dialogs.get(pending_id)
        result = reply.get("result")
        if result == "approved":
            if dialog:
                dialog.approved()
            self.notify("SYMPACT", "Device allowed.")
        elif result in ("denied", "locked_out"):
            if dialog and result == "locked_out":
                dialog.finished_once = True
                dialog.close()
            self.notify("SYMPACT", "Device stays blocked.")
        elif dialog and reply.get("error"):
            # Wrong code: the service issued a new one; fetch it.
            def refresh(items, pid=pending_id, error=reply["error"]):
                for item in items:
                    if item["id"] == pid and pid in self.dialogs:
                        self.dialogs[pid].update_item(item, error)
                self.bridge.pending_received.disconnect(refresh)
            self.bridge.pending_received.connect(refresh)
            self.bridge.poll()

    def on_anomaly(self, alarm, info):
        from analyzer.timing.watch import lock_screen
        lock_screen()
        self.notify("SYMPACT", "Machine-speed typing detected. The screen "
                    "was locked and the device is being blocked.")

        def work():
            try:
                self.bridge.send({"op": "input_anomaly", "alarm": alarm,
                                  **{k: info.get(k) for k in
                                     ("vendor_id", "product_id",
                                      "instance_id")}})
            except Exception:
                pass
        self.bridge._run(work)

    def on_service_down(self, error):
        if self.service_ok is not False:
            self.notify("SYMPACT", "The SYMPACT service is not reachable. "
                        "New devices stay blocked by Windows policy.")
        self.service_ok = False

    def show_status(self):
        state = {True: "connected", False: "not reachable",
                 None: "connecting"}[self.service_ok]
        QMessageBox.information(None, "SYMPACT",
                                f"Service: {state}\n"
                                f"Devices waiting: {len(self.dialogs)}")


def main():
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    Agent(app)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
