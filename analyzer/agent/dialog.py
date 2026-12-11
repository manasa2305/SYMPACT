
# SYMPACT - Approval dialog
#
# Built against the attacks in the plan's "hardening the window" section:
#   - focus starts on Deny, Enter means Deny, closing means Deny
#   - "Allow" has no keyboard mnemonic
#   - input is ignored for 500 ms after the window appears, so typing that was
#     already in progress (or a device's timed burst) cannot land in it
#   - auto-deny when the service's timer runs out
#   - device strings are shown as plain text, never as rich text or HTML
#   - approval needs the code the service issued; the dialog never decides

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont, QRegularExpressionValidator
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

INPUT_GRACE_MS = 500

CLASS_NAMES = {
    "01": "audio", "02": "communications", "03": "HID (keyboard/mouse)",
    "07": "printer", "08": "mass storage", "09": "hub", "0a": "CDC data",
    "0e": "video", "e0": "wireless", "ef": "misc", "fe": "app-specific",
    "ff": "vendor-specific",
}


def plain(text):
    label = QLabel("" if text is None else str(text))
    label.setTextFormat(Qt.PlainText)
    label.setTextInteractionFlags(Qt.TextSelectableByMouse)
    label.setWordWrap(True)
    return label


def describe_interfaces(classes):
    return ", ".join(f"{CLASS_NAMES.get(c, 'class ' + c)} ({c})"
                     for c in classes or []) or "unknown"


class ApprovalDialog(QDialog):
    """Emits decided(id, decision, code). decision is 'allow' or 'deny'."""

    decided = Signal(str, str, str)

    def __init__(self, item, parent=None):
        super().__init__(parent)
        self.item = item
        self.finished_once = False
        self.remaining = int(item.get("expires_in", 60))

        self.setWindowTitle("SYMPACT - New USB device blocked")
        self.setWindowFlag(Qt.WindowStaysOnTopHint, True)
        self.setWindowFlag(Qt.WindowContextHelpButtonHint, False)
        self.setModal(True)

        device = item["device"]
        layout = QVBoxLayout(self)

        title = plain("A new USB device was blocked. It cannot type or "
                      "click until you allow it.")
        title.setFont(QFont(title.font().family(), weight=QFont.Bold))
        layout.addWidget(title)

        form = QFormLayout()
        form.addRow("Product:", plain(device.get("product") or "(not reported)"))
        form.addRow("Manufacturer:", plain(device.get("manufacturer")
                                           or "(not reported)"))
        form.addRow("VID:PID:", plain(f"{device.get('vendor_id')}:"
                                      f"{device.get('product_id')}"))
        form.addRow("Serial:", plain(device.get("serial") or "(none)"))
        form.addRow("Port:", plain(device.get("port_path")))
        form.addRow("Interfaces:", plain(
            describe_interfaces(device.get("interface_classes"))))
        form.addRow("Status:", plain(
            f"{item.get('identity_status')}, crypto "
            f"{item.get('crypto_status')}, risk "
            f"{item.get('risk', {}).get('score')}/100"))
        layout.addLayout(form)

        for line in list(item.get("reasons", [])) + list(item.get("warnings", [])):
            warning = plain("⚠ " + line)
            warning.setStyleSheet("color: #b00020;")
            layout.addWidget(warning)
        if item.get("duplicate_identity"):
            warning = plain("⚠ Another attached device reports the same "
                            "identity. This can mean a clone or an implant.")
            warning.setStyleSheet("color: #b00020;")
            layout.addWidget(warning)

        layout.addWidget(plain(
            "Only allow it if you just plugged in this exact device. "
            "To allow, type this code:"))
        self.code_label = plain(item.get("code"))
        self.code_label.setFont(QFont("monospace", 20, QFont.Bold))
        self.code_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.code_label)

        self.code_input = QLineEdit()
        self.code_input.setMaxLength(6)
        self.code_input.setPlaceholderText("6-digit code")
        self.code_input.setValidator(QRegularExpressionValidator(r"\d{0,6}"))
        layout.addWidget(self.code_input)

        self.error_label = plain("")
        self.error_label.setStyleSheet("color: #b00020;")
        layout.addWidget(self.error_label)

        self.timer_label = plain("")
        layout.addWidget(self.timer_label)

        buttons = QHBoxLayout()
        self.deny_button = QPushButton("Deny")       # default, Enter = Deny
        self.allow_button = QPushButton("Allow")     # no '&': no mnemonic
        self.deny_button.setDefault(True)
        self.deny_button.setAutoDefault(True)
        self.allow_button.setAutoDefault(False)
        buttons.addWidget(self.allow_button)
        buttons.addStretch()
        buttons.addWidget(self.deny_button)
        layout.addLayout(buttons)

        self.deny_button.clicked.connect(self.deny)
        self.allow_button.clicked.connect(self.allow)

        # Ignore everything for the first 500 ms.
        self._set_input_enabled(False)
        QTimer.singleShot(INPUT_GRACE_MS, self._grace_over)

        self.countdown = QTimer(self)
        self.countdown.timeout.connect(self._tick)
        self.countdown.start(1000)
        self._update_timer_label()

    # ------------------------------------------------------------ state

    def _set_input_enabled(self, enabled):
        self.code_input.setEnabled(enabled)
        self.allow_button.setEnabled(enabled)
        self.deny_button.setEnabled(True)  # Deny is always available

    def _grace_over(self):
        self._set_input_enabled(True)
        self.deny_button.setFocus()

    def _tick(self):
        self.remaining -= 1
        self._update_timer_label()
        if self.remaining <= 0:
            self.deny()

    def _update_timer_label(self):
        self.timer_label.setText(
            f"Denied automatically in {max(self.remaining, 0)} s.")

    def update_item(self, item, error=None):
        """New code from the service after a wrong attempt."""
        self.item = item
        self.code_label.setText(item.get("code", ""))
        self.code_input.clear()
        self.remaining = int(item.get("expires_in", self.remaining))
        if error:
            self.error_label.setText(error)
        self.deny_button.setFocus()

    # ---------------------------------------------------------- outcomes

    def _finish(self, decision, code=""):
        if self.finished_once:
            return
        if decision == "deny":
            self.finished_once = True
            self.countdown.stop()
        self.decided.emit(self.item["id"], decision, code)
        if decision == "deny":
            self.done(QDialog.Rejected)

    def allow(self):
        if not self.allow_button.isEnabled():
            return
        code = self.code_input.text()
        if len(code) != 6:
            self.error_label.setText("Type the 6-digit code shown above.")
            return
        self._finish("allow", code)

    def deny(self):
        self._finish("deny")

    def approved(self):
        self.finished_once = True
        self.countdown.stop()
        self.done(QDialog.Accepted)

    def closeEvent(self, event):
        self.deny()
        event.accept()

    def reject(self):  # Esc
        self.deny()
