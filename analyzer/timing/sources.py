
# SYMPACT - Per-device keystroke sources
#
# Windows: Raw Input tags every key event with the device that produced it
#          (a low-level hook cannot: KBDLLHOOKSTRUCT has no device field).
#          It observes; it cannot stop delivery. Input with no device handle
#          was injected by software (SendInput).
# Linux:   evdev, one /dev/input/eventX per device (needs the input group
#          or root).
#
# Each source calls on_key(source_id, info, key, is_down, t_ms).

import re
import sys

DEVICE_NAME_RE = re.compile(
    r"^\\\\\?\\(HID|USB)#(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}[^#]*)#([^#]+)#",
)
VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})")


def parse_raw_input_name(name):
    """
    '\\\\?\\HID#VID_1234&PID_5678&MI_00#8&1&0&0000#{884b96c3-...}' ->
    {'instance_id': 'HID\\VID_1234&PID_5678&MI_00\\8&1&0&0000',
     'vendor_id': '1234', 'product_id': '5678'}
    """
    match = DEVICE_NAME_RE.match(name or "")
    if not match:
        return {"instance_id": None, "vendor_id": None, "product_id": None}
    enumerator, device_part, instance = match.groups()
    ids = VID_PID_RE.search(device_part)
    return {
        "instance_id": f"{enumerator.upper()}\\{device_part}\\{instance}",
        "vendor_id": ids.group(1).lower(),
        "product_id": ids.group(2).lower(),
    }


def run_windows_raw_input(on_key, stop_event):
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    WM_INPUT = 0x00FF
    RID_INPUT = 0x10000003
    RIDI_DEVICENAME = 0x20000007
    RIDEV_INPUTSINK = 0x00000100
    RIM_TYPEKEYBOARD = 1
    RI_KEY_BREAK = 0x01
    HWND_MESSAGE = wintypes.HWND(-3)
    LRESULT = ctypes.c_ssize_t

    class RAWINPUTDEVICE(ctypes.Structure):
        _fields_ = [("usUsagePage", wintypes.USHORT),
                    ("usUsage", wintypes.USHORT),
                    ("dwFlags", wintypes.DWORD),
                    ("hwndTarget", wintypes.HWND)]

    class RAWINPUTHEADER(ctypes.Structure):
        _fields_ = [("dwType", wintypes.DWORD), ("dwSize", wintypes.DWORD),
                    ("hDevice", wintypes.HANDLE), ("wParam", wintypes.WPARAM)]

    class RAWKEYBOARD(ctypes.Structure):
        _fields_ = [("MakeCode", wintypes.USHORT), ("Flags", wintypes.USHORT),
                    ("Reserved", wintypes.USHORT), ("VKey", wintypes.USHORT),
                    ("Message", wintypes.UINT),
                    ("ExtraInformation", wintypes.ULONG)]

    class RAWINPUT(ctypes.Structure):
        _fields_ = [("header", RAWINPUTHEADER), ("keyboard", RAWKEYBOARD)]

    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON), ("hCursor", wintypes.HANDLE),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                    ("hIconSm", wintypes.HICON)]

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                      wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.GetRawInputData.argtypes = [wintypes.HANDLE, wintypes.UINT,
                                       ctypes.c_void_p,
                                       ctypes.POINTER(wintypes.UINT),
                                       wintypes.UINT]
    user32.GetRawInputDeviceInfoW.argtypes = [wintypes.HANDLE, wintypes.UINT,
                                              ctypes.c_void_p,
                                              ctypes.POINTER(wintypes.UINT)]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]

    names = {}

    def device_name(handle):
        if not handle:
            return "injected"
        if handle in names:
            return names[handle]
        size = wintypes.UINT(0)
        user32.GetRawInputDeviceInfoW(handle, RIDI_DEVICENAME, None,
                                      ctypes.byref(size))
        buffer = ctypes.create_unicode_buffer(size.value + 1)
        user32.GetRawInputDeviceInfoW(handle, RIDI_DEVICENAME, buffer,
                                      ctypes.byref(size))
        names[handle] = buffer.value
        return buffer.value

    def wndproc(hwnd, msg, wparam, lparam):
        if msg == WM_INPUT:
            raw = RAWINPUT()
            size = wintypes.UINT(ctypes.sizeof(raw))
            got = user32.GetRawInputData(
                lparam, RID_INPUT, ctypes.byref(raw), ctypes.byref(size),
                ctypes.sizeof(RAWINPUTHEADER))
            if got not in (0xFFFFFFFF, -1) and \
                    raw.header.dwType == RIM_TYPEKEYBOARD:
                name = device_name(raw.header.hDevice)
                info = parse_raw_input_name(name)
                is_down = not (raw.keyboard.Flags & RI_KEY_BREAK)
                on_key(name, info, raw.keyboard.VKey, is_down,
                       float(user32.GetMessageTime() & 0xFFFFFFFF))
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    proc = WNDPROC(wndproc)  # keep a reference for the life of the loop
    hinstance = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
    wc.lpfnWndProc = proc
    wc.hInstance = hinstance
    wc.lpszClassName = "SympactRawInput"
    user32.RegisterClassExW(ctypes.byref(wc))
    hwnd = user32.CreateWindowExW(0, wc.lpszClassName, None, 0, 0, 0, 0, 0,
                                  HWND_MESSAGE, None, hinstance, None)

    device = RAWINPUTDEVICE(0x01, 0x06, RIDEV_INPUTSINK, hwnd)  # keyboards
    if not user32.RegisterRawInputDevices(ctypes.byref(device), 1,
                                          ctypes.sizeof(device)):
        raise OSError(ctypes.get_last_error(), "RegisterRawInputDevices")

    msg = wintypes.MSG()
    PM_REMOVE = 1
    while not stop_event.is_set():
        while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        user32.MsgWaitForMultipleObjects(0, None, False, 100, 0x04FF)


def run_linux_evdev(on_key, stop_event):
    import select

    import evdev
    from evdev import ecodes

    from analyzer.shield.linux import SHIELD_KEYBOARD
    from analyzer.silent_test import usb_port

    devices = []
    for path in evdev.list_devices():
        try:
            device = evdev.InputDevice(path)
        except OSError:
            continue
        keys = device.capabilities().get(ecodes.EV_KEY, [])
        if device.name == SHIELD_KEYBOARD and usb_port(path) is None:
            continue  # keys the HID shield already checked and released
        if ecodes.KEY_A in keys:
            devices.append(device)
    by_fd = {device.fd: device for device in devices}

    while not stop_event.is_set() and by_fd:
        ready, _, _ = select.select(list(by_fd), [], [], 0.2)
        for fd in ready:
            device = by_fd[fd]
            info = {"instance_id": device.path,
                    "vendor_id": f"{device.info.vendor:04x}",
                    "product_id": f"{device.info.product:04x}"}
            try:
                for event in device.read():
                    if event.type == ecodes.EV_KEY and event.value in (0, 1):
                        on_key(device.path, info, event.code,
                               event.value == 1, event.timestamp() * 1000.0)
            except OSError:
                del by_fd[fd]  # unplugged


def run_default(on_key, stop_event):
    if sys.platform.startswith("win"):
        return run_windows_raw_input(on_key, stop_event)
    return run_linux_evdev(on_key, stop_event)
