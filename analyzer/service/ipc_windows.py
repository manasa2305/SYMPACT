
# SYMPACT - Windows IPC: named pipe with an explicit security descriptor
#
#   - DACL: SYSTEM and Administrators full; Interactive Users read/write but
#     WITHOUT FILE_CREATE_PIPE_INSTANCE, so no client can squat the pipe.
#     The default DACL would also give Everyone and Anonymous read access.
#   - FILE_FLAG_FIRST_PIPE_INSTANCE: fail if someone created the pipe first.
#   - PIPE_REJECT_REMOTE_CLIENTS: local only.
#   - The client's identity comes from its token (ImpersonateNamedPipeClient),
#     never from its PID, which Project Zero showed can be spoofed.
#   - Approvals are accepted only from the active console session and from
#     members of Administrators or the local "SYMPACT Approvers" group.

import threading

from analyzer.service.core import PeerInfo
from analyzer.service.protocol import MAX_MESSAGE, decode, encode

PIPE_NAME = r"\\.\pipe\sympact"
APPROVER_GROUP = "SYMPACT Approvers"

# 0x12019F (generic read|write) minus FILE_CREATE_PIPE_INSTANCE (0x4).
PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"

FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008


def _security_attributes():
    import win32security
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = \
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            PIPE_SDDL, win32security.SDDL_REVISION_1)
    return sa


def _peer_from_pipe(handle):
    import win32api
    import win32pipe
    import win32security
    import win32ts

    win32pipe.ImpersonateNamedPipeClient(handle)
    try:
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True)
        user_sid = win32security.GetTokenInformation(
            token, win32security.TokenUser)[0]
        session = win32security.GetTokenInformation(
            token, win32security.TokenSessionId)
        try:
            name, domain, _ = win32security.LookupAccountSid(None, user_sid)
            user = f"{domain}\\{name}"
        except win32security.error:
            user = win32security.ConvertSidToStringSid(user_sid)

        admins = win32security.CreateWellKnownSid(
            win32security.WinBuiltinAdministratorsSid)
        may_approve = win32security.CheckTokenMembership(token, admins)
        if not may_approve:
            try:
                group_sid = win32security.LookupAccountName(
                    None, APPROVER_GROUP)[0]
                may_approve = win32security.CheckTokenMembership(
                    token, group_sid)
            except win32security.error:
                pass
    finally:
        win32security.RevertToSelf()

    console = win32ts.WTSGetActiveConsoleSessionId()
    return PeerInfo(user, bool(may_approve), session_ok=(session == console),
                    detail=f"session={session} console={console}")


class PipeIpcServer:
    def __init__(self, core, name=PIPE_NAME):
        self.core = core
        self.name = name
        self.stop_event = threading.Event()
        self.first = True

    def _create(self):
        import win32pipe
        flags = win32pipe.PIPE_ACCESS_DUPLEX
        if self.first:
            flags |= FILE_FLAG_FIRST_PIPE_INSTANCE
            self.first = False
        return win32pipe.CreateNamedPipe(
            self.name, flags,
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE |
            win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            win32pipe.PIPE_UNLIMITED_INSTANCES, MAX_MESSAGE, MAX_MESSAGE,
            0, _security_attributes())

    def _serve_client(self, handle):
        import win32file
        import win32pipe
        try:
            peer = _peer_from_pipe(handle)
            while not self.stop_event.is_set():
                try:
                    _, data = win32file.ReadFile(handle, MAX_MESSAGE)
                except Exception:
                    return
                try:
                    response = self.core.handle_request(decode(data), peer)
                except (ValueError, UnicodeDecodeError):
                    response = {"ok": False, "error": "malformed message"}
                win32file.WriteFile(handle, encode(response))
        finally:
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except Exception:
                pass
            win32file.CloseHandle(handle)

    def serve_forever(self):
        import win32pipe
        while not self.stop_event.is_set():
            handle = self._create()
            try:
                win32pipe.ConnectNamedPipe(handle, None)
            except Exception:
                continue
            threading.Thread(target=self._serve_client, args=(handle,),
                             daemon=True).start()

    def start(self):
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread


def request(message, name=PIPE_NAME):
    import win32file
    import win32pipe
    handle = win32file.CreateFile(
        name, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None,
        win32file.OPEN_EXISTING, 0, None)
    try:
        win32pipe.SetNamedPipeHandleState(
            handle, win32pipe.PIPE_READMODE_MESSAGE, None, None)
        win32file.WriteFile(handle, encode(message))
        _, data = win32file.ReadFile(handle, MAX_MESSAGE)
        return decode(data)
    finally:
        win32file.CloseHandle(handle)
