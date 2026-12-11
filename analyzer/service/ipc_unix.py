
# SYMPACT - Linux IPC: pathname Unix socket checked with SO_PEERCRED
#
# Never an abstract socket ("socket permissions have no meaning" there) and
# never a TCP port (no per-user access control). The socket file is 0660 and
# owned by the approver group; SO_PEERCRED tells us the real uid of the peer,
# which the peer cannot fake.

import grp
import os
import pwd
import socket
import socketserver
import struct
import threading

from analyzer.service.core import PeerInfo
from analyzer.service.protocol import MAX_MESSAGE, decode, encode

DEFAULT_SOCKET = "/run/sympact/sympact.sock"
APPROVER_GROUP = "sympact-approvers"


def peer_credentials(sock):
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                            struct.calcsize("3i"))
    return struct.unpack("3i", creds)  # pid, uid, gid


def default_authorizer(uid, gid, group=APPROVER_GROUP):
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)
    if uid == 0:
        return PeerInfo(name, True)
    try:
        members = grp.getgrnam(group)
        allowed = name in members.gr_mem or gid == members.gr_gid
    except KeyError:
        allowed = False
    return PeerInfo(name, allowed, detail=f"uid={uid}")


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        _, uid, gid = peer_credentials(self.connection)
        peer = server.authorizer(uid, gid)
        while True:
            line = self.rfile.readline(MAX_MESSAGE + 1)
            if not line:
                return
            try:
                response = server.core.handle_request(decode(line), peer)
            except (ValueError, UnicodeDecodeError):
                response = {"ok": False, "error": "malformed message"}
            self.wfile.write(encode(response))


class UnixIpcServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, core, path=DEFAULT_SOCKET, authorizer=None,
                 group=APPROVER_GROUP, mode=0o660):
        self.core = core
        self.authorizer = authorizer or default_authorizer
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, mode=0o755, exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)
        old = os.umask(0o177)
        try:
            super().__init__(path, _Handler)
        finally:
            os.umask(old)
        try:
            os.chown(path, 0, grp.getgrnam(group).gr_gid)
        except (KeyError, PermissionError):
            pass
        os.chmod(path, mode)

    def start(self):
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread


def request(message, path=DEFAULT_SOCKET, timeout=5.0):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
        sock.sendall(encode(message))
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return decode(data)
