import os
import socket
import sys

ip, host, method, path, *rest = sys.argv[1:]
if rest == ["forge"]:
    os.setgid(65500)
    os.setuid(65500)
try:
    socket.socket().setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x41525458)
    mark = "set"
except PermissionError:
    mark = "EPERM"
try:
    with socket.create_connection((ip, 80), timeout=8) as s:
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        status = s.recv(4096).split(b"\r\n")[0].decode()
except OSError as exc:
    status = type(exc).__name__
print(f"uid={os.getuid()} mark={mark} status={status}")
