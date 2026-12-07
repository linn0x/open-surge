"""Loopback echo targets and an audit token for a process distinct from the test host."""
import base64
import ctypes
import json
import socket
import socketserver
import sys
import threading

lib = ctypes.CDLL(None)
task = ctypes.c_uint32.in_dll(lib, "mach_task_self_").value
audit_token = (ctypes.c_uint32 * 8)()
count = ctypes.c_uint32(len(audit_token))
if lib.task_info(task, int(sys.argv[1]), audit_token, ctypes.byref(count)) != 0:
    raise RuntimeError("Could not obtain the fixture process audit token")


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        self.request.sendall(self.request.recv(1))


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        sock.sendto(payload, self.client_address)


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), TCP) as tcp, \
        socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDP) as udp:
    for server in (tcp, udp):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        proxy_port = spare.getsockname()[1]
    print(json.dumps(dict(tcp=tcp.server_address[1], udp=udp.server_address[1],
                          proxy=proxy_port, token=base64.b64encode(bytes(audit_token)).decode())))
    sys.stdin.buffer.read()
