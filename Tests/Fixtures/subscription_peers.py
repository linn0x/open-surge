"""Serve a local subscription and origin, with two identifiable HTTP CONNECT peers."""

import base64
import http.client
import json
import socket
import subprocess
import sys
import time
import uuid
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class Origin(Handler):
    def do_GET(self):
        if self.path.partition("?")[0] == "/geo/Country.mmdb":
            try:
                self.reply(200, (directory / "country.mmdb").read_bytes())
            except FileNotFoundError:
                self.reply(404, b"")
            return
        redirects = {"/entry/config": "/profiles/current/main", "/profiles/current/groups": "/assets/routing/groups"}
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.end_headers()
            return
        file = {"/feed/main": "main", "/feed/nodes": "nodes", "/profiles/current/main": "main",
                "/profiles/current/nodes": "root-nodes", "/assets/routing/groups": "groups",
                "/assets/routing/nodes": "child-nodes"}.get(self.path)
        if file:
            if "OpenSurge/" not in self.headers.get("User-Agent", ""):
                self.reply(406, b"Expected a subscription client")
                return
            try:
                data = (directory / file).read_bytes()
            except FileNotFoundError:
                self.reply(404, b"")
            else:
                self.reply(200, data)
        else:
            body = f"{self.headers.get('X-Test-Peer', 'direct')} {self.path}"
            self.reply(200, body.encode())


class Peer(Handler):
    def do_CONNECT(self):
        if self.path != f"127.0.0.1:{origin.server_port}":
            self.reply(403, b"")
            return
        self.send_response_only(200)
        self.end_headers()
        self.connection.settimeout(5)
        line = self.rfile.readline(8192).decode().split()
        if len(line) != 3 or line[0] != "GET":
            return
        http.client.parse_headers(self.rfile)
        connection = http.client.HTTPConnection("127.0.0.1", origin.server_port, timeout=5)
        try:
            connection.request("GET", line[1], headers={"X-Test-Peer": self.server.peer})
            response = connection.getresponse()
            self.reply(response.status, response.read())
        finally:
            connection.close()


def start(handler, name=""):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.peer = name
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


directory = Path(sys.argv[1])
origin = start(Origin)
first, second = start(Peer, "first"), start(Peer, "second")
with socket.socket() as reserved:
    reserved.bind(("127.0.0.1", 0))
    proxy_port = reserved.getsockname()[1]
server_process = None
try:
    if len(sys.argv) > 2:
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            node_port = reserved.getsockname()[1]
        node_id = str(uuid.uuid4())
        config = {
            "inbounds": [{
                "listen": "127.0.0.1", "port": node_port, "protocol": "vless",
                "settings": {"clients": [{"id": node_id}], "decryption": "none"},
                "streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "marketFeed"}},
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{origin.server_port}"}}],
        }
        config_file = directory / "reference.json"
        config_file.write_text(json.dumps(config))
        server_process = subprocess.Popen([sys.argv[2], "run", "-c", str(config_file)], stdout=subprocess.DEVNULL)
        for _ in range(100):
            if server_process.poll() is not None:
                raise RuntimeError("The reference gRPC server exited")
            try:
                with socket.create_connection(("127.0.0.1", node_port), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError("The reference gRPC server did not listen")
        link = f"vless://{node_id}@127.0.0.1:{node_port}?type=grpc&serviceName=marketFeed&security=none#Market"
        (directory / "main").write_bytes(base64.b64encode(link.encode()))
    print(json.dumps([origin.server_port, first.server_port, second.server_port, proxy_port]), flush=True)
    sys.stdin.buffer.read()
finally:
    if server_process is not None:
        server_process.terminate()
        server_process.wait()
