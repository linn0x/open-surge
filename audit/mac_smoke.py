"""Exercise the packaged Mac binaries against temporary loopback fixtures."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import gzip
import select
import socket
import ssl
import subprocess
import urllib.request
import urllib.error
import threading
import time

APP = Path(os.environ.get("OPENSURGE_TEST_HELPERS",
                          Path(__file__).resolve().parents[1] / "build/Open Surge.app/Contents/MacOS"))


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"open-surge-origin " + self.path.encode())

    def log_message(self, *_args):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(proxy, url, *options):
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--max-time", "5", "--noproxy", "",
         "--proxy", proxy, *options, "-w", "\n%{http_code}", url],
        check=True, text=True, capture_output=True,
    )
    return result.stdout.rsplit("\n", 1)


def event(proc):
    if not select.select([proc.stdout], [], [], 5)[0]:
        raise TimeoutError("debug proxy did not emit an event")
    return json.loads(proc.stdout.readline())


def compare_script_results(original_cli, root, api):
    """Compare public script-evaluate results without changing the original profile."""
    compressed = list(gzip.compress(b"hello", mtime=0))
    samples = (
        ("timer-base64", 'setTimeout(() => $done({title:atob(btoa("ready")), content:"ok"}), 5)', ("auto", "jsc", "webview")),
        ("typed-array", '$done({title:String(new Uint8Array([257,0,255]).join(","))})', ("auto", "jsc", "webview")),
        ("gzip", f'const b=$utils.ungzip(new Uint8Array({compressed})); $done({{title:String.fromCharCode(...b),content:String($utils.ungzip(new Uint8Array([0]))===null)}})', ("auto",)),
    )
    for name, source, engines in samples:
        path = root / (name + ".js")
        path.write_text(source)
        raw = subprocess.run([original_cli, "script", "evaluate", path, "generic", "3"],
                             text=True, capture_output=True, check=True, timeout=8)
        result = raw.stdout.partition("Result:")[2].lstrip()
        expected, _ = json.JSONDecoder().raw_decode(result)
        for engine in engines:
            got = api("/v1/scripting/evaluate", "POST",
                      {"script_text": source, "mock_type": "generic", "engine": engine})["result"]
            assert got == expected, (name, engine, got, expected)
        print(f"PASS original Surge script result {name} ({', '.join(engines)})")


def check_log_subscription(cli):
    class Feed(Origin):
        cursor = "initial"

        def do_POST(self):
            assert self.path == "/v1/events"
            assert self.headers["Authorization"] == "Bearer fixture"
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"cursor": self.cursor, "events": []}).encode())

    with TemporaryDirectory() as home, ThreadingHTTPServer(("127.0.0.1", 0), Feed) as server:
        directory = Path(home) / "Library/Application Support/Open Surge"
        directory.mkdir(parents=True)
        (directory / "engine.json").write_text(json.dumps({
            "external-controller": f"127.0.0.1:{server.server_port}", "secret": "fixture"
        }))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        params = {"uri": "opensurge://logs"}
        env = dict(os.environ, CFFIXED_USER_HOME=home)
        with subprocess.Popen([cli, "mcp"], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as proc:
            def receive():
                assert select.select([proc.stdout], [], [], 5)[0], "Missing MCP event"
                return json.loads(proc.stdout.readline())

            def call(method):
                req = {"jsonrpc": "2.0", "method": "resources/" + method, "id": 1, "params": params}
                print(json.dumps(req), file=proc.stdin, flush=True)
                return receive()["result"]

            try:
                assert call("subscribe") == {}
                Feed.cursor = "next"
                message = receive()
                assert message["method"] == "notifications/resources/updated" and message["params"] == params
                assert json.loads(call("read")["contents"][0]["text"])["cursor"] == "next"
                assert call("unsubscribe") == {}
                Feed.cursor = "ignored"
                assert not select.select([proc.stdout], [], [], 1.2)[0]
            finally:
                proc.stdin.close()
                server.shutdown()
        result = subprocess.run([cli, "mcp", "--read-only"], env=env, input=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": params
        }) + "\n", text=True, capture_output=True, check=True, timeout=5)
        assert "error" in json.loads(result.stdout)
        print("PASS log subscription, notification, unsubscribe and read-only isolation")


def main():
    with TemporaryDirectory() as temp, ExitStack() as clean:
        root = Path(temp)
        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        clean.callback(origin.server_close)
        clean.callback(origin.shutdown)
        base = f"http://127.0.0.1:{origin.server_port}"

        port = free_port()
        config = root / "core.json"
        control = free_port()
        while port == control:
            control = free_port()
        settings = {"mixed-port": port, "allow-lan": False, "mode": "rule",
                    "external-controller": f"127.0.0.1:{control}", "secret": "local-fixture",
                    "proxy-groups": [{"name": "Pick", "type": "select", "proxies": ["DIRECT", "REJECT"]}],
                    "rules": ["DOMAIN,blocked.example,REJECT", "MATCH,Pick"]}
        config.write_text(json.dumps(settings))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def api(path, method="GET", body=None, key="local-fixture"):
            req = urllib.request.Request(f"http://127.0.0.1:{control}" + path, method=method,
                        headers={"X-Key": key, "Content-Type": "application/json"},
                        data=json.dumps(body).encode() if body is not None else None)
            with opener.open(req, timeout=4) as response:
                return json.load(response)
        core = subprocess.Popen([APP / "open-surge-core", "-parent-stdin", "-d", root, "-f", config],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        clean.callback(core.wait, 5)
        clean.callback(core.terminate)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        if original_cli := os.environ.get("OPEN_SURGE_REFERENCE_CLI"):
            compare_script_results(original_cli, root, api)
        proxy = f"http://127.0.0.1:{port}"
        assert request(proxy, base+"/http") == ["open-surge-origin /http","200"]
        assert request(proxy.replace("http:", "socks5h:"), base+"/socks5") == ["open-surge-origin /socks5","200"]
        assert request(proxy, base+"/connect", "--proxytunnel") == ["open-surge-origin /connect","200"]
        assert request(proxy, "http://blocked.example/")[1] == "502"
        print("PASS HTTP, SOCKS5, CONNECT and REJECT")

        assert api("/version")["version"].startswith("open-surge-core/")
        try:
            api("/version", key="invalid")
            raise AssertionError("unauthenticated controller response")
        except urllib.error.HTTPError as e:
            assert e.code == 401
        api("/v1/policy_groups/select", "POST", {"group_name": "Pick", "policy": "REJECT"})
        assert request(proxy, base + "/reject")[1] == "502"
        api("/v1/outbound", "POST", {"mode": "direct"})
        assert request(proxy, base + "/allowed")[1] == "200"
        stats = api("/connections")
        assert stats["uploadTotal"] > 0 and stats["downloadTotal"] > 0
        assert stats["ruleHits"] == [1, 4], stats
        history = api("/v1/requests/recent")["requests"]
        assert any(r["status"] == "Rejected" and r["finalPolicy"] == "REJECT" for r in history)
        api("/v1/policy_groups/select", "POST", {"group_name": "Pick", "policy": "DIRECT"})
        invalid = {**settings, "rules": ["MATCH,missing"]}
        try:
            api("/configs", "PUT", {"payload": json.dumps(invalid)})
            raise AssertionError("invalid reload accepted")
        except urllib.error.HTTPError as e:
            assert e.code == 400
        assert api("/v1/outbound")["mode"] == "direct"
        api("/configs", "PUT", {"payload": json.dumps(settings)})
        assert api("/v1/outbound")["mode"] == "rule"
        print("PASS API authentication, live policy and mode selection, counters, history and hot reload")

        script = root / "gate.js"
        script.write_text('$done({matched: $request.url.endsWith("/script") && $argument === "test"})')
        profile = root / "native.conf"
        profile.write_text("[Script]\ngate = type=rule, script-path=gate.js, argument=test\n"
                           "[Rule]\nUSER-AGENT,OpenSurge*,REJECT\nURL-REGEX,/url$,REJECT\n"
                           "SCRIPT,gate,REJECT\nFINAL,DIRECT\n")
        subprocess.run([APP / "OpenSurge", "--check", profile], check=True, capture_output=True)
        filtered = {**settings, "rule-scripts": {"gate": {"path": str(script), "argument": "test"}},
                    "rules": ["USER-AGENT,OpenSurge*,REJECT", "URL-REGEX,/url$,REJECT",
                              "SCRIPT,gate,REJECT", "MATCH,DIRECT"]}
        api("/configs", "PUT", {"payload": json.dumps(filtered)})
        assert request(proxy, base + "/ua", "-A", "OpenSurge/fixture")[1] == "502"
        assert request(proxy, base + "/url")[1] == "502"
        assert request(proxy, base + "/script")[1] == "502"
        assert request(proxy, base + "/allowed")[1] == "200"
        assert api("/connections")["ruleHits"] == [1, 1, 1, 1]
        api("/configs", "PUT", {"payload": json.dumps(settings)})
        print("PASS packaged profile checker, User-Agent, URL and JavaScript routing")

        sources = {
            "panel": '$done({title:$input.panelName,content:$trigger})',
            "timer": '$done({schedule:$cronexp})',
            "events": '$persistentStore.write($event.name,"last-event");$done()',
            "dnsjob": '$done({address:"127.0.0.1"})',
            "incoming": '$done({})',
            "outgoing": '$done({status:202,body:$response.body+" local-script"})',
        }
        for name, source in sources.items():
            (root / (name + ".js")).write_text(source)
        profile.write_text("[Script]\n" +
            'panel = script-path=panel.js\n' +
            'timer = type=cron,cronexp="0 0 * * *",script-path=timer.js\n' +
            'events = type=event,event-name=profile-reloaded,script-path=events.js\n' +
            'dnsjob = type=dns,script-path=dnsjob.js\n' +
            'incoming = type=http-request,pattern=.*,script-path=incoming.js\n' +
            'outgoing = type=http-response,pattern=.*,requires-body=true,script-path=outgoing.js\n' +
            'gate = type=rule,script-path=gate.js\n[Host]\nscript.test = script:dnsjob\n' +
            '[Panel]\nFixture = title="Loading",script-name=panel,update-interval=60\n[Rule]\nFINAL,DIRECT\n')
        subprocess.run([APP / "OpenSurge", "--check", profile], check=True, capture_output=True)
        jobs = {name: {"path": str(root / (name+".js")), "type": kind}
                for name, kind in zip(sources, ["generic","cron","event","dns","http-request","http-response"])}
        jobs["timer"]["cronexp"] = "0 0 * * *"
        jobs["events"]["event-name"] = "profile-reloaded"
        jobs["incoming"]["pattern"] = jobs["outgoing"]["pattern"] = ".*"
        jobs["outgoing"]["requires-body"] = True
        api("/configs", "PUT", {"payload": json.dumps({**settings, "rule-scripts": jobs, "hosts":{"script.test":"script:dnsjob"}})})
        assert api("/scripts/run","POST",{"script_name":"panel","panel":"Fixture","trigger":"button"})["result"] == {"title":"Fixture","content":"button"}
        assert api("/v1/scripting/cron/evaluate","POST",{"script_name":"timer"})["result"]["schedule"] == "0 0 * * *"
        assert api("/v1/scripting/evaluate","POST",{"script_text":"$done({kind:$script.type})","mock_type":"dns"})["result"] == {"kind":"dns"}
        assert request(proxy, f"http://script.test:{origin.server_port}/local-dns")[1] == "200"
        api("/scripts/local-port", "PUT", {"port":origin.server_port})
        assert request(proxy, base+"/edited") == ["open-surge-origin /edited local-script", "202"]
        api("/configs", "PUT", {"payload":json.dumps(settings)})
        assert api("/scripts/local-port")["port"] == 0
        print("PASS script declarations, cron API, panel execution, editor, scripted DNS and local HTTP processing")

        ca = root / "public-ca.pem"
        ca.write_bytes(subprocess.check_output([APP / "debug-proxy", "--export-ca", root]))
        assert b"PRIVATE KEY" not in ca.read_bytes()
        assert (root/"debug-ca.pem").stat().st_mode & 0o077 == 0

        cfg = {"Directory":temp, "Upstream":port, "Capture":True, "Hosts":["debug.example"],
               "Maps":[r'^http://mock\.example/value data-type=text data="temporary mock" status-code=201'],
               "Headers":[r"http-response ^http://mock\.example/ header-add Location /smoke"],
               "Bodies":[r"http-response ^http://mock\.example/ temporary verified"],
               "Rewrites": "\n".join([r"^http://redirect\.example/(.*) " + base + r"/$1 307",
                                      r"^https://debug\.example/(.*) " + base + r"/$1 header"])}
        debug = subprocess.Popen([APP / "debug-proxy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        clean.callback(debug.wait, 5)
        clean.callback(debug.stdin.close)
        debug.stdin.write(json.dumps(cfg).encode()+b"\n")
        debug.stdin.flush()
        ready = event(debug)
        assert ready["Kind"] == "ready", ready
        debug_proxy = f"http://127.0.0.1:{ready['Port']}"
        assert request(debug_proxy, "http://redirect.example/new", "-i")[0].find(base+"/new") >= 0
        assert event(debug)["Status"] == "307"
        mapped, status = request(debug_proxy, "http://mock.example/value", "-i")
        assert status == "201" and "verified mock" in mapped and "location: /smoke" in mapped.lower()
        assert event(debug)["Status"] == "201"
        print("PASS Map Local, response header and body rewrite")
        assert request(debug_proxy, "https://debug.example/inspected", "--cacert", str(ca)) == [
            "open-surge-origin /inspected","200"]
        inspected = event(debug)
        assert inspected["URL"] == "https://debug.example/inspected" and "open-surge-origin" in inspected["Details"]
        print("PASS URL redirect, allowlisted TLS, transparent rewrite, capture and public CA export")

        cert = root / "origin.crt"
        key = root / "origin.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                        "-keyout",key,"-out",cert], check=True, capture_output=True)
        tls_origin = ThreadingHTTPServer(("127.0.0.1",0),Origin)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert,key)
        tls_origin.socket = context.wrap_socket(tls_origin.socket,server_side=True)
        threading.Thread(target=tls_origin.serve_forever,daemon=True).start()
        clean.callback(tls_origin.server_close)
        clean.callback(tls_origin.shutdown)
        assert request(debug_proxy, f"https://127.0.0.1:{tls_origin.server_port}/opaque",
                       "--cacert",str(cert)) == ["open-surge-origin /opaque","200"]
        print("PASS unlisted host preserves origin TLS certificate")

        payload = {"jsonrpc":"2.0","id":1,"method":"tools/list"}
        result = subprocess.run([APP/"OpenSurge","--mcp"],input=json.dumps(payload)+"\n",
                                text=True,capture_output=True,check=True,timeout=5)
        tools = json.loads(result.stdout)["result"]["tools"]
        read_only = {"profiles", "explain_route", "status", "connections", "recent_connections", "policies", "rules", "dns", "traffic"}
        operations = {"manage_profile", "logs", "set_mode", "select_policy", "test_policy", "dns_flush", "kill_connection"}
        assert {tool["name"] for tool in tools} == read_only | operations
        assert len(tools) == len(read_only | operations)
        print("PASS packaged MCP tool discovery")

        # Invalid commands must never open a window or silently start an unrestricted server.
        cli = APP / "OpenSurge"
        check_log_subscription(cli)
        result = subprocess.run([cli, "mcp", "tools", "--read-only", "--json"],
                                text=True, capture_output=True, check=True, timeout=5)
        offline = json.loads(result.stdout)["tools"]
        assert {t["name"] for t in offline} == read_only
        result = subprocess.run([cli, "mcp", "config", "--read-only"],
                                text=True, capture_output=True, check=True, timeout=5)
        config = json.loads(result.stdout)["mcpServers"]["open-surge"]
        assert config["args"] == ["--mcp", "--read-only"]
        assert Path(config["command"]).samefile(cli)
        # Use invalid arguments so a broken access check cannot change live settings.
        calls = [{"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":name,"arguments":[]}}
                 for i, name in enumerate(sorted(operations), 2)]
        ping = {"jsonrpc":"2.0", "id":99, "method":"ping"}
        stream = "bad JSON\n" + "".join(json.dumps(req)+"\n" for req in [payload, *calls, ping])
        for flags in [config["args"], ["mcp", "--read-only"]]:
            result = subprocess.run([cli, *flags], input=stream, text=True, capture_output=True,
                                    check=True, timeout=5)
            replies = [json.loads(line) for line in result.stdout.splitlines()]
            assert replies[0]["error"]["code"] == -32700
            assert replies[1]["result"]["tools"] == offline
            assert len(replies) == len(calls) + 3 and replies[-1]["id"] == 99
            for reply in replies[2:-1]:
                assert reply["result"]["isError"] and "read-only" in reply["result"]["content"][0]["text"]
        result = subprocess.run([cli, "mcp", "--read-onyl", "--json"], text=True, capture_output=True, timeout=5)
        assert result.returncode == 1 and json.loads(result.stderr)["error"]["message"]
        print("PASS read-only MCP enforcement, config, CLI discovery and JSON errors")

        # These entries come from the pinned bundled MMDBs. Every route rejects
        # locally, including the fallback, so no destination receives traffic.
        lookups = ("http://8.8.8.8/", "http://[2001:4860:4860::8888]/",
                   "http://192.0.2.1/", "http://unresolved.invalid/")
        for rules, expected_hits in (
            (["GEOIP,Unknown,REJECT,no-resolve", "GEOIP,US,REJECT,no-resolve",
              "GEOIP,CA,REJECT,no-resolve", "MATCH,REJECT"],
             ([0, 1, 0, 0], [0, 1, 1, 0], [1, 1, 1, 0], [1, 1, 1, 1])),
            (["IP-ASN,unknown,REJECT,no-resolve", "IP-ASN,15169,REJECT,no-resolve", "MATCH,REJECT"],
             ([0, 1, 0], [0, 2, 0], [1, 2, 0], [1, 2, 1])),
        ):
            api("/configs", "PUT", {"payload": json.dumps({**settings, "ipv6": True, "rules": rules})})
            for url, expected in zip(lookups, expected_hits):
                assert request(proxy, url)[1] == "502", url
                hits = api("/connections")["ruleHits"]
                assert hits == expected, (rules, url, hits, expected)
        print("PASS bundled country and ASN routing for IPv4, IPv6 and unknown records")

        core.stdin.close()
        assert core.wait(timeout=4) == 0
        print("PASS proxy exits when parent closes its lifetime pipe")



if __name__ == "__main__":
    main()

