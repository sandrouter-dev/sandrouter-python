"""Tests against an in-process fake with the router's semantics
(services/sandrouter/router/server.go): sr_ IDs, Bearer sr_ keys, 402 for
free-tier limits, 404 for unknown sandboxes, 503 + Retry-After."""

import http.client
import json
import os
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, unquote, urlparse

import sandrouter
from sandrouter import DEFAULT_BASE_URL, Client, NotFoundError, SandrouterError

KEY = "sr_live_test"
# (method, path) of every request any ClientTest fake served; checked against
# the router's public route list by RouteCoverageTest.
HITS = set()
ROUTES = os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 4,
                      "services", "sandrouter", "router", "public_routes.txt")


class Fake:
    def __init__(self):
        self.boxes = {}
        self.n = 0
        self.fail503 = 0
        self.edge429 = 0
        self.port_calls = 0
        self.cap429 = 0
        self.redirect_auth = None
        self.proc_calls = []
        self.idem_keys = []
        self.by_idem = {}
        self.drop_creates = 0
        self.drop_execs = 0  # exec runs, then the connection dies before the answer
        self.execs = 0
        self.last_fork = None
        self.stdin = None
        self.killed = None
        self.resized = None
        self.ws_pongs = 0
        self.ws_resize = None
        self.last_start = None
        self.last_stream = None
        self.leaked = "not called"
        self.scoped = {}  # sandbox id -> its active scoped keys
        self.hosted = {}  # app id -> always-on app (publish)
        self.last_publish = None
        self.states = {}  # sandbox id -> GET's state, set by pause/resume
        self.revoked = []
        self.run429 = 0
        self.last_run = None
        self.tpl_polls = 0
        self.tpl_fail = False
        self.last_app = None
        self.tpl_build = 0
        self.tpl_stale_polls = 0
        self.tpl_newer = False
        self.tpl_token_deleted = False
        self.tpl_last_post = None
        self.tpl_latest_before = None  # latest reported before the POST
        self.tpl_pre = False  # next GET is create_template's pre-POST read
        self.tpl_lost = False  # the templates service restarted: no lastBuild
        self.last_create = None
        self.last_list_query = None
        self.labels: dict = {}
        self.account_deletes: list = []
        self.events_query = None
        self.lock = threading.Lock()


def handler(fake):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj=None, raw=None, headers=None):
            body = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b"")
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/octet-stream" if raw is not None else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _ndjson(self, lines):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            for l in lines:
                self.wfile.write(l)
                self.wfile.flush()

        def _ws_stream(self, u):
            """The agent's terminal protocol (services/sandbox/agent/stream.go):
            binary in is echoed, a resize is reported as output, "exit\\n" sends
            the exit event and closes, "cut\\n" closes without one."""
            import base64, hashlib, struct
            key = self.headers.get("Sec-WebSocket-Key", "")
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", acc)
            self.end_headers()
            self.wfile.flush()
            off = int(parse_qs(u.query).get("offset", ["0"])[0])

            def send(op, data):
                n = len(data)
                hdr = struct.pack(">BB", 0x80 | op, n) if n < 126 else struct.pack(">BBH", 0x80 | op, 126, n) if n < 65536 else struct.pack(">BBQ", 0x80 | op, 127, n)
                self.wfile.write(hdr + data)
                self.wfile.flush()

            def recv():
                b0, b1 = self.rfile.read(2)
                assert b1 & 0x80, "client frames must be masked"
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self.rfile.read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self.rfile.read(8))[0]
                mask = self.rfile.read(4)
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(self.rfile.read(n)))
                return b0 & 0x0F, data

            send(9, b"hb")  # a ping first: the client must answer it
            send(1, json.dumps({"gap": 3, "offset": off}).encode())
            seen = b""
            while True:
                op, data = recv()
                if op == 10:
                    fake.ws_pongs += 1
                    continue
                if op == 8:
                    return
                if op == 1:
                    fake.ws_resize = json.loads(data)["resize"]
                    data = b"resized %d,%d\n" % tuple(fake.ws_resize)
                seen += data
                send(2, data)
                off += len(data)
                if seen.endswith(b"cut\n"):
                    send(8, struct.pack(">H", 1000))
                    return
                if seen.endswith(b"exit\n"):
                    send(1, json.dumps({"exit": 7, "offset": off}).encode())
                    send(8, struct.pack(">H", 1000))
                    return

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def _route(self):
            u = urlparse(self.path)
            HITS.add((self.command, u.path))
            if u.path == "/redirect":
                fake.redirect_auth = self.headers.get("Authorization")
                return self._send(302, {}, headers={"Location": "/elsewhere"})
            if u.path == "/elsewhere":
                fake.leaked = self.headers.get("Authorization")
                return self._send(200, {"providers": []})
            if u.path == "/v1/providers":
                return self._send(200, {"providers": ["daytona", "e2b", "quicksand"]})
            if u.path == "/v1/billing":
                q = parse_qs(u.query)
                return self._send(200, {"month": q.get("month", ["2026-12"])[0], "plan": None, "auth": self.headers.get("Authorization")})
            with fake.lock:
                if fake.edge429 > 0:  # the edge's per-IP throttle: HTML, before the router
                    fake.edge429 -= 1
                    return self._send(429, raw=b"<!doctype html><title>429 Too Many Requests</title>")
            if self.headers.get("Authorization") != "Bearer " + KEY:
                return self._send(401, {"error": "invalid API key"})
            if u.path == "/v1/account":
                if self.command == "GET":
                    return self._send(200, {"id": "u_123"})
                body = json.loads(self._body() or b"{}")
                fake.account_deletes.append((self.headers.get("Content-Type"), body))
                if body.get("confirm") != "u_123":
                    return self._send(400, {"error": "confirm_mismatch"})
                return self._send(204)
            with fake.lock:
                if fake.cap429 > 0:
                    fake.cap429 -= 1
                    return self._send(429, {"error": "too many live sandboxes for this account; delete one first"})
                if fake.fail503 > 0:
                    fake.fail503 -= 1
                    return self._send(503, {"error": "no provider could create the sandbox, retry"}, headers={"Retry-After": "0"})
            if u.path == "/v1/apps" and self.command == "POST":
                r = json.loads(self._body())
                fake.last_app = r
                if r.get("health", {}).get("path") == "/never":
                    return self._send(504, {"error": "port 8080 did not answer 2xx/3xx on /never within 1 s", "step": "health", "deleted": "sr_app"})
                fake.n += 1
                sid = "sr_app%d" % fake.n
                fake.boxes[sid] = {"id": sid, "provider": "quicksand", "state": "ready"}
                p = "/v1/sandboxes/%s/ports/%d/" % (sid, r["port"])
                out = {"sandbox": fake.boxes[sid], "port": r["port"], "path": p, "url": "https://api.example" + p,
                       "pids": ["p1"], "readyMs": 812, "steps": [{"name": "create", "ms": 90}]}
                if r.get("preview"):
                    out["previewUrl"] = "https://8080-x.preview.sandrouter.ai/"
                return self._send(201, out)
            if u.path == "/v1/run/batch" and self.command == "POST":
                r = json.loads(self._body())
                fake.last_run = r
                if fake.run429 > 0:
                    fake.run429 -= 1
                    return self._send(429, {"error": "at most 4 runs at once per account"}, headers={"Retry-After": "1"})
                res = [{"stdout": "%s\n" % (x * 2 if isinstance(x, int) else x), "stderr": "", "exitCode": 0, "durationMs": 0.4} if x != "boom"
                       else {"stdout": "", "stderr": "Error: boom", "exitCode": 1, "durationMs": 0.3} for x in r["inputs"]]
                return self._send(200, {"results": res, "durationMs": 1.7})
            if u.path == "/v1/run" and self.command == "POST":
                r = json.loads(self._body())
                fake.last_run = r
                if fake.run429 > 0:
                    fake.run429 -= 1
                    return self._send(429, {"error": "at most 4 runs at once per account"}, headers={"Retry-After": "1"})
                if r.get("language") != "javascript":
                    return self._send(400, {"error": "bad request: language must be one of javascript"})
                if r["code"] == "while(true){}":
                    return self._send(200, {"stdout": "", "stderr": "", "exitCode": 124, "timedOut": True, "durationMs": 300.5})
                return self._send(200, {"stdout": "4\n", "stderr": "", "exitCode": 0, "durationMs": 4.2})
            if u.path == "/v1/templates" and self.command == "POST":
                r = json.loads(self._body())
                fake.tpl_last_post = r
                fake.tpl_polls = 0
                fake.tpl_build += 1
                return self._send(202, {"name": r["name"], "source": r["source"], "state": "building",
                                        "startedAt": "2026-12-08T00:00:%02dZ" % fake.tpl_build})
            if u.path == "/v1/templates/demo" and self.command == "DELETE":
                fake.tpl_deleted = True
                return self._send(204)
            if u.path == "/v1/templates/demo/token" and self.command == "DELETE":
                fake.tpl_token_deleted = True
                return self._send(204)
            if u.path == "/v1/templates/demo" and self.command == "GET" and fake.tpl_pre:
                # The GET create_template makes before its POST.
                fake.tpl_pre = False
                if fake.tpl_latest_before is None:
                    return self._send(404, {"error": "template not found"})
                return self._send(200, {"name": "demo", "path": "/tpl/demo", "latest": fake.tpl_latest_before,
                                        "versions": [{"version": fake.tpl_latest_before, "image": "x"}]})
            if u.path == "/v1/templates" and self.command == "GET":
                return self._send(200, {"templates": [{"name": "demo", "path": "/tpl/demo"}]})
            if u.path == "/v1/templates/demo" and self.command == "GET" and fake.tpl_lost:
                fake.tpl_polls += 1
                return self._send(200, {"name": "demo", "path": "/tpl/demo", "versions": []})
            if u.path == "/v1/templates/demo" and self.command == "GET":
                fake.tpl_polls += 1
                state = "building" if fake.tpl_polls < 2 else ("failed" if fake.tpl_fail else "ready")
                started = "2026-12-08T00:00:%02dZ" % fake.tpl_build
                if fake.tpl_newer:
                    state, started = "building", "2026-12-08T00:01:00.123456789Z"
                elif fake.tpl_polls <= fake.tpl_stale_polls:
                    # The server hasn't recorded the new build yet: it still
                    # reports the previous one, ready.
                    state, started = "ready", "2026-12-08T00:00:%02dZ" % (fake.tpl_build - 1)
                t = {"name": "demo", "path": "/tpl/demo", "versions": [], "lastBuild": {"name": "demo", "state": state, "startedAt": started}}
                if state == "failed":
                    t["lastBuild"]["error"] = "git fetch: not found"
                if state == "ready" or fake.tpl_newer:
                    t.update(versions=[{"version": "aaaaaaaaaaaa", "image": "x"}], latest="aaaaaaaaaaaa")
                return self._send(200, t)
            if u.path.startswith("/v1/templates/") and self.command == "GET":
                return self._send(404, {"error": "template not found"})
            if u.path == "/v1/sandboxes" and self.command == "POST":
                idem = self.headers.get("Idempotency-Key")
                fake.idem_keys.append(idem)
                if idem and idem in fake.by_idem:
                    self._body()
                    return self._send(200, fake.by_idem[idem])
                if fake.drop_creates > 0:
                    fake.drop_creates -= 1
                    self._body()
                    with fake.lock:
                        fake.n += 1
                        sid = "sr_%d" % fake.n
                        fake.boxes[sid] = {}
                    fake.by_idem[idem] = {"id": sid, "provider": "quicksand", "state": "ready"}
                    self.close_connection = True
                    self.connection.shutdown(2)  # lost response
                    return
                r = json.loads(self._body() or b"{}")
                fake.last_create = r
                if r.get("cpuMilli", 0) > 1000:
                    return self._send(402, {"error": "free credit allows up to 1 vCPU"})
                if r.get("provider") == "e2b":
                    return self._send(402, {"error": "add your e2b API key in the dashboard first"})
                with fake.lock:
                    fake.n += 1
                    sid = "sr_%d" % fake.n
                    fake.boxes[sid] = {}
                info = {"id": sid, "provider": "quicksand", "state": getattr(fake, "create_state", None) or ("ready" if r.get("wait") else "pending"), "createdAt": "2026-12-01T00:00:00Z"}
                if idem:
                    fake.by_idem[idem] = info
                return self._send(201, info)
            if u.path == "/v1/sandboxes" and self.command == "GET":
                fake.last_list_query = u.query
                # like a router older than #1421: ignores ?label= and returns everything
                return self._send(200, {"sandboxes": [{"id": i, "provider": "quicksand", "labels": fake.labels.get(i, {})}
                                                      for i in fake.boxes]})
            if u.path.endswith("/fork") and self.command == "POST":
                fake.proc_calls.append("%s %s" % (self.command, u.path))
                fake.idem_keys.append(self.headers.get("Idempotency-Key"))
                fb = json.loads(self._body() or b"{}")
                fake.last_fork = fb
                if fb.get("count", 1) > 1:  # fan-out: one copy fails, the rest are ready
                    boxes = [{"id": "sr_fork%d" % i, "provider": "quicksand", "state": "ready"} for i in range(1, fb["count"])]
                    return self._send(201, {"sandboxes": boxes, "failed": 1,
                                            "errors": ["some copies could not be created or copied; they were deleted and are not billed"]})
                return self._send(201, {"id": "sr_fork", "provider": "quicksand", "state": "ready"})
            if "/volumes" in u.path:
                fake.proc_calls.append("%s %s%s" % (self.command, u.path, "?" + u.query if u.query else ""))
                segs = u.path.split("/")
                if segs[2] == "sandboxes" and unquote(segs[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                if self.command == "GET":
                    return self._send(200, {"volumes": [{"name": "work", "size": 10}]})
                if self.command == "DELETE":
                    return self._send(204)
                if u.path.endswith("/restore"):
                    return self._send(200, {"restored": True})
                return self._send(200, {"name": segs[-1], "size": 10, "path": "/home/user"})
            if re.match(r"^/v1/sandboxes/[^/]+/publish$", u.path):
                sid = unquote(u.path.split("/")[3])
                if sid not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                r = json.loads(self._body())
                fake.last_publish = r
                old = [a for a in fake.hosted.values() if a["name"] == r["name"]]
                if old:
                    old[0].update(port=r["port"], revision=old[0]["revision"] + 1, status="starting")
                    return self._send(200, old[0])
                a = {"id": "app_%016x" % (len(fake.hosted) + 1), "name": r["name"], "host": r["name"] + "-abc123", "url": "https://" + r["name"] + "-abc123.app.sandrouter.ai/",
                     "port": r["port"], "revision": 1, "status": "starting"}
                fake.hosted[a["id"]] = a
                return self._send(201, a)
            if u.path == "/v1/hosted-apps" and self.command == "GET":
                return self._send(200, {"apps": list(fake.hosted.values())})
            m = re.match(r"^/v1/hosted-apps/([^/]+)(/stop|/start|/logs)?$", u.path)
            if m:
                a = fake.hosted.get(unquote(m.group(1)))
                if a is None:
                    return self._send(404, {"error": "app not found"})
                op = m.group(2)
                if self.command == "DELETE" and not op:
                    del fake.hosted[a["id"]]
                    return self._send(204)
                if op == "/logs":
                    tail = int(parse_qs(u.query).get("tail", ["200"])[0])
                    return self._send(200, {"logs": "".join("line %d\n" % i for i in range(tail))[-40:]})
                if op == "/stop":
                    a["status"] = "stopped"
                elif op == "/start":
                    a["status"] = "starting"
                elif a["status"] == "starting":
                    a["status"] = "running"  # the next GET sees it ready
                return self._send(200, a)
            if re.match(r"^/v1/sandboxes/[^/]+/keys(/[^/]+)?$", u.path):
                segs = u.path.split("/")
                sid = unquote(segs[3])
                if sid not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                keys = fake.scoped.setdefault(sid, [])
                if self.command == "POST":
                    r = json.loads(self._body())
                    k = {"id": "key_%d" % (sum(map(len, fake.scoped.values())) + 1), "name": r.get("name", ""),
                         "prefix": "sr_live_sco", "access": r.get("access", "full"), "createdAt": "2026-12-11T00:00:00Z"}
                    keys.append(k)
                    return self._send(201, {"secret": "sr_live_scoped", "sandboxId": sid, "access": k["access"],
                                            "ttl": r.get("ttlSeconds"), "key": k})
                if self.command == "GET" and len(segs) == 5:
                    return self._send(200, {"keys": keys})
                if self.command == "DELETE" and len(segs) == 6:
                    kid = unquote(segs[5])
                    if kid not in [k["id"] for k in keys] + fake.revoked:
                        return self._send(404, {"error": "scoped key not found"})
                    fake.scoped[sid] = [k for k in keys if k["id"] != kid]
                    fake.revoked.append(kid)
                    return self._send(204)
            if u.path.endswith("/liveview"):
                segs = u.path.split("/")
                if unquote(segs[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                r = json.loads(self._body())
                fake.last_liveview = r
                port = 6901 if r.get("mode") == "control" else 6902
                return self._send(200, {"url": "https://%d-x.p.sandrouter.ai/__qs/signin#sr_live" % port, "mode": r.get("mode", "view"),
                                        "port": port, "expiresAt": "2026-12-18T21:00:00Z", "keyId": "k_live"})
            if u.path.endswith("/previews"):
                segs = u.path.split("/")
                if unquote(segs[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                if self.command == "DELETE":
                    return self._send(204)
                r = json.loads(self._body())
                return self._send(200, {"url": "https://%d-x-secret.preview.sandrouter.ai/" % r["port"], "port": r["port"]})
            if "/ports/" in u.path:
                segs = u.path.split("/")  # ['', 'v1', 'sandboxes', id, 'ports', port, rest...]
                if unquote(segs[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                rest = "/" + "/".join(segs[6:])
                b = self._body().decode()
                fake.port_calls += 1
                up = {"X-Sandrouter-Upstream": "sandbox"}  # as the router marks relayed responses
                if rest == "/busy":  # the app's own HTML 429: an answer, not the edge
                    return self._send(429, raw=b"<h1>slow down</h1>", headers=up)
                return self._send(404 if rest == "/missing" else 200, headers=up,
                                  raw=("port %s %s %s%s %s" % (segs[5], self.command, rest, ("?" + u.query) if u.query else "", b)).encode())
            segs0 = u.path.split("/")
            if len(segs0) >= 4 and segs0[1:3] == ["v1", "sandboxes"] and (
                    self.command == "PATCH" or u.path.endswith("/archive") or u.path.endswith("/files/mkdir")
                    or (u.path.endswith("/files") and (self.command == "DELETE" or "list=1" in u.query))):
                fake.proc_calls.append("%s %s?%s" % (self.command, u.path, u.query))
                if unquote(segs0[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                if self.command == "PATCH":
                    r = json.loads(self._body())
                    return self._send(200, {"id": segs0[3], "expiresAt": "ttl+%d" % r["ttlSec"]})
                if u.path.endswith("/archive") and self.command == "PUT":
                    return self._send(200, {"bytes": len(self._body()), "entries": 1})
                if u.path.endswith("/archive"):
                    return self._send(200, raw=b"\x1f\x8b\x08")
                if "list=1" in u.query:
                    return self._send(200, {"entries": [{"name": "a.txt", "isDir": False}]})
                return self._send(204)
            if "/processes" in u.path:
                fake.proc_calls.append("%s %s%s" % (self.command, u.path, ("?" + u.query) if u.query else ""))
                segs = u.path.split("/")  # ['', 'v1', 'sandboxes', id, 'processes', pid?, sub?]
                if unquote(segs[3]) not in fake.boxes:
                    return self._send(404, {"error": "sandbox not found"})
                pid = segs[5] if len(segs) > 5 else ""
                sub = segs[6] if len(segs) > 6 else ""
                if not pid and self.command == "POST":
                    r = json.loads(self._body())
                    fake.last_start = r
                    return self._send(201, {"pid": "p1", "cmd": r["cmd"], "running": True, "stdinOpen": r.get("stdin")})
                if not pid:
                    return self._send(200, {"processes": [{"pid": "p1", "running": True}]})
                if sub == "output":
                    return self._ndjson([b'{"stream":"stdout","data":"tick\\n","offset":5}\n', b'{"exit":0,"offset":5}\n'])
                if sub == "stdin":
                    fake.stdin = self._body().decode() + ("<EOF>" if "eof=1" in u.query else "")
                    return self._send(204)
                if sub == "kill":
                    fake.killed = json.loads(self._body())["signal"]
                    return self._send(204)
                if sub == "stream":
                    return self._ws_stream(u)
                if sub == "resize":
                    b = json.loads(self._body())
                    fake.resized = (pid, b["cols"], b["rows"])
                    return self._send(200, {"pid": pid, "running": True})
                return self._send(200, {"pid": pid, "running": False, "exitCode": 0})
            if u.path.endswith("/exec") and "stream=1" in u.query:
                r = json.loads(self._body())
                fake.last_stream = r
                return self._ndjson([b'{"stream":"stdout","data":"hi\\n","offset":3}\n', b'{"exit":0,"offset":3}\n'])
            parts = u.path.split("/")  # ['', 'v1', 'sandboxes', id, sub?]
            if len(parts) < 4 or parts[1:3] != ["v1", "sandboxes"]:
                return self._send(404, {"error": "not found"})
            sid = unquote(parts[3])
            sub = parts[4] if len(parts) > 4 else ""
            files = fake.boxes.get(sid)
            if files is None:
                return self._send(404, {"error": "sandbox not found"})
            if sub == "events":
                fake.events_query = u.query
                return self._ndjson([b": ping\n\n",
                                     b'event: sandbox\ndata: {"id":"%s","expiresAt":"2026-12-24T12:20:00Z"}\n\n' % sid.encode(),
                                     b'event: expiring\ndata: {"id":"%s","expiresAt":"2026-12-24T12:20:00Z","secondsLeft":58}\n\n' % sid.encode(),
                                     b'event: expired\ndata: {"id":"%s","expiresAt":"2026-12-24T12:20:00Z"}\n\n' % sid.encode()])
            if not sub and self.command == "GET":
                info = {"id": sid, "provider": "quicksand"}
                st = fake.states.get(sid)
                if st:
                    info["state"] = st
                    if st == "failed":
                        info["message"] = "resume_cold: snapshot lost"
                return self._send(200, info)
            # Pause and resume finish by the next GET, as if the server's pause tick ran at once.
            if sub == "pause" and self.command == "POST":
                fake.states[sid] = "paused"
                return self._send(200, {"id": sid, "provider": "quicksand", "state": "pausing"})
            if sub == "resume" and self.command == "POST":
                st = fake.states.get(sid, "ready")
                if st in ("ready", "resuming"):  # idempotent, as sandbox-api's Manager.Resume
                    return self._send(200, {"id": sid, "provider": "quicksand", "state": st})
                if st not in ("paused", "cold"):
                    return self._send(409, {"error": "sandbox is " + st})
                fake.states[sid] = "ready" if st == "paused" else "failed"
                return self._send(200, {"id": sid, "provider": "quicksand", "state": "resuming"})
            if not sub and self.command == "DELETE":
                del fake.boxes[sid]
                return self._send(204)
            if sub == "exec":
                r = json.loads(self._body())
                fake.execs += 1
                if fake.drop_execs > 0:
                    fake.drop_execs -= 1
                    self.close_connection = True
                    self.connection.shutdown(2)  # ran, but the answer is lost
                    return
                cmd = r["cmd"]
                if cmd[0] == "false":
                    return self._send(200, {"exitCode": 1, "stdout": "", "stderr": "", "durationMs": 1})
                return self._send(200, {"exitCode": 0, "stdout": " ".join(cmd[1:]) + r.get("env", {}).get("X", "") + "\n", "stderr": "", "durationMs": 1})
            path = parse_qs(u.query).get("path", [""])[0]
            if self.command == "PUT":
                if self.headers.get("Content-Type") != "application/octet-stream":
                    return self._send(400, {"error": "ctype"})
                files[path] = self._body()
                return self._send(200, {"path": path})
            if path not in files:
                return self._send(404, {"error": "no such file"})
            return self._send(200, raw=files[path])

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _route

    return H


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]
        self.sr = Client(api_key=KEY, base_url=self.url)

    ran = 0

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        ClientTest.ran += 1

    def test_sandbox_events(self):
        # More cases (reconnect, drops, async) in test_events.py.
        sbx = self.sr.create()
        evs = list(sbx.sandbox_events())
        self.assertEqual([e["type"] for e in evs], ["sandbox", "expiring", "expired"])
        self.assertEqual(evs[1], {"type": "expiring", "id": sbx.id, "expiresAt": "2026-12-24T12:20:00Z", "secondsLeft": 58})
        self.assertEqual(self.fake.events_query, "")
        got = []
        sbx.on_expiring(120, got.append)
        self.assertEqual([e["secondsLeft"] for e in got], [58])
        self.assertEqual(self.fake.events_query, "before=120")

    def test_base_url_from_env(self):
        # SANDROUTER_BASE_URL points the client at a local or self-hosted router.
        old = os.environ.get("SANDROUTER_BASE_URL")
        try:
            os.environ["SANDROUTER_BASE_URL"] = self.url
            with Client(api_key=KEY).create() as sbx:
                self.assertTrue(sbx.id.startswith("sr_"))
            os.environ.pop("SANDROUTER_BASE_URL")
            self.assertEqual(Client(api_key=KEY)._base, DEFAULT_BASE_URL)
            self.assertEqual(Client(api_key=KEY, base_url="http://x/")._base, "http://x")
            # The env URL decides where the key goes. Same table in the Go and TS SDK tests.
            for u in ["https://router.example.com", "https://ROUTER.example.com:8443/v1", "http://localhost:8080", "http://LOCALHOST:8080", "HTTP://localhost", "http://[::1]:9", "http://127.0.0.1:9", "http://127.255.0.1/x", "http://[::1]", "HTTPS://router.example.com", "http://127.0.0.1#@evil.com"]:
                os.environ["SANDROUTER_BASE_URL"] = u
                Client(api_key=KEY)
            for u in ["http://router.example.com", "http://10.0.0.5", "ftp://x", "router.example.com", "https://x@evil.com", "http://evil.com\\@localhost", "http://127.1", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://localhost:abc", "https://", "http://[::1", "http://user:pw@localhost", "http://127.0.0.256", "http://localhost:", "http://::1", "http://[::1]x", "http://127.0.0.1.", "http://127.0.0.+1", "http://127.0.0.١", "http://0x7f.0.0.1", "http://2130706433", "http://%6cocalhost", "http://localhost;@evil.com"]:
                os.environ["SANDROUTER_BASE_URL"] = u
                with self.assertRaises(ValueError, msg=u):
                    Client(api_key=KEY)
                # In code, any URL is the caller's choice.
                Client(api_key=KEY, base_url="http://in-cluster-router:8080")
            os.environ.pop("SANDROUTER_BASE_URL")
        finally:
            if old is not None:
                os.environ["SANDROUTER_BASE_URL"] = old

    def test_lifecycle(self):
        sbx = self.sr.create()
        self.assertTrue(sbx.id.startswith("sr_"))
        self.assertEqual(sbx.provider, "quicksand")
        self.assertEqual(sbx.info["state"], "ready")  # waits by default
        r = sbx.exec(["echo", "hi"], env={"X": "!"})
        self.assertEqual((r.exit_code, r.stdout, r.ok), (0, "hi!\n", True))
        self.assertEqual(sbx.run("ls | wc -l").stdout, "-c ls | wc -l\n")
        self.assertEqual(sbx.exec(["false"]).exit_code, 1)
        sbx.write_file("/work/a b.txt", "héllo")
        self.assertEqual(sbx.read_text("/work/a b.txt"), "héllo")
        sbx.write_file("/work/bin", b"\x00\xff\x01")
        self.assertEqual(sbx.read_file("/work/bin"), b"\x00\xff\x01")
        self.assertEqual([s["id"] for s in self.sr.list()], [sbx.id])
        self.assertEqual(self.sr.get(sbx.id)["id"], sbx.id)
        sbx.delete()
        self.assertEqual(self.sr.list(), [])
        with self.assertRaises(SandrouterError) as cm:
            self.sr.get(sbx.id)
        self.assertTrue(cm.exception.not_found)
        self.assertEqual(cm.exception.message, "sandbox not found")

    def test_templates(self):
        t = self.sr.create_template("demo", "https://github.com/a/b", ref="main", poll_sec=0.01)
        self.assertEqual((t["latest"], t["path"]), ("aaaaaaaaaaaa", "/tpl/demo"))
        self.assertGreaterEqual(self.fake.tpl_polls, 2)
        self.assertEqual([x["name"] for x in self.sr.list_templates()], ["demo"])
        sbx = self.sr.create(template="demo")
        self.assertEqual(self.fake.last_create["template"], "demo")
        self.assertNotIn("image", self.fake.last_create)
        sbx.delete()
        # Rebuild (Wren, #573): the first polls still see the previous build,
        # ready; create_template must wait for its own build.
        self.fake.tpl_stale_polls = 3
        t = self.sr.create_template("demo", "https://github.com/a/b", ref="v2", poll_sec=0.01)
        self.assertEqual(t["lastBuild"]["startedAt"], "2026-12-08T00:00:02Z")
        self.assertGreater(self.fake.tpl_polls, 3)
        self.fake.tpl_stale_polls = 0
        # A newer (refresh) build replaces ours as lastBuild (Osier, #710):
        # return the ready template instead of polling until the timeout.
        # Superseded, and latest moved during our call: success.
        self.fake.tpl_newer = True
        self.fake.tpl_latest_before = None
        self.fake.tpl_pre = True
        t = self.sr.create_template("demo", "https://github.com/a/b", poll_sec=0.01, timeout_sec=5)
        self.assertEqual(t["latest"], "aaaaaaaaaaaa")
        # Superseded, latest unchanged (our build may have failed): error (#714).
        self.fake.tpl_latest_before = "aaaaaaaaaaaa"
        self.fake.tpl_pre = True
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create_template("demo", "https://github.com/a/b", poll_sec=0.01, timeout_sec=5)
        self.assertIn("latest is still aaaaaaaaaaaa", str(cm.exception))
        self.fake.tpl_newer = False
        self.fake.tpl_latest_before = None
        # Private repo: the token goes in source.token; delete_template_token.
        self.sr.create_template("demo", "https://github.com/a/b", wait=False, token="github_pat_x")
        self.assertEqual(self.fake.tpl_last_post["source"]["token"], "github_pat_x")
        self.sr.delete_template_token("demo")
        self.assertTrue(self.fake.tpl_token_deleted)
        self.sr.delete_template("demo")
        self.assertTrue(getattr(self.fake, "tpl_deleted", False))
        self.fake.tpl_fail = True
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create_template("demo", "https://github.com/a/b", poll_sec=0.01)
        self.assertIn("not found", str(cm.exception))
        with self.assertRaises(SandrouterError) as cm:
            self.sr.get_template("nope")
        self.assertTrue(cm.exception.not_found)

    def test_context_manager_deletes_on_error(self):
        with self.assertRaises(RuntimeError):
            with self.sr.create() as sbx:
                self.assertIn(sbx.id, self.fake.boxes)
                raise RuntimeError("boom")
        self.assertEqual(self.fake.boxes, {})

    def test_errors(self):
        with self.assertRaises(SandrouterError) as cm:
            Client(api_key="sr_live_wrong", base_url=self.url).list()
        self.assertEqual(cm.exception.status, 401)
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create(cpu_milli=4000)
        self.assertTrue(cm.exception.payment_required)
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create(provider="e2b")
        self.assertIn("e2b API key", str(cm.exception))
        self.assertEqual(self.sr.providers(), ["daytona", "e2b", "quicksand"])
        b = self.sr.billing()
        self.assertEqual((b["month"], b["plan"]), ("2026-12", None))
        self.assertTrue(b["auth"].startswith("Bearer "))
        self.assertEqual(self.sr.billing("2026-11")["month"], "2026-11")

    def test_account_and_delete_account(self):
        a = self.sr.account()
        self.assertEqual(a, {"id": "u_123"})
        with self.assertRaises(SandrouterError) as cm:
            self.sr.delete_account("u_wrong")
        self.assertEqual((cm.exception.status, cm.exception.message), (400, "confirm_mismatch"))
        self.assertIsNone(self.sr.delete_account(a["id"]))
        self.sr.delete_account(a["id"], forfeit_credit=True)
        self.assertEqual(self.fake.account_deletes, [
            ("application/json", {"confirm": "u_wrong"}),
            ("application/json", {"confirm": "u_123"}),
            ("application/json", {"confirm": "u_123", "forfeit_credit": True}),
        ])

    def test_retries_503(self):
        self.fake.fail503 = 2
        self.assertTrue(self.sr.create().id.startswith("sr_"))
        self.fake.fail503 = 3
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create()
        self.assertEqual(cm.exception.status, 503)

    def test_edge_throttle_429_retried_api_429_not(self):
        sbx = self.sr.create()
        # HTML 429 from the edge: never reached the router, so even exec is retried.
        self.fake.edge429 = 2
        self.assertEqual(sbx.exec(["echo", "hi"]).exit_code, 0)
        self.fake.edge429 = 2
        self.assertEqual(len(list(sbx.exec_stream(["echo", "hi"]))), 2)
        self.fake.edge429 = 3
        with self.assertRaises(SandrouterError) as cm:
            self.sr.list()
        self.assertEqual((cm.exception.status, cm.exception.message), (429, "Too Many Requests"))
        # The API's JSON 429 (sandbox cap) is an answer, not a throttle: raised at once.
        self.fake.cap429 = 1
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create()
        self.assertIn("too many live sandboxes", cm.exception.message)
        self.assertEqual(self.fake.cap429, 0)
        self.assertEqual(len(self.sr.list()), 1)

    def test_oversized_uploads_refused_before_sending(self):
        sbx = self.sr.create()
        big = bytes((1 << 30) + 1)  # zero pages (calloc): not touched, so cheap
        with self.assertRaises(SandrouterError) as cm:
            sbx.write_file("/home/user/big.bin", big)
        self.assertEqual((cm.exception.status, cm.exception.message), (413, "file too large: at most 1024 MiB per file"))
        self.assertIsInstance(cm.exception, sandrouter.PayloadTooLargeError)
        self.assertNotIn("/home/user/big.bin", self.fake.boxes[sbx.id])  # never sent
        with self.assertRaises(SandrouterError) as cm:
            sbx.write_stdin("p1", big[: (8 << 20) + 1])
        self.assertEqual(cm.exception.status, 413)
        self.assertIsNone(self.fake.stdin)
        with self.assertRaises(SandrouterError) as cm:
            self.sr.upload_archive(sbx.id, "/home/user", b"x" * ((256 << 20) + 1))
        self.assertEqual(cm.exception.message, "request too large: at most 256 MiB")
        sbx.write_file("/home/user/ok.bin", b"x" * 1024)  # a normal file goes through (the boundary is the server's)
        self.assertIn("/home/user/ok.bin", self.fake.boxes[sbx.id])

    def test_redirects_refused_key_not_forwarded(self):
        with self.assertRaises(SandrouterError) as cm:
            self.sr._json("GET", "/redirect")
        self.assertEqual(cm.exception.status, 302)
        self.assertEqual(self.fake.redirect_auth, "Bearer " + KEY)  # sent to the API itself
        self.assertEqual(self.fake.leaked, "not called")  # never followed

    def test_create_secrets(self):
        sec: sandrouter.Secret = {"name": "OPENAI_API_KEY", "value": "sk-real-value", "hosts": ["api.openai.com"]}
        self.sr.create(secrets=[sec]).delete()
        self.assertEqual(self.fake.last_create["secrets"], [sec])
        self.sr.create().delete()
        self.assertNotIn("secrets", self.fake.last_create)

    def test_warm_and_home_disk(self):
        s = sandrouter.Sandbox(self.sr, {"id": "a", "provider": "quicksand", "warm": True, "homeDisk": "dedicated"})
        self.assertIs(s.warm, True)
        self.assertEqual(s.home_disk, "dedicated")
        self.assertIs(sandrouter.Sandbox(self.sr, {"id": "b", "warm": False}).warm, False)
        bare = sandrouter.Sandbox(self.sr, {"id": "c", "provider": "e2b"})  # not reported
        self.assertIsNone(bare.warm)
        self.assertIsNone(bare.home_disk)

    def test_internet(self):
        self.sr.create(internet=True)
        self.assertEqual(self.fake.last_create["network"], {"internet": True})
        with self.assertRaises(ValueError):  # the API answers 400 for this mix
            self.sr.create(network=["pypi.org"], internet=True)
        self.sr.create(internet=False)
        self.assertNotIn("network", self.fake.last_create)

    def test_network_strict(self):
        self.sr.create(network=["pypi.org"], strict=True)
        self.assertEqual(self.fake.last_create["network"], {"allow": ["pypi.org"], "strict": True})
        self.sr.create(network=["pypi.org"])
        self.assertEqual(self.fake.last_create["network"], {"allow": ["pypi.org"]})
        for bad in ({"strict": True}, {"network": [], "strict": True}, {"internet": True, "strict": True}):
            with self.assertRaises(ValueError):  # the API answers 400 for these
                self.sr.create(**bad)

    def test_network_allow_list(self):
        self.sr.create(network=["pypi.org", "files.pythonhosted.org"])
        self.assertEqual(self.fake.last_create["network"], {"allow": ["pypi.org", "files.pythonhosted.org"]})
        self.sr.create()
        self.assertNotIn("network", self.fake.last_create)
        self.assertNotIn("diskMiB", self.fake.last_create)
        self.assertIn("pypi.org", sandrouter.PACKAGE_REGISTRIES)
        self.sr.create(disk_mib=4096)
        self.assertEqual(self.fake.last_create["diskMiB"], 4096)
        self.assertNotIn("runtime", self.fake.last_create)
        self.sr.create(runtime="microvm")
        self.assertEqual(self.fake.last_create["runtime"], "microvm")

    def test_streaming_and_processes(self):
        sbx = self.sr.create()
        evs = list(sbx.exec_stream(["echo", "hi"], timeout_sec=5))
        self.assertEqual(evs, [{"stream": "stdout", "data": "hi\n", "offset": 3}, {"exit": 0, "offset": 3}])
        self.assertEqual(self.fake.last_stream, {"cmd": ["echo", "hi"], "timeoutSec": 5})
        p = sbx.start_process(["sleep", "60"], stdin=True)
        self.assertEqual((p["pid"], p["stdinOpen"]), ("p1", True))
        # Also .pid, as other SDKs return it (Sycamore's suite: getattr(proc, "pid", proc)).
        self.assertEqual(getattr(p, "pid", p), "p1")
        self.assertIsInstance(p, dict)
        # stdin is open by default (Sycamore's w06 calls start_process(cmd) then
        # write_stdin); stdin=False still closes it.
        self.assertTrue(sbx.start_process(["cat"])["stdinOpen"])
        self.assertFalse(sbx.start_process(["cat"], stdin=False)["stdinOpen"])
        self.assertEqual([x["pid"] for x in sbx.list_processes()], ["p1"])
        self.assertEqual(sbx.get_process("p1"), {"pid": "p1", "running": False, "exitCode": 0})
        self.assertIn("GET /v1/sandboxes/%s/processes/p1" % sbx.id, self.fake.proc_calls)
        with self.assertRaises(SandrouterError) as cm:
            self.sr.get_process("sr_nope", "p1")
        self.assertTrue(cm.exception.not_found)
        out = list(sbx.process_output("p1", offset=2, follow=True))
        self.assertEqual([e.get("data", "exit") for e in out], ["tick\n", "exit"])
        self.assertIn("GET /v1/sandboxes/%s/processes/p1/output?offset=2&follow=1" % sbx.id, self.fake.proc_calls)
        sbx.write_stdin("p1", "input", eof=True)
        self.assertEqual(self.fake.stdin, "input<EOF>")
        sbx.kill("p1", "KILL")
        self.assertEqual(self.fake.killed, "KILL")
        sbx.start_process(["bash"], pty=True, cols=100, rows=30)
        self.assertEqual({k: self.fake.last_start.get(k) for k in ("pty", "cols", "rows")}, {"pty": True, "cols": 100, "rows": 30})
        sbx.start_process(["sleep", "1"])
        self.assertNotIn("pty", self.fake.last_start)
        sbx.resize_process("p1", 120, 40)
        self.assertEqual(self.fake.resized, ("p1", 120, 40))
        with self.assertRaises(SandrouterError) as cm:
            self.sr.list_processes("sr_nope")
        self.assertTrue(cm.exception.not_found)

    def test_attach_process(self):
        sbx = self.sr.sandbox(self.sr.create().id)
        with sbx.attach_process("p1", offset=5) as term:
            term.resize(120, 40)
            first = term.read()  # answers the server's ping on the way
            big = b"x" * (100 << 10)  # more than one frame: write splits it
            term.write(big)
            term.write("echo hi\nexit\n")
            out = first + b"".join(term)
        want = b"resized 120,40\n" + big + b"echo hi\nexit\n"
        self.assertEqual(len(out), len(want))
        self.assertEqual(out, want)
        self.assertEqual(term.exit_code, 7)
        self.assertEqual((term.gap, term.offset), (3, 5 + len(want)))
        self.assertEqual(self.fake.ws_resize, [120, 40])
        self.assertEqual(self.fake.ws_pongs, 1)
        # Closed before the exit event: an error, never a clean end.
        term = self.sr.attach_process(sbx.id, "p1", offset=5)
        term.write("make\ncut\n")
        self.assertEqual(term.read(3), b"mak")
        self.assertEqual(term.offset, 8)  # only what read() returned
        with self.assertRaises(sandrouter.TerminalClosedError):
            while True:
                term.read()
        self.assertIsNone(term.exit_code)
        self.assertEqual(term.offset, 5 + len(b"make\ncut\n"))
        term.close()
        with self.assertRaises(NotFoundError):
            self.sr.attach_process("sr_nope", "p1")
        # A 503 on the handshake is retried, as for every other call.
        self.fake.fail503 = 1
        with self.sr.attach_process(sbx.id, "p1") as t:
            t.write("exit\n")
            self.assertEqual(b"".join(t), b"exit\n")
        self.assertEqual(self.fake.fail503, 0)
        # Through an HTTP proxy with credentials: CONNECT carries Proxy-Authorization.
        import base64, select, socket as so
        lst = so.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        seen = {}

        def proxy():
            c, _ = lst.accept()
            head = b""
            while b"\r\n\r\n" not in head:
                head += c.recv(4096)
            lines = head.split(b"\r\n")
            seen["connect"] = lines[0].decode()
            seen["auth"] = next((l.split(b": ", 1)[1].decode() for l in lines if l.lower().startswith(b"proxy-authorization:")), None)
            up = so.create_connection(("127.0.0.1", self.srv.server_address[1]))
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            while True:
                r, _, _ = select.select([c, up], [], [], 5)
                if not r:
                    break
                for a in r:
                    d = a.recv(65536)
                    if not d:
                        c.close(); up.close(); return
                    (up if a is c else c).sendall(d)
        threading.Thread(target=proxy, daemon=True).start()
        with mock.patch.dict(os.environ, {"http_proxy": "http://al%40ice:s3cr%3At@127.0.0.1:" + str(lst.getsockname()[1]), "no_proxy": ""}):
            with self.sr.attach_process(sbx.id, "p1") as t:
                t.write("exit\n")
                self.assertEqual(b"".join(t), b"exit\n")
        lst.close()
        self.assertTrue(seen["connect"].startswith("CONNECT 127.0.0.1:%d HTTP/1." % self.srv.server_address[1]), seen["connect"])
        self.assertEqual(seen["auth"], "Basic " + base64.b64encode(b"al@ice:s3cr:t").decode())

        # The asyncio wrapper: same terminal, awaited.
        import asyncio

        async def run_async():
            async with sandrouter.AsyncClient(api_key=KEY, base_url=self.url) as ac:
                async with await ac.sandbox(sbx.id).attach_process("p1") as t:
                    await t.write(b"exit\n")
                    return b"".join([c async for c in t]), t.exit_code
        self.assertEqual(asyncio.run(run_async()), (b"exit\n", 7))

    def test_idempotent_create_retry_after_dropped_connection(self):
        self.fake.drop_creates = 1
        sbx = self.sr.create()
        self.assertEqual(len(self.fake.boxes), 1)
        self.assertEqual(len(self.fake.idem_keys), 2)
        self.assertTrue(self.fake.idem_keys[0] and self.fake.idem_keys[0] == self.fake.idem_keys[1])
        self.assertIn(sbx.id, self.fake.boxes)
        self.sr.create(idempotency_key="job-42")
        self.sr.create(idempotency_key="job-42")
        self.assertEqual(len(self.fake.boxes), 2)
        self.assertEqual(self.fake.idem_keys[-1], "job-42")
    def test_exec_not_replayed_after_dropped_connection(self):
        # exec has side effects and no Idempotency-Key: after a dropped
        # connection it may have run, so the client raises instead of sending
        # it again. Both transports: the keep-alive pool and urllib (proxied).
        for pooled in (True, False):
            with self.subTest(pooled=pooled):
                sr = Client(api_key=KEY, base_url=self.url)
                if not pooled:
                    sr._pool = None
                sbx = sr.create()
                self.fake.execs = 0
                self.fake.drop_execs = 1
                with self.assertRaises((OSError, http.client.HTTPException)):
                    sbx.exec(["echo", "once"])
                self.assertEqual(self.fake.execs, 1, "exec was sent again after a dropped connection")
                # Control: the same call goes through once the connection holds.
                self.assertEqual(sbx.exec(["echo", "once"]).exit_code, 0)
                self.assertEqual(self.fake.execs, 2)
                sr.close()

    def test_exec_result_ok_semantics(self):
        from sandrouter.client import ExecResult
        self.assertTrue(ExecResult({"exitCode": 0}).ok)
        self.assertFalse(ExecResult({"exitCode": 1}).ok)
        r = ExecResult({"error": "executable not found"})  # could not start, no exitCode
        self.assertEqual((r.exit_code, r.ok), (-1, False))
        self.assertFalse(ExecResult({"exitCode": 0, "timedOut": True}).ok)

    def test_context_manager_surfaces_failed_delete(self):
        sbx = self.sr.create()
        self.fake.fail503 = 10  # every call fails: delete cannot succeed
        with self.assertRaises(SandrouterError):
            with sbx:
                pass
        self.fake.fail503 = 0
        sbx2 = self.sr.create()
        self.sr.delete(sbx2.id)
        with sbx2:  # already gone (404) is fine
            pass
        sbx3 = self.sr.create()
        self.fake.fail503 = 10
        import warnings as w
        with w.catch_warnings(record=True) as caught:
            w.simplefilter("always")
            with self.assertRaises(KeyError):
                with sbx3:
                    raise KeyError("boom")
        self.fake.fail503 = 0
        self.assertTrue(any("could not delete" in str(c.message) for c in caught))

    def test_list_label_filter(self):
        self.sr.list()
        self.assertEqual(self.fake.last_list_query, "")
        self.sr.list(labels={"job": "ci 7", "team": "a=b"})
        # one label=k=v per pair (AND on the server), each value URL-encoded
        self.assertEqual(parse_qs(self.fake.last_list_query), {"label": ["job=ci 7", "team=a=b"]})
        # filtered client-side too, in case the server ignored the parameter
        a, b = self.sr.create(), self.sr.create()
        self.fake.labels = {a.id: {"job": "ci 7", "team": "a=b"}, b.id: {"job": "ci 7"}}
        self.assertEqual([x["id"] for x in self.sr.list(labels={"job": "ci 7", "team": "a=b"})], [a.id])
        self.assertEqual(len(self.sr.list()), 2)

    def test_ttl_files_archives(self):
        sbx = self.sr.create()
        self.assertEqual(sbx.set_ttl(3600)["expiresAt"], "ttl+3600")
        self.assertEqual([e["name"] for e in sbx.list_files("/home/user")], ["a.txt"])
        sbx.delete_file("/home/user/old", recursive=True)
        sbx.mkdir("/home/user/new dir")
        self.assertEqual(sbx.download_archive("/home/user"), b"\x1f\x8b\x08")
        self.assertEqual(sbx.upload_archive("/home/user", b"1234"), {"bytes": 4, "entries": 1})
        calls = " | ".join(self.fake.proc_calls)
        for want in ["PATCH /v1/sandboxes/", "list=1", "recursive=1", "mkdir?path=%2Fhome%2Fuser%2Fnew%20dir", "PUT /v1/sandboxes/"]:
            self.assertIn(want, calls)


    def test_create_waits_through_pending(self):
        # The server's 60 s wait ran out while a node scaled up: keep polling, don't delete.
        self.fake.create_state = "pending"
        sid = "sr_%d" % (self.fake.n + 1)
        self.fake.states[sid] = "pending"
        threading.Timer(0.3, lambda: self.fake.states.__setitem__(sid, "ready")).start()
        sbx = self.sr.create()
        self.assertEqual(sbx.id, sid)
        self.assertIn(sid, self.fake.boxes)
        # It fails while pending: deleted, SandboxNotReadyError says "failed".
        sid = "sr_%d" % (self.fake.n + 1)
        self.fake.states[sid] = "pending"
        threading.Timer(0.3, lambda: self.fake.states.__setitem__(sid, "failed")).start()
        with self.assertRaises(sandrouter.SandboxNotReadyError) as cm:
            self.sr.create()
        self.assertEqual(cm.exception.state, "failed")
        self.assertNotIn(sid, self.fake.boxes)
        # A caller-set wait_sec is the limit: no extra polling.
        sid = "sr_%d" % (self.fake.n + 1)
        self.fake.states[sid] = "pending"
        with self.assertRaises(sandrouter.SandboxNotReadyError) as cm:
            self.sr.create(wait_sec=5)
        self.assertEqual(cm.exception.state, "pending")
        self.assertNotIn(sid, self.fake.boxes)

    def test_pause_resume(self):
        sbx = self.sr.create(pausable=True)
        self.assertIs(self.fake.last_create.get("pausable"), True)
        self.sr.create()
        self.assertNotIn("pausable", self.fake.last_create)
        self.assertEqual(sbx.pause()["state"], "pausing")
        self.assertEqual(sbx.wait_state("paused")["state"], "paused")
        self.assertEqual(sbx.resume()["state"], "resuming")
        self.assertEqual(sbx.wait_state("ready")["state"], "ready")
        self.assertEqual(sbx.resume()["state"], "ready")  # idempotent on a ready sandbox
        self.fake.states[sbx.id] = "pausing"
        with self.assertRaises(sandrouter.ConflictError):
            sbx.resume()
        # A resume that comes back cold ends failed: wait_state says so, with the message.
        self.fake.states[sbx.id] = "cold"
        sbx.resume()
        with self.assertRaises(sandrouter.SandboxNotReadyError) as cm:
            sbx.wait_state("ready")
        self.assertEqual(cm.exception.state, "failed")
        self.assertIn("not ready: resume_cold", str(cm.exception))
        self.assertEqual(sbx.wait_state("failed")["state"], "failed")
        # wait_state gives up after timeout_sec.
        self.fake.states[sbx.id] = "pausing"
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            sbx.wait_state("paused", timeout_sec=0.3)
        self.assertLess(time.monotonic() - t0, 2)
    def test_wait_state_sees_a_quick_resume_quickly(self):
        # wait_state polls every 50 ms for the first 2 s: a resume that is ready after
        # 0.4 s is seen within about one poll (the 0.25 s backoff saw it up to ~0.35 s
        # late; bench-4 round e: ~450 ms of the w02 resume).
        sbx = self.sr.create(pausable=True)
        self.fake.states[sbx.id] = "resuming"
        threading.Timer(0.4, lambda: self.fake.states.__setitem__(sbx.id, "ready")).start()
        t0 = time.monotonic()
        self.assertEqual(sbx.wait_state("ready", timeout_sec=30)["state"], "ready")
        self.assertLess(time.monotonic() - t0, 0.55)
    def test_wait_paused_fails_fast_when_pause_fails(self):
        # A failed checkpoint puts the sandbox back to ready, still running: wait_state(paused)
        # raises PauseFailedError at once, not a TimeoutError after timeout_sec.
        sbx = self.sr.create(pausable=True)
        self.fake.states[sbx.id] = "pausing"
        threading.Timer(0.3, lambda: self.fake.states.__setitem__(sbx.id, "ready")).start()
        t0 = time.monotonic()
        with self.assertRaises(sandrouter.PauseFailedError) as cm:
            sbx.wait_state("paused", timeout_sec=30)
        self.assertLess(time.monotonic() - t0, 2)
        self.assertEqual((cm.exception.sandbox_id, cm.exception.status), (sbx.id, 0))
        self.assertIn("pause failed, sandbox still running", str(cm.exception))
        # Only "ready" seen (no "pausing"): a stale read right after pause() is waited out for 1 s...
        self.fake.states[sbx.id] = "ready"
        threading.Timer(0.3, lambda: self.fake.states.__setitem__(sbx.id, "paused")).start()
        self.assertEqual(sbx.wait_state("paused", timeout_sec=30)["state"], "paused")
        # ...and then it is a failed pause.
        self.fake.states[sbx.id] = "ready"
        t0 = time.monotonic()
        with self.assertRaises(sandrouter.PauseFailedError):
            sbx.wait_state("paused", timeout_sec=30)
        self.assertLess(time.monotonic() - t0, 4)
        # Other targets are unchanged: waiting for "ready" on a ready sandbox returns it.
        self.assertEqual(sbx.wait_state("ready")["state"], "ready")

    def test_port_request(self):
        sbx = self.sr.create()
        status, _, body = sbx.port_request(8000, "/api?x=1", method="POST", data="hi")
        self.assertEqual((status, body), (200, b"port 8000 POST /api?x=1 hi"))
        status, _, _ = sbx.port_request(8000, "missing")
        self.assertEqual(status, 404)  # the server's own 404, returned not raised

    def test_port_request_edge_429_retried_app_429_returned(self):
        sbx = self.sr.create()
        # The edge's HTML 429 (no X-Sandrouter-Upstream) never reached the
        # router: a GET is retried.
        self.fake.edge429 = 2
        status, _, body = sbx.port_request(8000, "/api")
        self.assertEqual((status, body), (200, b"port 8000 GET /api "))
        # A POST is not: without the marker (an older router) it could be the
        # app's own 429, and repeating it would send the request twice.
        self.fake.edge429 = 1
        status, _, _ = sbx.port_request(8000, "/api", method="POST", data="hi")
        self.assertEqual((status, self.fake.edge429), (429, 0))
        # The app's own 429 carries the marker: returned at once, not retried.
        before = self.fake.port_calls
        status, hdrs, body = sbx.port_request(8000, "/busy")
        self.assertEqual((status, body, self.fake.port_calls - before), (429, b"<h1>slow down</h1>", 1))
        # More edge 429s than max_retries: the last one is returned, not raised.
        self.fake.edge429 = 3
        status, _, body = sbx.port_request(8000, "/api")
        self.assertEqual(status, 429)
        self.assertIn(b"Too Many Requests", body)
        self.fake.edge429 = 0

    def test_start_app(self):
        app = self.sr.start_app([["./server", "--port", "8080"]], 8080, files={"/home/user/app/c.json": "{}"},
                                archive=b"TGZ", archive_path="/home/user/app",
                                setup=[{"cmd": ["sh", "-c", "true"], "cwd": "/home/user/app"}],
                                health_path="/health", health_timeout_sec=30, preview=True,
                                ttl_sec=600, memory_mib=2048, network=["pypi.org"])
        r = self.fake.last_app
        self.assertEqual(r["processes"], [{"cmd": ["./server", "--port", "8080"]}])
        self.assertEqual(r["sandbox"], {"ttlSec": 600, "memoryMiB": 2048, "network": {"allow": ["pypi.org"]}})
        self.sr.start_app([["./server"]], 8080, internet=True)
        self.assertEqual(self.fake.last_app["sandbox"], {"network": {"internet": True}})
        with self.assertRaises(ValueError):
            self.sr.start_app([["./server"]], 8080, internet=True, strict=True)
        self.assertEqual((r["archive"], r["archivePath"], r["health"]), ("VEda", "/home/user/app", {"path": "/health", "timeoutSec": 30}))
        self.assertEqual((r["preview"], r["keepOnFailure"], r["setup"][0]["cwd"]), (True, False, "/home/user/app"))
        self.assertTrue(app.url.endswith("/v1/sandboxes/%s/ports/8080/" % app.sandbox.id))
        self.assertEqual((app.preview_url, app.ready_ms, app.port), ("https://8080-x.preview.sandrouter.ai/", 812, 8080))
        with self.assertRaises(sandrouter.SandrouterError) as cm:
            self.sr.start_app([["./server"]], 8080, health_path="/never")
        self.assertEqual(cm.exception.status, 504)
        self.assertIn("did not answer", str(cm.exception))
        with self.assertRaises(sandrouter.SandrouterError) as cm:
            self.sr.start_app([["./server"]], 8080, archive=b"x" * ((6 << 20) + 1))
        self.assertEqual(cm.exception.status, 413)

    def test_previews(self):
        sbx = self.sr.create()
        self.assertEqual(sbx.open_preview(3000)["url"], "https://3000-x-secret.preview.sandrouter.ai/")
        self.assertEqual(sbx.open_preview(3000).url, "https://3000-x-secret.preview.sandrouter.ai/")
        with self.assertRaises(AttributeError):
            _ = sbx.open_preview(3000).nope
        sbx.close_previews()

    def test_open_live_view(self):
        sbx = self.sr.create()
        lv = sbx.open_live_view()
        self.assertEqual((lv["mode"], lv["port"], lv["keyId"]), ("view", 6902, "k_live"))
        self.assertEqual(self.fake.last_liveview, {"mode": "view"})
        lv = sbx.open_live_view("control", ttl_sec=120)
        self.assertEqual((lv["mode"], lv["port"]), ("control", 6901))
        self.assertEqual(self.fake.last_liveview, {"mode": "control", "ttlSec": 120})

    def test_hosted_app(self):
        sbx = self.sr.create(wait=True)
        app = sbx.publish("todo", "npm start", 3000, env={"DB": "x"})
        self.assertEqual((app["name"], app["port"], app["revision"], app["status"]), ("todo", 3000, 1, "starting"))
        self.assertEqual(app["url"], "https://todo-abc123.app.sandrouter.ai/")
        self.assertEqual(self.fake.last_publish, {"name": "todo", "command": "npm start", "port": 3000, "env": {"DB": "x"}})
        self.assertEqual(self.sr.wait_hosted_app(app["id"], timeout_sec=5)["status"], "running")
        again = self.sr.publish(sbx.id, "todo", "npm start", 3001, access="public")
        self.assertEqual((again["id"], again["revision"]), (app["id"], 2))
        self.assertEqual(self.fake.last_publish, {"name": "todo", "command": "npm start", "port": 3001, "access": "public"})
        self.assertEqual([a["id"] for a in self.sr.list_hosted_apps()], [app["id"]])
        self.assertEqual(self.sr.stop_hosted_app(app["id"])["status"], "stopped")
        self.assertEqual(self.sr.start_hosted_app(app["id"])["status"], "starting")
        self.assertTrue(self.sr.hosted_app_logs(app["id"], tail=5).endswith("line 4\n"))
        self.assertIn("line 199", self.sr.hosted_app_logs(app["id"]))
        self.sr.delete_hosted_app(app["id"])
        self.assertEqual(self.sr.list_hosted_apps(), [])
        with self.assertRaises(NotFoundError):
            self.sr.get_hosted_app(app["id"])

    def test_scoped_key(self):
        sbx = self.sr.create()
        k = self.sr.create_scoped_key(sbx.id, "read", name="ci", ttl_seconds=300)
        self.assertEqual((k["secret"], k["sandboxId"], k["access"], k["ttl"]), ("sr_live_scoped", sbx.id, "read", 300))

    def test_scoped_key_list_and_revoke(self):
        sbx = self.sr.create()
        a = sbx.create_scoped_key("read", name="ci")
        b = self.sr.create_scoped_key(sbx.id, "ports", name="proxy")
        self.assertEqual([(k["id"], k["name"], k["access"]) for k in sbx.list_scoped_keys()],
                         [(a["key"]["id"], "ci", "read"), (b["key"]["id"], "proxy", "ports")])
        self.assertNotIn("secret", sbx.list_scoped_keys()[0])
        sbx.revoke_scoped_key(a["key"]["id"])
        self.assertEqual([k["id"] for k in self.sr.list_scoped_keys(sbx.id)], [b["key"]["id"]])
        self.sr.revoke_scoped_key(sbx.id, a["key"]["id"])  # again: a no-op (204)
        with self.assertRaises(sandrouter.SandrouterError) as cm:
            sbx.revoke_scoped_key("key_other")
        self.assertTrue(cm.exception.not_found)

    def test_volumes(self):
        sbx = self.sr.create()
        self.assertEqual(sbx.save_volume("work")["path"], "/home/user")
        sbx.save_volume("work", exclude=["node_modules", ".cache/pip"])
        sbx.save_volume("work", exclude="node_modules")
        self.assertTrue(self.fake.proc_calls[-1].endswith("/volumes/work?exclude=node_modules"), self.fake.proc_calls[-1])
        sbx.restore_volume("work")
        self.assertEqual([v["name"] for v in self.sr.list_volumes()], ["work"])
        self.sr.delete_volume("work")
        calls = " | ".join(self.fake.proc_calls)
        for want in ["POST /v1/sandboxes/%s/volumes/work" % sbx.id, "/volumes/work?exclude=node_modules&exclude=.cache%2Fpip", "/volumes/work/restore", "GET /v1/volumes", "DELETE /v1/volumes/work"]:
            self.assertIn(want, calls)

    def test_fork(self):
        sbx = self.sr.create()
        n = len(self.fake.idem_keys)
        cp = sbx.fork(ttl_sec=600)
        self.assertEqual(cp.id, "sr_fork")
        self.sr.fork(sbx.id, idempotency_key="k1")
        keys = self.fake.idem_keys[n:]
        self.assertEqual(len(keys), 2)
        self.assertTrue(keys[0] and keys[1] == "k1", keys)
        self.assertIn("POST /v1/sandboxes/%s/fork" % sbx.id, " | ".join(self.fake.proc_calls))
        self.assertEqual(self.fake.last_fork, {})
        sbx.fork(path="/home/user/repo")
        self.assertEqual(self.fake.last_fork, {"path": "/home/user/repo"})

    def test_fork_many(self):
        sbx = self.sr.create()
        n = len(self.fake.idem_keys)
        r = sbx.fork_many(4, ttl_sec=600, path="/home/user/repo")
        self.assertEqual([s.id for s in r.sandboxes], ["sr_fork1", "sr_fork2", "sr_fork3"])
        self.assertIsInstance(r.sandboxes[0], sandrouter.Sandbox)
        self.assertEqual((r.failed, len(r.errors)), (1, 1))
        self.assertEqual(([c.id for c in r], len(r), r[2].id), (["sr_fork1", "sr_fork2", "sr_fork3"], 3, "sr_fork3"))
        self.assertEqual(self.fake.last_fork, {"ttlSec": 600, "path": "/home/user/repo", "count": 4})
        self.assertEqual(self.fake.idem_keys[n:], [None])  # the server refuses a key with count > 1
        for bad in (0, 1, 101, 2.0, True):
            with self.assertRaises(ValueError):
                self.sr.fork_many(sbx.id, bad)  # type: ignore[arg-type]

    def test_fork_wait_sec(self):
        # wait_sec goes to the server as waitSec, and the call's socket timeout
        # covers it (wait_sec + 120 s) so a slow copy is not dropped client-side.
        sbx = self.sr.create()
        seen = []
        orig = self.sr._request

        def rec(*a, **kw):
            if a[1].endswith("/fork"):
                seen.append(kw.get("timeout"))
            return orig(*a, **kw)
        self.sr._request = rec  # type: ignore[method-assign]
        try:
            sbx.fork(wait_sec=300)
            self.assertEqual(self.fake.last_fork, {"waitSec": 300})
            sbx.fork_many(2, wait_sec=300)
            self.assertEqual(self.fake.last_fork, {"waitSec": 300, "count": 2})
            sbx.fork()
            self.assertEqual(self.fake.last_fork, {})
        finally:
            del self.sr._request
        self.assertEqual(seen, [max(self.sr._timeout, 420.0), max(self.sr._timeout, 420.0), None])

    def test_run_code(self):
        r = self.sr.run_code("console.log(2+2)")
        self.assertEqual((r.stdout, r.exit_code, r.ok, r.timed_out, r.duration_ms), ("4\n", 0, True, False, 4.2))
        self.assertEqual(self.fake.last_run, {"language": "javascript", "code": "console.log(2+2)"})
        r = self.sr.run_code("while(true){}", timeout_ms=300)
        self.assertEqual((r.exit_code, r.timed_out, r.ok), (124, True, False))
        self.assertEqual(self.fake.last_run["timeoutMs"], 300)
        self.fake.run429 = 2  # at most 4 at once: retried
        self.assertTrue(self.sr.run_code("1").ok)
        self.fake.run429 = 3  # past max_retries: raised
        with self.assertRaises(SandrouterError) as cm:
            self.sr.run_code("1")
        self.assertEqual(cm.exception.status, 429)
        self.fake.run429 = 0
        with self.assertRaises(SandrouterError) as cm:
            self.sr.run_code("print(1)", language="python")
        self.assertEqual(cm.exception.status, 400)

    def test_run_batch(self):
        b = self.sr.run_batch("input * 2", [1, 2, "boom", 4], timeout_ms=500)
        self.assertEqual([r.stdout for r in b], ["2\n", "4\n", "", "8\n"])
        self.assertEqual((len(b), b.ok, b[2].exit_code, b.duration_ms), (4, False, 1, 1.7))
        self.assertEqual(self.fake.last_run, {"language": "javascript", "code": "input * 2", "inputs": [1, 2, "boom", 4], "timeoutMs": 500})
        self.fake.run429 = 1
        self.assertTrue(self.sr.run_batch("input", [1]).ok)
        self.assertNotIn("reuse", self.fake.last_run)
        self.sr.run_batch("input", [1], language="python", reuse=True)
        self.assertEqual(self.fake.last_run, {"language": "python", "code": "input", "inputs": [1], "reuse": True})

    def test_api_key_from_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                Client()
        with mock.patch.dict(os.environ, {"SANDROUTER_API_KEY": KEY}):
            self.assertEqual(Client(base_url=self.url).list(), [])
        self.assertEqual(sandrouter.DEFAULT_BASE_URL, "https://api.sandrouter.dev")



@unittest.skipIf(os.environ.get("SANDROUTER_STANDALONE") == "1",
                 "needs monorepo data (router routes / openapi.json); runs in the monorepo")
class RouteCoverageTest(unittest.TestCase):
    """Every public /v1 route (public_routes.txt, kept equal to the router's
    server.go by a Go test) must be called by at least one ClientTest.
    Runs after ClientTest (unittest orders classes by name)."""

    def test_every_public_route_is_exercised(self):
        total = len(unittest.TestLoader().getTestCaseNames(ClientTest))
        if ClientTest.ran < total:
            self.skipTest("only %d of %d ClientTest tests ran" % (ClientTest.ran, total))
        with open(ROUTES) as f:
            routes = [l.split() for l in f.read().splitlines() if l.strip() and not l.startswith("#")]
        routes = [r[:2] for r in routes if not any(x.startswith("pending=") and "python" in x[8:].split(",") for x in r[2:])]
        missing = []
        for method, pattern in routes:
            segs = [".*" if g.endswith("...}") else "[^/]+" if g.startswith("{") else re.escape(g)
                    for g in pattern.split("/")]
            rx = re.compile("^" + "/".join(segs) + "$")
            if not any((method in ("*", m)) and rx.match(path) for m, path in HITS):
                missing.append("%s %s" % (method, pattern))
        self.assertEqual(missing, [], "public routes no Python SDK test calls; add a test in ClientTest")


if __name__ == "__main__":
    unittest.main()
