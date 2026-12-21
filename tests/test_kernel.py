"""Kernel tests: a fake processes API backed by a real local python3, so
the in-sandbox driver and the client protocol are tested together."""

import json
import signal
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from sandrouter import Client, SandrouterError

KEY = "sr_live_test"


class Proc:
    """One real process; output kept like the agent: chunks with end offsets."""

    def __init__(self, cmd):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True)
        self.chunks = []  # (stream, data, end)
        self.total = 0
        self.exit = None
        self.cv = threading.Condition()
        self.readers = [threading.Thread(target=self._read, args=(self.p.stdout, "stdout"), daemon=True),
                        threading.Thread(target=self._read, args=(self.p.stderr, "stderr"), daemon=True)]
        for t in self.readers:
            t.start()
        threading.Thread(target=self._wait, daemon=True).start()

    def _read(self, f, stream):
        while True:
            b = f.read1(4096) if hasattr(f, "read1") else f.read(1)
            if not b:
                return
            with self.cv:
                self.total += len(b)
                self.chunks.append((stream, b.decode("utf-8", "replace"), self.total))
                self.cv.notify_all()

    def _wait(self):
        code = self.p.wait()
        for t in self.readers:
            t.join()
        with self.cv:
            self.exit = code
            self.cv.notify_all()


class Fake:
    def __init__(self):
        self.procs = {}
        self.cut_streams_after = None  # close follow streams after N events (reconnect test)
        self.opens = 0


def handler(fake):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def do_POST(self):
            u = urlparse(self.path)
            segs = u.path.split("/")  # ['', 'v1', 'sandboxes', id, 'processes', pid?, sub?]
            if self.headers.get("Authorization") != "Bearer " + KEY:
                return self._send(401, {"error": "invalid API key"})
            if u.path == "/v1/sandboxes":
                self._body()
                return self._send(201, {"id": "sr_1", "provider": "quicksand", "status": "running"})
            if len(segs) == 5:
                r = json.loads(self._body())
                pid = "p%d" % (len(fake.procs) + 1)
                fake.procs[pid] = Proc(r["cmd"])
                return self._send(201, {"pid": pid, "running": True, "stdinOpen": r.get("stdin")})
            pr = fake.procs.get(segs[5])
            if pr is None:
                self._body()
                return self._send(404, {"error": "no such process"})
            if segs[6] == "stdin":
                pr.p.stdin.write(self._body())
                pr.p.stdin.flush()
                if "eof=1" in u.query.split("&"):  # sandbox-api closes the pipe
                    pr.p.stdin.close()
                return self._send(200, {})
            if segs[6] == "kill":
                sig = {"INT": signal.SIGINT, "KILL": signal.SIGKILL, "TERM": signal.SIGTERM}[json.loads(self._body())["signal"]]
                pr.p.send_signal(sig)
                return self._send(200, {})
            self._send(404, {"error": "not found"})

        def do_GET(self):
            try:
                self._get()
            except (BrokenPipeError, ConnectionResetError):
                pass  # the client closed its stream

        def _get(self):
            u = urlparse(self.path)
            segs = u.path.split("/")
            pr = fake.procs.get(segs[5])
            if pr is None:
                return self._send(404, {"error": "no such process"})
            q = parse_qs(u.query)
            offset = int(q.get("offset", ["0"])[0])
            fake.opens += 1
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()

            def write(obj):
                line = (json.dumps(obj) + "\n").encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
                self.wfile.flush()

            sent = 0
            i = 0
            while True:
                with pr.cv:
                    while i < len(pr.chunks) and pr.chunks[i][2] <= offset:
                        i += 1
                    if i == len(pr.chunks) and pr.exit is None:
                        pr.cv.wait(0.5)
                        continue
                    batch = pr.chunks[i:]
                    i = len(pr.chunks)
                    exit_code = pr.exit
                for stream, data, end in batch:
                    start = end - len(data.encode())
                    if offset > start:
                        data = data.encode()[offset - start:].decode()
                    write({"stream": stream, "data": data, "offset": end})
                    offset = end
                    sent += 1
                    if fake.cut_streams_after and sent >= fake.cut_streams_after:
                        self.wfile.write(b"0\r\n\r\n")
                        return
                if exit_code is not None and i == len(pr.chunks):
                    write({"exit": exit_code, "offset": offset})
                    self.wfile.write(b"0\r\n\r\n")
                    return

    return H


class KernelTest(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.sr = Client(api_key=KEY, base_url="http://127.0.0.1:%d" % self.srv.server_port, timeout=10)
        self.sbx = self.sr.create()

    def tearDown(self):
        for pr in self.fake.procs.values():
            if pr.p.poll() is None:
                pr.p.kill()
        self.srv.shutdown()

    def test_state_persists_and_values(self):
        with self.sbx.kernel() as k:
            r = k.run("import json\nx = 40")
            self.assertTrue(r.ok)
            self.assertIsNone(r.value)
            r = k.run("print('hi')\nx + 2")
            self.assertEqual((r.stdout, r.value), ("hi\n", "42"))
            r = k.run("json.dumps({'a': 'é'})")
            self.assertEqual(r.value, repr(json.dumps({"a": "é"})))

    def test_errors_are_results(self):
        with self.sbx.kernel() as k:
            r = k.run("1/0")
            self.assertFalse(r.ok)
            self.assertEqual(r.error["name"], "ZeroDivisionError")
            self.assertIn("Traceback", r.error["traceback"])
            r = k.run("def f(:\n  pass")
            self.assertEqual(r.error["name"], "SyntaxError")
            r = k.run("import sys; sys.exit(3)")
            self.assertEqual(r.error["name"], "SystemExit")
            self.assertEqual(k.run("'still alive'").value, "'still alive'")

    def test_marker_lookalike_and_stderr(self):
        with self.sbx.kernel() as k:
            r = k.run("import sys\nprint('\\x1eSRK {\"id\": \"9\"}')\nprint('e', file=sys.stderr)")
            self.assertEqual(r.stderr, "e\n")
            self.assertIn("SRK", r.stdout)
            # Output written straight to fd 1 (a subprocess) is skipped by the client.
            r = k.run("import os\nos.system('echo raw')\n7")
            self.assertEqual(r.value, "7")

    def test_interrupt_keeps_state(self):
        with self.sbx.kernel() as k:
            k.run("y = 5")
            t = threading.Timer(0.5, k.interrupt)
            t.start()
            r = k.run("import time\nwhile True: time.sleep(0.05)")
            self.assertEqual(r.error["name"], "KeyboardInterrupt")
            self.assertEqual(k.run("y").value, "5")

    def test_reconnects_after_dropped_stream(self):
        self.fake.cut_streams_after = 1
        with self.sbx.kernel() as k:
            for i in range(5):
                self.assertEqual(k.run("print('x' * 10000)\n%d" % i).value, str(i))
        self.assertGreater(self.fake.opens, 1)

    def test_repeated_write_runs_once(self):
        # A stdin write resent after a dropped connection must not run the cell twice.
        with self.sbx.kernel() as k:
            k.run("n = 0")
            k._n += 1
            payload = ("%d 6\nn += 1" % k._n).encode()
            k._write(payload)
            k._write(payload)
            self.assertEqual(k.run("n").value, "1")

    def test_exit_raises_and_close(self):
        k = self.sbx.kernel()
        k.run("import os")
        with self.assertRaises(SandrouterError):
            k.run("os._exit(4)")
        self.assertTrue(k.closed)
        k.close()  # no error after exit

    def test_large_output_truncated(self):
        with self.sbx.kernel() as k:
            r = k.run("print('a' * (2 << 20))")
            self.assertTrue(r.truncated)
            self.assertEqual(len(r.stdout), 1 << 20)


if __name__ == "__main__":
    unittest.main()
