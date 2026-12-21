"""exec waits for its own timeout_sec, not only the client's socket timeout:
the server answers a JSON exec only when the command ends (Go: execDeadline),
and a streamed exec sends nothing while the command is silent."""

import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sandrouter import Client

SLOW = 0.6  # seconds the fake server takes for exec and for GET /slow


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive, so the pool reuses one connection

    def log_message(self, *a):
        pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.endswith("/slow"):
            time.sleep(SLOW)
        self._send({"id": "s1", "state": "ready"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "stream=1" in self.path:
            # NDJSON, silent for SLOW seconds (the server sends no heartbeat).
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            time.sleep(SLOW)
            self.wfile.write(b'{"stdout":"done\\n"}\n{"exit":0}\n')
            self.close_connection = True
            return
        time.sleep(SLOW)
        self._send({"exitCode": 0, "stdout": "done\n", "stderr": ""})


class ExecTimeoutTest(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.sr = Client(api_key="k", base_url="http://127.0.0.1:%d" % self.srv.server_port, timeout=0.3, max_retries=0)

    def tearDown(self):
        self.sr.close()
        self.srv.shutdown()
        self.srv.server_close()

    def test_exec_outlives_client_timeout_when_timeout_sec_set(self):
        self.sr.get("s1")  # open a kept-alive connection with the 0.3 s timeout first
        r = self.sr.exec("s1", ["sleep", "1"], timeout_sec=1)
        self.assertEqual(r.stdout, "done\n")
        # The longer timeout was for that exec only: the next slow call times out again.
        with self.assertRaises((socket.timeout, TimeoutError, OSError)):
            self.sr._request("GET", "/v1/sandboxes/s1/slow")

    def test_exec_without_timeout_sec_keeps_client_timeout(self):
        with self.assertRaises((socket.timeout, TimeoutError, OSError)):
            self.sr.exec("s1", ["true"])

    def test_exec_through_urllib_path(self):
        self.sr._pool = None  # the HTTP(S)_PROXY path
        self.assertEqual(self.sr.exec("s1", ["true"], timeout_sec=1).stdout, "done\n")

    def test_exec_stream_outlives_client_timeout_when_timeout_sec_set(self):
        evs = list(self.sr.exec_stream("s1", ["sh", "-c", "sleep 1; echo done"], timeout_sec=1))
        self.assertEqual(evs[-1], {"exit": 0})

    def test_exec_stream_without_timeout_sec_keeps_client_timeout(self):
        with self.assertRaises((socket.timeout, TimeoutError, OSError)):
            list(self.sr.exec_stream("s1", ["sh", "-c", "sleep 1"]))


if __name__ == "__main__":
    unittest.main()
