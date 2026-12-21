"""Connection reuse: plain requests share one kept-alive connection per thread."""

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from sandrouter import Client, SandrouterError
from sandrouter.client import _Pool

KEY = "sr_live_test"


def server():
    conns = set()
    seen = []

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

        def do_GET(self):
            conns.add(self.client_address)
            seen.append((self.command, self.path, self.headers.get("Authorization")))
            if self.path == "/v1/sandboxes/sr_gone":
                return self._send(404, {"error": "no such sandbox"})
            self._send(200, {"sandboxes": []})

        def do_POST(self):
            conns.add(self.client_address)
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            seen.append((self.command, self.path, body))
            self._send(200, {"exitCode": 0, "stdout": "ok\n", "stderr": ""})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, conns, seen


class KeepAliveTest(unittest.TestCase):
    def setUp(self):
        self.srv, self.conns, self.seen = server()
        self.base = "http://127.0.0.1:%d" % self.srv.server_port

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_one_connection_for_many_calls(self):
        sr = Client(api_key=KEY, base_url=self.base)
        for _ in range(5):
            sr.list()
            self.assertEqual(sr.exec("sr_1", ["true"]).stdout, "ok\n")
        with self.assertRaises(SandrouterError) as cm:  # errors keep working on a reused connection
            sr.get("sr_gone")
        self.assertTrue(cm.exception.not_found)
        sr.list()
        sr.close()
        self.assertEqual(len(self.conns), 1, self.conns)
        self.assertEqual(len(self.seen), 12)
        self.assertTrue(all(s[2] == "Bearer " + KEY for s in self.seen if s[0] == "GET"))

    def test_idle_connection_replaced(self):
        sr = Client(api_key=KEY, base_url=self.base)
        with mock.patch.object(_Pool, "IDLE_SEC", 0.0):
            sr.list()
            sr.list()
        sr.close()
        self.assertEqual(len(self.conns), 2)

    def test_threads_get_their_own_connection(self):
        sr = Client(api_key=KEY, base_url=self.base)
        errs = []

        def work():
            try:
                for _ in range(10):
                    sr.list()
                sr.close()
            except Exception as e:  # noqa: BLE001
                errs.append(e)

        ts = [threading.Thread(target=work) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(self.seen), 40)
        self.assertLessEqual(len(self.conns), 4)

    def test_proxy_env_uses_urllib(self):
        with mock.patch.dict(os.environ, {"https_proxy": "http://proxy.invalid:3128", "HTTPS_PROXY": "http://proxy.invalid:3128"}):
            sr = Client(api_key=KEY)
        self.assertIsNone(sr._pool)
        self.assertIsNotNone(Client(api_key=KEY, base_url=self.base)._pool)


if __name__ == "__main__":
    unittest.main()
