"""ssl_context reaches every connection the client opens; api_key may be a
function, called per request (self-hosted installs: private CA, Google ID
tokens that expire after an hour)."""

import json
import ssl
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock

from sandrouter import Client
from sandrouter.client import Kernel


class _Stop(Exception):
    pass


def recording_https():
    """A stand-in for http.client.HTTPSConnection that records its context and fails the request."""
    seen = []

    class Conn:
        def __init__(self, *a, **kw):
            seen.append(kw.get("context"))
            self.sock = None
            self.timeout = kw.get("timeout")

        def set_tunnel(self, *a, **kw):
            pass

        def request(self, *a, **kw):
            raise _Stop()

        def close(self):
            pass

    return Conn, seen


class SSLContextTest(unittest.TestCase):
    def setUp(self):
        self.ctx = ssl.create_default_context()
        self.env = mock.patch.dict("os.environ", {}, clear=True)  # no HTTPS_PROXY from the host
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def client(self):
        return Client(api_key="sr_test", base_url="https://api.example.test", max_retries=0, ssl_context=self.ctx)

    def test_pool(self):
        Conn, seen = recording_https()
        sr = self.client()
        with mock.patch("http.client.HTTPSConnection", Conn), self.assertRaises(_Stop):
            sr._pool.do("GET", "/v1/sandboxes", None, {})  # type: ignore[union-attr]
        self.assertEqual(seen, [self.ctx])

    def test_urllib_path(self):
        sr = self.client()
        hs = [h for h in sr._opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertEqual(len(hs), 1)
        self.assertIs(hs[0]._context, self.ctx)  # type: ignore[attr-defined]
        plain = Client(api_key="sr_test", base_url="https://api.example.test")
        self.assertIsNot(plain._opener, sr._opener)

    def test_proxy_uses_urllib_with_context(self):
        with mock.patch.dict("os.environ", {"HTTPS_PROXY": "http://127.0.0.1:9"}):
            sr = self.client()
        self.assertIsNone(sr._pool)

    def test_terminal(self):
        Conn, seen = recording_https()
        sr = self.client()
        with mock.patch("http.client.HTTPSConnection", Conn), self.assertRaises(_Stop):
            sr.attach_process("sr_1", "p1")
        self.assertEqual(seen, [self.ctx])

    def test_terminal_through_proxy(self):
        Conn, seen = recording_https()
        with mock.patch.dict("os.environ", {"HTTPS_PROXY": "http://127.0.0.1:9"}):
            sr = self.client()
            with mock.patch("http.client.HTTPSConnection", Conn), self.assertRaises(_Stop):
                sr.attach_process("sr_1", "p1")
        self.assertEqual(seen, [self.ctx])

    def test_kernel_stdin(self):
        Conn, seen = recording_https()
        sr = self.client()
        k = Kernel.__new__(Kernel)
        k._sbx = SimpleNamespace(_c=sr, id="sr_1")  # type: ignore[assignment]
        k.pid = "p1"
        k._conn = None
        with mock.patch("http.client.HTTPSConnection", Conn), mock.patch("time.sleep"), \
                self.assertRaises(_Stop):
            k._write(b"1 0\n")
        self.assertTrue(seen)
        self.assertTrue(all(c is self.ctx for c in seen))


class TokenFunctionTest(unittest.TestCase):
    def setUp(self):
        self.auth = []
        auth = self.auth

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                auth.append(self.headers.get("Authorization"))
                body = json.dumps({"sandboxes": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_port

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_called_per_request(self):
        tokens = iter(["tok1", "tok2", "tok3"])
        sr = Client(api_key=lambda: next(tokens), base_url=self.base)
        sr.list()
        sr.list()
        sr._pool = None  # the urllib path (streams, HTTPS_PROXY) too
        sr.list()
        self.assertEqual(self.auth, ["Bearer tok1", "Bearer tok2", "Bearer tok3"])

    def test_empty_token_refused(self):
        sr = Client(api_key=lambda: "", base_url=self.base)
        with self.assertRaises(ValueError):
            sr.list()
        self.assertEqual(self.auth, [])

    def test_string_key_unchanged(self):
        sr = Client(api_key="sr_live_x", base_url=self.base)
        sr.list()
        self.assertEqual(self.auth, ["Bearer sr_live_x"])


if __name__ == "__main__":
    unittest.main()
