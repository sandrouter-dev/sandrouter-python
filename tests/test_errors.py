"""Typed errors: one SandrouterError subclass per HTTP status, the same names
as the TypeScript SDK, raised from every transport (pooled JSON calls,
urllib streams, the async client)."""

import asyncio
import threading
import unittest
from http.server import ThreadingHTTPServer

import sandrouter
from sandrouter import (AsyncClient, AuthenticationError, Client, InternalServerError, NotFoundError,
                        PaymentRequiredError, RateLimitError, SandrouterError, ServiceUnavailableError)
from sandrouter.client import _api_error

from tests import test_client
from tests.test_client import KEY


class ApiErrorTest(unittest.TestCase):
    def test_status_to_class(self):
        cases = {400: "BadRequestError", 401: "AuthenticationError", 402: "PaymentRequiredError",
                 403: "PermissionDeniedError", 404: "NotFoundError", 409: "ConflictError",
                 410: "SandboxGoneError", 413: "PayloadTooLargeError", 429: "RateLimitError", 501: "UnsupportedError",
                 503: "ServiceUnavailableError", 500: "InternalServerError", 502: "InternalServerError",
                 418: "SandrouterError", 0: "SandrouterError"}
        for status, name in cases.items():
            e = _api_error(status, "m")
            self.assertEqual(type(e).__name__, name, status)
            self.assertIsInstance(e, SandrouterError)
            self.assertEqual((e.status, e.message), (status, "m"))
            self.assertIn(name, sandrouter.__all__)
            self.assertIs(getattr(sandrouter, name), type(e))

    def test_retry_after(self):
        self.assertEqual(_api_error(429, "m", "2").retry_after, 2.0)
        self.assertEqual(_api_error(429, "m", "0.5").retry_after, 0.5)
        self.assertIsNone(_api_error(429, "m", None).retry_after)
        self.assertIsNone(_api_error(429, "m", "Wed, 21 Oct 2026 07:28:00 GMT").retry_after)

    def test_old_properties_still_work(self):
        self.assertTrue(_api_error(402, "m").payment_required)
        self.assertTrue(_api_error(404, "m").not_found)

    def test_builtins_not_shadowed(self):
        # UnsupportedError, not NotImplementedError: `from sandrouter import *`
        # must not replace Python's builtins.
        for n in sandrouter.__all__:
            self.assertFalse(hasattr(__builtins__, n) if not isinstance(__builtins__, dict) else n in __builtins__, n)


class TypedErrorsOverHttpTest(unittest.TestCase):
    def setUp(self):
        self.fake = test_client.Fake()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), test_client.handler(self.fake))
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]
        self.sr = Client(api_key=KEY, base_url=self.url)

    def tearDown(self):
        self.sr.close()
        self.srv.shutdown()
        self.srv.server_close()

    def test_sync(self):
        with self.assertRaises(AuthenticationError):
            Client(api_key="sr_live_wrong", base_url=self.url).list()
        with self.assertRaises(PaymentRequiredError):
            self.sr.create(cpu_milli=4000)
        with self.assertRaises(NotFoundError) as cm:
            self.sr.get("sr_nope")
        self.assertEqual(cm.exception.message, "sandbox not found")
        self.fake.cap429 = 1
        with self.assertRaises(RateLimitError):
            self.sr.create()
        self.fake.fail503 = 3
        with self.assertRaises(ServiceUnavailableError):
            self.sr.create()

    def test_stream_transport(self):
        # Streams open with urllib, not the pooled connection.
        with self.assertRaises(NotFoundError):
            self.sr.process_output("sr_nope", "p1")

    def test_edge_429_after_retries(self):
        self.fake.edge429 = 3
        with self.assertRaises(RateLimitError):
            self.sr.list()

    def test_run_429_has_retry_after(self):
        self.fake.run429 = 3  # more than the client's 2 retries
        with self.assertRaises(RateLimitError) as cm:
            self.sr.run_batch("x", [1])
        self.assertEqual(cm.exception.retry_after, 1.0)

    def test_async(self):
        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url) as sr:
                with self.assertRaises(NotFoundError):
                    await sr.get("sr_nope")
                with self.assertRaises(NotFoundError):
                    async for _ in sr.sandbox("sr_nope").process_output("p1"):
                        pass
        asyncio.run(main())

    def test_create_not_ready_raises_and_deletes(self):
        self.fake.create_state = "failed"
        with self.assertRaises(sandrouter.SandboxNotReadyError) as cm:
            self.sr.create()
        self.assertEqual(cm.exception.state, "failed")
        self.assertNotIn(cm.exception.sandbox_id, self.fake.boxes)  # deleted, not left billing

    def test_template_build_failed_and_lost(self):
        self.fake.tpl_fail = True
        with self.assertRaises(sandrouter.TemplateBuildError) as cm:
            self.sr.create_template("demo", "https://github.com/a/b", poll_sec=0.01)
        self.assertEqual(cm.exception.template["lastBuild"]["error"], "git fetch: not found")
        self.assertIn("build failed", str(cm.exception))
        self.fake.tpl_fail = False
        # The service lost the build (restart): give up after 5 polls, not the 20-min timeout.
        self.fake.tpl_lost = True
        with self.assertRaises(SandrouterError) as cm:
            self.sr.create_template("demo", "https://github.com/a/b", poll_sec=0.01, timeout_sec=60)
        self.assertIn("build state lost", str(cm.exception))
        self.assertEqual(self.fake.tpl_polls, 5)  # 5 polls after the POST
        self.assertEqual([t["name"] for t in self.sr.list_templates()], ["demo"])

    def test_not_ready(self):
        e = sandrouter.SandboxNotReadyError("sr_1", "e2b", "failed")
        self.assertIsInstance(e, SandrouterError)
        self.assertEqual((e.status, e.sandbox_id, e.provider, e.state), (0, "sr_1", "e2b", "failed"))
        self.assertIn("sr_1 on e2b is failed, not ready", str(e))
        self.assertIn("SandboxNotReadyError", sandrouter.__all__)

    def test_5xx(self):
        self.assertIsInstance(_api_error(504, "gateway timeout"), InternalServerError)


if __name__ == "__main__":
    unittest.main()
