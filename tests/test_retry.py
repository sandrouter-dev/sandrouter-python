"""Retry timing: jittered backoff, Retry-After honoured and capped, and bad
Retry-After values ignored. time.sleep is patched, so these run instantly."""

import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from sandrouter import Client, RateLimitError
from sandrouter.client import _api_error, _backoff, _retry_after

from tests import test_client
from tests.test_client import KEY


class BackoffTest(unittest.TestCase):
    def test_backoff_is_jittered_within_bounds(self):
        for attempt in range(4):
            vals = {_backoff(attempt) for _ in range(200)}
            hi = 0.5 * 2 ** attempt
            self.assertTrue(all(hi / 2 <= v <= hi for v in vals), (attempt, min(vals), max(vals)))
            self.assertGreater(len(vals), 100)  # not one fixed delay for every client

    def test_retry_after_header(self):
        self.assertTrue(2.0 <= _retry_after("2", 0) <= 2.25)
        self.assertTrue(30.0 <= _retry_after("999", 0) <= 30.25)  # capped, plus jitter
        for bad in (None, "soon", "-1", "nan"):
            v = _retry_after(bad, 1)
            self.assertTrue(0.5 <= v <= 1.0, (bad, v))

    def test_bad_retry_after_not_kept(self):
        for bad in ("nan", "-3", "inf", "x"):
            self.assertIsNone(_api_error(429, "m", bad).retry_after, bad)

    def test_retry_after_kept_on_every_status(self):
        # Parity with Go Error.RetryAfter and TS retryAfterSec: a 503 that is
        # still failing after the retries carries the server's hint too.
        from sandrouter.client import ServiceUnavailableError, InternalServerError, SandrouterError
        e = _api_error(503, "m", "7")
        self.assertIsInstance(e, ServiceUnavailableError)
        self.assertEqual(e.retry_after, 7.0)
        self.assertEqual(_api_error(502, "m", "1.5").retry_after, 1.5)
        self.assertIsInstance(_api_error(502, "m"), InternalServerError)
        self.assertIsNone(_api_error(503, "m").retry_after)
        self.assertIsNone(_api_error(503, "m", "inf").retry_after)
        self.assertIsNone(SandrouterError(0, "m").retry_after)


class RunRetryTest(unittest.TestCase):
    def setUp(self):
        self.fake = test_client.Fake()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), test_client.handler(self.fake))
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.sr = Client(api_key=KEY, base_url="http://127.0.0.1:%d/" % self.srv.server_address[1])

    def tearDown(self):
        self.sr.close()
        self.srv.shutdown()
        self.srv.server_close()

    def test_run_429_waits_retry_after(self):
        # The fake's run 429 sends Retry-After: 1; the client used to wait 0.2 s.
        self.fake.run429 = 2
        with mock.patch("sandrouter.client.time.sleep") as sleep:
            self.assertTrue(self.sr.run_batch("x", [1]).ok)
        waits = [c.args[0] for c in sleep.call_args_list]
        self.assertEqual(len(waits), 2)
        self.assertTrue(all(1.0 <= w <= 1.25 for w in waits), waits)  # Retry-After + jitter

    def test_run_429_gives_up_after_retries(self):
        self.fake.run429 = 3
        with mock.patch("sandrouter.client.time.sleep"):
            with self.assertRaises(RateLimitError):
                self.sr.run_batch("x", [1])

    def test_503_uses_retry_after(self):
        self.fake.fail503 = 2  # Retry-After: 0
        with mock.patch("sandrouter.client.time.sleep") as sleep:
            self.assertTrue(self.sr.create().id.startswith("sr_"))
        waits = [c.args[0] for c in sleep.call_args_list]
        self.assertEqual(len(waits), 2)
        self.assertTrue(all(0.0 <= w <= 0.25 for w in waits), waits)


if __name__ == "__main__":
    unittest.main()
