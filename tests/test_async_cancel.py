"""AsyncClient under cancellation and load: streams that stall, cancelled
runs, many follow-streams at once, and one client used from two loops.

The fake here serves NDJSON streams that wait between events (like
process_output(follow=True) on a quiet process), so a test can cancel or
break mid-read and check that the HTTP response is really closed."""

import asyncio
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

from sandrouter import AsyncClient

from tests import test_kernel
from tests.test_async import Server
from tests.test_client import KEY

GAP = 3.0  # seconds between stream events: longer than any test waits


class SlowFake:
    def __init__(self):
        self.lock = threading.Lock()
        self.streams_open = 0  # NDJSON responses the server is still writing
        self.streams_closed_by_client = 0
        self.runs_in_flight = 0
        self.max_runs_in_flight = 0
        self.run_delay = 0.4


def slow_handler(fake):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _stream(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            with fake.lock:
                fake.streams_open += 1
            try:
                i = 0
                while i < 20:
                    line = json.dumps({"stream": "stdout", "data": "%d\n" % i, "offset": i}).encode() + b"\n"
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
                    self.wfile.flush()
                    i += 1
                    # Wait for the next event, but notice a client that hung up.
                    self.connection.settimeout(GAP)
                    try:
                        if self.connection.recv(1) == b"":
                            raise ConnectionResetError
                    except TimeoutError:
                        pass
                    except OSError as e:
                        if "timed out" not in str(e):
                            raise
                self.wfile.write(b"0\r\n\r\n")
            except (ConnectionError, BrokenPipeError):
                with fake.lock:
                    fake.streams_closed_by_client += 1
            finally:
                with fake.lock:
                    fake.streams_open -= 1
                self.close_connection = True

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def do_POST(self):
            u = urlparse(self.path)
            self._body()
            if u.path.endswith("/exec") and "stream=1" in u.query:
                return self._stream()
            if u.path == "/v1/run":
                with fake.lock:
                    fake.runs_in_flight += 1
                    fake.max_runs_in_flight = max(fake.max_runs_in_flight, fake.runs_in_flight)
                time.sleep(fake.run_delay)
                with fake.lock:
                    fake.runs_in_flight -= 1
                return self._json(200, {"stdout": "", "stderr": "", "exitCode": 0, "value": "1"})
            self._json(404, {"error": "not found"})

        def do_GET(self):
            u = urlparse(self.path)
            if u.path.endswith("/output"):
                return self._stream()
            if u.path.startswith("/v1/sandboxes/"):
                return self._json(200, {"id": u.path.split("/")[3], "provider": "sandrouter"})
            self._json(404, {"error": "not found"})

    return H


def stream_threads():
    return [t for t in threading.enumerate() if t.name.startswith("sandrouter-stream")]


class AsyncCancelTest(unittest.TestCase):
    def setUp(self):
        self.fake = SlowFake()
        self.srv = Server(("127.0.0.1", 0), slow_handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_port

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def client(self, **kw):
        return AsyncClient(api_key=KEY, base_url=self.url, timeout=30, **kw)

    def wait_until(self, cond, limit=2.0):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.02)
        return cond()

    def test_cancel_mid_stream_closes_response(self):
        # Quill's #451 blocker: wait_for around a stalled stream gave
        # ValueError("generator already executing") and left the response open.
        async def main():
            async with self.client() as sr:
                sbx = sr.sandbox("sr_a")
                got = []

                async def consume(it):
                    async for ev in it:
                        got.append(ev)

                t0 = time.monotonic()
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(consume(sbx.exec_stream(["sleep", "60"])), 0.5)
                self.assertLess(time.monotonic() - t0, 1.5)
                self.assertEqual([e["data"] for e in got], ["0\n"])

                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(consume(sbx.process_output("p1", follow=True)), 0.5)
        asyncio.run(main())
        # The server sees both connections closed well before its next event.
        self.assertTrue(self.wait_until(lambda: self.fake.streams_open == 0), "server still streaming")
        self.assertEqual(self.fake.streams_closed_by_client, 2)
        self.assertTrue(self.wait_until(lambda: not stream_threads()), stream_threads())

    def test_task_cancel_mid_stream(self):
        async def main():
            async with self.client() as sr:
                first = asyncio.Event()

                async def consume():
                    async for _ in sr.sandbox("sr_a").exec_stream(["sleep", "60"]):
                        first.set()

                t = asyncio.ensure_future(consume())
                await first.wait()
                t.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await t
        asyncio.run(main())
        self.assertTrue(self.wait_until(lambda: self.fake.streams_open == 0))

    def test_break_closes_stream_promptly(self):
        async def main():
            async with self.client() as sr:
                it = sr.sandbox("sr_a").process_output("p1", follow=True)
                async for ev in it:
                    self.assertEqual(ev["offset"], 0)
                    break
                t0 = time.monotonic()
                await it.aclose()  # what `break` + garbage collection does
                self.assertLess(time.monotonic() - t0, 0.5)
        asyncio.run(main())
        self.assertTrue(self.wait_until(lambda: self.fake.streams_open == 0))

    def test_streams_do_not_starve_the_pool(self):
        # More open follow-streams than max_workers: plain calls still run.
        async def main():
            async with self.client(max_workers=2) as sr:
                started = []

                async def consume(i):
                    async for _ in sr.sandbox("sr_%d" % i).process_output("p", follow=True):
                        started.append(i)

                ts = [asyncio.ensure_future(consume(i)) for i in range(6)]
                while len(started) < 6:
                    await asyncio.sleep(0.02)
                info = await asyncio.wait_for(sr.get("sr_x"), 2)
                self.assertEqual(info["id"], "sr_x")
                for t in ts:
                    t.cancel()
                await asyncio.gather(*ts, return_exceptions=True)
        asyncio.run(main())
        self.assertTrue(self.wait_until(lambda: self.fake.streams_open == 0))

    def test_cancelled_run_keeps_its_slot_until_done(self):
        # The run cap counts requests in flight, not callers still waiting.
        async def main():
            async with self.client(max_concurrent_runs=1) as sr:
                t = asyncio.ensure_future(sr.run_code("1"))
                await asyncio.sleep(0.1)
                t.cancel()
                await asyncio.gather(*(sr.run_code("1") for _ in range(2)))
        asyncio.run(main())
        self.assertEqual(self.fake.max_runs_in_flight, 1)

    def test_client_reused_across_event_loops(self):
        sr = self.client()
        self.fake.run_delay = 0
        for _ in range(2):
            r = asyncio.run(sr.run_code("1"))
            self.assertEqual(r.exit_code, 0)
        asyncio.run(sr.aclose())


class AbortInternalsTest(unittest.TestCase):
    """aio._abort reaches into urllib internals (resp.fp.raw._sock) to unblock
    a read. If a Python release moves them, _abort would silently do nothing
    and mid-stream cancel would wait for the next line again: fail loudly."""

    def test_abort_finds_the_socket(self):
        import socket
        import urllib.request
        from sandrouter.aio import _abort

        fake = SlowFake()
        srv = Server(("127.0.0.1", 0), slow_handler(fake))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            resp = urllib.request.urlopen("http://127.0.0.1:%d/v1/sandboxes/a/processes/p/output" % srv.server_port, timeout=10)
            sock = getattr(getattr(resp.fp, "raw", None), "_sock", None)
            self.assertIsInstance(sock, socket.socket, "urllib internals moved: update aio._abort")
            resp.readline()  # first event
            t0 = time.monotonic()
            threading.Timer(0.2, _abort, (resp,)).start()
            self.assertEqual(resp.readline(), b"")  # unblocked by _abort, not by the 3 s gap
            self.assertLess(time.monotonic() - t0, 1.5)
            resp.close()
        finally:
            srv.shutdown()
            srv.server_close()


class AsyncKernelQueueTest(unittest.TestCase):
    def setUp(self):
        self.fake = test_kernel.Fake()
        self.srv = Server(("127.0.0.1", 0), test_kernel.handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_port

    def tearDown(self):
        for pr in self.fake.procs.values():
            if pr.p.poll() is None:
                pr.p.kill()
        self.srv.shutdown()
        self.srv.server_close()

    def test_queued_cells_hold_no_pool_thread(self):
        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url, timeout=10, max_workers=2) as sr:
                sbx = await sr.create()
                async with sbx.kernel() as k:
                    await k.run("n = 0")
                    cells = [asyncio.ensure_future(k.run("import time\ntime.sleep(0.2)\nn += 1\nn")) for _ in range(4)]
                    await asyncio.sleep(0.05)
                    # One thread runs the cell; the other must be free.
                    self.assertEqual(await asyncio.wait_for(sr._call(lambda: "free"), 0.15), "free")
                    vals = [(await c).value for c in cells]
                    self.assertEqual(vals, ["1", "2", "3", "4"])
        asyncio.run(main())


if __name__ == "__main__":
    unittest.main()
