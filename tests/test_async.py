"""AsyncClient tests against the same fakes as the sync client
(tests/test_client.py; tests/test_kernel.py runs a real python3)."""

import asyncio
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

import sandrouter
from sandrouter import AsyncClient, AsyncKernel, AsyncSandbox, SandrouterError

from tests import test_client, test_kernel
from tests.test_client import KEY

DELAY = 0.2


def slow_handler(fake):
    base = test_client.handler(fake)

    class H(base):  # type: ignore[misc,valid-type]
        def _slow(self):
            # Count only the delay, and leave the count before the response is
            # written: once the client has its response it may start the next
            # run, and that request must not overlap this one in the count
            # (it did when the decrement came after _route: peak 5 != 4).
            with fake.lock:
                fake.inflight += 1
                fake.peak = max(fake.peak, fake.inflight)
            try:
                if fake.delay:
                    time.sleep(fake.delay)
            finally:
                with fake.lock:
                    fake.inflight -= 1
            base._route(self)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _slow

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64  # default 5: concurrent connects would wait for SYN retries


def run(coro):
    return asyncio.run(coro)


class AsyncClientTest(unittest.TestCase):
    def setUp(self):
        self.fake = test_client.Fake()
        self.fake.delay = 0
        self.fake.lock = threading.Lock()
        self.fake.inflight = self.fake.peak = 0
        self.srv = Server(("127.0.0.1", 0), slow_handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def client(self, **kw):
        return AsyncClient(api_key=KEY, base_url=self.url, **kw)

    def test_exports(self):
        for n in ("AsyncClient", "AsyncSandbox", "AsyncKernel", "AsyncForkManyResult"):
            self.assertIn(n, sandrouter.__all__)

    def test_import_is_lazy(self):
        import subprocess, sys
        code = "import sys, sandrouter; assert 'sandrouter.aio' not in sys.modules; sandrouter.AsyncClient; assert 'sandrouter.aio' in sys.modules"
        subprocess.run([sys.executable, "-c", code], check=True, cwd=__import__("os").path.dirname(__import__("os").path.dirname(__file__)))
        with self.assertRaises(AttributeError):
            sandrouter.NoSuchThing  # noqa: B018

    def test_lifecycle(self):
        async def main():
            async with self.client() as sr:
                sbx = await sr.create()
                self.assertIsInstance(sbx, AsyncSandbox)
                self.assertTrue(sbx.id.startswith("sr_"))
                self.assertEqual(sbx.info["state"], "ready")
                r = await sbx.exec(["echo", "hi"], env={"X": "!"})
                self.assertEqual((r.exit_code, r.stdout), (0, "hi!\n"))
                self.assertEqual((await sbx.run("true")).exit_code, 0)
                await sbx.write_file("/work/a.txt", "héllo")
                self.assertEqual(await sbx.read_file("/work/a.txt"), "héllo".encode())
                self.assertEqual(await sbx.read_text("/work/a.txt"), "héllo")
                self.assertEqual([b["id"] for b in await sr.list()], [sbx.id])
                self.assertEqual((await sr.get(sbx.id))["id"], sbx.id)
                self.assertEqual(await sr.providers(), ["daytona", "e2b", "quicksand"])
                self.assertEqual((await sr.billing("2026-11"))["month"], "2026-11")
                await sbx.delete()
                with self.assertRaises(SandrouterError) as cm:
                    await sbx.exec(["true"])
                self.assertTrue(cm.exception.not_found)
                self.assertEqual(await sr.list(), [])
        run(main())

    def test_async_with_create_deletes_on_exit_and_error(self):
        async def main():
            async with self.client() as sr:
                async with sr.create() as sbx:
                    self.assertIn(sbx.id, self.fake.boxes)
                self.assertEqual(self.fake.boxes, {})
                with self.assertRaises(RuntimeError):
                    async with sr.create(cpu_milli=500) as sbx:
                        raise RuntimeError("boom")
                self.assertEqual(self.fake.boxes, {})
                self.assertEqual(self.fake.last_create["cpuMilli"], 500)
                with self.assertRaises(SandrouterError) as cm:
                    async with sr.create(provider="e2b"):
                        pass
                self.assertTrue(cm.exception.payment_required)
        run(main())

    def test_create_and_fork_work_with_create_task(self):
        # create()/fork() return an awaitable context; asyncio.create_task needs
        # a real Coroutine, so this raised TypeError before.
        async def main():
            async with self.client() as sr:
                t = asyncio.create_task(sr.create())
                sbx = await t
                self.assertIsInstance(sbx, AsyncSandbox)
                f = await asyncio.create_task(sbx.fork())
                self.assertIsInstance(f, AsyncSandbox)
                self.assertEqual(f.id, "sr_fork")  # the fake's fixed fork id
                both = await asyncio.gather(sr.create(), sr.create())
                self.assertEqual(len({b.id for b in both}), 2)
                for b in (sbx,) + tuple(both):
                    await b.delete()
                self.assertEqual(self.fake.boxes, {})
                c = sr.create()
                self.assertTrue(asyncio.iscoroutine(c))
                c.close()  # closing an unawaited one makes no request
                self.assertEqual(self.fake.boxes, {})
        run(main())

    def test_files_ttl_previews_fork_processes(self):
        async def main():
            async with self.client() as sr:
                async with sr.create() as sbx:
                    await sbx.mkdir("/work/d")
                    self.assertEqual((await sbx.list_files("/work"))[0]["name"], "a.txt")
                    await sbx.delete_file("/work/d", recursive=True)
                    self.assertEqual((await sbx.set_ttl(600))["expiresAt"], "ttl+600")
                    self.assertTrue((await sbx.open_preview(8080))["url"].startswith("https://8080-"))
                    await sbx.close_previews()
                    self.assertEqual(await sbx.download_archive("/work"), b"\x1f\x8b\x08")
                    self.assertEqual((await sbx.upload_archive("/work", b"xx"))["bytes"], 2)
                    p = await sbx.start_process(["sleep", "9"], stdin=True)
                    self.assertEqual(p["pid"], "p1")
                    self.assertEqual(len(await sbx.list_processes()), 1)
                    self.assertEqual(await sbx.get_process("p1"), {"pid": "p1", "running": False, "exitCode": 0})
                    await sbx.write_stdin("p1", "in", eof=True)
                    self.assertEqual(self.fake.stdin, "in<EOF>")
                    await sbx.kill("p1", "INT")
                    self.assertEqual(self.fake.killed, "INT")
                    evs = [e async for e in sbx.process_output("p1", follow=True)]
                    self.assertEqual(evs[-1], {"exit": 0, "offset": 5})
                    fk = await sbx.fork(ttl_sec=60)
                    self.assertEqual(fk.id, "sr_fork")
                    self.assertTrue(self.fake.idem_keys[-1])
                    many = await sbx.fork_many(3, path="/home/user/repo")
                    self.assertEqual([s.id for s in many.sandboxes], ["sr_fork1", "sr_fork2"])
                    self.assertIsInstance(many.sandboxes[0], AsyncSandbox)
                    self.assertEqual((many.failed, self.fake.last_fork["count"]), (1, 3))
                calls = " ".join(self.fake.proc_calls)
                self.assertIn("files/mkdir", calls)
                self.assertIn("recursive=1", calls)
        run(main())

    def test_exec_stream_async_iterator(self):
        async def main():
            async with self.client() as sr:
                async with sr.create() as sbx:
                    evs = []
                    async for ev in sbx.exec_stream(["echo", "hi"], timeout_sec=5):
                        evs.append(ev)
                    self.assertEqual(evs, [{"stream": "stdout", "data": "hi\n", "offset": 3}, {"exit": 0, "offset": 3}])
                    self.assertEqual(self.fake.last_stream["timeoutSec"], 5)
                    # break closes the stream without error
                    async for _ in sbx.exec_stream(["echo", "hi"]):
                        break
        run(main())

    def test_templates(self):
        async def main():
            async with self.client(max_workers=1) as sr:
                # The build is polled off the client's pool: with one worker,
                # other calls still run while create_template waits.
                build = asyncio.ensure_future(sr.create_template("demo", "https://github.com/a/b", ref="main", poll_sec=0.5))
                await asyncio.sleep(0.02)
                self.assertEqual(await asyncio.wait_for(sr.providers(), 0.3), ["daytona", "e2b", "quicksand"])
                t = await build
                self.assertEqual((t["latest"], t["path"]), ("aaaaaaaaaaaa", "/tpl/demo"))
                self.assertEqual((await sr.get_template("demo"))["name"], "demo")
                self.assertEqual([t["name"] for t in await sr.list_templates()], ["demo"])
                t = await sr.create_template("demo", "https://github.com/a/b", wait=False)
                self.assertEqual(t["name"], "demo")
                async with sr.create(template="demo"):
                    self.assertEqual(self.fake.last_create["template"], "demo")
                async with sr.create(runtime="microvm"):
                    self.assertEqual(self.fake.last_create["runtime"], "microvm")
                with self.assertRaises(SandrouterError) as cm:
                    await sr.get_template("nope")
                self.assertTrue(cm.exception.not_found)
        run(main())

    def test_run_code_and_batch(self):
        async def main():
            async with self.client() as sr:
                r = await sr.run_code("2+2")
                self.assertEqual((r.stdout, r.exit_code), ("4\n", 0))
                self.fake.run429 = 1  # retried like the sync client
                self.assertEqual((await sr.run_code("2+2")).stdout, "4\n")
                b = await sr.run_batch("input*2", [1, 2, "boom"])
                self.assertEqual([x.stdout for x in b][:2], ["2\n", "4\n"])
                self.assertFalse(b.ok)
                with self.assertRaises(SandrouterError):
                    await sr.run_code("x", language="cobol")
        run(main())

    def test_concurrency(self):
        # 10 calls, each 200 ms on the server: concurrent ~200 ms, not ~2 s.
        self.fake.delay = DELAY

        async def main():
            async with self.client(max_concurrent_runs=10) as sr:
                await sr.run_code("warm")
                t = time.monotonic()
                rs = await asyncio.gather(*(sr.run_code("2+2") for _ in range(10)))
                dt_run = time.monotonic() - t
                self.assertEqual([r.stdout for r in rs], ["4\n"] * 10)
                async with sr.create() as sbx:
                    t = time.monotonic()
                    rs = await asyncio.gather(*(sbx.exec(["echo", str(i)]) for i in range(10)))
                    dt_exec = time.monotonic() - t
                    self.assertEqual([r.stdout for r in rs], ["%d\n" % i for i in range(10)])
                return dt_run, dt_exec

        dt_run, dt_exec = run(main())
        self.assertLess(dt_run, 3 * DELAY, dt_run)
        self.assertLess(dt_exec, 3 * DELAY, dt_exec)

    def test_runs_capped_at_four_by_default(self):
        # The API allows 4 runs at once per account: 8 gathered runs go in two
        # waves (~2 x DELAY) instead of 4 of them failing with 429.
        self.fake.delay = DELAY

        async def main():
            async with self.client() as sr:
                await sr.run_code("warm")
                t = time.monotonic()
                rs = await asyncio.gather(*(sr.run_code("2+2") for _ in range(8)))
                return time.monotonic() - t, rs

        dt, rs = run(main())
        self.assertEqual([r.stdout for r in rs], ["4\n"] * 8)
        # Count, not a wall-clock upper bound: a loaded CI runner took 3.6 x
        # DELAY for two waves. A lower bound can't be broken by slowness.
        self.assertEqual(self.fake.peak, 4)
        self.assertGreater(dt, 1.8 * DELAY, dt)

    def test_event_loop_not_blocked(self):
        self.fake.delay = DELAY

        async def main():
            async with self.client() as sr:
                ticks = 0

                async def ticker():
                    nonlocal ticks
                    while True:
                        await asyncio.sleep(0.01)
                        ticks += 1

                tk = asyncio.ensure_future(ticker())
                await sr.run_code("2+2")
                tk.cancel()
                return ticks

        self.assertGreater(run(main()), 5)

    def test_max_workers_bounds_concurrency(self):
        self.fake.delay = DELAY

        async def main():
            async with self.client(max_workers=2) as sr:
                t = time.monotonic()
                await asyncio.gather(*(sr.run_code("2+2") for _ in range(4)))
                return time.monotonic() - t

        self.assertGreaterEqual(run(main()), 2 * DELAY * 0.9)

    def test_cancelled_create_deletes_sandbox(self):
        self.fake.delay = DELAY

        async def main():
            async with self.client() as sr:
                task = asyncio.ensure_future(sr.create())
                await asyncio.sleep(DELAY / 4)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.sleep(3 * DELAY)  # the create finishes, then the delete runs

        run(main())
        self.assertEqual(self.fake.n, 1)
        self.assertEqual(self.fake.boxes, {})

    def test_cancelled_wait_state_stops_polling(self):
        # wait_state polls GET in a pool thread. Cancelling the await must stop
        # that thread at its next sleep, not leave it polling until timeout_sec.
        gets = []
        base = slow_handler(self.fake)

        class Counting(base):  # type: ignore[misc,valid-type]
            def do_GET(self):
                gets.append(time.monotonic())
                base.do_GET(self)

        self.srv.RequestHandlerClass = Counting

        async def main():
            async with self.client() as sr:
                sbx = await sr.create()
                self.fake.states[sbx.id] = "pausing"  # never reaches paused
                task = asyncio.ensure_future(sbx.wait_state("paused", timeout_sec=10))
                while not gets:
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.2)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(task, 5)
                n = len(gets)
                await asyncio.sleep(1.5)  # poll backoff is <= 1 s by now
                self.assertEqual(len(gets), n, "wait_state kept polling after cancel")

        run(main())

    def test_cancelled_run_sends_no_retry(self):
        # A run 429 says Retry-After: 1. Cancelling during that wait must end
        # it at once; before, the pool thread slept on and ran the code again
        # for nobody (TS had the same bug, #979).
        self.fake.run429 = 1
        runs = []
        base = slow_handler(self.fake)

        class Counting(base):  # type: ignore[misc,valid-type]
            def do_POST(self):
                if self.path.startswith("/v1/run"):
                    runs.append(time.monotonic())
                base.do_POST(self)

        self.srv.RequestHandlerClass = Counting

        async def main():
            async with self.client() as sr:
                task = asyncio.ensure_future(sr.run_code("2+2"))
                while not runs:
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.1)  # now in the 1 s Retry-After wait
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.sleep(1.3)  # past the wait: no retry may arrive

        t0 = time.monotonic()
        run(main())
        self.assertEqual(len(runs), 1)
        # The pool thread was freed at once, so closing the client didn't wait.
        self.assertLess(time.monotonic() - t0, 1.9)

    def test_cancelled_delete_still_deletes(self):
        # Clean-up is not cancellable (Vireo, #1053): a cancel during a
        # delete's 503 wait must not leave the sandbox running and billing.
        deletes = []
        base = slow_handler(self.fake)

        class Flaky(base):  # type: ignore[misc,valid-type]
            def do_DELETE(self):
                deletes.append(self.path)
                if len(deletes) == 1:
                    self.send_response(503)
                    self.send_header("Retry-After", "1")
                    self.send_header("Content-Type", "application/json")
                    body = b'{"error": "rollout, retry"}'
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                base.do_DELETE(self)

        self.srv.RequestHandlerClass = Flaky

        async def main():
            async with self.client() as sr:
                sbx = await sr.create()
                task = asyncio.ensure_future(sbx.delete())
                while not deletes:
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.1)  # in the 1 s Retry-After wait
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.sleep(1.5)  # the pool thread retries the delete

        run(main())
        self.assertEqual(len(deletes), 2)
        self.assertEqual(self.fake.boxes, {})

    def test_cancelled_delete_queued_behind_busy_pool_still_runs(self):
        # Hornbeam, #1053: with every worker busy, a cancelled delete must not
        # be dropped from the queue; it runs once a worker frees up.
        from concurrent.futures import ThreadPoolExecutor
        ex = ThreadPoolExecutor(1)
        gate = threading.Event()

        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url, executor=ex) as sr:
                sbx = await sr.create()
                busy = asyncio.get_running_loop().run_in_executor(ex, gate.wait, 5)
                task = asyncio.ensure_future(sbx.delete())
                await asyncio.sleep(0.05)  # queued behind the busy worker
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                gate.set()
                await busy
                for _ in range(100):  # the delete now runs on the freed worker
                    if not self.fake.boxes:
                        break
                    await asyncio.sleep(0.02)

        run(main())
        ex.shutdown()
        self.assertEqual(self.fake.boxes, {})

    def test_cancelled_call_ends_poll_wait(self):
        from sandrouter import client as sync_client
        done = threading.Event()

        def poll():
            try:
                sync_client._sleep(5)  # e.g. a create_template poll or 503 backoff
            finally:
                done.set()

        async def main():
            async with self.client() as sr:
                task = asyncio.ensure_future(sr._call(poll))
                await asyncio.sleep(0.05)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.get_running_loop().run_in_executor(None, done.wait, 2)

        run(main())
        self.assertTrue(done.is_set())
        # A synchronous caller on the same thread afterwards gets a plain sleep.
        self.assertIsNone(getattr(sync_client._cancel, "event", None))

    def test_external_executor_not_shut_down(self):
        from concurrent.futures import ThreadPoolExecutor
        ex = ThreadPoolExecutor(2)

        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url, executor=ex) as sr:
                await sr.run_code("2+2")

        run(main())
        self.assertEqual(ex.submit(lambda: 7).result(), 7)
        ex.shutdown()


class AsyncKernelTest(unittest.TestCase):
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

    def test_kernel(self):
        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url, timeout=10) as sr:
                sbx = await sr.create()
                k = await sbx.kernel()
                self.assertIsInstance(k, AsyncKernel)
                self.assertTrue((await k.run("x = 40")).ok)
                r = await k.run("print('hi')\nx + 2")
                self.assertEqual((r.stdout, r.value), ("hi\n", "42"))
                # concurrent runs queue, in order
                rs = await asyncio.gather(*(k.run("x += 1\nx") for _ in range(5)))
                self.assertEqual(sorted(r.value for r in rs), ["41", "42", "43", "44", "45"])
                # interrupt while a cell runs
                loop_cell = asyncio.ensure_future(k.run("import time\nwhile True: time.sleep(0.05)"))
                await asyncio.sleep(0.5)
                await k.interrupt()
                self.assertEqual((await loop_cell).error["name"], "KeyboardInterrupt")
                self.assertEqual((await k.run("x")).value, "45")
                await k.close()
                self.assertTrue(k.closed)
                with self.assertRaises(SandrouterError):
                    await k.run("1")

                async with sbx.kernel() as k2:
                    self.assertEqual((await k2.run("1+1")).value, "2")
                self.assertTrue(k2.closed)
        run(main())

    def test_close_while_running_and_cancelled_run(self):
        async def main():
            async with AsyncClient(api_key=KEY, base_url=self.url, timeout=10) as sr:
                sbx = await sr.create()
                k = await sbx.kernel()
                await k.run("n = 1")
                # A cancelled run's cell finishes before the next run starts.
                t = asyncio.ensure_future(k.run("import time\ntime.sleep(0.3)\nn = 2"))
                await asyncio.sleep(0.1)
                t.cancel()
                self.assertEqual((await k.run("n")).value, "2")
                # close() while a cell loops forever: the interpreter is killed.
                cell = asyncio.ensure_future(k.run("while True: pass"))
                await asyncio.sleep(0.3)
                await asyncio.wait_for(k.close(), 5)
                with self.assertRaises(SandrouterError):
                    await cell
                self.assertTrue(k.closed)
        run(main())


class AsyncParityTest(unittest.TestCase):
    """Every public sync method has an async twin of the same name."""

    def test_async_classes_mirror_sync(self):
        for sync_cls, async_cls in [(sandrouter.Sandbox, AsyncSandbox), (sandrouter.Kernel, AsyncKernel)]:
            public = {n for n in vars(sync_cls) if not n.startswith("_") and callable(getattr(sync_cls, n))}
            missing = sorted(n for n in public if not hasattr(async_cls, n))
            self.assertEqual(missing, [], "%s lacks %s" % (async_cls.__name__, missing))


class AsyncClientParityTest(unittest.TestCase):
    """Every account-level Client method has an async twin. Per-sandbox calls
    (first argument `id`) live on AsyncSandbox, covered above."""

    def test_client_methods(self):
        import inspect
        public = []
        for n, fn in vars(sandrouter.Client).items():
            if n.startswith("_") or not callable(fn) or n == "close":
                continue
            params = list(inspect.signature(fn).parameters)[1:]
            if params[:1] != ["id"]:
                public.append(n)
        missing = sorted(n for n in public if not hasattr(AsyncClient, n))
        self.assertEqual(missing, [], "AsyncClient lacks %s" % missing)
        self.assertIn("list_templates", public)

    def test_create_signature_matches_sync(self):
        # AsyncClient.create spells out Client.create's parameters (not **kw), so
        # type checkers and IDEs see them; a new sync parameter must be added here too.
        import inspect
        sync = inspect.signature(sandrouter.Client.create).parameters
        aio = inspect.signature(AsyncClient.create).parameters
        self.assertEqual([(p.name, p.default) for p in sync.values()],
                         [(p.name, p.default) for p in aio.values()])


if __name__ == "__main__":
    unittest.main()
