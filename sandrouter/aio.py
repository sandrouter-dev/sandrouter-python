"""asyncio client for Sandrouter: the same API as Client, with async methods.

    import asyncio, sandrouter

    async def main():
        async with sandrouter.AsyncClient() as sr:          # reads SANDROUTER_API_KEY
            rs = await asyncio.gather(*(sr.run_code("%d * 2" % i) for i in range(10)))
            async with sr.create() as sbx:                   # deleted on exit
                print((await sbx.exec(["python3", "-c", "print(1)"])).stdout)

    asyncio.run(main())

Every call runs the synchronous Client in a thread pool owned by the
AsyncClient, so retries, idempotency keys and kept-alive connections behave
exactly as in Client, the event loop is never blocked, and the SDK stays
stdlib only. Up to max_workers calls (default 16) are in flight at once;
more wait for a free thread. Streams (exec_stream, process_output) and
kernel cells don't count against max_workers: each stream reads on its own
thread, and queued kernel cells wait in the event loop, not in a thread.

Cancelling a task stops the wait, not a request already sent. API retries
and polls stop too: a pending Retry-After or backoff wait ends at once and
nothing more is sent. (A kernel cell already running still finishes reading
its output, so the kernel stays in step for the next cell.) There are three
exceptions: a cancelled stream closes its HTTP response at once, and a
cancelled create(), fork() or kernel() deletes what it made once it exists,
and a cancelled delete() or close() still finishes in the background, so
nothing is left running.

One AsyncClient may be used from several event loops in turn (e.g. two
asyncio.run() calls), but not from two loops at the same time.
"""

import asyncio
import functools
import http.client
import inspect
import json
import socket
import ssl
import threading
from concurrent.futures import Executor, ThreadPoolExecutor
from typing import Any, AsyncGenerator, AsyncIterator, Awaitable, Callable, Coroutine, Dict, Generator, Iterator, List, Optional, Sequence, Tuple, TypeVar, Union

from . import client as _client
from .client import DEFAULT_BASE_URL, BatchResult, Client, ExecResult, ForkManyResult, Kernel, KernelResult, Process, RunResult, Sandbox, SandrouterError, Secret

T = TypeVar("T")
_DONE = object()


class _AwaitableContext(Coroutine[Any, Any, T]):
    """Result of create(), fork() and kernel(): await it for the object, or use
    it directly in `async with` to close (delete) the object on exit. It is a
    Coroutine, so asyncio.create_task(sr.create()) and TaskGroup.create_task
    accept it too."""

    def __init__(self, coro: Coroutine[Any, Any, T]):
        self._coro = coro
        self._obj: Any = None

    def __await__(self) -> Generator[Any, None, T]:
        return self._coro.__await__()

    def send(self, value: Any) -> Any:
        return self._coro.send(value)

    def throw(self, typ: Any, val: Any = None, tb: Any = None) -> Any:
        if val is None and tb is None:
            return self._coro.throw(typ)
        return self._coro.throw(typ, val, tb)

    def close(self) -> None:
        self._coro.close()

    async def __aenter__(self) -> T:
        self._obj = await self._coro
        return await self._obj.__aenter__()

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._obj.__aexit__(*exc)



def _cancellable(ev: threading.Event, fn: Callable[[], T]) -> Callable[[], T]:
    # Runs fn on a pool thread with ev as that thread's cancel event (see
    # client._sleep). Not used for _made: a cancelled create must finish its
    # retries, so the sandbox it made can be found and deleted.
    def run() -> T:
        _client._cancel.event = ev
        try:
            return fn()
        finally:
            _client._cancel.event = None
    return run

class AsyncClient:
    """Async twin of Client. Use `async with AsyncClient() as sr:` or call aclose()."""

    def __init__(
        self,
        api_key: Union[str, Callable[[], str], None] = None,
        base_url: str = DEFAULT_BASE_URL,
        max_retries: int = 2,
        timeout: float = 300.0,
        max_workers: int = 16,
        executor: Optional[Executor] = None,
        max_concurrent_runs: int = 4,
        ssl_context: Optional[ssl.SSLContext] = None,
    ):
        """Same arguments as Client, plus the thread pool: max_workers threads
        (each keeps its own connection alive), or your own executor (not shut
        down by aclose()). max_concurrent_runs queues run_code/run_batch calls
        beyond that many at once (the API allows 4 runs at once per account),
        so asyncio.gather over many runs waits instead of failing with 429."""
        self.sync = Client(api_key=api_key, base_url=base_url, max_retries=max_retries, timeout=timeout,
                           ssl_context=ssl_context)
        self._own = executor is None
        self._ex: Executor = executor or ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sandrouter")
        self._max_runs = max(1, max_concurrent_runs)
        # Made on first use inside the running loop (3.8/3.9 bind it there), and
        # made again if the client is used from a new loop.
        self._runs: Optional[asyncio.Semaphore] = None
        self._runs_loop: Optional[asyncio.AbstractEventLoop] = None

    def _run_slots(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._runs is None or self._runs_loop is not loop:
            self._runs = asyncio.Semaphore(self._max_runs)
            self._runs_loop = loop
        return self._runs

    async def _run_capped(self, fn: Callable[..., T], *args: Any) -> T:
        # The slot is freed when the request finishes in its thread, not when
        # the caller is cancelled, so at most max_concurrent_runs are in flight.
        sem = self._run_slots()
        await sem.acquire()
        loop = asyncio.get_running_loop()

        def release(_: Any) -> None:
            try:
                loop.call_soon_threadsafe(sem.release)
            except RuntimeError:  # the loop is closed: nobody waits on it any more
                pass
        ev = threading.Event()
        try:
            cf = self._ex.submit(_cancellable(ev, functools.partial(fn, *args)))
        except BaseException:
            sem.release()
            raise
        cf.add_done_callback(release)
        try:
            return await asyncio.wrap_future(cf)
        except asyncio.CancelledError:
            ev.set()  # e.g. a run 429 retry wait: end it instead of running again
            raise

    async def _finish(self, fn: Callable[..., T], *args: Any, **kw: Any) -> T:
        # Clean-up (delete, close): not cancellable, for the same reason as
        # _made. A cancel during a delete's 503 wait must not abandon the
        # delete, or the sandbox keeps running and billing until its TTL
        # (Vireo, #1053). The caller still stops waiting at once. Shielded, so
        # a cancel can't drop the job while it is still queued behind a busy
        # pool (Hornbeam, #1053): it runs when a worker frees up.
        cf = self._ex.submit(functools.partial(fn, *args, **kw))
        return await asyncio.shield(asyncio.wrap_future(cf))

    async def _call(self, fn: Callable[..., T], *args: Any, **kw: Any) -> T:
        ev = threading.Event()
        try:
            return await asyncio.get_running_loop().run_in_executor(self._ex, _cancellable(ev, functools.partial(fn, *args, **kw)))
        except asyncio.CancelledError:
            ev.set()  # a retry or poll wait in the thread ends now, sending nothing more
            raise

    async def _made(self, fn: Callable[..., T], dispose: Callable[[T], Any]) -> T:
        # Runs fn (a create, fork or kernel start) in the pool. If the caller is
        # cancelled meanwhile, dispose of the result as soon as fn returns, so a
        # sandbox or interpreter nobody holds doesn't keep running (and billing).
        cf = self._ex.submit(fn)
        try:
            return await asyncio.shield(asyncio.wrap_future(cf))
        except asyncio.CancelledError:
            def cleanup(f: Any) -> None:
                if not f.cancelled() and f.exception() is None:
                    try:
                        dispose(f.result())
                    except Exception:
                        pass
            cf.add_done_callback(cleanup)
            raise

    async def _create_like(self, fn: Callable[..., Sandbox], *args: Any, **kw: Any) -> "AsyncSandbox":
        sbx = await self._made(functools.partial(fn, *args, **kw), lambda s: s.delete())
        return AsyncSandbox(self, sbx)

    async def aclose(self) -> None:
        """Shuts down the thread pool and closes the kept-alive connections."""
        if self._own:
            await asyncio.get_running_loop().run_in_executor(None, functools.partial(self._ex.shutdown, wait=True))
            if self.sync._pool is not None:
                self.sync._pool.close_all()

    async def __aenter__(self) -> "AsyncClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    # run code without a sandbox

    async def run_code(self, code: str, language: str = "javascript", timeout_ms: Optional[int] = None) -> RunResult:
        """See Client.run_code. At most max_concurrent_runs run at once; the rest wait."""
        return await self._run_capped(self.sync.run_code, code, language, timeout_ms)

    async def run_batch(self, code: str, inputs: List[Any], language: str = "javascript",
                        timeout_ms: Optional[int] = None) -> BatchResult:
        """See Client.run_batch. Counts as one run against max_concurrent_runs."""
        return await self._run_capped(self.sync.run_batch, code, inputs, language, timeout_ms)

    # sandboxes

    def create(
        self,
        provider: str = "auto",
        image: Optional[str] = None,
        ttl_sec: Optional[int] = None,
        cpu_milli: Optional[int] = None,
        memory_mib: Optional[int] = None,
        env: Optional[Dict[str, str]] = None,
        labels: Optional[Dict[str, str]] = None,
        wait: bool = True,
        wait_sec: Optional[int] = None,
        network: Optional[List[str]] = None,
        idempotency_key: Optional[str] = None,
        template: Optional[str] = None,
        disk_mib: Optional[int] = None,
        runtime: Optional[str] = None,
        secrets: Optional[List[Secret]] = None,
        pausable: bool = False,
        internet: bool = False,
        strict: bool = False,
        learn: Optional[Dict[str, Any]] = None,
    ) -> "_AwaitableContext[AsyncSandbox]":
        """Creates a sandbox (arguments as Client.create).

            sbx = await sr.create()             # you delete it: await sbx.delete()
            async with sr.create() as sbx: ...  # deleted on exit
        """
        return _AwaitableContext(self._create_like(
            self.sync.create, provider, image=image, ttl_sec=ttl_sec, cpu_milli=cpu_milli,
            memory_mib=memory_mib, env=env, labels=labels, wait=wait, wait_sec=wait_sec,
            network=network, idempotency_key=idempotency_key, template=template,
            disk_mib=disk_mib, runtime=runtime, secrets=secrets, pausable=pausable, internet=internet,
            strict=strict, learn=learn))

    def sandbox(self, id: str) -> "AsyncSandbox":
        """A handle for an existing sandbox (no request is made)."""
        return AsyncSandbox(self, self.sync.sandbox(id))

    async def get(self, id: str) -> Dict[str, Any]:
        return await self._call(self.sync.get, id)

    async def list(self, labels: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Your live sandboxes, oldest first, optionally only those with all of labels (see Client.list)."""
        return await self._call(self.sync.list, labels)

    async def delete(self, id: str) -> None:
        await self._finish(self.sync.delete, id)

    async def list_volumes(self) -> List[Dict[str, Any]]:
        return await self._call(self.sync.list_volumes)

    async def delete_volume(self, name: str) -> None:
        await self._call(self.sync.delete_volume, name)

    async def providers(self) -> List[str]:
        return await self._call(self.sync.providers)

    # always-on apps (Client.publish)

    async def list_hosted_apps(self) -> List[Dict[str, Any]]:
        return await self._call(self.sync.list_hosted_apps)

    async def get_hosted_app(self, app_id: str) -> Dict[str, Any]:
        return await self._call(self.sync.get_hosted_app, app_id)

    async def wait_hosted_app(self, app_id: str, status: str = "running", timeout_sec: float = 600) -> Dict[str, Any]:
        """Polls get_hosted_app until the app has status; TimeoutError after timeout_sec."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_sec
        while True:
            app = await self.get_hosted_app(app_id)
            if app.get("status") == status:
                return app
            if loop.time() >= deadline:
                raise TimeoutError("app %s is %s, not %s, after %ss" % (app_id, app.get("status"), status, timeout_sec))
            await asyncio.sleep(2)

    async def stop_hosted_app(self, app_id: str) -> Dict[str, Any]:
        return await self._call(self.sync.stop_hosted_app, app_id)

    async def start_hosted_app(self, app_id: str) -> Dict[str, Any]:
        return await self._call(self.sync.start_hosted_app, app_id)

    async def delete_hosted_app(self, app_id: str) -> None:
        await self._call(self.sync.delete_hosted_app, app_id)

    async def hosted_app_logs(self, app_id: str, tail: Optional[int] = None) -> str:
        return await self._call(self.sync.hosted_app_logs, app_id, tail)

    # repo templates

    async def create_template(self, name: str, git: str, ref: Optional[str] = None, wait: bool = True,
                              timeout_sec: float = 1200, poll_sec: float = 2.0,
                              token: Optional[str] = None, depth: Optional[int] = None,
                              setup: Optional[Dict[str, Any]] = None,
                              qsvm_root: Optional[str] = None) -> Dict[str, Any]:
        """See Client.create_template. With wait=True the build is polled on a
        thread of the loop's default executor, not this client's pool, so a
        build of several minutes doesn't hold one of max_workers. Cancelling
        returns control at once but doesn't stop the build, and the executor
        thread keeps polling (one GET per poll_sec) until the build ends or
        timeout_sec passes; pass a smaller timeout_sec if that matters."""
        fn = functools.partial(self.sync.create_template, name, git, ref, wait, timeout_sec, poll_sec, token, depth, setup, qsvm_root)
        if not wait:
            return await self._call(fn)
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def start_app(self, processes: List[Any], port: int, **kw: Any) -> "AsyncApp":
        """See Client.start_app. Returns an AsyncApp; `async with` deletes its sandbox."""
        app = await self._call(functools.partial(self.sync.start_app, processes, port, **kw))
        return AsyncApp(AsyncSandbox(self, app.sandbox), app.info)

    async def get_template(self, name: str) -> Dict[str, Any]:
        return await self._call(self.sync.get_template, name)

    async def delete_template(self, name: str) -> None:
        return await self._call(self.sync.delete_template, name)

    async def delete_template_token(self, name: str) -> None:
        return await self._call(self.sync.delete_template_token, name)

    async def list_templates(self) -> List[Dict[str, Any]]:
        """Your templates."""
        return await self._call(self.sync.list_templates)

    async def billing(self, month: Optional[str] = None) -> Dict[str, Any]:
        return await self._call(self.sync.billing, month)

    async def account(self) -> Dict[str, Any]:
        return await self._call(self.sync.account)

    async def delete_account(self, confirm: str, forfeit_credit: bool = False) -> None:
        return await self._call(self.sync.delete_account, confirm, forfeit_credit)

    async def _iterate(self, open_: Callable[[], Any], raw: bool = False) -> AsyncGenerator[Any, None]:
        # Each stream opens and reads its HTTP response on its own thread, so a
        # long follow-stream never holds a worker of the shared pool. On break,
        # cancel or error the socket is shut down from here, which unblocks a
        # read in progress; the stream thread then closes the response.
        loop = asyncio.get_running_loop()
        ex = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sandrouter-stream")
        cf = ex.submit(open_)
        resp: Any = None
        try:
            try:
                resp = await asyncio.wrap_future(cf)
            except asyncio.CancelledError:
                cf.add_done_callback(_close_opened)  # opened after all: close it
                raise
            while True:
                line = await loop.run_in_executor(ex, resp.readline)
                if not line:
                    return
                if raw:  # every line as bytes, blank ones too (server-sent events)
                    yield line
                    continue
                line = line.strip()
                if line:
                    yield json.loads(line)
        finally:
            if resp is not None:
                _abort(resp)
                ex.submit(resp.close)
            ex.shutdown(wait=False)


def _close_opened(f: Any) -> None:
    if not f.cancelled() and f.exception() is None:
        _abort(f.result())
        f.result().close()


def _abort(resp: Any) -> None:
    """Shuts down the socket under a urllib response, so that a read blocked
    on it in another thread returns at once (closing the response alone
    would wait for that read)."""
    raw = getattr(getattr(resp, "fp", None), "raw", None)
    sock = getattr(raw, "_sock", None)
    if isinstance(sock, socket.socket):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class AsyncForkManyResult:
    """AsyncSandbox.fork_many's answer: the copies that are ready, and how many failed."""

    def __init__(self, sandboxes: List["AsyncSandbox"], failed: int, errors: List[str]):
        self.sandboxes = sandboxes
        self.failed = failed
        self.errors = errors

    def __repr__(self) -> str:
        return "AsyncForkManyResult(sandboxes=%r, failed=%d)" % ([s.id for s in self.sandboxes], self.failed)

    def __iter__(self) -> Iterator["AsyncSandbox"]:
        return iter(self.sandboxes)

    def __len__(self) -> int:
        return len(self.sandboxes)

    def __getitem__(self, i: int) -> "AsyncSandbox":
        return self.sandboxes[i]


class AsyncApp:
    """Async twin of App. `async with` deletes its sandbox on exit."""

    def __init__(self, sandbox: "AsyncSandbox", info: Dict[str, Any]):
        self.sandbox = sandbox
        self.info = info
        self.url: str = info.get("url", "")
        self.path: str = info.get("path", "")
        self.preview_url: Optional[str] = info.get("previewUrl")
        self.port: int = info.get("port", 0)
        self.ready_ms: int = info.get("readyMs", 0)

    async def __aenter__(self) -> "AsyncApp":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.sandbox.delete()


class AsyncTerminal:
    """The asyncio face of a Terminal: the blocking socket calls run on the
    default executor (not the client's pool, which a long read would hold).
    Read and write from different tasks at once; keep a task reading so pings
    are answered. `async for chunk in term` yields output until exit."""

    def __init__(self, term: "_client.Terminal"):
        self.sync = term

    @property
    def exit_code(self) -> Optional[int]:
        return self.sync.exit_code

    @property
    def offset(self) -> int:
        return self.sync.offset

    @property
    def gap(self) -> int:
        return self.sync.gap

    async def _run(self, fn: Callable[..., Any], *a: Any) -> Any:
        return await asyncio.get_running_loop().run_in_executor(None, fn, *a)

    async def read(self, n: int = 65536) -> bytes:
        return await self._run(self.sync.read, n)

    async def write(self, data: Union[str, bytes]) -> int:
        return await self._run(self.sync.write, data)

    async def resize(self, cols: int, rows: int) -> None:
        await self._run(self.sync.resize, cols, rows)

    async def close(self) -> None:
        await self._run(self.sync.close)

    async def __aenter__(self) -> "AsyncTerminal":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            b = await self.read()
            if not b:
                return
            yield b


class AsyncSandbox:
    """Async twin of Sandbox. `async with` deletes it on exit."""

    def __init__(self, client: AsyncClient, sandbox: Sandbox):
        self._ac = client
        self.sync = sandbox
        self.info = sandbox.info
        self.id: str = sandbox.id
        self.provider: str = sandbox.provider

    @property
    def warm(self) -> Optional[bool]:
        """See Sandbox.warm."""
        return self.sync.warm

    @property
    def home_disk(self) -> Optional[str]:
        """See Sandbox.home_disk."""
        return self.sync.home_disk

    def _call(self, fn: Callable[..., T], *args: Any, **kw: Any) -> Awaitable[T]:
        return self._ac._call(fn, *args, **kw)

    def _finish(self, fn: Callable[..., T], *args: Any, **kw: Any) -> Awaitable[T]:
        return self._ac._finish(fn, *args, **kw)

    async def exec(self, cmd: List[str], **kw: Any) -> ExecResult:
        """Runs a program with arguments: await exec(["python3", "-c", "print(1)"])."""
        return await self._call(self.sync.exec, cmd, **kw)

    async def run(self, script: str, **kw: Any) -> ExecResult:
        """Runs a shell command line: await run("pip list | head")."""
        return await self._call(self.sync.run, script, **kw)

    async def read_file(self, path: str) -> bytes:
        return await self._call(self.sync.read_file, path)

    async def read_text(self, path: str) -> str:
        return await self._call(self.sync.read_text, path)

    async def write_file(self, path: str, data: Union[str, bytes]) -> None:
        await self._call(self.sync.write_file, path, data)

    async def upload_file(self, src: Any, path: str, part_mib: int = 32, concurrency: int = 4) -> Dict[str, Any]:
        """Copies a local file of any size here (see Client.upload_file). Runs on one
        pool thread, which starts its own concurrency threads for the parts."""
        return await self._call(self.sync.upload_file, src, path, part_mib=part_mib, concurrency=concurrency)

    async def download_file(self, path: str, dst: Any, part_mib: int = 32, concurrency: int = 4) -> Dict[str, Any]:
        """Copies a file of any size from here (see Client.download_file)."""
        return await self._call(self.sync.download_file, path, dst, part_mib=part_mib, concurrency=concurrency)

    async def list_files(self, path: str) -> List[Dict[str, Any]]:
        return await self._call(self.sync.list_files, path)

    async def mkdir(self, path: str) -> None:
        await self._call(self.sync.mkdir, path)

    async def delete_file(self, path: str, recursive: bool = False) -> None:
        await self._call(self.sync.delete_file, path, recursive)

    async def download_archive(self, path: str) -> bytes:
        return await self._call(self.sync.download_archive, path)

    async def upload_archive(self, path: str, tgz: bytes) -> Dict[str, Any]:
        return await self._call(self.sync.upload_archive, path, tgz)

    async def delete(self) -> None:
        await self._finish(self.sync.delete)

    async def set_ttl(self, ttl_sec: int) -> Dict[str, Any]:
        return await self._call(self.sync.set_ttl, ttl_sec)

    def sandbox_events(self, before: Optional[Sequence[int]] = None) -> AsyncIterator[Dict[str, Any]]:
        """`async for ev in sbx.sandbox_events():` lifetime events until "expired" or
        "deleted", reconnecting and de-duplicating as in Client.sandbox_events."""
        return self._events(before)

    async def _events(self, before: Optional[Sequence[int]]) -> AsyncGenerator[Dict[str, Any], None]:
        st = _client._SandboxEventStream(before)
        tries = 0
        while True:
            st.new_stream()
            err: Optional[BaseException] = None
            it = self._ac._iterate(functools.partial(self.sync._c._sandbox_events_open, self.id, before), raw=True)
            try:
                async for line in it:
                    ev = st.feed(line)
                    if ev is not None:
                        yield ev
                    if st.done:
                        return
                    if st.again:
                        break
            except (OSError, ValueError, http.client.HTTPException) as e:
                err = e
            finally:
                await it.aclose()
            if st.news:
                tries = 0
            if not st.again:
                if tries >= _client.FOLLOW_RECONNECTS:
                    if err is not None:
                        raise err
                    raise ConnectionError("sandrouter: event stream ended before expired or deleted")
                tries += 1
                await asyncio.sleep(0.2 * tries)

    async def on_expiring(self, lead: int, fn: Callable[[Dict[str, Any]], Any]) -> None:
        """Calls fn(event) (awaited if it returns an awaitable) once this sandbox has
        lead seconds or less left; returns when it expires or is deleted. See
        Sandbox.on_expiring."""
        it = self._events([lead])
        try:
            async for ev in it:
                if ev["type"] == "expiring":
                    r = fn(ev)
                    if inspect.isawaitable(r):
                        await r
        finally:
            await it.aclose()

    async def pause(self, wait: bool = False) -> Dict[str, Any]:
        """See Client.pause."""
        return await self._call(self.sync.pause, wait=wait)

    async def resume(self, wait: bool = False) -> Dict[str, Any]:
        """See Client.resume."""
        return await self._call(self.sync.resume, wait=wait)

    async def wait_state(self, state: str, timeout_sec: float = 300) -> Dict[str, Any]:
        """See Client.wait_state. Runs on a pool thread (it sleeps between polls)."""
        return await self._call(self.sync.wait_state, state, timeout_sec)

    def fork(self, ttl_sec: Optional[int] = None, idempotency_key: Optional[str] = None,
             path: Optional[str] = None, wait_sec: Optional[int] = None) -> "_AwaitableContext[AsyncSandbox]":
        """Copies this sandbox (see Client.fork); await it, or `async with` to delete the copy on exit."""
        return _AwaitableContext(self._ac._create_like(self.sync.fork, ttl_sec, idempotency_key, path, wait_sec))

    async def fork_many(self, count: int, ttl_sec: Optional[int] = None, path: Optional[str] = None,
                        wait_sec: Optional[int] = None) -> "AsyncForkManyResult":
        """Makes count copies of this sandbox in one call (see Client.fork_many). If the
        caller is cancelled meanwhile, the copies are deleted once the call returns."""
        def dispose(r: ForkManyResult) -> None:
            for s in r.sandboxes:
                try:
                    s.delete()
                except Exception:
                    pass
        r = await self._ac._made(functools.partial(self.sync.fork_many, count, ttl_sec, path, wait_sec), dispose)
        return AsyncForkManyResult([AsyncSandbox(self._ac, s) for s in r.sandboxes], r.failed, r.errors)

    async def open_preview(self, port: int) -> Dict[str, Any]:
        return await self._call(self.sync.open_preview, port)

    async def close_previews(self) -> None:
        await self._call(self.sync.close_previews)

    async def open_live_view(self, mode: str = "view", ttl_sec: Optional[int] = None) -> Dict[str, Any]:
        return await self._call(self.sync.open_live_view, mode, ttl_sec)

    async def create_scoped_key(self, access: str = "full", name: Optional[str] = None,
                                ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        return await self._call(self.sync.create_scoped_key, access, name, ttl_seconds)

    async def list_scoped_keys(self) -> List[Dict[str, Any]]:
        return await self._call(self.sync.list_scoped_keys)

    async def revoke_scoped_key(self, key_id: str) -> None:
        await self._call(self.sync.revoke_scoped_key, key_id)

    async def publish(self, name: str, command: str, port: int, env: Optional[Dict[str, str]] = None,
                      access: Optional[str] = None, internet: bool = False) -> Dict[str, Any]:
        """Turns this sandbox into an always-on app (see Client.publish)."""
        return await self._call(self.sync.publish, name, command, port, env, access, internet)

    async def save_volume(self, name: str, exclude: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        return await self._call(self.sync.save_volume, name, exclude)

    async def restore_volume(self, name: str) -> None:
        await self._call(self.sync.restore_volume, name)

    async def port_request(self, port: int, path: str = "/", method: str = "GET",
                           data: Optional[Union[str, bytes]] = None,
                           headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        return await self._call(self.sync.port_request, port, path, method, data, headers)

    # streaming and background processes

    def exec_stream(self, cmd: List[str], **kw: Any) -> AsyncIterator[Dict[str, Any]]:
        """`async for ev in sbx.exec_stream(cmd):` output events as they arrive, then {"exit": n}."""
        return self._ac._iterate(functools.partial(self.sync._c._exec_stream_open, self.id, cmd, **kw))

    def process_output(self, pid: str, offset: int = 0, follow: bool = False) -> AsyncIterator[Dict[str, Any]]:
        """Output events from byte offset. With follow=True, waits until the process
        exits, and a stream that drops before the exit event is reopened from the
        last offset, as in the sync client."""
        if not follow:
            return self._ac._iterate(functools.partial(self.sync._c._process_output_open, self.id, pid, offset, False))
        return self._follow(pid, offset)

    async def _follow(self, pid: str, offset: int) -> AsyncIterator[Dict[str, Any]]:
        tries = 0
        while True:
            it = self._ac._iterate(functools.partial(self.sync._c._process_output_open, self.id, pid, offset, True))
            try:
                async for ev in it:
                    tries = 0
                    offset = ev.get("offset", offset)
                    yield ev
                    if "exit" in ev:
                        return
            except (OSError, ValueError, http.client.HTTPException):
                if tries >= _client.FOLLOW_RECONNECTS:
                    raise
            finally:
                await it.aclose()
            if tries >= _client.FOLLOW_RECONNECTS:
                return
            tries += 1
            await asyncio.sleep(0.2 * tries)

    async def start_process(self, cmd: List[str], **kw: Any) -> "Process":
        return await self._call(self.sync.start_process, cmd, **kw)

    async def list_processes(self) -> List[Dict[str, Any]]:
        return await self._call(self.sync.list_processes)

    async def get_process(self, pid: str) -> Dict[str, Any]:
        """One background process: {"pid", "running", "exitCode"?, ...}."""
        return await self._call(self.sync.get_process, pid)

    async def write_stdin(self, pid: str, data: Union[str, bytes], eof: bool = False) -> None:
        await self._call(self.sync.write_stdin, pid, data, eof)

    async def kill(self, pid: str, signal: str = "TERM") -> None:
        await self._call(self.sync.kill, pid, signal)

    async def resize_process(self, pid: str, cols: int, rows: int) -> None:
        await self._call(self.sync.resize_process, pid, cols, rows)

    async def attach_process(self, pid: str, offset: int = 0) -> "AsyncTerminal":
        """A terminal (WebSocket) on a process started with pty=True; see
        Client.attach_process. `async with await sbx.attach_process(pid) as t:`"""
        loop = asyncio.get_running_loop()
        return AsyncTerminal(await loop.run_in_executor(None, self.sync.attach_process, pid, offset))

    def kernel(self, python: str = "python3", env: Optional[Dict[str, str]] = None,
               cwd: Optional[str] = None) -> "_AwaitableContext[AsyncKernel]":
        """A warm Python interpreter: `k = await sbx.kernel()` or `async with sbx.kernel() as k:`."""
        async def start() -> AsyncKernel:
            k = await self._ac._made(functools.partial(Kernel, self.sync, python=python, env=env, cwd=cwd),
                                     lambda k: k.close())
            return AsyncKernel(self, k)
        return _AwaitableContext(start())

    async def __aenter__(self) -> "AsyncSandbox":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        # Same rules as Sandbox.__exit__: a failed delete raises, unless the block raised.
        await self._finish(self.sync.__exit__, exc_type, exc, tb)

    def __repr__(self) -> str:
        return "AsyncSandbox(id=%r, provider=%r)" % (self.id, self.provider)


class AsyncKernel:
    """Async twin of Kernel. Cells run one at a time (concurrent run() calls queue,
    also after a cancelled run(): its cell finishes first); interrupt() works while a cell runs."""

    def __init__(self, sandbox: AsyncSandbox, kernel: Kernel):
        self._sbx = sandbox
        self.sync = kernel
        self.pid = kernel.pid
        # A thread lock: a cancelled run() leaves its thread reading the
        # kernel's output, and the next call must wait for it. Calls queue on
        # the asyncio lock first, so a waiting call holds no pool thread.
        self._lock = threading.Lock()
        self._queue = asyncio.Lock()
        self._busy = 0  # run() calls between entering the queue and returning

    @property
    def closed(self) -> bool:
        return self.sync.closed

    def _locked(self, fn: Callable[..., T], *args: Any) -> T:
        with self._lock:
            return fn(*args)

    async def run(self, code: str) -> KernelResult:
        self._busy += 1
        try:
            async with self._queue:
                return await self._sbx._call(self._locked, self.sync.run, code)
        finally:
            self._busy -= 1

    async def interrupt(self) -> None:
        await self._sbx._call(self.sync.interrupt)

    async def close(self) -> None:
        if (self._busy or self._lock.locked()) and not self.sync.closed:
            # A cell is running: kill the interpreter so that run() returns.
            try:
                await self._sbx.kill(self.pid, "KILL")
            except SandrouterError as e:
                if not e.not_found:
                    raise
        await self._sbx._finish(self._locked, self.sync.close)

    async def __aenter__(self) -> "AsyncKernel":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()
