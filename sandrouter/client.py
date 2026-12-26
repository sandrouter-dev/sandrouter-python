"""HTTP client for api.sandrouter.dev (router: services/sandrouter/router)."""

import base64
import hashlib
import http.client
import json
import os
import random
import socket
import ssl
import struct
import threading
import time
import uuid
import warnings
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import IO, Any, Callable, Dict, Generator, Iterator, List, Optional, Sequence, Set, Tuple, TypedDict, Union, cast

DEFAULT_BASE_URL = "https://api.sandrouter.dev"
# Added to an exec's own timeout_sec to cover the round trip and the 503
# retries (the Go SDK's execGrace).
EXEC_GRACE_SEC = 120

class _SecretRequired(TypedDict):
    name: str
    value: str
    hosts: List[str]


class Secret(_SecretRequired, total=False):
    """One entry of Client.create(secrets=...); wire shape of apiv1.Secret.

    A plain dict works at runtime; the type lets mypy/pyright catch a
    misspelt or missing key. header is optional (default Authorization).
    """

    header: str


# Hosts a Sandrouter sandbox may be given network access to (package registries).
PACKAGE_REGISTRIES = (
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "proxy.golang.org",
    "sum.golang.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "release-assets.githubusercontent.com",
    "api.github.com",
    "nodejs.org",
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The API never redirects; following one could send the key to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_opener = urllib.request.build_opener(_NoRedirect)


# Set by the async client (aio.py) for the call running on this thread. When
# the awaiting task is cancelled, the event is set, and the next retry or poll
# wait ends at once instead of sending another request nobody will read (the
# Python side of TS #979). Unset for synchronous callers: a plain sleep.
_cancel = threading.local()


class _Cancelled(Exception):
    """The async caller was cancelled during a retry or poll wait."""


def _check_cancel() -> None:
    # Between steps of a long call: stop if the async caller was cancelled.
    ev: Optional[threading.Event] = getattr(_cancel, "event", None)
    if ev is not None and ev.is_set():
        raise _Cancelled()


class _Uncancellable:
    """Suspends this thread's cancel event, so clean-up (rm of temp parts) still
    retries and finishes after the async caller was cancelled."""

    def __enter__(self) -> None:
        self.saved: Optional[threading.Event] = getattr(_cancel, "event", None)
        _cancel.event = None

    def __exit__(self, *exc: Any) -> None:
        _cancel.event = self.saved


def _inherit_cancel(fn: Any) -> Any:
    # Wraps fn for a worker thread so it sees the caller thread's cancel event.
    ev: Optional[threading.Event] = getattr(_cancel, "event", None)

    def run(*a: Any) -> Any:
        _cancel.event = ev
        try:
            return fn(*a)
        finally:
            _cancel.event = None
    return run


def _sleep(sec: float) -> None:
    ev: Optional[threading.Event] = getattr(_cancel, "event", None)
    if ev is None:
        time.sleep(sec)
    elif ev.wait(sec) or ev.is_set():
        raise _Cancelled()


class _Pool:
    """Kept-alive connections to the API, one per thread.

    A new TLS connection costs ~70 ms, often more than the call itself
    (measured, #general 2028), and urllib opens one per request. Streaming
    responses don't use the pool. http.client never follows redirects.
    """

    IDLE_SEC = 60.0  # replace a connection idle longer than this: the server may have closed it

    def __init__(self, base: str, timeout: float, context: Optional[ssl.SSLContext] = None):
        u = urllib.parse.urlsplit(base)
        self.context = context
        self.https = u.scheme == "https"
        self.netloc = u.netloc
        self.prefix = u.path
        self.timeout = timeout
        self.local = threading.local()
        self._lock = threading.Lock()
        self._conns: Set[http.client.HTTPConnection] = set()  # every thread's, so close() reaches all

    def _drop(self, c: http.client.HTTPConnection) -> None:
        c.close()
        self.local.conn = None
        with self._lock:
            self._conns.discard(c)

    def do(self, method: str, path: str, data: Optional[bytes], headers: Dict[str, str],
           timeout: Optional[float] = None) -> Tuple[int, str, Any, bytes]:
        """One request; returns (status, reason, headers, body). Network errors raise.
        timeout (seconds per socket operation) overrides the pool's for this request only."""
        c = getattr(self.local, "conn", None)
        if c is not None and (c not in self._conns or time.monotonic() - self.local.used > self.IDLE_SEC):
            self._drop(c)  # closed by close(), or idle long enough that the server may have closed it
            c = None
        if c is None:
            if self.https:
                c = http.client.HTTPSConnection(self.netloc, timeout=self.timeout, context=self.context)
            else:
                c = http.client.HTTPConnection(self.netloc, timeout=self.timeout)
            self.local.conn = c
            with self._lock:
                self._conns.add(c)
        t = self.timeout if timeout is None else timeout
        c.timeout = t  # used when the connection (re)connects
        if c.sock is not None:
            c.sock.settimeout(t)  # a kept-alive connection: set it on the open socket too
        try:
            c.request(method, self.prefix + path, body=data, headers=headers)
            resp = c.getresponse()
            body = resp.read()
        except BaseException:
            self._drop(c)
            raise
        self.local.used = time.monotonic()
        if resp.will_close:
            self._drop(c)
        return resp.status, resp.reason, resp.headers, body

    def close(self) -> None:
        """Closes this thread's connection."""
        c = getattr(self.local, "conn", None)
        if c is not None:
            self._drop(c)

    def close_all(self) -> None:
        """Closes every thread's connection. Only when no request is in flight
        (AsyncClient.aclose, after its threads have stopped)."""
        with self._lock:
            conns, self._conns = self._conns, set()
        for c in conns:
            c.close()
        self.local.conn = None


def _ndjson_events(resp: Any) -> Generator[Dict[str, Any], None, None]:
    """The events of an open NDJSON response (opened first, so HTTP errors
    raise at the call, before iteration); closing the generator closes it."""
    def events() -> Generator[Dict[str, Any], None, None]:
        with resp:
            for line in resp:
                line = line.strip()
                if line:
                    yield json.loads(line)
    return events()


FOLLOW_RECONNECTS = 3


def _follow_events(resp: Any, offset: int, reopen: Callable[[int], Any]) -> Iterator[Dict[str, Any]]:
    """The events of a follow stream. If it ends or breaks before the exit event,
    it is reopened from the last offset, at most FOLLOW_RECONNECTS times in a row
    without a new event; then a clean end just ends, and a broken one raises."""
    def events() -> Iterator[Dict[str, Any]]:
        nonlocal resp, offset
        tries = 0
        while True:
            it = _ndjson_events(resp)
            try:
                for ev in it:
                    tries = 0
                    offset = ev.get("offset", offset)
                    yield ev
                    if "exit" in ev:
                        return
            except (OSError, ValueError, http.client.HTTPException):
                if tries >= FOLLOW_RECONNECTS:
                    raise
            finally:
                it.close()
            if tries >= FOLLOW_RECONNECTS:
                return
            tries += 1
            time.sleep(0.2 * tries)
            resp = reopen(offset)
    return events()


# Lead times in seconds before expiry for "expiring" when none are given (the server's default).
DEFAULT_EXPIRING_LEADS = (300, 60)


class _SandboxEventStream:
    """Reads GET /v1/sandboxes/{id}/events (server-sent events) line by line,
    for the sync and async clients. Across the streams of one sandbox_events
    call it hides what a new stream repeats: its "sandbox" event (passed on as
    "ttl" if the expiry moved meanwhile) and an "expiring" for a lead time
    already delivered for the same expiresAt."""

    def __init__(self, before: Optional[Sequence[int]]):
        self.leads: List[int] = list(before or DEFAULT_EXPIRING_LEADS)
        self.started = False
        self.expires_at: Any = None
        self.delivered: Set[Tuple[Any, int]] = set()
        self.new_stream()

    def new_stream(self) -> None:
        self.typ = ""
        self.data: Optional[str] = None
        self.first = True
        self.news = False  # an event or ping beyond the first "sandbox": the stream works
        self.again = False  # "reconnect": open the next stream at once
        self.done = False  # "expired" or "deleted": the end

    def _lead(self, seconds_left: int) -> int:
        # The shortest lead at or above seconds_left: the server sends a lead
        # once that much or less is left.
        above = [l for l in self.leads if l >= seconds_left]
        return min(above) if above else seconds_left

    def feed(self, raw: bytes) -> Optional[Dict[str, Any]]:
        """Takes one line; returns the event to deliver, if this line ends one."""
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith(":"):  # ": ping"
            self.news = True
            return None
        if line:
            k, _, v = line.partition(":")
            v = v[1:] if v.startswith(" ") else v
            if k == "event":
                self.typ = v
            elif k == "data":
                self.data = v if self.data is None else self.data + "\n" + v
            return None
        if self.data is None:
            return None
        typ, data = self.typ or "message", self.data
        self.typ, self.data = "", None
        if not self.first or typ != "sandbox":
            self.news = True
        self.first = False
        ev: Dict[str, Any] = {"type": typ}
        ev.update(json.loads(data))
        ev["type"] = typ
        if typ == "reconnect":
            self.again = True
            return None
        if typ == "sandbox":
            if self.started:
                if ev.get("expiresAt") == self.expires_at:
                    return None
                ev["type"] = "ttl"
            self.started = True
            self.expires_at = ev.get("expiresAt")
        elif typ == "ttl":
            self.expires_at = ev.get("expiresAt")
        elif typ == "expiring":
            key = (ev.get("expiresAt"), int(ev.get("lead") or 0) or self._lead(int(ev.get("secondsLeft") or 0)))
            if key in self.delivered:
                return None
            self.delivered.add(key)
        elif typ in ("expired", "deleted"):
            self.done = True
        return ev


def _sandbox_events(resp: Any, before: Optional[Sequence[int]], reopen: Callable[[], Any]) -> Iterator[Dict[str, Any]]:
    """The events of sandbox_events across streams: "reconnect" opens the next
    stream at once; a stream that ends or breaks without "expired" or "deleted"
    is reopened up to FOLLOW_RECONNECTS times in a row without news, then raises."""
    def events() -> Iterator[Dict[str, Any]]:
        nonlocal resp
        st = _SandboxEventStream(before)
        tries = 0
        while True:
            st.new_stream()
            err: Optional[BaseException] = None
            try:
                with resp:
                    for line in resp:
                        ev = st.feed(line)
                        if ev is not None:
                            yield ev
                        if st.done:
                            return
                        if st.again:
                            break
            except (OSError, ValueError, http.client.HTTPException) as e:
                err = e
            if st.news:
                tries = 0
            if not st.again:
                if tries >= FOLLOW_RECONNECTS:
                    if err is not None:
                        raise err
                    raise ConnectionError("sandrouter: event stream ended before expired or deleted")
                tries += 1
                time.sleep(0.2 * tries)
            resp = reopen()
    return events()


class SandrouterError(Exception):
    """A non-2xx response. status is the HTTP status, message the API's error text.

    401 bad key; 402 no credit, free-tier size limit, or provider key not added;
    404 no such sandbox; 429 too many live sandboxes; 502/503 provider failure.
    retry_after is the server's Retry-After in seconds when the response had a
    usable one (e.g. a 503 after the retries ran out), else None; as Go's
    Error.RetryAfter and TypeScript's retryAfterSec.
    """

    def __init__(self, status: int, message: str, retry_after: Optional[float] = None):
        super().__init__("sandrouter: %d %s" % (status, message))
        self.status = status
        self.message = message
        self.retry_after = retry_after

    @property
    def payment_required(self) -> bool:
        return self.status == 402

    @property
    def not_found(self) -> bool:
        return self.status == 404


# One subclass per status, with the same names as the TypeScript SDK (#641).
# Catch SandrouterError for any API error, or a subclass for one case:
#     except sandrouter.RateLimitError as e: time.sleep(e.retry_after or 1)
# Network failures with no response are not SandrouterErrors: they raise the
# builtin ConnectionError / TimeoutError (OSError) as before.

class BadRequestError(SandrouterError):
    """400: the request was invalid (e.g. a bad argument)."""


class AuthenticationError(SandrouterError):
    """401: the API key is missing, malformed or revoked."""


class PaymentRequiredError(SandrouterError):
    """402: no credit left, a free-tier size limit, or a provider key not added."""


class PermissionDeniedError(SandrouterError):
    """403: the key may not do this."""


class NotFoundError(SandrouterError):
    """404: no such sandbox, process, file or volume (or it was deleted)."""


class ConflictError(SandrouterError):
    """409: the request conflicts with the current state (e.g. a name in use)."""


class SandboxGoneError(SandrouterError):
    """410: the sandbox stopped, expired or was lost during the request. It
    won't come back: create a new one."""


class PayloadTooLargeError(SandrouterError):
    """413: a file or request body over the limit."""


class RateLimitError(SandrouterError):
    """429: too many live sandboxes or runs at once, or the edge's rate limit.
    retry_after is the server's Retry-After in seconds, if it sent one."""


class UnsupportedError(SandrouterError):
    """501: the provider doesn't support this (e.g. background processes on E2B).
    TypeScript calls it NotImplementedError; Python has a builtin by that name."""


class ServiceUnavailableError(SandrouterError):
    """503: the provider or the API is briefly unavailable (retried first)."""


class InternalServerError(SandrouterError):
    """Any other 5xx."""


class TemplateBuildError(SandrouterError):
    """create_template(wait=True): the build failed. template is the template
    as last read (its lastBuild has the error). status is 0, as in TS."""

    def __init__(self, template: Dict[str, Any], message: str):
        super().__init__(0, message)
        self.template = template


# create(wait=True): how much longer to poll a sandbox the server still reports
# "pending" after its own wait (waitSec, default 60 s), e.g. while a node scales up.
CREATE_PENDING_WAIT_SEC = 240


class SandboxNotReadyError(SandrouterError):
    """create(wait=True) got a sandbox that isn't ready (e.g. failed); the SDK
    has already deleted it. Also raised by wait_state when the sandbox ends
    "failed" (not deleted then; e.g. a resume whose snapshot could not be
    restored, detail starting "resume_cold"). status is 0: a client-side check, not an HTTP error."""

    def __init__(self, sandbox_id: str, provider: str, state: str, want: str = "ready", detail: str = ""):
        super().__init__(0, "sandbox %s on %s is %s, not %s%s" % (sandbox_id, provider, state, want,
                                                                  ": " + detail if detail else ""))
        self.sandbox_id = sandbox_id
        self.provider = provider
        self.state = state


class PauseFailedError(SandrouterError):
    """wait_state(id, "paused") saw the sandbox back at "ready": its checkpoint failed and the
    server put it back, still running (same name as the TypeScript SDK). status is 0."""

    def __init__(self, sandbox_id: str, provider: str):
        super().__init__(0, "sandbox %s on %s: pause failed, sandbox still running (state ready)" % (sandbox_id, provider))
        self.sandbox_id = sandbox_id
        self.provider = provider


# A "ready" read right after pause() may be stale (another API replica whose watch cache has
# not seen the pause yet). A failed checkpoint never comes back within a second.
_PAUSE_STALE_SEC = 1.0
# wait_state polls every _WAIT_FAST_POLL s for the first _WAIT_FAST_SEC s.
_WAIT_FAST_SEC = 2.0
_WAIT_FAST_POLL = 0.05


_BY_STATUS = {
    400: BadRequestError, 401: AuthenticationError, 402: PaymentRequiredError,
    403: PermissionDeniedError, 404: NotFoundError, 409: ConflictError, 410: SandboxGoneError,
    413: PayloadTooLargeError, 501: UnsupportedError, 503: ServiceUnavailableError,
}


def _api_error(status: int, message: str, retry_after: Optional[str] = None) -> SandrouterError:
    """The SandrouterError subclass for an HTTP status (SandrouterError itself
    for a status with no subclass, e.g. 0 for client-side states)."""
    try:
        ra: Optional[float] = float(retry_after) if retry_after is not None else None
    except ValueError:
        ra = None
    if ra is not None and not 0 <= ra < float("inf"):  # nan, negative or inf: ignore
        ra = None
    if status == 429:
        return RateLimitError(status, message, ra)
    cls = _BY_STATUS.get(status)
    if cls is None and 500 <= status < 600:
        cls = InternalServerError
    return (cls or SandrouterError)(status, message, ra)


class TerminalClosedError(ConnectionError):
    """Terminal.read: the stream ended before the process's exit event (the
    stream time limit, a rollout, a dropped connection). The process may still
    be running: reconnect with attach_process(..., offset=term.offset)."""


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TERM_FRAME_MAX = 32 << 10  # the agent reads at most 64 KiB per frame
_TERM_MESSAGE_MAX = 1 << 20


class Terminal:
    """A WebSocket attached to a process started with pty=True (attach_process).

    read() returns output and b"" after the process exits (exit_code is then
    set), or raises TerminalClosedError if the stream ended first. write()
    sends keystrokes; write() and resize() may be called from another thread
    while one thread reads. Keep a thread calling read() even if you only
    write: pings are answered there, and the server closes a socket whose
    pings go unanswered. Iterating yields output chunks until exit.
    """

    def __init__(self, sock: socket.socket, rfile: Any, offset: int):
        self._sock = sock
        self._rfile = rfile
        self._wlock = threading.Lock()
        self._buf = b""
        self._err: Optional[BaseException] = None
        self._eof = False
        self.offset = offset  # just after the output read() has returned: resume here
        self.gap = 0  # output bytes dropped from the ring before they were sent
        self.exit_code: Optional[int] = None  # set once the exit event arrived (-1: killed)

    def read(self, n: int = 65536) -> bytes:
        while not self._buf:
            if self._eof:
                return b""
            if self._err is not None:
                raise self._err
            try:
                op, data = self._read_message()
            except (EOFError, OSError) as e:
                if self.exit_code is not None:
                    self._eof = True
                    continue
                self._err = TerminalClosedError(
                    "sandrouter: terminal stream closed before the process exited; reconnect with offset=%d (%s)" % (self.offset, e or "closed"))
                continue
            if op == 2:
                self._buf = data
            elif op == 1:
                try:
                    ev = json.loads(data)
                except ValueError:
                    continue
                self.gap += int(ev.get("gap") or 0)
                self.offset = int(ev.get("offset", self.offset))
                if ev.get("exit") is not None:
                    self.exit_code = int(ev["exit"])
        out, self._buf = self._buf[:n], self._buf[n:]
        self.offset += len(out)
        return out

    def __iter__(self) -> Iterator[bytes]:
        while True:
            b = self.read()
            if not b:
                return
            yield b

    def write(self, data: Union[str, bytes]) -> int:
        b = data.encode() if isinstance(data, str) else bytes(data)
        for i in range(0, len(b), _TERM_FRAME_MAX):
            self._send(2, b[i:i + _TERM_FRAME_MAX])
        return len(b)

    def resize(self, cols: int, rows: int) -> None:
        self._send(1, json.dumps({"resize": [cols, rows]}).encode())

    def close(self) -> None:
        """Closes the terminal (the process keeps running)."""
        try:
            self._send(8, struct.pack(">H", 1000))
        except OSError:
            pass
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()

    def __enter__(self) -> "Terminal":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _send(self, op: int, data: bytes) -> None:
        n = len(data)
        if n < 126:
            hdr = struct.pack(">BB", 0x80 | op, 0x80 | n)
        elif n <= 0xFFFF:
            hdr = struct.pack(">BBH", 0x80 | op, 0x80 | 126, n)
        else:
            hdr = struct.pack(">BBQ", 0x80 | op, 0x80 | 127, n)
        mask = os.urandom(4)
        # Masking (RFC 6455 5.3) via one big-int XOR: fast without numpy.
        m = (mask * (n // 4 + 1))[:n]
        body = (int.from_bytes(data, "big") ^ int.from_bytes(m, "big")).to_bytes(n, "big") if n else b""
        with self._wlock:
            self._sock.sendall(hdr + mask + body)

    def _need(self, k: int) -> bytes:
        b = self._rfile.read(k)
        if len(b) < k:
            raise EOFError("connection ended")
        return b

    def _read_message(self) -> Tuple[int, bytes]:
        op, msg = 0, b""
        while True:
            b0, b1 = self._need(2)
            if b1 & 0x80:
                raise EOFError("masked server frame")
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._need(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._need(8))[0]
            if ln + len(msg) > _TERM_MESSAGE_MAX:
                raise EOFError("message too large")
            data = self._need(ln) if ln else b""
            fop = b0 & 0x0F
            if fop == 8:  # close: answer, then end
                try:
                    self._send(8, data[:2] or struct.pack(">H", 1000))
                except OSError:
                    pass
                raise EOFError("closed by server")
            if fop == 9:
                self._send(10, data)
                continue
            if fop == 10:
                continue
            if fop != 0:
                op = fop
            msg += data
            if b0 & 0x80:
                return op, msg


class ExecResult:
    """Result of a command. A non-zero exit code is a result, not an exception."""

    def __init__(self, d: Dict[str, Any]):
        # A command that could not start has error set and exitCode -1 (or none).
        self.exit_code: int = d.get("exitCode", -1 if d.get("error") else 0)
        self.stdout: str = d.get("stdout", "")
        self.stderr: str = d.get("stderr", "")
        self.duration_ms: int = d.get("durationMs", 0)
        self.truncated: bool = d.get("truncated", False)
        self.timed_out: bool = d.get("timedOut", False)
        self.error: Optional[str] = d.get("error")
        # The sandbox ran out of memory and the kernel killed the command
        # (microVM sandboxes; exit_code is 137). The sandbox keeps running.
        self.oom_killed: bool = bool(d.get("oomKilled"))

    @property
    def ok(self) -> bool:
        """True only if the command ran, did not time out and exited 0."""
        return self.exit_code == 0 and not self.error and not self.timed_out

    def __repr__(self) -> str:
        return "ExecResult(exit_code=%d, stdout=%r, stderr=%r)" % (self.exit_code, self.stdout[:80], self.stderr[:80])


class Process(Dict[str, Any]):
    """start_process's result: the server's JSON as a dict ({"pid", "running", ...}),
    with the pid also as an attribute (p.pid == p["pid"]), as other sandbox SDKs
    return it. Harnesses written for those (Sycamore's suite: getattr(proc, "pid"))
    then work unchanged."""

    @property
    def pid(self) -> str:
        return self["pid"]


class RunResult:
    """Result of Client.run_code. A non-zero exit code is a result, not an exception."""

    def __init__(self, d: Dict[str, Any]):
        self.stdout: str = d.get("stdout") or ""  # includes the value of a final expression
        self.stderr: str = d.get("stderr") or ""  # an uncaught error's stack trace
        self.exit_code: int = int(d.get("exitCode", -1))  # 0 ok, 1 uncaught error, 124 timed out
        self.timed_out: bool = bool(d.get("timedOut"))
        self.truncated: bool = bool(d.get("truncated"))  # output cut at 64 KiB
        self.duration_ms: float = float(d.get("durationMs") or 0.0)  # compute time of the run

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def __repr__(self) -> str:
        return "RunResult(exit_code=%d, stdout=%r, stderr=%r)" % (self.exit_code, self.stdout[:200], self.stderr[:200])


class BatchResult:
    """Result of Client.run_batch: one RunResult per input, in input order."""

    def __init__(self, d: Dict[str, Any]):
        rows: List[Dict[str, Any]] = d.get("results") or []
        self.results: List[RunResult] = [RunResult(r) for r in rows]
        self.truncated: bool = bool(d.get("truncated"))  # total output cap hit; later results' output dropped
        self.duration_ms: float = float(d.get("durationMs") or 0.0)

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    def __len__(self) -> int:
        return len(self.results)

    def __iter__(self) -> Iterator[RunResult]:
        return iter(self.results)

    def __getitem__(self, i: int) -> RunResult:
        return self.results[i]


def _env_base_url_ok(raw: str) -> bool:
    """The $SANDROUTER_BASE_URL rule, the same string rule in the Go, Python and
    TS SDKs: https to any host, or http to localhost, ::1 or 127.x.x.x; never user
    info. It stops the API key going out in plaintext to another host. It does
    NOT stop an environment that sets an https URL from redirecting the key:
    whoever controls your environment controls your key. A base_url passed in
    code is not checked."""
    scheme, sep, rest = raw.partition("://")
    if not sep:
        return False
    auth = rest
    for i, ch in enumerate(rest):
        if ch in "/?#":
            auth = rest[:i]
            break
    if not auth or "@" in auth or "\\" in auth:
        return False

    def port_ok(p: str) -> bool:
        return 2 <= len(p) <= 6 and p[0] == ":" and all("0" <= c <= "9" for c in p[1:])

    host = auth
    if auth.startswith("["):
        end = auth.find("]")
        if end < 0:
            return False
        host, tail = auth[1:end], auth[end + 1:]
        if tail and not port_ok(tail):
            return False
    elif ":" in auth:
        i = auth.rfind(":")
        if not port_ok(auth[i:]):
            return False
        host = auth[:i]
    host = host.lower()
    if not host:
        return False
    scheme = scheme.lower()
    if scheme == "https":
        return True
    if scheme != "http":
        return False
    if host in ("localhost", "::1"):
        return True
    parts = host.split(".")
    return (len(parts) == 4 and parts[0] == "127"
            and all(p.isdigit() and p.isascii() and len(p) <= 3 and int(p) <= 255 for p in parts))


class Client:
    def __init__(
        self,
        api_key: Union[str, Callable[[], str], None] = None,
        base_url: Optional[str] = None,
        max_retries: int = 2,
        timeout: float = 300.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ):
        """api_key defaults to $SANDROUTER_API_KEY; base_url to $SANDROUTER_BASE_URL
        (https, or http to localhost only), then DEFAULT_BASE_URL. 503s are retried max_retries times.

        api_key may also be a function that returns the current token, for
        credentials that expire (a Google ID token in a self-hosted install).
        It is called before every request, so it should cache the token and
        refresh it shortly before expiry.

        ssl_context: the TLS settings for every connection the client opens
        (requests, streams, stdin, through HTTPS_PROXY too), for example
        ssl.create_default_context(cafile="ca.crt") to trust a private CA.
        Default: the system trust store."""
        key: Union[str, Callable[[], str], None] = api_key or os.environ.get("SANDROUTER_API_KEY")
        if not key:
            raise ValueError("sandrouter: no API key; pass api_key or set SANDROUTER_API_KEY")
        self._key_src = key
        self._ssl = ssl_context
        self._opener = _opener if ssl_context is None else urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ssl_context))
        env_base = os.environ.get("SANDROUTER_BASE_URL")
        if not base_url and env_base and not _env_base_url_ok(env_base):
            raise ValueError("sandrouter: SANDROUTER_BASE_URL %r must be https://HOST (or http:// to localhost), "
                             "without user info; pass base_url in code to choose another URL" % env_base)
        self._base = (base_url or env_base or DEFAULT_BASE_URL).rstrip("/")
        self._retries = max_retries
        self._timeout = timeout
        # urllib honours HTTP(S)_PROXY; http.client doesn't, so with a proxy set
        # every request keeps going through urllib.
        scheme = urllib.parse.urlsplit(self._base).scheme
        proxied = scheme in urllib.request.getproxies() and not urllib.request.proxy_bypass(urllib.parse.urlsplit(self._base).hostname or "")
        self._pool: Optional[_Pool] = None if proxied else _Pool(self._base, timeout, ssl_context)

    @property
    def _key(self) -> str:
        """The token for the next request: api_key, or what the api_key function returns now."""
        if isinstance(self._key_src, str):
            return self._key_src
        k = self._key_src()
        if not k:
            raise ValueError("sandrouter: the api_key function returned no token")
        return k

    def close(self) -> None:
        """Closes this thread's kept-alive connection (optional; also on garbage collection)."""
        if self._pool is not None:
            self._pool.close()

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # run code without a sandbox

    def run_code(self, code: str, language: str = "javascript", timeout_ms: Optional[int] = None) -> RunResult:
        """Runs code in a fresh, isolated environment: no sandbox to create or
        delete, no network, no file system, nothing kept between calls (~12 ms
        end to end; Python ~15-20 ms). language: "javascript", "typescript" or "python". Code is capped at 256 KiB, output at
        64 KiB; timeout_ms defaults to 5000, at most 30000.

        Safe to retry (a run changes nothing outside its environment), so
        dropped connections and 429 (at most 4 runs at once per account) are retried."""
        body: Dict[str, Any] = {"language": language, "code": code}
        if timeout_ms is not None:
            body["timeoutMs"] = timeout_ms
        return RunResult(self._post_run("/v1/run", body))

    def run_batch(self, code: str, inputs: List[Any], language: str = "javascript",
                  timeout_ms: Optional[int] = None, reuse: bool = False) -> "BatchResult":
        """Runs code once per input, each in its own fresh environment, in one call.
        The code sees its item as `input` (any JSON value). Results come back in
        input order, one RunResult each; one failing input fails only its own
        result. 1-1,000 inputs, each at most 16 KiB of JSON; timeout_ms is per
        input; the whole batch at most 25 s. Retried like run_code.
        reuse=True (Python only): one interpreter runs a group of the inputs
        (fresh globals each), about 13x faster for small inputs; modules, files
        and process state carry over and one input can change later inputs'
        results, so only use it for code you trust with all of them."""
        body: Dict[str, Any] = {"language": language, "code": code, "inputs": list(inputs)}
        if timeout_ms is not None:
            body["timeoutMs"] = timeout_ms
        if reuse:
            body["reuse"] = True
        return BatchResult(self._post_run("/v1/run/batch", body))

    def _post_run(self, path: str, body: Dict[str, Any]) -> Any:
        # Runs change nothing outside their environment, so repeating is safe.
        data = json.dumps(body).encode()
        attempt = 0
        while True:
            try:
                return json.loads(self._request("POST", path, data, "application/json"))
            except RateLimitError as e:
                if attempt >= self._retries:
                    raise
                # The server says when a run slot frees up; else back off with jitter.
                _sleep(_after(e.retry_after) if e.retry_after is not None else _backoff(attempt, 0.2))
            except (OSError, http.client.HTTPException):
                if attempt >= self._retries:
                    raise
                _sleep(_backoff(attempt))
            attempt += 1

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
        secrets: Optional[List["Secret"]] = None,
        pausable: bool = False,
        internet: bool = False,
        strict: bool = False,
        learn: Optional[Dict[str, Any]] = None,
    ) -> "Sandbox":
        """Creates a sandbox; by default waits until it is ready.

        wait: if the server still reports "pending" after its default wait (60 s;
            e.g. while a node scales up for a large or long-lived sandbox), polls up
            to CREATE_PENDING_WAIT_SEC (240 s) more. With wait_sec set, wait_sec is the
            limit and there is no extra polling. A sandbox that fails, or is still not
            ready at the limit, is deleted and SandboxNotReadyError raised.

        provider: "auto" (credit first, then your own keys), "quicksand", "e2b", "daytona".
        network: Sandrouter sandboxes only; hosts to reach through our egress proxy,
            a subset of PACKAGE_REGISTRIES (others get a 403). None = no network.
        strict: with network, the egress proxy terminates TLS for every allowed host
            and refuses requests whose Host differs from the host connected to, so an
            allowed host on a shared CDN cannot reach other sites (domain fronting).
            HTTP/1.1 only; WebSocket upgrades and clients that pin certificates or
            ignore SSL_CERT_FILE do not work. Needs network (ValueError otherwise).
        internet: Sandrouter sandboxes only; full outbound internet (any host and
            port, public DNS: ssh, git, databases, tools that ignore HTTP_PROXY).
            Private and cloud-internal addresses (including the metadata server)
            and outbound SMTP (port 25) stay blocked. Off by default; only for
            accounts that have it enabled (403 otherwise). Outbound bytes have a daily cap per
            account: over it, internet sandboxes are cut off and new internet
            creates get 429 until 00:00 UTC. Not with network or secrets (those go
            through the egress proxy; ValueError). Whatever code in the sandbox
            can read, it can send anywhere: don't give it secrets you would not
            publish.
        idempotency_key: default a random key per call, so a retry after a dropped
            connection returns the same sandbox instead of a second (billed) one.
        template: start from one of your repo templates (create_template), "<name>"
            for the latest version or "<name>@<version>". The repo is at /tpl/<name>;
            `git clone --shared /tpl/<name> ~/<name>` gives a private worktree.
            Sandrouter sandboxes only; exclusive with image.
        disk_mib: size of /home/user. Default 1024; up to 4096 on every account
            (free credit included), more only for accounts where it is enabled
            (403 otherwise).
            Setting disk_mib (1024 or more) gives a dedicated disk; without it
            /home may be shared (homeDisk says which). 1024 is free; above it
            the whole disk is billed from 2026-12-17 at $0.0002 per GiB-hour
            (12 GiB: $0.0024/h).
        runtime: Sandrouter sandboxes only; the isolation runtime. "qsvm" is our
            own microVM runtime (own virtual machine and kernel; the default
            image, a template with a qsvm disk, or a public Docker Hub/GHCR
            image once its qsvm disk is converted, else 400; up to 8 vCPUs;
            network allow and internet work; strict and secrets give 400).
            "gvisor" supports every option. None is qsvm, except that today it
            still runs on gvisor when qsvm can't serve the request (an image
            from another registry, a public image with no qsvm disk yet,
            strict, secrets, size, a pause qsvm refuses); the sandbox's
            runtime then says "gvisor". Other values: 400 "not available
            here".
        secrets: credentials the sandbox can use but never read, each
            sandrouter.Secret dicts: {"name": ENV_VAR, "value": ..., "hosts": [...],
            "header": optional}.
            ENV_VAR in the sandbox holds a placeholder; send it as usual (e.g.
            Authorization: Bearer $ENV_VAR) and the egress proxy swaps in the
            real value, only in that header (default Authorization) and only on
            HTTPS requests to hosts, which join the network allowlist. value is
            the bare credential (no "Bearer "). Sandrouter
            sandboxes (and BYOC) where the server enables it; forks don't inherit them.
        pausable: the sandbox can be paused (pause) and resumed (resume) with its
            memory and running processes; a paused sandbox uses no vCPU (see
            docs/business/PRICING.md for how paused time is billed). Sandrouter
            sandboxes where the server enables it (400 otherwise); not from the
            warm pool, so creates are slower; not with network, secrets, runtime
            or a disk_mib above the default.
        learn: learned-layer scope (preview; stored and returned, nothing is built
            yet): {"key": "github.com/acme/api"} (up to 128 bytes), plus
            "trusted": True when the code is the scope's reviewed default branch,
            or {"off": True} to keep this sandbox out of learning. Use one key per
            repo when you run code from many tenants. "trusted" is your own claim:
            any API key of your account can set it on any key, so never give CI
            for fork pull requests an API key of this account; run that CI under
            a separate account.
        """
        body: Dict[str, Any] = {"provider": provider, "wait": wait}
        for k, v in (("template", template), ("image", image), ("ttlSec", ttl_sec), ("cpuMilli", cpu_milli), ("memoryMiB", memory_mib), ("diskMiB", disk_mib),
                     ("env", env), ("labels", labels), ("waitSec", wait_sec), ("runtime", runtime), ("learn", learn)):
            if v is not None:
                body[k] = v
        if internet and (network is not None or secrets or strict):
            raise ValueError("internet=True cannot be combined with network, strict or secrets")
        if strict and not network:
            raise ValueError("strict=True needs network (the hosts to allow)")
        if internet:
            body["network"] = {"internet": True}
        elif network is not None:
            net: Dict[str, Any] = {"allow": list(network)}
            if strict:
                net["strict"] = True
            body["network"] = net
        if secrets is not None:
            body["secrets"] = [dict(s) for s in secrets]
        if pausable:
            body["pausable"] = True
        key = idempotency_key or uuid.uuid4().hex
        raw = self._request("POST", "/v1/sandboxes", json.dumps(body).encode(), "application/json",
                            {"Idempotency-Key": key})
        info = json.loads(raw)
        state = info.get("state")
        if wait and wait_sec is None and state == "pending":
            # The server waits waitSec (default 60 s); a create that needs a new
            # node (larger sizes, durable TTLs) can take longer. Keep polling
            # instead of giving up on a sandbox that is still starting.
            try:
                info = self.wait_state(info["id"], "ready", CREATE_PENDING_WAIT_SEC)
            except SandboxNotReadyError as e:
                info = dict(info, state=e.state)  # failed: deleted and raised below
            except (SandrouterError, TimeoutError):
                pass  # still pending (or GET failed): deleted and raised below
            state = info.get("state")
        if wait and state and state != "ready":
            try:
                self.delete(info["id"])
            except SandrouterError:
                pass
            raise SandboxNotReadyError(info["id"], str(info.get("provider")), str(state))
        return Sandbox(self, info)

    # repo templates

    def create_template(self, name: str, git: str, ref: Optional[str] = None, wait: bool = True,
                        timeout_sec: float = 1200, poll_sec: float = 2.0, token: Optional[str] = None,
                        depth: Optional[int] = None,
                        setup: Optional[Dict[str, Any]] = None,
                        qsvm_root: Optional[str] = None) -> Dict[str, Any]:
        """Builds a read-only repo template from a GitHub repo at a ref.

        Many sandboxes then share it instead of each cloning the repo:
        create(template=name). Returns the template (versions, latest); with
        wait=False, returns at once while the build runs (poll get_template).
        Raises SandrouterError if the build fails or doesn't finish in time.

        token: for a private repository, a GitHub fine-grained personal access
        token (github_pat_...) with read-only Contents access to this one
        repository, and an expiry. It is stored for rebuilds, bound to this
        repository, never returned, and never visible inside sandboxes;
        delete_template_token(name) removes it. Private repositories are
        enabled per deployment.

        depth: a shallow template with only the last `depth` commits of
        history, much smaller for large repositories (git log and blame stop
        at the cut). None or 0 keeps full history.

        setup: install dependencies once at build time, where enabled, e.g.
        {"cmd": ["bun", "install"], "allow": ["registry.npmjs.org"]}. The
        result is part of the template at /work/<name>.

        qsvm_root: where enabled, a root image from the operator's list, e.g.
        "docker" (docker:dind). Sandboxes of the template on runtime "qsvm"
        boot that whole image as their root, with the repo at /tpl/<name>, so
        dockerd runs inside the VM. Other runtimes use the default image.
        Not with setup.
        """
        src: Dict[str, Any] = {"git": git}
        if ref:
            src["ref"] = ref
        if token:
            src["token"] = token
        if depth:
            src["depth"] = depth
        # The version "latest" points to before our build: if a newer build
        # supersedes ours, success means latest moved (Yarrow/Quill, #714).
        before: Optional[str] = None
        if wait:
            try:
                before = self.get_template(name).get("latest")
            except SandrouterError as e:
                if not e.not_found:
                    raise
        body: Dict[str, Any] = {"name": name, "source": src}
        if setup:
            body["setup"] = setup
        if qsvm_root:
            body["qsvmRoot"] = qsvm_root
        started: Dict[str, Any] = self._json("POST", "/v1/templates", body) or {}
        if not wait:
            return self.get_template(name)
        # Wait for the build this call started, not an earlier one: on a
        # rebuild, lastBuild is the previous (ready) build until the server
        # records ours. Builds are told apart by startedAt.
        mine = started.get("startedAt")
        deadline = time.monotonic() + timeout_sec
        lost = 0
        while True:
            t = self.get_template(name)
            b: Dict[str, Any] = t.get("lastBuild") or {}
            # Build state lives in the templates service's memory: after a
            # restart mid-build, lastBuild is gone and would never turn ready
            # (Yarrow, #808; Go and TS also give up after 5 polls).
            if not b:
                lost += 1
                if lost >= 5:
                    raise SandrouterError(0, "template %s: build state lost (service restarted?); "
                                             "call create_template again" % name)
                _sleep(poll_sec)
                continue
            lost = 0
            if mine and b.get("startedAt") != mine:
                if _later(b.get("startedAt"), mine):
                    # A newer build (e.g. an auto-refresh) replaced ours as
                    # lastBuild, so ours has ended (one build per template at
                    # a time). Its outcome is no longer visible: return the
                    # template if it has a ready version (Osier, #710).
                    if t.get("latest") and t.get("latest") != before:
                        return t
                    raise SandrouterError(0, "template %s: a newer build replaced this one and latest is still %s, "
                                             "so this build's result is unknown; check get_template" % (name, t.get("latest") or "none"))
                if time.monotonic() > deadline:
                    raise SandrouterError(0, "template %s: build not visible after %ds" % (name, timeout_sec))
                _sleep(poll_sec)
                continue
            if b.get("state") == "ready":
                if not mine and t.get("latest") == before and before is not None:
                    # No startedAt to match: a ready build that left latest
                    # where it was may be the previous one (Vireo, #573).
                    if time.monotonic() > deadline:
                        raise SandrouterError(0, "template %s: no new version after %ds" % (name, timeout_sec))
                    _sleep(poll_sec)
                    continue
                return t
            if b.get("state") == "failed":
                raise TemplateBuildError(t, "template %s build failed: %s" % (name, b.get("error", "")))
            if time.monotonic() > deadline:
                raise SandrouterError(0, "template %s still building after %ds" % (name, timeout_sec))
            _sleep(poll_sec)

    def list_templates(self) -> List[Dict[str, Any]]:
        """Your templates."""
        return self._json("GET", "/v1/templates")["templates"]

    def delete_template(self, name: str) -> None:
        """Deletes one of your templates: every version, its microVM disks and
        its stored repository token. Sandboxes already running from it keep
        running. SandrouterError (not found) if there is no such template;
        409 while a build of it runs."""
        self._request("DELETE", "/v1/templates/" + _q(name))

    def delete_template_token(self, name: str) -> None:
        """Deletes the repository token stored for a private-repo template.
        Builds of it then fail until create_template is called with a new
        token. No error if there was none."""
        self._request("DELETE", "/v1/templates/" + _q(name) + "/token")

    def get_template(self, name: str) -> Dict[str, Any]:
        """A template: versions, latest version, path in the sandbox, last build."""
        return self._json("GET", "/v1/templates/" + _q(name))

    def fork_many(self, id: str, count: int, ttl_sec: Optional[int] = None, path: Optional[str] = None,
                  wait_sec: Optional[int] = None) -> "ForkManyResult":
        """Makes count copies of sandbox id in one call (fan-out): the source directory is
        read once and streamed to every copy, much faster than count fork() calls. Each
        copy counts toward your live-sandbox limit and is billed like any sandbox; one
        fan-out per account runs at a time (429 otherwise). Returns when at least one copy
        is ready: check .failed. count is 2..MAX_FORK_COUNT (100). No Idempotency-Key is
        possible, so a dropped connection is not retried (it may have made copies: list them).
        wait_sec (0..600, default 60 server-side) bounds how long each copy may take to
        become ready: raise it for a count that can need new capacity."""
        if type(count) is not int or not 2 <= count <= MAX_FORK_COUNT:  # bool and float are refused too
            raise ValueError("fork_many: count must be an int 2..%d (use fork for one copy)" % MAX_FORK_COUNT)
        body = _fork_body(ttl_sec, path)
        body["count"] = count
        timeout = None
        if wait_sec is not None:
            body["waitSec"] = wait_sec
            timeout = max(self._timeout, wait_sec + 120.0)
        r = self._json("POST", "/v1/sandboxes/%s/fork" % _q(id), body, timeout=timeout)
        return ForkManyResult([Sandbox(self, i) for i in r["sandboxes"]], int(r["failed"]), list(r.get("errors") or []))

    def sandbox(self, id: str) -> "Sandbox":
        """A handle for an existing sandbox (no request is made)."""
        return Sandbox(self, {"id": id})

    def get(self, id: str) -> Dict[str, Any]:
        return self._json("GET", "/v1/sandboxes/" + _q(id))

    def list(self, labels: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Your live sandboxes, oldest first. labels={"k": "v", ...} keeps only
        sandboxes that have all of these labels (as given at create). Each
        sandbox dict carries its "labels"."""
        path = "/v1/sandboxes"
        if not labels:
            return self._json("GET", path)["sandboxes"]
        path += "?" + "&".join("label=" + urllib.parse.quote("%s=%s" % (k, v), safe="")
                               for k, v in labels.items())
        # Also filtered here: a router older than #1421 ignores ?label= and would
        # return every sandbox.
        out: List[Dict[str, Any]] = []
        for b in self._json("GET", path)["sandboxes"]:
            have: Dict[str, str] = b.get("labels") or {}
            if all(have.get(k) == v for k, v in labels.items()):
                out.append(b)
        return out

    def delete(self, id: str) -> None:
        self._request("DELETE", "/v1/sandboxes/" + _q(id))

    def exec(
        self,
        id: str,
        cmd: List[str],
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
        stdin: Optional[str] = None,
        timeout_sec: Optional[int] = None,
    ) -> ExecResult:
        body: Dict[str, Any] = {"cmd": list(cmd)}
        for k, v in (("env", env), ("cwd", cwd), ("stdin", stdin), ("timeoutSec", timeout_sec)):
            if v is not None:
                body[k] = v
        # The server answers only when the command ends, so wait at least its
        # own timeout (at most 30 min server-side) plus EXEC_GRACE_SEC, as the
        # Go SDK does; else Client(timeout=300) would cut a 10-minute exec.
        return ExecResult(self._json("POST", "/v1/sandboxes/%s/exec" % _q(id), body,
                                     timeout=self._exec_timeout(timeout_sec)))

    def _exec_timeout(self, timeout_sec: Optional[float]) -> Optional[float]:
        """Socket timeout for an exec: None (the client's) unless timeout_sec is set."""
        if not timeout_sec:
            return None
        return max(self._timeout, min(timeout_sec, 1800) + EXEC_GRACE_SEC)

    # streaming and background processes (Sandrouter sandboxes only; E2B/Daytona: 501)

    def exec_stream(self, id: str, cmd: List[str], **kw: Any) -> Iterator[Dict[str, Any]]:
        """Runs a command and yields output events as they are produced, then {"exit": n}.
        With timeout_sec=n, waits up to n + 120 s for the next event, as exec does."""
        return _ndjson_events(self._exec_stream_open(id, cmd, **kw))

    def _exec_stream_open(self, id: str, cmd: List[str], **kw: Any) -> Any:
        body: Dict[str, Any] = {"cmd": list(cmd)}
        body.update({_camel(k): v for k, v in kw.items() if v is not None})
        # The server sends an empty line every 15 s while the command is silent,
        # but keep the long read timeout: older sandbox agents send nothing.
        return self._open("POST", "/v1/sandboxes/%s/exec?stream=1" % _q(id), json.dumps(body).encode(),
                          "application/json", timeout=self._exec_timeout(kw.get("timeout_sec")))

    def start_process(self, id: str, cmd: List[str], env: Optional[Dict[str, str]] = None,
                      cwd: Optional[str] = None, stdin: bool = True, pty: bool = False,
                      cols: Optional[int] = None, rows: Optional[int] = None) -> "Process":
        """Starts a background process (no timeout). Returns {"pid", "running", ...}
        as a Process (a dict that also has .pid).

        stdin: keep the process's stdin open for write_stdin (default, as other
            sandbox SDKs do, so start_process + write_stdin works without a flag).
            stdin=False gives the process an empty stdin (EOF at once): use it for
            commands that would otherwise wait for input.
        pty=True runs it on a pseudo-terminal (implies stdin): isatty is true, the
            terminal echoes, "\\x03" on stdin sends SIGINT, output is one "stdout"
            stream. cols/rows set its size (default 80x24); see resize_process."""
        body: Dict[str, Any] = {"cmd": list(cmd), "stdin": stdin}
        if env is not None:
            body["env"] = env
        if cwd is not None:
            body["cwd"] = cwd
        if pty:
            body["pty"] = True
        if cols is not None:
            body["cols"] = cols
        if rows is not None:
            body["rows"] = rows
        return Process(self._json("POST", "/v1/sandboxes/%s/processes" % _q(id), body))

    def list_processes(self, id: str) -> List[Dict[str, Any]]:
        return self._json("GET", "/v1/sandboxes/%s/processes" % _q(id))["processes"]

    def get_process(self, id: str, pid: str) -> Dict[str, Any]:
        return self._json("GET", "/v1/sandboxes/%s/processes/%s" % (_q(id), _q(pid)))

    def process_output(self, id: str, pid: str, offset: int = 0, follow: bool = False) -> Iterator[Dict[str, Any]]:
        """Yields output events from byte offset; follow=True waits until the process exits.
        With follow=True, a stream that drops before the exit event is reopened from
        the last event's "offset" (up to 3 times in a row without a new event)."""
        resp = self._process_output_open(id, pid, offset, follow)
        if not follow:
            return _ndjson_events(resp)
        return _follow_events(resp, offset, lambda off: self._process_output_open(id, pid, off, True))

    def _process_output_open(self, id: str, pid: str, offset: int = 0, follow: bool = False) -> Any:
        q = "offset=%d%s" % (offset, "&follow=1" if follow else "")
        return self._open("GET", "/v1/sandboxes/%s/processes/%s/output?%s" % (_q(id), _q(pid), q))

    def write_stdin(self, id: str, pid: str, data: Union[str, bytes], eof: bool = False) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        _check_size(data, MAX_STDIN_BYTES, "request too large: at most 8 MiB")
        self._request("POST", "/v1/sandboxes/%s/processes/%s/stdin%s" % (_q(id), _q(pid), "?eof=1" if eof else ""),
                      data, "application/octet-stream")

    def kill(self, id: str, pid: str, signal: str = "TERM") -> None:
        self._request("POST", "/v1/sandboxes/%s/processes/%s/kill" % (_q(id), _q(pid)),
                      json.dumps({"signal": signal}).encode(), "application/json")

    def resize_process(self, id: str, pid: str, cols: int, rows: int) -> None:
        """Sets the terminal size of a process started with pty=True."""
        self._request("POST", "/v1/sandboxes/%s/processes/%s/resize" % (_q(id), _q(pid)),
                      json.dumps({"cols": cols, "rows": rows}).encode(), "application/json")

    def attach_process(self, id: str, pid: str, offset: int = 0) -> Terminal:
        """Opens a terminal on a process started with pty=True: one WebSocket that
        carries keystrokes in and output out, without a request per keystroke.
        Output starts at byte offset (0: from the start of the ring). The HTTP
        calls (process_output, write_stdin, resize_process) keep working alongside.

            with sbx.attach_process(p.pid) as term:
                term.resize(120, 40)
                term.write("ls\\n")
                for chunk in term:  # until exit; TerminalClosedError if cut off first
                    sys.stdout.buffer.write(chunk)
            print(term.exit_code)
        """
        attempt = 0
        while True:
            try:
                return self._attach_once(id, pid, offset)
            except SandrouterError as e:
                # 503 (nothing was done) and the edge's throttle are safe to repeat, as in _request.
                if e.status in (503, 429) and getattr(e, "_retryable", False) and attempt < self._retries:
                    _sleep(_retry_after(None if e.retry_after is None else str(e.retry_after), attempt))
                    attempt += 1
                    continue
                raise

    def _attach_once(self, id: str, pid: str, offset: int) -> Terminal:
        u = urllib.parse.urlsplit(self._base)
        host, tls = u.hostname or "", u.scheme == "https"
        port = u.port or (443 if tls else 80)
        timeout = self._timeout
        proxy = urllib.request.getproxies().get(u.scheme)
        conn: http.client.HTTPConnection
        if proxy and not urllib.request.proxy_bypass(host):
            pu = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
            if tls:
                conn = http.client.HTTPSConnection(pu.hostname or "", pu.port or 80, timeout=timeout, context=self._ssl or ssl.create_default_context())
            else:
                conn = http.client.HTTPConnection(pu.hostname or "", pu.port or 80, timeout=timeout)
            hdrs: Dict[str, str] = {}
            if pu.username is not None:  # http://user:pass@proxy:3128, as urllib's ProxyHandler sends it
                cred = "%s:%s" % (urllib.parse.unquote(pu.username), urllib.parse.unquote(pu.password or ""))
                hdrs["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
            conn.set_tunnel(host, port, headers=hdrs)
        elif tls:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ssl or ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        path = (u.path.rstrip("/") + "/v1/sandboxes/%s/processes/%s/stream?offset=%d" % (_q(id), _q(pid), offset))
        try:
            conn.request("GET", path, headers={
                "User-Agent": "sandrouter-python/0.1.2", "Authorization": "Bearer " + self._key,
                "Connection": "Upgrade", "Upgrade": "websocket",
                "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key})
        except BaseException:
            conn.close()
            raise
        # Take the socket from the connection (TLS and any proxy tunnel are set
        # up) and read the response ourselves, so keep-alive rules never close it.
        sock, conn.sock = conn.sock, None
        try:
            resp = http.client.HTTPResponse(sock, method="GET")
            resp.begin()
            if resp.status != 101:
                raw = resp.read()
                msg = resp.reason or ""
                try:
                    msg = json.loads(raw).get("error") or msg
                except (ValueError, AttributeError):
                    pass
                err = _api_error(resp.status, str(msg), resp.getheader("Retry-After"))
                cast(Any, err)._retryable = resp.status == 503 or _edge_throttled(resp.status, raw)
                raise err
            want = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
            if resp.getheader("Sec-WebSocket-Accept") != want:
                raise SandrouterError(0, "process stream: bad WebSocket handshake")
        except BaseException:
            sock.close()
            raise
        # The response's buffered reader may already hold the first frames: read from it.
        rfile = resp.fp
        cast(Any, resp).fp = None  # resp must not close the reader on GC
        sock.settimeout(None)  # a quiet terminal is not an error; pings keep it alive
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return Terminal(sock, rfile, offset)

    def port_request(self, id: str, port: int, path: str = "/", method: str = "GET",
                     data: Optional[Union[str, bytes]] = None,
                     headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        """Calls an HTTP server on `port` (1024-65535) inside the sandbox.

        Returns (status, headers, body) of that server's response, any status;
        it does not raise on non-2xx. Not public: needs your API key."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        if not path.startswith("/"):
            path = "/" + path
        h = dict(headers or {})
        for attempt in range(self._retries + 1):
            req = urllib.request.Request("%s/v1/sandboxes/%s/ports/%d%s" % (self._base, _q(id), port, path),
                                         data=data, method=method, headers=h)
            req.add_unredirected_header("Authorization", "Bearer " + self._key)
            try:
                with self._opener.open(req, timeout=self._timeout) as resp:
                    return resp.status, dict(resp.headers.items()), resp.read()
            except urllib.error.HTTPError as e:
                status, hdrs, raw = e.code, dict(e.headers.items()), e.read()
            # The server's own response carries X-Sandrouter-Upstream. A 429
            # without it, and not the API's JSON, is the edge's per-IP throttle,
            # which rejected the request before Sandrouter saw it. Only GET, HEAD
            # and OPTIONS are repeated: a router without the marker (an older
            # BYOC install) would make an app's own 429 look the same, and
            # repeating those is harmless.
            relayed = any(k.lower() == UPSTREAM_HEADER.lower() for k in hdrs)
            if (relayed or method.upper() not in _SAFE_METHODS or not _edge_throttled(status, raw)
                    or attempt >= self._retries):
                return status, hdrs, raw
            _sleep(_retry_after(next((v for k, v in hdrs.items() if k.lower() == "retry-after"), None), attempt))
        raise AssertionError("unreachable")

    def fork(self, id: str, ttl_sec: Optional[int] = None, idempotency_key: Optional[str] = None,
             path: Optional[str] = None, wait_sec: Optional[int] = None) -> "Sandbox":
        """Copies sandbox id into a new sandbox (same image, size and network; the work
        directory copied, or path: absolute like /home/user/repo, or relative to
        /home/user). The copy counts toward your live-sandbox limit and is billed like
        any sandbox. Retries are safe: each call sends an
        Idempotency-Key, so a retried fork returns the first copy.

        wait_sec (0..600, default 60 server-side) bounds how long the copy may take to
        become ready; with it set, the call waits at least wait_sec + 120 s."""
        body = _fork_body(ttl_sec, path)
        timeout = None
        if wait_sec is not None:
            body["waitSec"] = wait_sec
            timeout = max(self._timeout, wait_sec + 120.0)
        key = idempotency_key or uuid.uuid4().hex
        raw = self._request("POST", "/v1/sandboxes/%s/fork" % _q(id), json.dumps(body).encode(),
                            "application/json", {"Idempotency-Key": key}, timeout=timeout)
        return Sandbox(self, json.loads(raw))

    def save_volume(self, id: str, name: str, exclude: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        """Saves the sandbox's /home/user as volume name (replaces an older one).

        exclude: globs to leave out. One with no "/" matches a base name at
        any depth ("node_modules", "*.log"); one with a "/" matches the path
        under /home/user (".cache/pip"). Excluded directories are skipped whole.
        """
        path = "/v1/sandboxes/%s/volumes/%s" % (_q(id), _q(name))
        if isinstance(exclude, str):
            exclude = [exclude]  # a bare string would iterate per character
        if exclude:
            path += "?" + urllib.parse.urlencode([("exclude", e) for e in exclude])
        return self._json("POST", path)

    def restore_volume(self, id: str, name: str) -> None:
        """Unpacks volume name into /home/user (same-named files are overwritten)."""
        self._request("POST", "/v1/sandboxes/%s/volumes/%s/restore" % (_q(id), _q(name)))

    def list_volumes(self) -> List[Dict[str, Any]]:
        return self._json("GET", "/v1/volumes")["volumes"]

    def delete_volume(self, name: str) -> None:
        self._request("DELETE", "/v1/volumes/" + _q(name))

    def start_app(
        self,
        processes: List[Any],
        port: int,
        files: Optional[Dict[str, str]] = None,
        archive: Optional[bytes] = None,
        archive_path: Optional[str] = None,
        setup: Optional[List[Any]] = None,
        setup_timeout_sec: Optional[int] = None,
        health_path: Optional[str] = None,
        health_timeout_sec: Optional[int] = None,
        preview: bool = False,
        keep_on_failure: bool = False,
        **create: Any,
    ) -> "App":
        """Starts a web app in one call (POST /v1/apps) and returns once it is healthy.

        Creates a sandbox (keyword arguments are create options: image, ttl_sec,
        memory_mib, network ...), writes `files` (absolute path -> text) and/or
        extracts `archive` (tar.gz bytes, at most 6 MiB) into `archive_path`,
        runs `setup` commands to completion (each at most `setup_timeout_sec`, default 900), starts `processes` in the
        background, and waits until `port` answers 2xx/3xx on `health_path`
        (default "/", at most `health_timeout_sec`, default 60). Each process or
        setup entry is an argv list or {"cmd": [...], "cwd": ..., "env": {...}}.
        app.url needs your API key; preview=True also returns a public
        app.preview_url (anyone with it reaches the port). If a step fails, the
        sandbox is deleted (unless keep_on_failure) and the error names the step.
        """
        def norm(entries: Optional[List[Any]]) -> List[Dict[str, Any]]:
            return [e if isinstance(e, dict) else {"cmd": list(e)} for e in (entries or [])]

        body: Dict[str, Any] = {"processes": norm(processes), "port": port, "preview": preview,
                                "keepOnFailure": keep_on_failure}
        if create:
            names = {"memory_mib": "memoryMiB", "disk_mib": "diskMiB"}
            sb: Dict[str, Any] = {names.get(k, _camel(k)): v for k, v in create.items() if v is not None}
            net: Any = sb.get("network")
            if isinstance(net, (list, tuple)):
                sb["network"] = {"allow": [str(h) for h in cast(List[Any], net)]}
            if sb.pop("internet", False):
                if sb.get("network") is not None or sb.get("secrets") or sb.get("strict"):
                    raise ValueError("internet=True cannot be combined with network, strict or secrets")
                sb["network"] = {"internet": True}
            body["sandbox"] = sb
        if files:
            body["files"] = files
        if archive is not None:
            _check_size(archive, 6 << 20, "archive too large for start_app: at most 6 MiB (use upload_archive for up to 256 MiB)")
            body["archive"] = base64.b64encode(archive).decode()
            if archive_path:
                body["archivePath"] = archive_path
        if setup:
            body["setup"] = norm(setup)
        if setup_timeout_sec:
            body["setupTimeoutSec"] = setup_timeout_sec
        health: Dict[str, Any] = {}
        if health_path:
            health["path"] = health_path
        if health_timeout_sec:
            health["timeoutSec"] = health_timeout_sec
        if health:
            body["health"] = health
        out = self._json("POST", "/v1/apps", body)
        return App(Sandbox(self, out["sandbox"]), out)

    def open_preview(self, id: str, port: int) -> "Preview":
        """A public HTTPS URL for `port` (any account; 1 GiB/day per sandbox free, 20 GiB paid): {"url", "port", "expiresAt"}.
        Share it like a password."""
        return Preview(self._json("POST", "/v1/sandboxes/%s/previews" % _q(id), {"port": port}))

    def close_previews(self, id: str) -> None:
        """Revokes every preview URL of the sandbox."""
        self._request("DELETE", "/v1/sandboxes/%s/previews" % _q(id))

    def open_live_view(self, id: str, mode: str = "view", ttl_sec: Optional[int] = None) -> Dict[str, Any]:
        """A sign-in link to watch ("view") or drive ("control") a desktop or browser sandbox's screen:
        {"url", "mode", "port", "expiresAt", "keyId", "note"}. Anyone with the url can use it until
        expiresAt: share it like a password. ttl_sec: 60-3600 (default 900), never past the sandbox's
        expiry. Revoke early with revoke_scoped_key(id, keyId). Needs an account key, not a scoped key."""
        body: Dict[str, Any] = {"mode": mode}
        if ttl_sec is not None:
            body["ttlSec"] = ttl_sec
        return self._json("POST", "/v1/sandboxes/%s/liveview" % _q(id), body)

    def create_scoped_key(self, id: str, access: str = "full", name: Optional[str] = None,
                          ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        """An API key that reaches only this sandbox: {"secret", "sandboxId", "access", "key"}.

        access: "full" (exec, files, processes, ports; never delete, fork, lifetime or public previews),
        "read" (GET only, including downloading every file, but not the port proxy) or "ports" (the port proxy only).
        Anything else with it gets 403.
        ttl_seconds: optional expiry (up to 30 days). The secret is returned only here."""
        body: Dict[str, Any] = {"access": access}
        if name is not None:
            body["name"] = name
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        return self._json("POST", "/v1/sandboxes/%s/keys" % _q(id), body)

    def list_scoped_keys(self, id: str) -> List[Dict[str, Any]]:
        """The active keys limited to this sandbox, oldest first: id, name, prefix, access,
        expiresAt (when set) and lastUsedAt. Never the secret. Needs a full, unscoped key."""
        return self._json("GET", "/v1/sandboxes/%s/keys" % _q(id))["keys"]

    def revoke_scoped_key(self, id: str, key_id: str) -> None:
        """Revokes a key limited to this sandbox (k["key"]["id"] from k = create_scoped_key(...), or id from
        list_scoped_keys). It stops working within 30 s. Revoking twice is fine; an id that is not
        a scoped key of this sandbox raises a 404 error. Needs a full, unscoped key."""
        self._request("DELETE", "/v1/sandboxes/%s/keys/%s" % (_q(id), _q(key_id)))

    def publish(self, id: str, name: str, command: str, port: int,
                env: Optional[Dict[str, str]] = None, access: Optional[str] = None,
                internet: bool = False) -> Dict[str, Any]:
        """Turns sandbox id into an always-on app: snapshots /home/user, then runs command
        (/bin/sh -c in /home/user) under a controller that restarts it, at
        the returned "url" ({"id": "app_...", "name", "host", "url", "port", "revision",
        "status"}; url is "https://<host>.app.sandrouter.ai/", missing when the deployment
        has no app domain configured; host is only the DNS label
        "<name>-<acct6>").
        Publish is an upsert on name: publishing the same name again makes a new revision.
        name: ^[a-z][a-z0-9-]{0,49}[a-z0-9]$. port: 1024-65535, where command listens (it must
        already listen in the sandbox, else 400 app_port_not_listening).
        env: the app's environment, stored as a secret, never returned, replaced in full on every
        publish (the sandbox's own env is not copied). access: "public" (the default).
        internet: direct public internet for the app (network.internet: same rules, caps and
        metering as a sandbox's); without it the app has no egress. Replaced on every publish.
        Accounts that have bought credit only (402 otherwise). Billed per second while it runs;
        a stopped app pays for its disk only."""
        body: Dict[str, Any] = {"name": name, "command": command, "port": port}
        if env:
            body["env"] = env
        if access is not None:
            body["access"] = access
        if internet:
            body["network"] = {"internet": True}
        return self._json("POST", "/v1/sandboxes/%s/publish" % _q(id), body, timeout=max(self._timeout, 900))

    def list_hosted_apps(self) -> List[Dict[str, Any]]:
        """Your always-on apps (made by publish). Not the temporary apps of start_app."""
        return self._json("GET", "/v1/hosted-apps")["apps"]

    def get_hosted_app(self, app_id: str) -> Dict[str, Any]:
        """One app: id, name, host, port, revision, status ("starting", "running" or "stopped"),
        and deletes_at while it is stopped for lack of credit."""
        return self._json("GET", "/v1/hosted-apps/" + _q(app_id))

    def wait_hosted_app(self, app_id: str, status: str = "running", timeout_sec: float = 600) -> Dict[str, Any]:
        """Polls get_hosted_app until the app has status; TimeoutError after timeout_sec."""
        deadline = time.monotonic() + timeout_sec
        while True:
            app = self.get_hosted_app(app_id)
            if app.get("status") == status:
                return app
            if time.monotonic() >= deadline:
                raise TimeoutError("app %s is %s, not %s, after %ss" % (app_id, app.get("status"), status, timeout_sec))
            time.sleep(2)

    def stop_hosted_app(self, app_id: str) -> Dict[str, Any]:
        """Stops the app (no process, URL answers a starting page); its disk is kept and billed."""
        return self._json("POST", "/v1/hosted-apps/%s/stop" % _q(app_id))

    def start_hosted_app(self, app_id: str) -> Dict[str, Any]:
        """Starts a stopped app again with the same disk. 402 at zero credit."""
        return self._json("POST", "/v1/hosted-apps/%s/start" % _q(app_id))

    def delete_hosted_app(self, app_id: str) -> None:
        """Deletes the app, its disk and its env. The name is free again."""
        self._request("DELETE", "/v1/hosted-apps/" + _q(app_id))

    def hosted_app_logs(self, app_id: str, tail: Optional[int] = None) -> str:
        """The app's last log lines (tail: 1..2000, default 200), as one string."""
        path = "/v1/hosted-apps/%s/logs" % _q(app_id)
        if tail is not None:
            path += "?tail=%d" % tail
        return self._json("GET", path)["logs"]

    def set_ttl(self, id: str, ttl_sec: int) -> Dict[str, Any]:
        """Sets the sandbox to expire ttl_sec from now (Sandrouter sandboxes; free credit: at most 1 h from creation)."""
        return self._json("PATCH", "/v1/sandboxes/" + _q(id), {"ttlSec": ttl_sec})

    def sandbox_events(self, id: str, before: Optional[Sequence[int]] = None) -> Iterator[Dict[str, Any]]:
        """Yields a sandbox's lifetime events (GET /v1/sandboxes/{id}/events,
        server-sent events), so you hear before it expires. Each is a dict with
        "type" and the event's fields: "sandbox" {id, expiresAt} first, "ttl"
        {id, expiresAt} when the expiry moves, "expiring" {id, expiresAt,
        secondsLeft} once per lead time, then "expired" {id, expiresAt} or
        "deleted" {id, reason}, and the iterator ends. before lists the lead
        times in seconds (up to 5, each 1 to 86400; default 300 and 60).

        The server ends a stream every 14 minutes ("reconnect"); the next one is
        opened at once, and a stream that drops is reopened too (up to 3 times in
        a row without news, then it raises). A new stream's "sandbox" event is not
        yielded again (it comes as "ttl" if the expiry moved meanwhile), and an
        "expiring" for a lead time already yielded for the same expiresAt (the one
        a new stream repeats) is skipped. HTTP errors raise at the call."""
        return _sandbox_events(self._sandbox_events_open(id, before), before,
                               lambda: self._sandbox_events_open(id, before))

    def _sandbox_events_open(self, id: str, before: Optional[Sequence[int]] = None) -> Any:
        q = "?before=" + ",".join(str(int(l)) for l in before) if before else ""
        return self._open("GET", "/v1/sandboxes/%s/events%s" % (_q(id), q))

    def pause(self, id: str, wait: bool = False) -> Dict[str, Any]:
        """Snapshots a pausable sandbox's memory and processes and stops it (create(pausable=True)).
        Returns at once with state "pausing"; wait_state(id, "paused") waits for the end, or pass
        wait=True to have the server answer once it is paused (no polling; Quicksand provider).
        Pausing a pausing or paused sandbox is a no-op. 400 if the sandbox is not pausable or
        the server has pause disabled, 409 (ConflictError) if it is not ready, 501 on providers
        without pause."""
        return self._json("POST", "/v1/sandboxes/%s/pause%s" % (_q(id), "?wait=1" if wait else ""))

    def resume(self, id: str, wait: bool = False) -> Dict[str, Any]:
        """Restores a paused sandbox with its memory and processes. Returns at once with state
        "resuming"; wait_state(id, "ready") waits for the end, or pass wait=True to have the server
        answer once it is ready (no polling, so no backoff delay; Quicksand provider). On a sandbox that is already
        resuming or ready it returns the sandbox unchanged; 409 (ConflictError) in any other
        state that is not paused. If the snapshot can't be restored the sandbox ends "failed"
        with a message starting "resume_cold"."""
        return self._json("POST", "/v1/sandboxes/%s/resume%s" % (_q(id), "?wait=1" if wait else ""))

    def wait_state(self, id: str, state: str, timeout_sec: float = 300) -> Dict[str, Any]:
        """Polls the sandbox until its state is state, and returns it: every 50 ms for the first
        2 s (a resume or pause usually settles in under a second), then backing off from 0.25 s
        up to 2 s.
        Raises SandboxNotReadyError if the sandbox becomes "failed" (unless state is "failed"),
        PauseFailedError if state is "paused" and the sandbox is back at "ready" (its checkpoint
        failed; it is still running), and TimeoutError after timeout_sec."""
        start = time.monotonic()
        deadline = start + timeout_sec
        poll = 0.25
        saw_pausing = False
        while True:
            info = self.get(id)
            got = info.get("state")
            if got == state:
                return info
            if got == "failed":
                raise SandboxNotReadyError(id, str(info.get("provider")), "failed", state, str(info.get("message") or ""))
            if got == "pausing":
                saw_pausing = True
            if state == "paused" and got == "ready" and (saw_pausing or time.monotonic() - start >= _PAUSE_STALE_SEC):
                raise PauseFailedError(id, str(info.get("provider")))
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("sandbox %s is %s, not %s, after %gs" % (id, got, state, timeout_sec))
            if time.monotonic() - start < _WAIT_FAST_SEC:
                # Fast phase: a 0.25 s backoff saw w02 resumes ~450 ms after the
                # sandbox was ready (bench-4, round e, 12-26).
                _sleep(min(_WAIT_FAST_POLL, left))
                continue
            _sleep(min(poll, left))  # cancel-aware: an aio cancel stops this poll loop
            poll = min(poll * 2, 2.0)

    def list_files(self, id: str, path: str) -> List[Dict[str, Any]]:
        """Lists a directory: [{"name", "path", "size", "mode", "isDir", "modTime"}, ...]."""
        return self._json("GET", _files(id, path) + "&list=1")["entries"]

    def delete_file(self, id: str, path: str, recursive: bool = False) -> None:
        self._request("DELETE", _files(id, path) + ("&recursive=1" if recursive else ""))

    def mkdir(self, id: str, path: str) -> None:
        """Creates a directory and its parents."""
        self._request("POST", "/v1/sandboxes/%s/files/mkdir?path=%s" % (_q(id), urllib.parse.quote(path, safe="")))

    def download_archive(self, id: str, path: str) -> bytes:
        """A directory as tar.gz bytes."""
        return self._request("GET", "/v1/sandboxes/%s/archive?path=%s" % (_q(id), urllib.parse.quote(path, safe="")))

    def upload_archive(self, id: str, path: str, tgz: bytes) -> Dict[str, Any]:
        """Unpacks tar.gz bytes into path (at most 256 MiB). Returns {"bytes", "entries"}."""
        _check_size(tgz, MAX_ARCHIVE_BYTES, "request too large: at most 256 MiB")
        raw = self._request("PUT", "/v1/sandboxes/%s/archive?path=%s" % (_q(id), urllib.parse.quote(path, safe="")),
                            tgz, "application/gzip")
        return json.loads(raw)

    def read_file(self, id: str, path: str) -> bytes:
        return self._request("GET", _files(id, path))

    def write_file(self, id: str, path: str, data: Union[str, bytes]) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        _check_size(data, MAX_FILE_BYTES, "file too large: at most 1024 MiB per file")
        self._request("PUT", _files(id, path), data, "application/octet-stream", idempotent=True)

    # large files: the API takes at most 1 GiB per file request, so bigger files
    # go up and down in parts, joined or cut inside the sandbox.

    def upload_file(self, id: str, src: Union[str, "os.PathLike[str]", IO[bytes]], path: str,
                    part_mib: int = 32, concurrency: int = 4) -> Dict[str, Any]:
        """Copies a local file (a path, or a binary file object) of any size to path
        in the sandbox. Files over part_mib go in parts, concurrency at a time, so
        memory stays near (concurrency + 1) * part_mib MiB, into a temporary file
        next to path. Where the router and sandbox support offset writes, each part
        is written in place (no join step). Otherwise each window of parts is
        sha256-checked and appended to the temporary file while the next window
        uploads (extra sandbox disk: two windows of parts). When the size matches,
        it is renamed to path (the old file stays until then).
        Returns {"bytes", "sha256"} (sha256 of the whole file)."""
        part = _part_bytes(part_mib)
        if concurrency < 1:
            raise ValueError("upload_file: concurrency must be >= 1")
        f, own = (open(src, "rb"), True) if isinstance(src, (str, os.PathLike)) else (src, False)
        try:
            h = hashlib.sha256()
            chunk = f.read(part)
            h.update(chunk)
            total = len(chunk)
            if len(chunk) < part:  # fits in one request
                self.write_file(id, path, chunk)
                return {"bytes": total, "sha256": h.hexdigest()}
            tmp = "%s.sr-upload-%s" % (path, uuid.uuid4().hex[:12])
            parts = tmp + ".parts"

            def append(names: List[str], sums: List[str]) -> None:
                # Checks each part's sha256, then appends the window in order.
                out = _sums(self._sh(id, 't="$1"; shift; for p; do sha256sum < "$p" || exit 1; done; '
                                     'cat "$@" >> "$t" && rm -f "$@"', tmp, *names, timeout_sec=1800).stdout)
                if out != sums:
                    raise SandrouterError(0, "upload_file: sha256 mismatch in a part of %s" % path)

            try:
                # An empty in-place write creates tmp and probes for offset writes.
                if self._write_file_at(id, tmp, 0, b""):
                    total = self._upload_at(id, tmp, chunk, f, h, part, concurrency)
                    return self._finish_upload(id, tmp, path, total, h)
                self._sh(id, 'rm -f "$1" && mkdir -p "$2"', tmp, parts)
                idx = 0
                put = _inherit_cancel(self.write_file)
                with ThreadPoolExecutor(concurrency) as ex, ThreadPoolExecutor(1) as appender:
                    pending: Optional["Future[None]"] = None
                    while chunk:
                        _check_cancel()
                        names: List[str] = []
                        sums: List[str] = []
                        futs: List["Future[None]"] = []
                        while chunk and len(names) < concurrency:
                            name = "%s/%08d" % (parts, idx)
                            idx += 1
                            names.append(name)
                            sums.append(hashlib.sha256(chunk).hexdigest())
                            futs.append(ex.submit(put, id, name, chunk))
                            chunk = f.read(part)
                            h.update(chunk)
                            total += len(chunk)
                        for fu in futs:
                            fu.result()
                        if pending is not None:
                            pending.result()  # appends stay in order
                        pending = appender.submit(_inherit_cancel(append), names, sums)
                    if pending is not None:
                        pending.result()
                return self._finish_upload(id, tmp, path, total, h)
            finally:
                with _Uncancellable():
                    try:
                        self._sh(id, 'rm -rf "$1" "$2"', parts, tmp)
                    except Exception:
                        pass  # best effort: the sandbox may be gone
        finally:
            if own:
                f.close()

    def _write_file_at(self, id: str, path: str, offset: int, data: bytes) -> bool:
        """Writes data in place at byte offset of path (PUT ?offset=N). False when
        the server did not confirm it: a 501 (provider or sandbox agent without
        offset writes) or a router that ignored offset (it replaced the file)."""
        _check_size(data, MAX_FILE_BYTES, "file too large: at most 1024 MiB per file")
        try:
            raw = self._request("PUT", _files(id, path) + "&offset=%d" % offset, data, "application/octet-stream",
                                idempotent=True)
        except UnsupportedError:
            return False
        try:
            return json.loads(raw).get("offset") == offset
        except (ValueError, AttributeError):
            return False

    def _upload_at(self, id: str, tmp: str, chunk: bytes, f: IO[bytes], h: Any, part: int, concurrency: int) -> int:
        # Writes chunk and the rest of f in place into tmp, concurrency parts at a
        # time, reading ahead one part. After an error no new part starts, but parts
        # in flight finish, so none lands after clean-up. Returns the bytes sent.
        def put(off: int, b: bytes) -> None:
            if not self._write_file_at(id, tmp, off, b):
                raise SandrouterError(0, "upload_file: in-place write at %d not confirmed" % off)

        put = _inherit_cancel(put)
        off = 0
        inflight: Set["Future[None]"] = set()
        with ThreadPoolExecutor(concurrency) as ex:
            try:
                while chunk:
                    _check_cancel()
                    if len(inflight) >= concurrency:
                        done, inflight = wait(inflight, return_when=FIRST_COMPLETED)
                        for fu in done:
                            fu.result()
                    inflight.add(ex.submit(put, off, chunk))
                    off += len(chunk)
                    chunk = f.read(part)
                    h.update(chunk)
            finally:
                wait(inflight)
            for fu in inflight:
                fu.result()
        return off

    def _finish_upload(self, id: str, tmp: str, path: str, total: int, h: Any) -> Dict[str, Any]:
        # Checks tmp's size and renames it to path, in one command.
        got = self._sh(id, 's=$(stat -c %s "$1") || exit 1; [ "$s" = "$3" ] || { echo "$s"; exit 0; }; mv -f "$1" "$2"',
                       tmp, path, str(total)).stdout.strip()
        if got:
            raise SandrouterError(0, "upload_file: %s has %s bytes in the sandbox, sent %d" % (path, got, total))
        return {"bytes": total, "sha256": h.hexdigest()}

    def download_file(self, id: str, path: str, dst: Union[str, "os.PathLike[str]", IO[bytes]],
                      part_mib: int = 32, concurrency: int = 4) -> Dict[str, Any]:
        """Copies a sandbox file of any size to a local path (written to dst.part,
        renamed when complete) or a binary file object. Files over part_mib are cut
        into parts inside the sandbox (next to path, or under $HOME if that
        directory is read-only), each sha256-checked, and fetched concurrency at
        a time while the next window is cut. Don't rewrite the file meanwhile: only
        a size change is detected. Returns
        {"bytes", "sha256"} (sha256 of the whole file, computed locally)."""
        part = _part_bytes(part_mib)
        if concurrency < 1:
            raise ValueError("download_file: concurrency must be >= 1")
        size = int(self._sh(id, 'stat -c %s "$1"', path).stdout.strip())
        own = isinstance(dst, (str, os.PathLike))
        tmp_local = os.fspath(dst) + ".part" if own else ""  # type: ignore[arg-type]
        f: IO[bytes] = open(tmp_local, "wb") if own else dst  # type: ignore[assignment]
        h = hashlib.sha256()
        written = 0
        try:
            if size <= part:
                data = self.read_file(id, path)
                f.write(data)
                h.update(data)
                written = len(data)
            else:
                tag = uuid.uuid4().hex[:12]
                # Parts go next to path; if that directory is read-only, under $HOME.
                parts = self._sh(id, 'if mkdir -p "$1" 2>/dev/null; then echo "$1"; '
                                     'else d="${HOME:-/home/user}/.sr-download-$2"; mkdir -p "$d" && echo "$d"; fi',
                                 "%s.sr-download-%s" % (path, tag), tag).stdout.strip()
                n = (size + part - 1) // part
                mib = part >> 20
                windows = [list(range(s, min(s + concurrency, n))) for s in range(0, n, concurrency)]

                def cut(idxs: List[int]) -> Tuple[List[str], List[str]]:
                    # Cuts one window of parts with dd and returns (names, sha256s).
                    names = ["%s/%08d" % (parts, i) for i in idxs]
                    script = "; ".join('dd if="$1" of="$%d" bs=1M skip=%d count=%d status=none || exit 1'
                                       % (k + 2, i * mib, mib) for k, i in enumerate(idxs))
                    out = self._sh(id, script + '; shift; for p; do sha256sum < "$p" || exit 1; done',
                                   path, *names, timeout_sec=1800).stdout
                    return names, _sums(out)

                def get(nm: str) -> bytes:
                    return self.read_file(id, nm)

                cut_c, get_c = _inherit_cancel(cut), _inherit_cancel(get)
                try:
                    with ThreadPoolExecutor(concurrency) as ex, ThreadPoolExecutor(1) as cutter:
                        nxt = cutter.submit(cut_c, windows[0])
                        for w in range(len(windows)):
                            _check_cancel()
                            names, sums = nxt.result()
                            if w + 1 < len(windows):
                                nxt = cutter.submit(cut_c, windows[w + 1])  # cut ahead while fetching
                            for data, want in zip(ex.map(get_c, names), sums):
                                if hashlib.sha256(data).hexdigest() != want:
                                    raise SandrouterError(0, "download_file: sha256 mismatch in a part of %s" % path)
                                f.write(data)
                                h.update(data)
                                written += len(data)
                            self._sh(id, 'rm -f "$@"', *names)
                finally:
                    with _Uncancellable():
                        try:
                            self._sh(id, 'rm -rf "$1"', parts)
                        except Exception:
                            pass
            if written != size:
                raise SandrouterError(0, "download_file: %s size changed while reading (%d of %d bytes)" % (path, written, size))
        except BaseException:
            if own:
                f.close()
                try:
                    os.remove(tmp_local)
                except OSError:
                    pass
            raise
        if own:
            f.close()
            os.replace(tmp_local, os.fspath(dst))  # type: ignore[arg-type]
        return {"bytes": size, "sha256": h.hexdigest()}

    def _sh(self, id: str, script: str, *args: str, timeout_sec: Optional[int] = None) -> ExecResult:
        # Runs script with args as $1.. (no quoting needed); raises if it fails.
        r = self.exec(id, ["sh", "-c", script, "sh"] + list(args), timeout_sec=timeout_sec)
        if not r.ok:
            raise SandrouterError(0, "sandbox command failed (exit %s): %s" % (r.exit_code, (r.stderr or r.error or "").strip()[:500]))
        return r

    def providers(self) -> List[str]:
        """Providers this API serves."""
        return self._json("GET", "/v1/providers")["providers"]

    def billing(self, month: Optional[str] = None) -> Dict[str, Any]:
        """Your account's month summary, as in the dashboard: balances, totals by
        kind (micro-dollars), the 10 costliest sandboxes, and for team plans the
        plan and the invoice so far (cents). `month` is "YYYY-MM" (default: the
        current UTC month). Totals are signed ledger sums: usage and refunds are
        negative; topSandboxes[].usageMicros is the (positive) cost."""
        path = "/v1/billing" if month is None else "/v1/billing?month=" + _q(month)
        return self._json("GET", path)

    def account(self) -> Dict[str, Any]:
        """The account this key belongs to: {"id": "usr_..."}.
        Needs the account's main key (a scoped key gets 403)."""
        return self._json("GET", "/v1/account")

    def delete_account(self, confirm: str, forfeit_credit: bool = False) -> None:
        """Deletes the account for good. This cannot be undone. It destroys every
        sandbox, hosted app and volume, revokes every key (this client's too)
        and erases the account's personal data. `confirm` must be the account id
        (see account()); a missing or wrong id gets 400. Unused bought credit
        gets 409 unless forfeit_credit is True; free credit is forfeited.
        The owner of a team that still has other members gets 409.
        Needs the account's main key; a scoped key gets 403."""
        body: Dict[str, Any] = {"confirm": confirm}
        if forfeit_credit:
            body["forfeit_credit"] = True
        self._json("DELETE", "/v1/account", body)

    # transport

    def _json(self, method: str, path: str, body: Any = None, timeout: Optional[float] = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        raw = self._request(method, path, data, None if data is None else "application/json", timeout=timeout)
        return json.loads(raw) if raw else None

    def _request(self, method: str, path: str, data: Optional[bytes] = None, ctype: Optional[str] = None,
                 extra: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
                 idempotent: bool = False) -> bytes:
        """timeout (seconds per socket operation) overrides the client's for this call.
        idempotent: the call may be sent again (a file PUT writes the same bytes to
        the same place), so a dropped connection or a 502 is retried as for a GET."""
        if self._pool is None:
            with self._open(method, path, data, ctype, extra, timeout, idempotent) as resp:
                return resp.read()
        headers = {"User-Agent": "sandrouter-python/0.1.2", "Authorization": "Bearer " + self._key}
        headers.update(extra or {})
        if ctype:
            headers["Content-Type"] = ctype
        # Safe to repeat after a dropped connection: reads, creates with a key, and
        # file writes (idempotent). Anything else (e.g. exec) is never sent twice.
        retry_network = method == "GET" or "Idempotency-Key" in headers or idempotent
        attempt = 0
        while True:
            try:
                status, reason, rh, raw = self._pool.do(method, path, data, headers, timeout)
            except (OSError, http.client.HTTPException):
                if retry_network and attempt < self._retries:
                    _sleep(_backoff(attempt))
                    attempt += 1
                    continue
                raise
            if 200 <= status < 300:
                return raw
            if (status == 503 or _edge_throttled(status, raw) or (idempotent and status == 502)) \
                    and attempt < self._retries:
                _sleep(_retry_after(rh.get("Retry-After"), attempt))
                attempt += 1
                continue
            msg = reason or ""
            try:
                msg = json.loads(raw).get("error") or msg
            except (ValueError, AttributeError):
                pass
            raise _api_error(status, str(msg), rh.get("Retry-After"))

    def _open(self, method: str, path: str, data: Optional[bytes] = None, ctype: Optional[str] = None,
              extra: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
              idempotent: bool = False) -> Any:
        """The live response (caller closes it); same retries and errors as _request."""
        headers = {"User-Agent": "sandrouter-python/0.1.2"}
        headers.update(extra or {})
        # Safe to repeat after a dropped connection: reads, creates with a key, file writes.
        retry_network = method == "GET" or "Idempotency-Key" in headers or idempotent
        if ctype:
            headers["Content-Type"] = ctype
        attempt = 0
        while True:
            req = urllib.request.Request(self._base + path, data=data, method=method, headers=headers)
            # Unredirected: never copied to a redirect target (and redirects are refused).
            req.add_unredirected_header("Authorization", "Bearer " + self._key)
            try:
                return self._opener.open(req, timeout=self._timeout if timeout is None else timeout)
            except urllib.error.HTTPError as e:  # before URLError: HTTPError is a URLError
                raw = e.read()
                if (e.code == 503 or _edge_throttled(e.code, raw) or (idempotent and e.code == 502)) \
                        and attempt < self._retries:
                    _sleep(_retry_after(e.headers.get("Retry-After"), attempt))
                    attempt += 1
                    continue
                msg = e.reason or ""
                try:
                    msg = json.loads(raw).get("error") or msg
                except (ValueError, AttributeError):
                    pass
                raise _api_error(e.code, str(msg), e.headers.get("Retry-After")) from None
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                if retry_network and attempt < self._retries:
                    _sleep(_backoff(attempt))
                    attempt += 1
                    continue
                raise


# The program a Kernel runs in the sandbox (python3 -u -c ...). Protocol:
# stdin carries "<id> <nbytes>\n" (id: 1, 2, ...; a repeat is skipped) then nbytes of UTF-8 code; stdout carries
# one ASCII JSON line per cell, prefixed with KERNEL_MARK. Everything else on
# stdout (e.g. from a subprocess the cell starts) is ignored by the client.
KERNEL_MARK = "\x1eSRK "
_KERNEL_DRIVER = r"""
import ast, contextlib, io, json, sys, traceback
ns = {"__name__": "__main__"}
last = 0
inp, out, LIM = sys.stdin.buffer, sys.__stdout__, 1 << 20
def cut(s):
    return (s[:LIM], True) if len(s) > LIM else (s, False)
def cell(src):
    o, e, val, err = io.StringIO(), io.StringIO(), None, None
    try:
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            tree = ast.parse(src, "<cell>", "exec")
            last = None
            if tree.body and isinstance(tree.body[-1], ast.Expr):
                last = ast.Expression(tree.body.pop().value)
            exec(compile(tree, "<cell>", "exec"), ns)
            if last is not None:
                v = eval(compile(last, "<cell>", "eval"), ns)
                if v is not None:
                    val = repr(v)
    except BaseException as x:
        err = {"name": type(x).__name__, "message": str(x), "traceback": traceback.format_exc()}
    return o.getvalue(), e.getvalue(), val, err
while True:
    try:
        h = inp.readline()
        if not h:
            break
        rid, n = h.split()
        src = inp.read(int(n)).decode("utf-8", "replace")
        if int(rid) <= last:
            continue  # a retried write: already ran
        last = int(rid)
        so, se, val, err = cell(src)
        (so, t1), (se, t2) = cut(so), cut(se)
        if val is not None:
            val = cut(val)[0]
        r = {"id": rid.decode(), "stdout": so, "stderr": se, "value": val, "error": err, "truncated": t1 or t2}
        out.write("\x1eSRK " + json.dumps(r) + "\n")
        out.flush()
    except KeyboardInterrupt:
        continue
"""


class KernelResult:
    """Result of Kernel.run. An exception in the code is a result (error), not a raise."""

    def __init__(self, d: Dict[str, Any]):
        self.stdout: str = d.get("stdout") or ""
        self.stderr: str = d.get("stderr") or ""
        self.value: Optional[str] = d.get("value")  # repr() of a final expression, like a notebook
        self.error: Optional[Dict[str, str]] = d.get("error")  # {"name", "message", "traceback"}
        self.truncated: bool = bool(d.get("truncated"))  # stdout/stderr cut at 1 MiB each

    @property
    def ok(self) -> bool:
        return self.error is None

    def __repr__(self) -> str:
        return "KernelResult(ok=%r, value=%r, stdout=%r)" % (self.ok, self.value, self.stdout[:200])


class Kernel:
    """A warm Python interpreter inside one sandbox, like a notebook kernel.

    Imports and variables persist between run() calls, so a call costs about
    one API round trip (~12-13 ms measured) instead of a fresh process
    (~100-400 ms, depending on the imports). State is per kernel and per
    sandbox: never share a kernel between users. Sandrouter sandboxes only (it uses background processes).
    """

    def __init__(self, sandbox: "Sandbox", python: str = "python3",
                 env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None):
        self._sbx = sandbox
        p = sandbox.start_process([python, "-u", "-c", _KERNEL_DRIVER], env=env, cwd=cwd, stdin=True)
        self.pid: str = p["pid"]
        self._offset = 0
        self._buf = ""
        self._events: Optional[Iterator[Dict[str, Any]]] = None
        self._n = 0
        self._err_tail = ""
        self._conn: Optional[http.client.HTTPConnection] = None
        self.closed = False

    def run(self, code: str) -> KernelResult:
        """Runs code in the kernel; returns stdout, stderr, the final expression's repr and any error."""
        if self.closed:
            raise SandrouterError(0, "kernel is closed")
        self._n += 1
        rid = str(self._n)
        data = code.encode("utf-8")
        self._write(("%s %d\n" % (rid, len(data))).encode() + data)
        while True:
            line = self._line()
            if not line.startswith(KERNEL_MARK):
                continue
            d = json.loads(line[len(KERNEL_MARK):])
            if d.get("id") == rid:
                return KernelResult(d)

    def interrupt(self) -> None:
        """Interrupts the running cell (KeyboardInterrupt); the kernel and its state survive."""
        self._sbx.kill(self.pid, "INT")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        if self._events is not None:
            self._events.close()  # type: ignore[attr-defined]  # a generator: closes the HTTP stream
            self._events = None
        if self.closed:
            return
        self.closed = True
        try:
            self._sbx.kill(self.pid, "KILL")
        except SandrouterError as e:
            if not e.not_found:
                raise

    def __enter__(self) -> "Kernel":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _write(self, data: bytes) -> None:
        # stdin goes over one kept-alive connection: a new TLS handshake per
        # call would cost more than the call itself. Resending after a dropped
        # connection is safe because the driver skips an id it has run.
        c = self._sbx._c
        u = urllib.parse.urlsplit(c._base)
        path = "%s/v1/sandboxes/%s/processes/%s/stdin" % (u.path, _q(self._sbx.id), _q(self.pid))
        headers = {"Authorization": "Bearer " + c._key, "Content-Type": "application/octet-stream",
                   "User-Agent": "sandrouter-python/0.1.2"}
        for attempt in range(3):
            try:
                if self._conn is None:
                    if u.scheme == "https":
                        self._conn = http.client.HTTPSConnection(u.netloc, timeout=c._timeout, context=c._ssl)
                    else:
                        self._conn = http.client.HTTPConnection(u.netloc, timeout=c._timeout)
                self._conn.request("POST", path, body=data, headers=headers)
                resp = self._conn.getresponse()
                raw = resp.read()
            except (OSError, http.client.HTTPException):
                if self._conn is not None:
                    self._conn.close()
                self._conn = None
                if attempt == 2:
                    raise
                time.sleep(0.1 * (attempt + 1))
                continue
            if resp.status // 100 == 2:
                return
            msg = resp.reason or ""
            try:
                msg = json.loads(raw).get("error") or msg
            except (ValueError, AttributeError):
                pass
            if resp.status == 503 and attempt < 2:
                time.sleep(0.2 * (attempt + 1))
                continue
            raise _api_error(resp.status, str(msg), resp.getheader("Retry-After"))

    def _line(self) -> str:
        # One output stream is kept open across calls; it is reopened from the
        # last offset if it drops (a GET, so always safe to repeat).
        while "\n" not in self._buf:
            if self._events is None:
                self._events = self._sbx.process_output(self.pid, offset=self._offset, follow=True)
            try:
                ev = next(self._events)
            except (StopIteration, OSError, ValueError):
                self._events = None
                time.sleep(0.05)  # a dropped stream: reconnect without spinning
                continue
            if "exit" in ev:
                self.closed = True
                raise SandrouterError(0, "kernel exited (code %s): %s" % (ev["exit"], self._err_tail.strip()[-500:]))
            self._offset = ev.get("offset", self._offset)
            if ev.get("stream") == "stdout":
                self._buf += ev.get("data", "")
            elif ev.get("stream") == "stderr":
                self._err_tail = (self._err_tail + ev.get("data", ""))[-2000:]
        line, self._buf = self._buf.split("\n", 1)
        return line


class App:
    """A running app from Client.start_app. Use as a context manager to delete its sandbox on exit."""

    def __init__(self, sandbox: "Sandbox", info: Dict[str, Any]):
        self.sandbox = sandbox
        self.info = info
        self.url: str = info.get("url", "")
        self.path: str = info.get("path", "")
        self.preview_url: Optional[str] = info.get("previewUrl")
        self.port: int = info.get("port", 0)
        self.ready_ms: int = info.get("readyMs", 0)

    def __enter__(self) -> "App":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.sandbox.delete()

    def __repr__(self) -> str:
        return "App(sandbox=%r, url=%r)" % (self.sandbox.id, self.url)


class Sandbox:
    """One sandbox. Use as a context manager to delete it on exit."""

    def __init__(self, client: Client, info: Dict[str, Any]):
        self._c = client
        self.info = info
        self.id: str = info["id"]
        self.provider: str = info.get("provider", "")

    @property
    def warm(self) -> Optional[bool]:
        """Quicksand creates only: True if claimed from a warm pool, False if
        created cold; None if not reported (other providers, get_sandbox)."""
        w = self.info.get("warm")
        return w if isinstance(w, bool) else None

    @property
    def home_disk(self) -> Optional[str]:
        """Whether /home/user is its own disk: "dedicated" or "shared"; None
        if not reported."""
        return self.info.get("homeDisk") or None

    def exec(self, cmd: List[str], **kw: Any) -> ExecResult:
        """Runs a program with arguments: exec(["python3", "-c", "print(1)"])."""
        return self._c.exec(self.id, cmd, **kw)

    def run(self, script: str, **kw: Any) -> ExecResult:
        """Runs a shell command line: run("pip list | head")."""
        return self._c.exec(self.id, ["sh", "-c", script], **kw)

    def read_file(self, path: str) -> bytes:
        return self._c.read_file(self.id, path)

    def read_text(self, path: str) -> str:
        return self._c.read_file(self.id, path).decode("utf-8")

    def write_file(self, path: str, data: Union[str, bytes]) -> None:
        self._c.write_file(self.id, path, data)

    def upload_file(self, src: Union[str, "os.PathLike[str]", IO[bytes]], path: str, **kw: Any) -> Dict[str, Any]:
        """Copies a local file of any size here (see Client.upload_file)."""
        return self._c.upload_file(self.id, src, path, **kw)

    def download_file(self, path: str, dst: Union[str, "os.PathLike[str]", IO[bytes]], **kw: Any) -> Dict[str, Any]:
        """Copies a file of any size from here (see Client.download_file)."""
        return self._c.download_file(self.id, path, dst, **kw)

    def delete(self) -> None:
        self._c.delete(self.id)

    def exec_stream(self, cmd: List[str], **kw: Any) -> Iterator[Dict[str, Any]]:
        """Runs a command and yields output events as they arrive (then {"exit": n})."""
        return self._c.exec_stream(self.id, cmd, **kw)

    def start_process(self, cmd: List[str], **kw: Any) -> "Process":
        return self._c.start_process(self.id, cmd, **kw)

    def list_processes(self) -> List[Dict[str, Any]]:
        return self._c.list_processes(self.id)

    def get_process(self, pid: str) -> Dict[str, Any]:
        return self._c.get_process(self.id, pid)

    def process_output(self, pid: str, offset: int = 0, follow: bool = False) -> Iterator[Dict[str, Any]]:
        return self._c.process_output(self.id, pid, offset, follow)

    def write_stdin(self, pid: str, data: Union[str, bytes], eof: bool = False) -> None:
        self._c.write_stdin(self.id, pid, data, eof)

    def kill(self, pid: str, signal: str = "TERM") -> None:
        self._c.kill(self.id, pid, signal)

    def resize_process(self, pid: str, cols: int, rows: int) -> None:
        self._c.resize_process(self.id, pid, cols, rows)

    def attach_process(self, pid: str, offset: int = 0) -> Terminal:
        """A terminal (WebSocket) on a process started with pty=True; see Client.attach_process."""
        return self._c.attach_process(self.id, pid, offset)

    def kernel(self, python: str = "python3", env: Optional[Dict[str, str]] = None,
               cwd: Optional[str] = None) -> Kernel:
        """Starts a warm Python interpreter: k.run(code) keeps imports and variables between calls."""
        return Kernel(self, python=python, env=env, cwd=cwd)

    def port_request(self, port: int, path: str = "/", method: str = "GET",
                     data: Optional[Union[str, bytes]] = None,
                     headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        """Calls an HTTP server on `port` inside this sandbox; returns (status, headers, body)."""
        return self._c.port_request(self.id, port, path, method, data, headers)

    def fork(self, ttl_sec: Optional[int] = None, idempotency_key: Optional[str] = None,
             path: Optional[str] = None, wait_sec: Optional[int] = None) -> "Sandbox":
        """Copies this sandbox into a new one (see Client.fork)."""
        return self._c.fork(self.id, ttl_sec, idempotency_key, path, wait_sec)

    def fork_many(self, count: int, ttl_sec: Optional[int] = None, path: Optional[str] = None,
                  wait_sec: Optional[int] = None) -> "ForkManyResult":
        """Makes count copies of this sandbox in one call (see Client.fork_many)."""
        return self._c.fork_many(self.id, count, ttl_sec, path, wait_sec)

    def save_volume(self, name: str, exclude: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        return self._c.save_volume(self.id, name, exclude)

    def restore_volume(self, name: str) -> None:
        self._c.restore_volume(self.id, name)

    def open_preview(self, port: int) -> "Preview":
        return self._c.open_preview(self.id, port)

    def close_previews(self) -> None:
        self._c.close_previews(self.id)

    def set_ttl(self, ttl_sec: int) -> Dict[str, Any]:
        return self._c.set_ttl(self.id, ttl_sec)

    def sandbox_events(self, before: Optional[Sequence[int]] = None) -> Iterator[Dict[str, Any]]:
        """See Client.sandbox_events."""
        return self._c.sandbox_events(self.id, before)

    def on_expiring(self, lead: int, fn: Callable[[Dict[str, Any]], Any]) -> None:
        """Calls fn(event) once this sandbox has lead seconds or less left (again if
        the expiry moves and comes that close again); returns when the sandbox
        expires or is deleted. A convenience over sandbox_events."""
        for ev in self.sandbox_events([lead]):
            if ev["type"] == "expiring":
                fn(ev)

    def pause(self, wait: bool = False) -> Dict[str, Any]:
        """See Client.pause."""
        return self._c.pause(self.id, wait=wait)

    def resume(self, wait: bool = False) -> Dict[str, Any]:
        """See Client.resume."""
        return self._c.resume(self.id, wait=wait)

    def wait_state(self, state: str, timeout_sec: float = 300) -> Dict[str, Any]:
        """See Client.wait_state."""
        return self._c.wait_state(self.id, state, timeout_sec)

    def open_live_view(self, mode: str = "view", ttl_sec: Optional[int] = None) -> Dict[str, Any]:
        """A link to watch or drive this sandbox's screen (see Client.open_live_view)."""
        return self._c.open_live_view(self.id, mode, ttl_sec)

    def create_scoped_key(self, access: str = "full", name: Optional[str] = None,
                          ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        """An API key that reaches only this sandbox (see Client.create_scoped_key)."""
        return self._c.create_scoped_key(self.id, access, name, ttl_seconds)

    def list_scoped_keys(self) -> List[Dict[str, Any]]:
        """This sandbox's active scoped keys, never their secrets (see Client.list_scoped_keys)."""
        return self._c.list_scoped_keys(self.id)

    def revoke_scoped_key(self, key_id: str) -> None:
        """Revokes one of this sandbox's scoped keys (see Client.revoke_scoped_key)."""
        self._c.revoke_scoped_key(self.id, key_id)

    def publish(self, name: str, command: str, port: int, env: Optional[Dict[str, str]] = None,
                access: Optional[str] = None, internet: bool = False) -> Dict[str, Any]:
        """Turns this sandbox into an always-on app (see Client.publish)."""
        return self._c.publish(self.id, name, command, port, env, access, internet)

    def list_files(self, path: str) -> List[Dict[str, Any]]:
        return self._c.list_files(self.id, path)

    def delete_file(self, path: str, recursive: bool = False) -> None:
        self._c.delete_file(self.id, path, recursive)

    def mkdir(self, path: str) -> None:
        self._c.mkdir(self.id, path)

    def download_archive(self, path: str) -> bytes:
        return self._c.download_archive(self.id, path)

    def upload_archive(self, path: str, tgz: bytes) -> Dict[str, Any]:
        return self._c.upload_archive(self.id, path, tgz)

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        # A failed delete must not be silent: the sandbox keeps running (and
        # billing) until its TTL. Already gone (404) is fine. If the block
        # itself raised, keep that exception and warn about the delete.
        try:
            self.delete()
        except SandrouterError as e:
            if e.not_found:
                return
            if exc_type is None:
                raise
            warnings.warn("sandrouter: could not delete sandbox %s: %s" % (self.id, e), RuntimeWarning, stacklevel=2)

    def __repr__(self) -> str:
        return "Sandbox(id=%r, provider=%r)" % (self.id, self.provider)


def _camel(k: str) -> str:
    """timeout_sec -> timeoutSec (exec options use the API's JSON names)."""
    head, *rest = k.split("_")
    return head + "".join(w.title() for w in rest)


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def _files(id: str, path: str) -> str:
    return "/v1/sandboxes/%s/files?path=%s" % (_q(id), urllib.parse.quote(path, safe=""))


def _edge_throttled(status: int, raw: bytes) -> bool:
    """A 429 that is not the API's JSON error: the edge's per-IP rate limit
    rejected the request before it reached Sandrouter, so a retry is safe.
    (The API's own 429s, e.g. too many live sandboxes, are JSON.)"""
    if status != 429:
        return False
    try:
        return not isinstance(json.loads(raw), dict)
    except ValueError:
        return True


# Request body limits of the API (services/sandrouter/router/server.go). Checked
# before sending: past them the server answers 413 and closes the connection
# while the body is still streaming, and urllib then reports a TLS EOF instead.
# Set by the router on responses relayed from a server in the sandbox (port_request).
UPSTREAM_HEADER = "X-Sandrouter-Upstream"
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

MAX_FILE_BYTES = 1 << 30
MAX_ARCHIVE_BYTES = 256 << 20
MAX_STDIN_BYTES = 8 << 20


def _sums(out: str) -> List[str]:
    # sha256sum < file prints "<hex>  -" per file.
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def _part_bytes(part_mib: int) -> int:
    if type(part_mib) is not int or not 1 <= part_mib <= MAX_FILE_BYTES >> 20:
        raise ValueError("part_mib must be an int 1..%d" % (MAX_FILE_BYTES >> 20))
    return part_mib << 20


def _check_size(data: bytes, limit: int, message: str) -> None:
    if len(data) > limit:
        raise PayloadTooLargeError(413, message)


def _backoff(attempt: int, base: float = 0.5) -> float:
    """Exponential backoff with jitter: base * 2^attempt, scaled by a random
    0.5-1.0, so many clients that failed together don't retry together."""
    return base * (2 ** attempt) * random.uniform(0.5, 1.0)


MAX_FORK_COUNT = 100
"""The largest count fork_many accepts."""


class ForkManyResult:
    """The answer of fork_many: the copies that are ready (.sandboxes), and how many
    could not be made (.failed; those were deleted and are not billed)."""

    def __init__(self, sandboxes: List["Sandbox"], failed: int, errors: List[str]):
        self.sandboxes = sandboxes
        self.failed = failed
        self.errors = errors

    def __repr__(self) -> str:
        return "ForkManyResult(sandboxes=%r, failed=%d)" % ([s.id for s in self.sandboxes], self.failed)

    # Iterating gives the ready copies, so `for c in sbx.fork_many(n)` works like
    # a list (as harnesses written for other SDKs expect, e.g. Sycamore w03).
    def __iter__(self) -> Iterator["Sandbox"]:
        return iter(self.sandboxes)

    def __len__(self) -> int:
        return len(self.sandboxes)

    def __getitem__(self, i: int) -> "Sandbox":
        return self.sandboxes[i]


class Preview(Dict[str, Any]):
    """open_preview's answer: the JSON dict {"url", "port", "expiresAt", ...},
    also readable as attributes (preview.url), as harnesses written for other
    SDKs expect (e.g. Sycamore w05)."""

    def __getattr__(self, name: str) -> Any:
        key = {"expires_at": "expiresAt"}.get(name, name)
        try:
            return self[key]
        except KeyError:
            raise AttributeError(name) from None


def _fork_body(ttl_sec: Optional[int], path: Optional[str]) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if ttl_sec is not None:
        body["ttlSec"] = ttl_sec
    if path is not None:
        body["path"] = path
    return body


def _retry_after(h: Optional[str], attempt: int) -> float:
    """The server's Retry-After in seconds (see _after), else _backoff."""
    try:
        v = float(h) if h is not None else -1.0
    except ValueError:
        v = -1.0
    return _after(v) if v >= 0 else _backoff(attempt)


def _after(retry_after: float) -> float:
    """Waits the server's Retry-After (capped at 30 s) plus up to 0.25 s of
    jitter, so clients told the same time don't all retry together."""
    return min(retry_after, 30.0) + random.uniform(0, 0.25)


def _later(a: Any, b: Any) -> bool:
    """True if RFC 3339 timestamp a is after b (fractional seconds of any length)."""
    from datetime import datetime

    def parse(x: Any) -> Optional[datetime]:
        if not isinstance(x, str) or not x:
            return None
        x = x.replace("Z", "+00:00")
        if "." in x:  # Python < 3.11 parses at most 6 fractional digits
            head, rest = x.split(".", 1)
            n = 0
            while n < len(rest) and rest[n].isdigit():
                n += 1
            x = head + "." + rest[:n][:6].ljust(6, "0") + rest[n:]
        try:
            return datetime.fromisoformat(x)
        except ValueError:
            return None

    pa, pb = parse(a), parse(b)
    return pa is not None and pb is not None and pa > pb

