"""E2B-compatible interface on Sandrouter: change one import, keep your code.

    from e2b import Sandbox                     ->  from sandrouter.e2b import Sandbox
    from e2b_code_interpreter import Sandbox    ->  from sandrouter.e2b import CodeInterpreter as Sandbox

Modelled on the public API of the E2B Python SDK (e2b 2.x,
e2b-code-interpreter 2.x, sync API). This is our own implementation of
that interface on top of sandrouter.Client; it does not use E2B code.

API key: E2B_API_KEY is NOT read. Your E2B key is not a Sandrouter key.
Pass api_key="sr_..." or set SANDROUTER_API_KEY.

    sbx = Sandbox.create(timeout=300, envs={"A": "1"})
    r = sbx.commands.run("echo $A")          # r.stdout == "1\\n"; non-zero exit raises CommandExitException
    sbx.files.write("/tmp/x.txt", "hi")
    sbx.files.read("/tmp/x.txt")             # "hi"
    sbx.kill()

    with CodeInterpreter.create() as sbx:
        sbx.run_code("x = 41")
        sbx.run_code("x + 1").text           # "42": state persists between calls

What maps to what (E2B call -> Sandrouter call):
    Sandbox.create(template, timeout, envs, metadata, ...) -> Client.create(image, ttl_sec, env, labels, ...)
    Sandbox(...)                     -> same as Sandbox.create(...) (the E2B v1 form)
    Sandbox.connect(sandbox_id)      -> Client.get(id) (+ Client.resume(id) if it is paused)
    sandbox.pause() / Sandbox.pause(id) / beta_pause -> Client.pause(id) + wait_state(id, "paused")
    Sandbox.resume(id) (E2B v1)      -> Client.resume(id) + wait_state(id, "ready")
    sandbox.kill() / Sandbox.kill(id) -> Client.delete(id)
    sandbox.set_timeout(sec)         -> Sandbox.set_ttl(sec)
    sandbox.is_running()             -> Client.get(id)["state"]
    sandbox.get_host(port)           -> host of Sandbox.open_preview(port)["url"]
    sandbox.commands.run(cmd)        -> Sandbox.exec(["bash", "-l", "-c", cmd]) (exec_stream with on_stdout/on_stderr)
    sandbox.commands.run(cmd, background=True) -> Sandbox.start_process + process_output
    sandbox.files.read/write/list/make_dir/remove/exists/get_info/rename -> read_file/write_file/list_files/mkdir/delete_file/exec
    CodeInterpreter.run_code(code)   -> Sandbox.kernel().run(code) (one warm Python process per context)

Differences you should know about:
  - Network: Sandrouter sandboxes have no internet by default (E2B's default
    is on). Pass allow_internet_access=True for full outbound internet
    (accounts with internet enabled, else 403; private addresses and SMTP port 25 stay blocked), or
    network={"allow_out": ["pypi.org", ...]} for only those hosts (from
    sandrouter.PACKAGE_REGISTRIES; with allow_out, only those hosts are
    reachable, even if allow_internet_access=True).
  - template: None, "base" and "code-interpreter-v1" use our default image;
    any other value is sent as a Sandrouter image name.
  - run_code: Python only; results carry .text (repr of the last expression),
    no rich formats (png, html, charts). on_stdout/on_stderr/on_result/
    on_error are called after the cell finishes, not while it runs.
  - Process ids are strings ("p1"), not ints. user= is ignored.
  - Streaming (on_stdout/on_stderr), background commands and run_code need a
    Sandrouter-hosted sandbox (provider "auto" with credit, or "quicksand").
  - Pause: only sandboxes created with Sandbox.create(pausable=True) can be
    paused (E2B sandboxes all can). pausable sandboxes start slower (no warm
    pool) and can't have network=. lifecycle= (pause at timeout) and
    auto-resume on traffic are not supported: pause and connect explicitly.
Unsupported calls raise NotImplementedError naming the Sandrouter alternative;
sandbox.sandrouter is the underlying sandrouter.Sandbox for anything else.
"""

import contextlib
import datetime
import functools
import math
import posixpath
import stat as _stat
import threading
import time
import uuid
from typing import Any, Callable, Dict, Generator, List, Optional, Union, cast

from .client import Client, Kernel, KernelResult, Sandbox as _SrSandbox, PauseFailedError, SandrouterError

__all__ = [
    "Sandbox", "CodeInterpreter", "CommandResult", "CommandHandle", "ProcessInfo", "EntryInfo", "WriteInfo",
    "FileType", "Execution", "Result", "Logs", "ExecutionError", "OutputMessage", "Context",
    "SandboxException", "TimeoutException", "NotFoundException", "FileNotFoundException",
    "SandboxNotFoundException", "InvalidArgumentException", "AuthenticationException",
    "RateLimitException", "CommandExitException",
]

_DEFAULT_TIMEOUT = 300  # E2B's default sandbox lifetime, seconds
_CMD_TIMEOUT = 60  # E2B's default command timeout, seconds
_MAX_EXEC_SEC = 1800  # Sandrouter's longest exec; E2B timeout=0 ("no limit") maps here
_DEFAULT_TEMPLATES = (None, "", "base", "code-interpreter-v1", "code-interpreter")


# exceptions (E2B names and hierarchy)

class SandboxException(Exception):
    """Base error. status_code is the HTTP status of the API response, if any."""

    def __init__(self, *args: Any, status_code: Optional[int] = None):
        super().__init__(*args)
        self.status_code = status_code


class TimeoutException(SandboxException):
    pass


class InvalidArgumentException(SandboxException):
    pass


class NotFoundException(SandboxException):
    pass


class FileNotFoundException(NotFoundException):
    pass


class SandboxNotFoundException(NotFoundException):
    pass


class RateLimitException(SandboxException):
    pass


class AuthenticationException(Exception):
    pass


class CommandResult:
    """Result of a finished command (fields in E2B's order: stderr, stdout, exit_code, error)."""

    def __init__(self, stderr: str, stdout: str, exit_code: int, error: Optional[str] = None):
        self.stderr = stderr
        self.stdout = stdout
        self.exit_code = exit_code
        self.error = error

    def __repr__(self) -> str:
        return "CommandResult(stderr=%r, stdout=%r, exit_code=%d, error=%r)" % (
            self.stderr[:200], self.stdout[:200], self.exit_code, self.error)


class CommandExitException(SandboxException, CommandResult):
    """A command exited non-zero (or could not start). Carries the result fields."""

    def __init__(self, stderr: str, stdout: str, exit_code: int, error: Optional[str] = None):
        CommandResult.__init__(self, stderr, stdout, exit_code, error)
        SandboxException.__init__(self, str(self))

    def __str__(self) -> str:
        if self.error and not self.stderr:
            return "Command exited with code %d and error:\n%s" % (self.exit_code, self.error)
        return "Command exited with code %d and error:\n%s" % (self.exit_code, self.stderr)


def _convert(e: SandrouterError, not_found: type = SandboxNotFoundException) -> Exception:
    if e.status == 401:
        return AuthenticationException(e.message)
    if e.status == 404:
        return not_found(e.message, status_code=404)
    if e.status == 429:
        return RateLimitException(e.message, status_code=429)
    if e.status in (400, 413):
        return InvalidArgumentException(e.message, status_code=e.status)
    return SandboxException(e.message, status_code=e.status or None)


@contextlib.contextmanager
def _errors(not_found: type = SandboxNotFoundException) -> Generator[None, None, None]:
    try:
        yield
    except SandrouterError as e:
        raise _convert(e, not_found) from e


def _unsupported(what: str, alternative: str) -> NotImplementedError:
    return NotImplementedError("sandrouter.e2b: %s is not supported; %s" % (what, alternative))


def _client(api_key: Optional[str], request_timeout: Optional[float], base_url: Optional[str]) -> Client:
    try:
        return Client(api_key=api_key, base_url=base_url,
                      timeout=request_timeout if request_timeout else 300.0)
    except ValueError as e:
        if "no API key" not in str(e):
            raise
        raise AuthenticationException(
            "sandrouter.e2b: no API key. Pass api_key='sr_...' or set SANDROUTER_API_KEY "
            "(E2B_API_KEY is an E2B key and is not used)") from None


class _either:
    """A method callable on an instance (sbx.kill()) or on the class (Sandbox.kill(id)), like E2B's."""

    def __init__(self, cls_fn: Callable[..., Any]):
        self._cls_fn = cls_fn
        self._inst_fn: Optional[Callable[..., Any]] = None

    def instance(self, fn: Callable[..., Any]) -> "_either":
        self._inst_fn = fn
        return self

    def __get__(self, obj: Any, owner: type) -> Callable[..., Any]:
        if obj is None:
            return functools.partial(self._cls_fn, owner)
        assert self._inst_fn is not None
        return functools.partial(self._inst_fn, obj)


# commands

class ProcessInfo:
    def __init__(self, pid: str, tag: Optional[str], cmd: str, args: List[str], envs: Dict[str, str], cwd: Optional[str]):
        self.pid, self.tag, self.cmd, self.args, self.envs, self.cwd = pid, tag, cmd, args, envs, cwd

    def __repr__(self) -> str:
        return "ProcessInfo(pid=%r, cmd=%r, args=%r)" % (self.pid, self.cmd, self.args)


class CommandHandle:
    """A background command (commands.run(..., background=True))."""

    def __init__(self, sbx: _SrSandbox, pid: str):
        self._sbx = sbx
        self._pid = pid
        self._result: Optional[CommandResult] = None

    @property
    def pid(self) -> str:
        return self._pid

    def wait(self, on_pty: Any = None, on_stdout: Optional[Callable[[str], None]] = None,
             on_stderr: Optional[Callable[[str], None]] = None) -> CommandResult:
        """Waits for the command to exit; raises CommandExitException on a non-zero exit."""
        if self._result is None:
            out: List[str] = []
            err: List[str] = []
            code = -1
            with _errors(NotFoundException):
                for ev in self._sbx.process_output(self._pid, follow=True):
                    if "exit" in ev:
                        code = int(ev["exit"])
                        break
                    _dispatch(ev, out, err, on_stdout, on_stderr)
            self._result = CommandResult("".join(err), "".join(out), code)
        r = self._result
        if r.exit_code != 0:
            raise CommandExitException(r.stderr, r.stdout, r.exit_code, r.error)
        return r

    def kill(self) -> bool:
        """SIGKILLs the command. False if it was not found."""
        return _kill(self._sbx, self._pid)

    def send_stdin(self, data: Union[str, bytes], request_timeout: Optional[float] = None) -> None:
        with _errors(NotFoundException):
            self._sbx.write_stdin(self._pid, data)

    def close_stdin(self, request_timeout: Optional[float] = None) -> None:
        with _errors(NotFoundException):
            self._sbx.write_stdin(self._pid, b"", eof=True)

    def disconnect(self) -> None:
        """Nothing to close: output is fetched on wait()."""

    def __iter__(self) -> Any:
        raise _unsupported("iterating a CommandHandle", "use wait(on_stdout=..., on_stderr=...)")


def _dispatch(ev: Dict[str, Any], out: List[str], err: List[str],
              on_stdout: Optional[Callable[[str], None]], on_stderr: Optional[Callable[[str], None]]) -> None:
    data = ev.get("data", "")
    if ev.get("stream") == "stdout":
        out.append(data)
        if on_stdout:
            on_stdout(data)
    elif ev.get("stream") == "stderr":
        err.append(data)
        if on_stderr:
            on_stderr(data)


def _kill(sbx: _SrSandbox, pid: str) -> bool:
    try:
        sbx.kill(pid, "KILL")
        return True
    except SandrouterError as e:
        if e.not_found:
            return False
        raise _convert(e) from e


def _exec_timeout(timeout: Optional[float]) -> int:
    if not timeout:  # 0 / None: E2B "no limit"
        return _MAX_EXEC_SEC
    return max(1, min(_MAX_EXEC_SEC, int(math.ceil(timeout))))


class Commands:
    """sandbox.commands"""

    def __init__(self, sbx: _SrSandbox):
        self._sbx = sbx

    def run(self, cmd: str, background: Optional[bool] = None, envs: Optional[Dict[str, str]] = None,
            user: Optional[str] = None, cwd: Optional[str] = None,
            on_stdout: Optional[Callable[[str], None]] = None, on_stderr: Optional[Callable[[str], None]] = None,
            stdin: Optional[bool] = None, timeout: Optional[float] = _CMD_TIMEOUT,
            request_timeout: Optional[float] = None, *, retain_output: bool = True,
            shell: Optional[List[str]] = None) -> Any:
        """Runs cmd with bash -l -c. Returns CommandResult (or a CommandHandle if background).
        A non-zero exit raises CommandExitException; exceeding timeout raises TimeoutException."""
        argv = list(shell or ["bash", "-l", "-c"]) + [cmd]
        if background:
            with _errors():
                p = self._sbx.start_process(argv, env=envs, cwd=cwd, stdin=bool(stdin))
            return CommandHandle(self._sbx, p["pid"])
        secs = _exec_timeout(timeout)
        if on_stdout or on_stderr:
            out: List[str] = []
            err: List[str] = []
            code = -1
            t0 = time.monotonic()
            with _errors():
                for ev in self._sbx.exec_stream(argv, env=envs, cwd=cwd, timeout_sec=secs):
                    if "exit" in ev:
                        code = int(ev["exit"])
                        break
                    _dispatch(ev, out, err, on_stdout, on_stderr)
            if code == -1 and time.monotonic() - t0 >= secs:
                raise TimeoutException("Command timed out after %ds: the 'timeout' option can be used to increase this timeout" % secs)
            res = CommandResult("".join(err) if retain_output else None, "".join(out) if retain_output else None, code)  # type: ignore[arg-type]
        else:
            with _errors():
                r = self._sbx.exec(argv, env=envs, cwd=cwd, timeout_sec=secs)
            if r.timed_out:
                raise TimeoutException("Command timed out after %ds: the 'timeout' option can be used to increase this timeout" % secs)
            res = CommandResult(r.stderr if retain_output else None, r.stdout if retain_output else None,  # type: ignore[arg-type]
                                r.exit_code, r.error)
            if r.error and res.exit_code == 0:
                res.exit_code = -1
        if res.exit_code != 0:
            raise CommandExitException(res.stderr, res.stdout, res.exit_code, res.error)
        return res

    def list(self, request_timeout: Optional[float] = None) -> List[ProcessInfo]:
        """Running background commands."""
        with _errors():
            procs = self._sbx.list_processes()
        out: List[ProcessInfo] = []
        for p in procs:
            if p.get("running"):
                c = list(p.get("cmd") or [""])
                out.append(ProcessInfo(p["pid"], None, c[0], c[1:], {}, None))
        return out

    def kill(self, pid: str, request_timeout: Optional[float] = None) -> bool:
        return _kill(self._sbx, pid)

    def send_stdin(self, pid: str, data: Union[str, bytes], request_timeout: Optional[float] = None) -> None:
        with _errors(NotFoundException):
            self._sbx.write_stdin(pid, data)

    def close_stdin(self, pid: str, request_timeout: Optional[float] = None) -> None:
        with _errors(NotFoundException):
            self._sbx.write_stdin(pid, b"", eof=True)

    def connect(self, pid: str, timeout: Optional[float] = None, request_timeout: Optional[float] = None) -> CommandHandle:
        return CommandHandle(self._sbx, pid)


# files

class FileType:
    FILE = "file"
    DIR = "dir"


class WriteInfo:
    def __init__(self, name: str, type: Optional[str], path: str):
        self.name, self.type, self.path = name, type, path

    def __repr__(self) -> str:
        return "WriteInfo(name=%r, type=%r, path=%r)" % (self.name, self.type, self.path)


class EntryInfo(WriteInfo):
    def __init__(self, name: str, type: Optional[str], path: str, size: int, mode: int, permissions: str,
                 owner: str, group: str, modified_time: Optional[datetime.datetime], symlink_target: Optional[str] = None):
        super().__init__(name, type, path)
        self.size, self.mode, self.permissions = size, mode, permissions
        self.owner, self.group, self.modified_time, self.symlink_target = owner, group, modified_time, symlink_target

    def __repr__(self) -> str:
        return "EntryInfo(name=%r, type=%r, path=%r, size=%d)" % (self.name, self.type, self.path, self.size)


def _parse_time(s: Any) -> Optional[datetime.datetime]:
    if not isinstance(s, str) or not s:
        return None
    s = s.replace("Z", "+00:00")
    # Python 3.8's fromisoformat takes at most 6 fractional digits.
    if "." in s:
        head, rest = s.split(".", 1)
        i = 0
        while i < len(rest) and rest[i].isdigit():
            i += 1
        s = head + "." + rest[:i][:6].ljust(6, "0") + rest[i:]
    try:
        return datetime.datetime.fromisoformat(s)
    except ValueError:
        return None


def _perm_bits(perms: str) -> int:
    """'rwxr-x---' -> 0o750 (the last 9 characters of a mode string)."""
    bits = 0
    for i, ch in enumerate(perms[-9:]):
        if ch not in "-":
            bits |= 1 << (8 - i)
    return bits


def _entry(d: Dict[str, Any]) -> EntryInfo:
    # The API sends mode as a string like "-rw-r--r--" or "drwxr-xr-x"
    # (an int is accepted too).
    mode = d.get("mode")
    if isinstance(mode, int):
        m = mode & 0o7777
        perms = _stat.filemode(mode)[1:]
    elif isinstance(mode, str) and len(mode) >= 9:
        perms = mode[-9:]
        m = _perm_bits(perms)
    else:
        m, perms = 0, ""
    return EntryInfo(d.get("name", ""), FileType.DIR if d.get("isDir") else FileType.FILE, d.get("path", ""),
                     int(d.get("size") or 0), m, perms, "", "", _parse_time(d.get("modTime")))


class Filesystem:
    """sandbox.files"""

    def __init__(self, sbx: _SrSandbox):
        self._sbx = sbx

    def read(self, path: str, format: str = "text", user: Optional[str] = None,
             request_timeout: Optional[float] = None, gzip: bool = False) -> Any:
        """format "text" -> str, "bytes" -> bytearray, "stream" -> iterator of bytes."""
        with _errors(FileNotFoundException):
            data = self._sbx.read_file(path)
        if format == "text":
            return data.decode("utf-8")
        if format == "bytes":
            return bytearray(data)
        if format == "stream":
            return iter([data])
        raise InvalidArgumentException("format must be 'text', 'bytes' or 'stream'")

    def write(self, path: str, data: Any, user: Optional[str] = None, request_timeout: Optional[float] = None,
              gzip: bool = False, use_octet_stream: Optional[bool] = None,
              metadata: Optional[Dict[str, str]] = None) -> WriteInfo:
        """Writes str, bytes, a file object or an iterable of bytes; parent directories are created."""
        if metadata:
            raise _unsupported("file metadata", "store it in a separate file")
        if hasattr(data, "read"):
            data = data.read()
        elif not isinstance(data, (str, bytes, bytearray)):
            data = b"".join(data)
        if isinstance(data, bytearray):
            data = bytes(data)
        with _errors():
            self._sbx.write_file(path, data)
        return WriteInfo(posixpath.basename(path), FileType.FILE, path)

    def write_files(self, files: List[Dict[str, Any]], user: Optional[str] = None,
                    request_timeout: Optional[float] = None, **kw: Any) -> List[WriteInfo]:
        return [self.write(f["path"], f["data"]) for f in files]

    def list(self, path: str, depth: Optional[int] = 1, user: Optional[str] = None,
             request_timeout: Optional[float] = None) -> List[EntryInfo]:
        """Entries of a directory, down to depth levels (default 1)."""
        if depth is not None and depth < 1:
            raise InvalidArgumentException("depth should be at least 1")
        with _errors(FileNotFoundException):
            entries = [_entry(d) for d in self._sbx.list_files(path)]
        out: List[EntryInfo] = []
        for e in entries:
            out.append(e)
            if e.type == FileType.DIR and (depth or 1) > 1:
                out.extend(self.list(e.path or posixpath.join(path, e.name), (depth or 1) - 1))
        return out

    def exists(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> bool:
        with _errors():
            return self._sbx.exec(["test", "-e", path]).exit_code == 0

    def get_info(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> EntryInfo:
        p = path.rstrip("/") or "/"
        parent, name = posixpath.split(p)
        if not name:
            raise _unsupported("get_info('/')", "use files.list('/')")
        try:
            entries = self._sbx.list_files(parent or ".")
        except SandrouterError as e:
            raise _convert(e, FileNotFoundException) from e
        for d in entries:
            if d.get("name") == name:
                return _entry(d)
        raise FileNotFoundException("path '%s' does not exist" % path, status_code=404)

    def make_dir(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> bool:
        """Creates path and its parents. False if it already existed."""
        if self.exists(path):
            return False
        with _errors():
            self._sbx.mkdir(path)
        return True

    def remove(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> None:
        """Removes a file or a directory with its contents."""
        with _errors(FileNotFoundException):
            self._sbx.delete_file(path, recursive=True)

    def rename(self, old_path: str, new_path: str, user: Optional[str] = None,
               request_timeout: Optional[float] = None) -> EntryInfo:
        with _errors():
            r = self._sbx.exec(["mv", "--", old_path, new_path])
        if r.exit_code != 0:
            raise FileNotFoundException(r.stderr.strip() or "rename failed", status_code=None)
        return self.get_info(new_path)

    def watch_dir(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("files.watch_dir", "poll files.list() or run inotifywait with commands.run(..., background=True)")


def _kill_cls(cls: Any, sandbox_id: str, api_key: Optional[str] = None, request_timeout: Optional[float] = None,
              base_url: Optional[str] = None, **opts: Any) -> bool:
    with _client(api_key, request_timeout, base_url) as c:
        return _delete(c, sandbox_id)


def _pause_cls(cls: Any, sandbox_id: str, api_key: Optional[str] = None, request_timeout: Optional[float] = None,
               base_url: Optional[str] = None, **opts: Any) -> str:
    with _client(api_key, request_timeout, base_url) as c:
        return _pause(c, sandbox_id)


def _resume_cls(cls: Any, sandbox_id: str, timeout: Optional[int] = None, api_key: Optional[str] = None,
                request_timeout: Optional[float] = None, base_url: Optional[str] = None, **opts: Any) -> Any:
    return _connect_cls(cls, sandbox_id, timeout, api_key=api_key, request_timeout=request_timeout, base_url=base_url)


def _connect_cls(cls: Any, sandbox_id: str, timeout: Optional[int] = None, *, api_key: Optional[str] = None,
                 request_timeout: Optional[float] = None, base_url: Optional[str] = None, **opts: Any) -> Any:
    c = _client(api_key, request_timeout, base_url)
    try:
        info = _resume(c, sandbox_id)
    except BaseException:
        c.close()
        raise
    sbx = cls(_sandbox=_SrSandbox(c, info))
    if timeout:
        sbx.set_timeout(timeout)
    return sbx


def _pause(c: Client, sandbox_id: str) -> str:
    """Pauses and waits until the sandbox is paused. Returns its id."""
    try:
        c.pause(sandbox_id)
        c.wait_state(sandbox_id, "paused")
    except SandrouterError as e:
        if e.status == 400:
            # Hint only on "sandbox is not pausable"; other 400s (e.g. "pause is
            # not enabled" while the server has it off) must not blame the caller.
            msg = e.message
            if "pausable" in msg:
                msg += " (sandrouter.e2b: only sandboxes created with Sandbox.create(pausable=True) can be paused)"
            raise InvalidArgumentException(msg, status_code=400) from e
        raise _convert(e) from e
    except TimeoutError as e:
        raise TimeoutException(str(e)) from e
    return sandbox_id


def _resume(c: Client, sandbox_id: str) -> Dict[str, Any]:
    """The sandbox's info, resumed first (and waited for) if it is paused, pausing or resuming."""
    try:
        info = c.get(sandbox_id)
        state = info.get("state")
        if state == "pausing":
            try:
                c.wait_state(sandbox_id, "paused")
                state = "paused"
            except PauseFailedError:
                # The checkpoint failed and the sandbox is running again: connect to it as is.
                return c.get(sandbox_id)
        if state == "paused":
            c.resume(sandbox_id)
            state = "resuming"
        if state == "resuming":
            info = c.wait_state(sandbox_id, "ready")
        return info
    except SandrouterError as e:
        raise _convert(e) from e
    except TimeoutError as e:
        raise TimeoutException(str(e)) from e


def _set_timeout_cls(cls: Any, sandbox_id: str, timeout: int, api_key: Optional[str] = None,
                     request_timeout: Optional[float] = None, base_url: Optional[str] = None, **opts: Any) -> None:
    with _client(api_key, request_timeout, base_url) as c, _errors():
        c.set_ttl(sandbox_id, int(timeout))


# sandbox

class Sandbox:
    """An E2B-style sandbox backed by a Sandrouter sandbox.

    Create with Sandbox.create(...) (or Sandbox(...), the E2B v1 form).
    Sandrouter extras: provider= ("auto", "quicksand", ...), base_url=, and
    .sandrouter (the sandrouter.Sandbox) / .sandrouter_client.
    """

    default_template = "base"

    def __init__(self, template: Optional[str] = None, timeout: Optional[int] = None, *, _sandbox: Optional[_SrSandbox] = None,
                 **kw: Any):
        if _sandbox is None and "sandbox_id" in kw:  # E2B v2's internal form: attach
            sid = kw.pop("sandbox_id")
            c = _client(kw.get("api_key"), kw.get("request_timeout"), kw.get("base_url"))
            with _errors():
                _sandbox = _SrSandbox(c, c.get(sid))
        if _sandbox is None:
            _sandbox = self._create_sr(template, timeout, **kw)
        self.sandrouter: _SrSandbox = _sandbox
        self.sandrouter_client: Client = _sandbox._c
        self._commands = Commands(_sandbox)
        self._files = Filesystem(_sandbox)
        self._hosts: Dict[int, str] = {}

    @classmethod
    def create(cls, template: Optional[str] = None, timeout: Optional[int] = None,
               metadata: Optional[Dict[str, str]] = None, envs: Optional[Dict[str, str]] = None,
               secure: Optional[bool] = None, allow_internet_access: Optional[bool] = None,
               mcp: Any = None, network: Any = None, iam: Any = None, lifecycle: Any = None,
               volume_mounts: Any = None, logger: Any = None, idempotency_key: Optional[str] = None,
               *, cpu_count: Optional[int] = None, memory_mb: Optional[int] = None,
               pausable: Optional[bool] = None, **opts: Any) -> Any:
        """Creates a sandbox (lifetime `timeout` seconds, default 300) and waits until it is ready.
        pausable=True (Sandrouter extra) lets you pause() it later; see the module notes."""
        sr = cls._create_sr(template, timeout, metadata=metadata, envs=envs,
                            allow_internet_access=allow_internet_access, mcp=mcp, network=network, iam=iam,
                            lifecycle=lifecycle, volume_mounts=volume_mounts, idempotency_key=idempotency_key,
                            cpu_count=cpu_count, memory_mb=memory_mb, pausable=pausable, **opts)
        return cls(_sandbox=sr)

    @staticmethod
    def _create_sr(template: Optional[str], timeout: Optional[int], metadata: Optional[Dict[str, str]] = None,
                   envs: Optional[Dict[str, str]] = None, allow_internet_access: Optional[bool] = None,
                   mcp: Any = None, network: Any = None, iam: Any = None, lifecycle: Any = None,
                   volume_mounts: Any = None, idempotency_key: Optional[str] = None,
                   cpu_count: Optional[int] = None, memory_mb: Optional[int] = None, pausable: Optional[bool] = None,
                   api_key: Optional[str] = None, request_timeout: Optional[float] = None,
                   base_url: Optional[str] = None, provider: str = "auto", **ignored: Any) -> _SrSandbox:
        if mcp is not None:
            raise _unsupported("mcp=", "Sandrouter's MCP server is at https://sandrouter.dev/docs")
        if volume_mounts:
            raise _unsupported("volume_mounts=", "use sandbox.sandrouter.save_volume(name) / restore_volume(name)")
        if iam:
            raise _unsupported("iam=", "pass credentials with envs=")
        if lifecycle:
            raise _unsupported("lifecycle= (pause on timeout)", "sandboxes are deleted at their TTL; "
                               "create with pausable=True and call sandbox.pause() before it")
        allow: Optional[List[str]] = None
        if isinstance(network, dict):
            nd = cast(Dict[str, Any], network)
            hosts: List[Any] = nd.get("allow_out") or []
            allow = [h for h in hosts if isinstance(h, str)] or None
        elif network is not None:
            allow = list(network)
        c = _client(api_key, request_timeout, base_url)
        with _errors():
            return c.create(provider=provider, image=None if template in _DEFAULT_TEMPLATES else template,
                            ttl_sec=int(timeout) if timeout else _DEFAULT_TIMEOUT, env=envs, labels=metadata,
                            cpu_milli=cpu_count * 1000 if cpu_count else None, memory_mib=memory_mb,
                            network=allow, idempotency_key=idempotency_key, pausable=bool(pausable),
                            internet=bool(allow_internet_access) and not allow)

    def _connect(self, timeout: Optional[int] = None, **opts: Any) -> Any:
        """Resumes this sandbox if it is paused (waits until ready); timeout (seconds) resets its lifetime."""
        self.sandrouter.info = _resume(self.sandrouter_client, self.sandbox_id)
        if timeout:
            self.set_timeout(timeout)
        return self

    # Sandbox.connect(id): a handle for an existing sandbox, resumed first if it is paused
    # (E2B v2). sbx.connect() does the same for this handle. timeout (seconds) resets its lifetime.
    connect = _either(_connect_cls).instance(_connect)
    # Sandbox.resume(id, timeout): the E2B v1 name; same as connect.
    resume = _either(_resume_cls).instance(_connect)

    @property
    def sandbox_id(self) -> str:
        return self.sandrouter.id

    @property
    def commands(self) -> Commands:
        return self._commands

    @property
    def files(self) -> Filesystem:
        return self._files

    @property
    def pty(self) -> Any:
        raise _unsupported("sandbox.pty", "use commands.run(..., background=True) with commands.send_stdin")

    @property
    def git(self) -> Any:
        raise _unsupported("sandbox.git", "run git with commands.run")

    def _kill(self, **opts: Any) -> bool:
        """Deletes the sandbox. False if it was already gone."""
        self._close()
        try:
            return _delete(self.sandrouter_client, self.sandbox_id)
        finally:
            self.sandrouter_client.close()

    def _set_timeout(self, timeout: int, **opts: Any) -> None:
        """The sandbox now expires `timeout` seconds from now."""
        with _errors():
            self.sandrouter.set_ttl(int(timeout))

    # Callable on an instance (sbx.kill()) or on the class (Sandbox.kill(id)).
    kill = _either(_kill_cls).instance(_kill)
    set_timeout = _either(_set_timeout_cls).instance(_set_timeout)

    def is_running(self, request_timeout: Optional[float] = None) -> bool:
        try:
            return self.sandrouter_client.get(self.sandbox_id).get("state") in ("ready", "pending")
        except SandrouterError as e:
            if e.not_found:
                return False
            raise _convert(e) from e

    def get_host(self, port: int) -> str:
        """Host of a public preview URL for port (1024-65535): use https://<host>.
        Anyone with it can reach the port while the sandbox lives."""
        if port not in self._hosts:
            with _errors():
                url = self.sandrouter.open_preview(port)["url"]
            self._hosts[port] = url.split("://", 1)[-1].split("/", 1)[0]
        return self._hosts[port]

    def get_info(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("get_info", "use sandbox.sandrouter_client.get(sandbox.sandbox_id) (a dict)")

    def get_metrics(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("get_metrics", "run `cat /proc/loadavg /proc/meminfo` with commands.run")

    def _pause(self, **opts: Any) -> str:
        """Pauses the sandbox with its memory and processes and waits until it is paused;
        returns the sandbox id. Resume with connect(). Needs create(pausable=True)."""
        return _pause(self.sandrouter_client, self.sandbox_id)

    # sbx.pause() or Sandbox.pause(id); beta_pause is the E2B 2.x name.
    pause = _either(_pause_cls).instance(_pause)
    beta_pause = pause

    def create_snapshot(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("create_snapshot", "use sandbox.sandrouter.fork() or save_volume(name)")

    def fork(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("fork (memory snapshot)", "sandbox.sandrouter.fork() copies the work directory into a new sandbox")

    def download_url(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("download_url", "use files.read(path, format='bytes')")

    def upload_url(self, *a: Any, **kw: Any) -> Any:
        raise _unsupported("upload_url", "use files.write(path, data)")

    @classmethod
    def list(cls, *a: Any, **kw: Any) -> Any:
        raise _unsupported("Sandbox.list", "use sandrouter.Client().list()")

    def _close(self) -> None:
        pass

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.kill()

    def __repr__(self) -> str:
        return "Sandbox(sandbox_id=%r)" % self.sandbox_id


def _delete(c: Client, sandbox_id: str) -> bool:
    try:
        c.delete(sandbox_id)
        return True
    except SandrouterError as e:
        if e.not_found:
            return False
        raise _convert(e) from e


# code interpreter

class OutputMessage:
    def __init__(self, line: str, timestamp: int, error: bool = False):
        self.line, self.timestamp, self.error = line, timestamp, error

    def __str__(self) -> str:
        return self.line


class ExecutionError:
    def __init__(self, name: str, value: str, traceback: str, **kw: Any):
        self.name, self.value, self.traceback = name, value, traceback

    def __repr__(self) -> str:
        return "ExecutionError(name=%r, value=%r)" % (self.name, self.value)


class Result:
    """A cell's output. Only text (repr of the last expression) is produced."""

    def __init__(self, text: Optional[str] = None, is_main_result: bool = False, **kw: Any):
        self.text = text
        self.is_main_result = is_main_result
        for k in ("html", "markdown", "svg", "png", "jpeg", "pdf", "latex", "json", "javascript", "data", "chart", "extra"):
            setattr(self, k, kw.get(k))

    def formats(self) -> List[str]:
        return []

    def __getitem__(self, k: str) -> Any:
        return getattr(self, k)

    def __repr__(self) -> str:
        return "Result(%s)" % self.text

    __str__ = __repr__


class Logs:
    """stdout/stderr as lists of chunks (here: lines, newlines kept); ''.join() rebuilds the output."""

    def __init__(self, stdout: Optional[List[str]] = None, stderr: Optional[List[str]] = None):
        self.stdout = stdout or []
        self.stderr = stderr or []

    def __repr__(self) -> str:
        return "Logs(stdout: %s, stderr: %s)" % (self.stdout, self.stderr)


class Execution:
    def __init__(self, results: Optional[List[Result]] = None, logs: Optional[Logs] = None,
                 error: Optional[ExecutionError] = None, execution_count: Optional[int] = None):
        self.results = results or []
        self.logs = logs or Logs()
        self.error = error
        self.execution_count = execution_count

    @property
    def text(self) -> Optional[str]:
        for r in self.results:
            if r.is_main_result:
                return r.text
        return None

    def __repr__(self) -> str:
        return "Execution(Results: %s, Logs: %s, Error: %s)" % (self.results, self.logs, self.error)


class Context:
    def __init__(self, context_id: str, language: str, cwd: str, **kw: Any):
        self.id, self.language, self.cwd = context_id, language, cwd

    def __repr__(self) -> str:
        return "Context(id=%r, language=%r, cwd=%r)" % (self.id, self.language, self.cwd)


_ENV_PUSH = ("import os as _sr_os\n"
             "_sr_env_saved = {_k: _sr_os.environ.get(_k) for _k in %r}\n"
             "_sr_os.environ.update(%r)")
_ENV_POP = ("for _sr_k, _sr_v in _sr_env_saved.items():\n"
            "    _sr_os.environ.pop(_sr_k, None) if _sr_v is None else _sr_os.environ.__setitem__(_sr_k, _sr_v)\n"
            "del _sr_env_saved")


class _Ctx:
    def __init__(self, ctx: Context, kernel: Kernel):
        self.ctx = ctx
        self.kernel = kernel
        self.count = 0
        self.lock = threading.Lock()


class CodeInterpreter(Sandbox):
    """Sandbox with run_code: a persistent Python interpreter, like E2B's code
    interpreter. Use as `from sandrouter.e2b import CodeInterpreter as Sandbox`."""

    default_template = "code-interpreter-v1"
    DEFAULT_CONTEXT = "default"

    def __init__(self, *a: Any, **kw: Any):
        super().__init__(*a, **kw)
        self._ctxs: Dict[str, _Ctx] = {}
        self._ctx_lock = threading.Lock()

    def run_code(self, code: str, language: Optional[str] = None, context: Optional[Context] = None,
                 on_stdout: Optional[Callable[[OutputMessage], Any]] = None,
                 on_stderr: Optional[Callable[[OutputMessage], Any]] = None,
                 on_result: Optional[Callable[[Result], Any]] = None,
                 on_error: Optional[Callable[[ExecutionError], Any]] = None,
                 envs: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
                 request_timeout: Optional[float] = None) -> Execution:
        """Runs Python code; imports and variables persist between calls (per context).
        An exception in the code is returned as execution.error, not raised.
        timeout (seconds, default 300, 0 = none) interrupts the code and raises TimeoutException."""
        if language and context:
            raise InvalidArgumentException("You can provide context or language, but not both at the same time.")
        _check_language(language)
        c = self._ctx(context.id if context else self.DEFAULT_CONTEXT)
        timeout = None if timeout == 0 else (timeout or 300)
        with c.lock:
            if envs:
                self._run(c, _ENV_PUSH % (sorted(envs), dict(envs)))
            try:
                fired = threading.Event()
                timer = None
                if timeout is not None:
                    def stop() -> None:
                        fired.set()
                        try:
                            c.kernel.interrupt()
                        except SandrouterError:
                            pass
                    timer = threading.Timer(timeout, stop)
                    timer.daemon = True
                    timer.start()
                try:
                    r = self._run(c, code)
                finally:
                    if timer is not None:
                        timer.cancel()
            finally:
                if envs:
                    self._run(c, _ENV_POP)
            if fired.is_set() and r.error and r.error.get("name") == "KeyboardInterrupt":
                raise TimeoutException("Execution timed out: the 'timeout' option can be used to increase this timeout")
            c.count += 1
            count = c.count
        now = time.time_ns() if hasattr(time, "time_ns") else int(time.time() * 1e9)
        out = r.stdout.splitlines(keepends=True)
        err = r.stderr.splitlines(keepends=True)
        results = [Result(text=r.value, is_main_result=True)] if r.value is not None else []
        error = None
        if r.error:
            error = ExecutionError(r.error.get("name", ""), r.error.get("message", ""), r.error.get("traceback", ""))
        for line in out:
            if on_stdout:
                on_stdout(OutputMessage(line, now, False))
        for line in err:
            if on_stderr:
                on_stderr(OutputMessage(line, now, True))
        for res in results:
            if on_result:
                on_result(res)
        if error is not None and on_error:
            on_error(error)
        return Execution(results, Logs(out, err), error, count)

    def create_code_context(self, cwd: Optional[str] = None, language: Optional[str] = None,
                            request_timeout: Optional[float] = None) -> Context:
        """A separate interpreter with its own state."""
        _check_language(language)
        cid = uuid.uuid4().hex
        self._ctx(cid, cwd)
        return self._ctxs[cid].ctx

    def list_code_contexts(self) -> List[Context]:
        return [c.ctx for c in self._ctxs.values()]

    def remove_code_context(self, context: Union[Context, str]) -> None:
        cid = context.id if isinstance(context, Context) else context
        with self._ctx_lock:
            c = self._ctxs.pop(cid, None)
        if c is not None:
            with _errors():
                c.kernel.close()

    def restart_code_context(self, context: Union[Context, str]) -> None:
        """Starts a fresh interpreter for the context (its state is lost)."""
        cid = context.id if isinstance(context, Context) else context
        with self._ctx_lock:
            c = self._ctxs.get(cid)
        if c is None:
            raise NotFoundException("no context %s" % cid)
        with c.lock:
            with _errors():
                c.kernel.close()
                c.kernel = self.sandrouter.kernel(cwd=c.ctx.cwd or None)
            c.count = 0

    def _ctx(self, cid: str, cwd: Optional[str] = None) -> _Ctx:
        with self._ctx_lock:
            c = self._ctxs.get(cid)
            if c is None:
                with _errors():
                    k = self.sandrouter.kernel(cwd=cwd)
                c = _Ctx(Context(cid, "python", cwd or ""), k)
                self._ctxs[cid] = c
            return c

    def _run(self, c: _Ctx, code: str) -> KernelResult:
        with _errors():
            return c.kernel.run(code)

    def _close(self) -> None:
        with self._ctx_lock:
            ctxs = list(self._ctxs.values())
            self._ctxs.clear()
        for c in ctxs:
            # The sandbox is about to be deleted: just drop the connections.
            c.kernel.closed = True
            try:
                c.kernel.close()
            except Exception:
                pass

    def __repr__(self) -> str:
        return "CodeInterpreter(sandbox_id=%r)" % self.sandbox_id


def _check_language(language: Optional[str]) -> None:
    if language in (None, "python", "py", "python3"):
        return
    if language in ("bash", "sh"):
        raise _unsupported("run_code(language=%r)" % language, "use commands.run(code)")
    if language in ("javascript", "js", "typescript", "ts"):
        raise _unsupported("run_code(language=%r)" % language,
                           "use sandrouter.Client().run_code(code, language=...) (fresh environment per call) "
                           "or commands.run('node -e ...')")
    raise _unsupported("run_code(language=%r)" % language, "only Python is supported; use commands.run")
