"""Code-execution tools for agent frameworks, backed by Sandrouter.

One line gives an agent two tools, run_javascript and run_python:

    from sandrouter.integrations import langchain_tools
    tools, sandbox = langchain_tools()    # reads SANDROUTER_API_KEY
    ...                                   # give `tools` to your agent
    sandbox.close()                       # deletes the Python sandbox (if one was made)

Every *_tools() function returns (tools, sandbox): a list of the framework's
tool objects and the PythonSandbox behind run_python. The sandbox is created
on the first run_python call and reused, so variables and imports persist
between calls; close() deletes it. If it expires (TTL) or is deleted, the
next call makes a new one (the tool output says variables were reset).

The frameworks are optional. Nothing here imports them until you call their
function, and a missing one raises ImportError with the pip command.

Tool output is one string: stdout, then stderr and the exit code if any,
cut at 16 KiB so a noisy program cannot fill the model's context. A
failing program is a result the model can read, not an exception; API
errors (bad key, no credit) raise SandrouterError.
"""

import importlib
import threading
from typing import Any, Callable, List, Optional, Tuple

from .client import Client, SandrouterError

MAX_OUTPUT = 16 * 1024  # bytes of tool output (UTF-8) given back to the model

RUN_JAVASCRIPT_DESCRIPTION = (
    "Run a JavaScript snippet in a fresh, isolated environment and return its output. "
    "The value of the final expression is printed, as is anything passed to console.log. "
    "No network, no files, nothing kept between calls; at most 10 seconds."
)
RUN_PYTHON_DESCRIPTION = (
    "Run Python 3 code in an isolated sandbox and return its output. "
    "Variables, imports and files persist between calls, like a notebook. "
    "The repr of a final expression is returned, as is anything printed. "
    "No network access."
)


def format_output(stdout: str = "", stderr: str = "", exit_code: int = 0, limit: int = MAX_OUTPUT) -> str:
    """stdout, then stderr and the exit code if any, cut at limit bytes."""
    parts: List[str] = []
    if stdout:
        parts.append(stdout.rstrip("\n"))
    if stderr:
        parts.append("[stderr]\n" + stderr.rstrip("\n"))
    if exit_code:
        parts.append("[exit code %d]" % exit_code)
    return _truncate("\n".join(parts) if parts else "(no output)", limit)


def _truncate(s: str, limit: int) -> str:
    b = s.encode("utf-8")
    if len(b) <= limit:
        return s
    note = "\n[output truncated: %d bytes, showing the first %d]" % (len(b), limit)
    return b[:limit].decode("utf-8", "ignore") + note


def run_javascript(code: str, client: Optional[Client] = None, timeout_ms: Optional[int] = None) -> str:
    """Runs a JavaScript snippet without a sandbox (Client.run_code); returns the tool output string."""
    c = client if client is not None else Client()
    r = c.run_code(code, language="javascript", timeout_ms=timeout_ms)
    out = format_output(r.stdout, r.stderr, r.exit_code)
    if r.timed_out:
        out += "\n[timed out]"
    return out


class PythonSandbox:
    """One sandbox for run_python, created on first use and reused.

    Code runs in a warm Python interpreter (Sandbox.kernel()), so state
    persists and a call takes milliseconds. Where a provider has no
    background processes it falls back to `python3 -c` per call (no state
    between calls). A call longer than timeout_sec is interrupted.

    Use as a context manager, or call close() when the agent is done.
    create_kwargs go to Client.create (e.g. network=["pypi.org",
    "files.pythonhosted.org"] to allow pip install, ttl_sec, provider).
    """

    def __init__(self, client: Optional[Client] = None, timeout_sec: int = 60, use_kernel: bool = True,
                 **create_kwargs: Any):
        self._client = client
        self.timeout_sec = timeout_sec
        self._use_kernel = use_kernel
        self._create_kwargs = create_kwargs
        self._lock = threading.Lock()  # one run at a time: a kernel runs cells in order
        self.sandbox: Any = None
        self._kernel: Any = None
        self.closed = False

    @property
    def client(self) -> Client:
        if self._client is None:
            self._client = Client()
        return self._client

    def run(self, code: str) -> str:
        """Runs code; returns stdout, stderr, a final expression's repr and any error, as one string."""
        with self._lock:
            if self.closed:
                raise SandrouterError(0, "PythonSandbox is closed")
            if self.sandbox is None:
                self.sandbox = self.client.create(**self._create_kwargs)
            try:
                return self._run(code)
            except SandrouterError as e:
                if e.status not in (404, 410):
                    raise
                # The sandbox expired (TTL), was deleted or ran out of memory: the
                # next call makes a new one. Delete the old one in case it is still billing.
                if self._kernel is not None:
                    self._quiet_close(self._kernel)
                try:
                    self.sandbox.delete()
                except Exception:
                    pass
                self._kernel = self.sandbox = None
                return _truncate("[error] the sandbox ended (%s); the next call starts a new one, "
                                 "so variables and files are reset" % e.message, MAX_OUTPUT)

    def _run(self, code: str) -> str:
        if self._use_kernel and self._kernel is None:
            try:
                self._kernel = self.sandbox.kernel()
            except SandrouterError as e:
                if e.status == 501:  # this provider has no background processes
                    self._use_kernel = False
                else:
                    raise
        if self._kernel is not None:
            return self._run_kernel(code)
        r = self.sandbox.exec(["python3", "-c", code], timeout_sec=self.timeout_sec)
        out = format_output(r.stdout, r.stderr, r.exit_code)
        if r.timed_out:
            out += "\n[timed out after %d s]" % self.timeout_sec
        elif r.error:
            out += "\n[error] " + r.error
        return out

    def _run_kernel(self, code: str) -> str:
        k = self._kernel
        timer = threading.Timer(self.timeout_sec, self._interrupt, (k,))
        timer.daemon = True
        timer.start()
        try:
            r = k.run(code)
        except SandrouterError as e:
            if e.status != 0:
                raise
            # The interpreter itself ended (e.g. os._exit, out of memory): start a new one next call.
            self._quiet_close(k)
            self._kernel = None
            return _truncate("[error] the Python process exited, so variables were reset: %s" % e.message, MAX_OUTPUT)
        finally:
            timer.cancel()
        stdout = r.stdout
        if r.value is not None:
            stdout = (stdout.rstrip("\n") + "\n" if stdout else "") + r.value
        stderr = r.stderr
        if r.error:
            if r.error.get("name") == "KeyboardInterrupt":
                stderr += "[timed out after %d s; interrupted, variables kept]" % self.timeout_sec
            else:
                stderr += r.error.get("traceback") or "%s: %s" % (r.error.get("name"), r.error.get("message"))
        if r.truncated:
            stderr += "\n[output truncated]"
        return format_output(stdout, stderr, 1 if r.error else 0)

    @staticmethod
    def _quiet_close(k: Any) -> None:
        try:
            k.close()
        except Exception:  # best effort: deleting the sandbox ends it anyway
            pass

    @staticmethod
    def _interrupt(k: Any) -> None:
        try:
            k.interrupt()
        except Exception:  # best effort: the run may have just finished
            pass

    def close(self) -> None:
        """Stops the interpreter and deletes the sandbox. Safe to call twice."""
        with self._lock:
            self.closed = True
            k, sbx = self._kernel, self.sandbox
            self._kernel = self.sandbox = None
        if k is not None:
            self._quiet_close(k)
        if sbx is not None:
            try:
                sbx.delete()
            except SandrouterError as e:
                if not e.not_found:
                    raise

    def __enter__(self) -> "PythonSandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _functions(client: Optional[Client], **sandbox_kwargs: Any) -> Tuple[Callable[[str], str], Callable[[str], str], PythonSandbox]:
    """Plain functions with the signatures the frameworks read, plus their sandbox."""
    c = client if client is not None else Client()  # fail now on a missing key, not at the first tool call
    sandbox = PythonSandbox(client=c, **sandbox_kwargs)

    def run_javascript_tool(code: str) -> str:
        return run_javascript(code, client=c)

    def run_python(code: str) -> str:
        return sandbox.run(code)

    run_javascript_tool.__name__ = "run_javascript"
    run_javascript_tool.__doc__ = RUN_JAVASCRIPT_DESCRIPTION
    run_python.__doc__ = RUN_PYTHON_DESCRIPTION
    return run_javascript_tool, run_python, sandbox


def _need(what: str, pip: str) -> ImportError:
    return ImportError("sandrouter.integrations: %s is not installed; pip install %s" % (what, pip))


def langchain_tools(client: Optional[Client] = None, **sandbox_kwargs: Any) -> Tuple[List[Any], PythonSandbox]:
    """LangChain / LangGraph tools: ([run_javascript, run_python] StructuredTools, sandbox).

    sandbox_kwargs go to PythonSandbox (timeout_sec, network=[...], ...)."""
    try:
        StructuredTool: Any = importlib.import_module("langchain_core.tools").StructuredTool
    except ImportError:
        raise _need("LangChain", "langchain-core") from None
    js, py, sandbox = _functions(client, **sandbox_kwargs)
    tools: List[Any] = [
        StructuredTool.from_function(func=js, name="run_javascript", description=RUN_JAVASCRIPT_DESCRIPTION),
        StructuredTool.from_function(func=py, name="run_python", description=RUN_PYTHON_DESCRIPTION),
    ]
    return tools, sandbox


def _openai_tool_error(ctx: Any, error: Exception) -> str:
    """failure_error_function for the OpenAI Agents SDK. Its default turns every
    exception into "An error occurred while running the tool.", so a bad key or
    no credit would loop silently; API errors raise here as in the other frameworks.
    Other errors (e.g. the model sent invalid JSON) go back to the model."""
    if isinstance(error, SandrouterError):
        raise error
    return "An error occurred while running the tool: %s" % error


def openai_agents_tools(client: Optional[Client] = None, **sandbox_kwargs: Any) -> Tuple[List[Any], PythonSandbox]:
    """OpenAI Agents SDK tools: ([run_javascript, run_python] FunctionTools, sandbox)."""
    try:
        function_tool: Any = importlib.import_module("agents").function_tool
    except ImportError:
        raise _need("the OpenAI Agents SDK", "openai-agents") from None
    js, py, sandbox = _functions(client, **sandbox_kwargs)
    tools: List[Any] = [
        function_tool(js, name_override="run_javascript", description_override=RUN_JAVASCRIPT_DESCRIPTION,
                      failure_error_function=_openai_tool_error),
        function_tool(py, name_override="run_python", description_override=RUN_PYTHON_DESCRIPTION,
                      failure_error_function=_openai_tool_error),
    ]
    return tools, sandbox


def llamaindex_tools(client: Optional[Client] = None, **sandbox_kwargs: Any) -> Tuple[List[Any], PythonSandbox]:
    """LlamaIndex tools: ([run_javascript, run_python] FunctionTools, sandbox).

    LlamaIndex agents catch every tool exception and hand it to the model as
    text (ToolCallResult.tool_output.exception), so a bad key or no credit
    would loop until max_iterations. FunctionTool has no per-tool error hook
    (unlike failure_error_function in openai_agents_tools()), so check the
    event stream and re-raise SandrouterError yourself; see
    examples/llamaindex_agent.py (run_agent)."""
    try:
        FunctionTool: Any = importlib.import_module("llama_index.core.tools").FunctionTool
    except ImportError:
        raise _need("LlamaIndex", "llama-index-core") from None
    js, py, sandbox = _functions(client, **sandbox_kwargs)
    tools: List[Any] = [
        FunctionTool.from_defaults(fn=js, name="run_javascript", description=RUN_JAVASCRIPT_DESCRIPTION),
        FunctionTool.from_defaults(fn=py, name="run_python", description=RUN_PYTHON_DESCRIPTION),
    ]
    return tools, sandbox
