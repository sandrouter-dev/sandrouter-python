"""Sandrouter Python SDK: one API key, sandboxes from every provider.

Stdlib only (Python 3.8+). API reference: https://sandrouter.dev/docs

    import sandrouter

    sr = sandrouter.Client()  # reads SANDROUTER_API_KEY
    with sr.create(provider="auto") as sbx:  # deleted on exit
        sbx.write_file("/work/main.py", "print(sum(range(10)))")
        r = sbx.exec(["python3", "/work/main.py"])
        print(r.exit_code, r.stdout)  # 0 45

asyncio: sandrouter.AsyncClient, same methods with await (see sandrouter/aio.py).
"""

from .client import DEFAULT_BASE_URL, MAX_FORK_COUNT, App, BatchResult, PACKAGE_REGISTRIES, Client, ExecResult, ForkManyResult, Kernel, KernelResult, Process, RunResult, Sandbox, SandrouterError, Secret, Terminal, TerminalClosedError
from .client import (BadRequestError, AuthenticationError, PaymentRequiredError, PermissionDeniedError, NotFoundError, ConflictError, PayloadTooLargeError, RateLimitError, SandboxGoneError, SandboxNotReadyError, PauseFailedError, TemplateBuildError, UnsupportedError, ServiceUnavailableError, InternalServerError)
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .aio import AsyncClient, AsyncForkManyResult, AsyncKernel, AsyncSandbox

_ASYNC = ("AsyncClient", "AsyncForkManyResult", "AsyncKernel", "AsyncSandbox")


def __getattr__(name: str) -> Any:
    # The asyncio client loads on first use (PEP 562), so `import sandrouter`
    # doesn't import asyncio, and the sync client works on its own.
    if name in _ASYNC:
        from . import aio
        return getattr(aio, name)
    raise AttributeError("module 'sandrouter' has no attribute %r" % name)

__all__ = ["App", "BatchResult", "DEFAULT_BASE_URL", "ForkManyResult", "MAX_FORK_COUNT", "PACKAGE_REGISTRIES", "Client", "ExecResult", "Kernel", "KernelResult", "Process", "RunResult", "Sandbox", "SandrouterError", "Secret", "Terminal", "TerminalClosedError",
           "BadRequestError", "AuthenticationError", "PaymentRequiredError", "PermissionDeniedError", "NotFoundError", "ConflictError", "PayloadTooLargeError", "RateLimitError", "SandboxGoneError", "SandboxNotReadyError", "PauseFailedError", "TemplateBuildError", "UnsupportedError", "ServiceUnavailableError", "InternalServerError"]
# Star imports list the async names only where aio.py is installed (an older
# served wheel may lack it); otherwise `from sandrouter import *` would fail.
import importlib.util as _ilu
if _ilu.find_spec(__name__ + ".aio") is not None:
    __all__ += ["AsyncClient", "AsyncForkManyResult", "AsyncKernel", "AsyncSandbox"]
del _ilu
__version__ = "0.1.2"
