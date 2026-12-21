"""Integration helpers with a fake client (no network). The framework
wrappers are tested only where the framework is installed."""

import asyncio
import importlib.util
import json
import os
import threading
import unittest

from http.server import ThreadingHTTPServer

from sandrouter import Client, ExecResult, KernelResult, RunResult, SandrouterError
from sandrouter import integrations as ig
from tests import test_kernel


# CI's "framework integrations" job sets this, so a framework that fails to
# install fails the job instead of silently skipping its test.
REQUIRE_FRAMEWORKS = os.environ.get("SANDROUTER_REQUIRE_FRAMEWORKS") == "1"


def has(mod):
    try:
        found = importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        found = False
    if not found and REQUIRE_FRAMEWORKS:
        raise ImportError("SANDROUTER_REQUIRE_FRAMEWORKS=1 but %s is not installed" % mod)
    return found


class FakeKernel:
    def __init__(self, results=None):
        self.results = list(results or [])
        self.codes = []
        self.closed = False
        self.interrupted = threading.Event()
        self.block = False

    def run(self, code):
        self.codes.append(code)
        if self.block:  # an endless loop until interrupted
            self.interrupted.wait(5)
            return KernelResult({"error": {"name": "KeyboardInterrupt", "message": "", "traceback": "KeyboardInterrupt"}})
        r = self.results.pop(0) if self.results else {"stdout": ""}
        if isinstance(r, Exception):
            raise r
        return KernelResult(r)

    def interrupt(self):
        self.interrupted.set()

    def close(self):
        self.closed = True


class FakeSandbox:
    def __init__(self, kernel_error=None, kernels=None):
        self.kernel_error = kernel_error
        self.kernels = list(kernels or [])
        self.started = []
        self.execs = []
        self.exec_results = []
        self.deleted = 0
        self.delete_error = None

    def kernel(self):
        if self.kernel_error:
            raise self.kernel_error
        k = self.kernels.pop(0) if self.kernels else FakeKernel()
        self.started.append(k)
        return k

    def exec(self, cmd, **kw):
        self.execs.append((cmd, kw))
        return ExecResult(self.exec_results.pop(0) if self.exec_results else {"exitCode": 0, "stdout": ""})

    def delete(self):
        self.deleted += 1
        if self.delete_error:
            raise self.delete_error


class FakeClient:
    def __init__(self, sandbox=None):
        self.sbx = sandbox or FakeSandbox()
        self.creates = []
        self.runs = []
        self.run_result = {"stdout": "4\n", "stderr": "", "exitCode": 0}

    def create(self, **kw):
        self.creates.append(kw)
        return self.sbx

    def run_code(self, code, language="javascript", timeout_ms=None):
        self.runs.append((code, language, timeout_ms))
        return RunResult(self.run_result)


class FormatTest(unittest.TestCase):
    def test_parts(self):
        self.assertEqual(ig.format_output("hi\n"), "hi")
        self.assertEqual(ig.format_output(), "(no output)")
        self.assertEqual(ig.format_output("a\n", "boom\n", 2), "a\n[stderr]\nboom\n[exit code 2]")
        self.assertEqual(ig.format_output("", "", 1), "[exit code 1]")

    def test_truncates_at_16_kib(self):
        out = ig.format_output("x" * 100000)
        self.assertTrue(out.startswith("x" * ig.MAX_OUTPUT))
        self.assertNotIn("x" * (ig.MAX_OUTPUT + 1), out)
        self.assertIn("[output truncated: 100000 bytes", out)

    def test_truncation_keeps_utf8_valid(self):
        out = ig.format_output("é" * 10000, limit=101)  # 2 bytes each: the cut lands mid-character
        self.assertTrue(out.startswith("é" * 50 + "\n[output truncated"))


class RunJavascriptTest(unittest.TestCase):
    def test_ok(self):
        c = FakeClient()
        self.assertEqual(ig.run_javascript("2 + 2", client=c), "4")
        self.assertEqual(c.runs, [("2 + 2", "javascript", None)])

    def test_error_is_a_result(self):
        c = FakeClient()
        c.run_result = {"stdout": "", "stderr": "ReferenceError: x is not defined", "exitCode": 1}
        self.assertEqual(ig.run_javascript("x", client=c), "[stderr]\nReferenceError: x is not defined\n[exit code 1]")

    def test_timeout(self):
        c = FakeClient()
        c.run_result = {"exitCode": 124, "timedOut": True}
        self.assertEqual(ig.run_javascript("for(;;){}", client=c), "[exit code 124]\n[timed out]")


class PythonSandboxTest(unittest.TestCase):
    def test_lazy_create_and_reuse(self):
        k = FakeKernel([{"stdout": "", "value": None}, {"stdout": "", "value": "42"}])
        c = FakeClient(FakeSandbox(kernels=[k]))
        ps = ig.PythonSandbox(client=c, network=["pypi.org"])
        self.assertEqual(c.creates, [])  # nothing until the first run
        self.assertEqual(ps.run("x = 42"), "(no output)")
        self.assertEqual(ps.run("x"), "42")
        self.assertEqual(c.creates, [{"network": ["pypi.org"]}])
        self.assertEqual(k.codes, ["x = 42", "x"])
        self.assertEqual(len(c.sbx.started), 1)

    def test_stdout_value_and_error(self):
        k = FakeKernel([
            {"stdout": "hi\n", "value": "3"},
            {"stdout": "partial\n", "error": {"name": "ZeroDivisionError", "message": "division by zero",
                                              "traceback": "Traceback ...\nZeroDivisionError: division by zero\n"}},
        ])
        ps = ig.PythonSandbox(client=FakeClient(FakeSandbox(kernels=[k])))
        self.assertEqual(ps.run("print('hi'); 1 + 2"), "hi\n3")
        self.assertEqual(ps.run("1/0"),
                         "partial\n[stderr]\nTraceback ...\nZeroDivisionError: division by zero\n[exit code 1]")

    def test_falls_back_to_exec_without_processes(self):
        sbx = FakeSandbox(kernel_error=SandrouterError(501, "not supported by e2b"))
        sbx.exec_results = [{"exitCode": 0, "stdout": "2\n"}, {"exitCode": 3, "stdout": "", "stderr": "bad\n"}]
        ps = ig.PythonSandbox(client=FakeClient(sbx), timeout_sec=9)
        self.assertEqual(ps.run("print(1+1)"), "2")
        self.assertEqual(ps.run("import sys; sys.exit(3)"), "[stderr]\nbad\n[exit code 3]")
        self.assertEqual(sbx.execs[0], (["python3", "-c", "print(1+1)"], {"timeout_sec": 9}))
        self.assertEqual(len(sbx.execs), 2)  # no second kernel attempt

    def test_other_kernel_errors_raise(self):
        sbx = FakeSandbox(kernel_error=SandrouterError(402, "no credit"))
        with self.assertRaises(SandrouterError):
            ig.PythonSandbox(client=FakeClient(sbx)).run("1")

    def test_no_kernel(self):
        sbx = FakeSandbox()
        ps = ig.PythonSandbox(client=FakeClient(sbx), use_kernel=False)
        ps.run("print(1)")
        self.assertEqual(sbx.started, [])
        self.assertEqual(len(sbx.execs), 1)

    def test_exec_timeout(self):
        sbx = FakeSandbox(kernel_error=SandrouterError(501, "no"))
        sbx.exec_results = [{"exitCode": 124, "timedOut": True}]
        out = ig.PythonSandbox(client=FakeClient(sbx), timeout_sec=5).run("while True: pass")
        self.assertEqual(out, "[exit code 124]\n[timed out after 5 s]")

    def test_kernel_timeout_interrupts(self):
        k = FakeKernel()
        k.block = True
        ps = ig.PythonSandbox(client=FakeClient(FakeSandbox(kernels=[k])), timeout_sec=0.05)
        out = ps.run("while True: pass")
        self.assertTrue(k.interrupted.is_set())
        self.assertIn("[timed out after", out)
        self.assertIn("variables kept", out)

    def test_kernel_exit_starts_a_new_one(self):
        k1 = FakeKernel([SandrouterError(0, "kernel exited (code 1)")])
        k2 = FakeKernel([{"value": "1"}])
        sbx = FakeSandbox(kernels=[k1, k2])
        ps = ig.PythonSandbox(client=FakeClient(sbx))
        self.assertIn("variables were reset", ps.run("import os; os._exit(1)"))
        self.assertEqual(ps.run("1"), "1")
        self.assertEqual(len(sbx.started), 2)

    def test_expired_sandbox_is_replaced(self):
        k1 = FakeKernel([{"value": "1"}, SandrouterError(404, "no such sandbox")])
        k2 = FakeKernel([{"value": "2"}])
        sbx = FakeSandbox(kernels=[k1, k2])
        c = FakeClient(sbx)
        ps = ig.PythonSandbox(client=c)
        self.assertEqual(ps.run("1"), "1")
        out = ps.run("2")
        self.assertIn("the sandbox ended (no such sandbox)", out)
        self.assertTrue(k1.closed)
        self.assertEqual(sbx.deleted, 1)
        self.assertEqual(ps.run("2"), "2")
        self.assertEqual(len(c.creates), 2)

    def test_api_errors_raise(self):
        k = FakeKernel([SandrouterError(402, "no credit")])
        ps = ig.PythonSandbox(client=FakeClient(FakeSandbox(kernels=[k])))
        with self.assertRaises(SandrouterError):
            ps.run("1")

    def test_close(self):
        c = FakeClient()
        with ig.PythonSandbox(client=c) as ps:
            ps.run("1")
        self.assertTrue(c.sbx.started[0].closed)
        self.assertEqual(c.sbx.deleted, 1)
        ps.close()  # twice is fine
        self.assertEqual(c.sbx.deleted, 1)
        with self.assertRaises(SandrouterError):
            ps.run("1")

    def test_close_unused_creates_nothing(self):
        c = FakeClient()
        ig.PythonSandbox(client=c).close()
        self.assertEqual(c.creates, [])

    def test_close_gone_is_fine_other_errors_raise(self):
        c = FakeClient()
        c.sbx.delete_error = SandrouterError(404, "not found")
        ps = ig.PythonSandbox(client=c)
        ps.run("1")
        ps.close()
        c2 = FakeClient()
        c2.sbx.delete_error = SandrouterError(500, "oops")
        ps2 = ig.PythonSandbox(client=c2)
        ps2.run("1")
        with self.assertRaises(SandrouterError):
            ps2.close()

    def test_output_truncated(self):
        k = FakeKernel([{"stdout": "y" * 50000}])
        out = ig.PythonSandbox(client=FakeClient(FakeSandbox(kernels=[k]))).run("print('y' * 50000)")
        self.assertLess(len(out), ig.MAX_OUTPUT + 100)


class RealKernelTest(unittest.TestCase):
    """PythonSandbox over the real client and kernel driver (test_kernel's fake processes API)."""

    def setUp(self):
        self.fake = test_kernel.Fake()
        self.deletes = []
        base = test_kernel.handler(self.fake)
        deletes = self.deletes

        class H(base):
            timeout = 1  # idle keep-alive reads end, so server_close() can join

            def do_DELETE(self):
                deletes.append(self.path)
                self._send(204, {})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        # Non-daemon handler threads, so server_close() in tearDown joins them; a
        # daemon handler still writing to stderr at interpreter exit crashed CI.
        self.srv.daemon_threads = False
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.sr = Client(api_key=test_kernel.KEY, base_url="http://127.0.0.1:%d" % self.srv.server_port, timeout=10)

    def tearDown(self):
        for pr in self.fake.procs.values():
            if pr.p.poll() is None:
                pr.p.kill()
        self.sr.close()
        self.srv.shutdown()
        self.srv.server_close()

    def test_state_errors_timeout_close(self):
        with ig.PythonSandbox(client=self.sr, timeout_sec=1) as ps:
            self.assertEqual(ps.run("x = 40"), "(no output)")
            self.assertEqual(ps.run("print('hi')\nx + 2"), "hi\n42")
            out = ps.run("1/0")
            self.assertIn("ZeroDivisionError: division by zero", out)
            self.assertTrue(out.endswith("[exit code 1]"))
            out = ps.run("while True: pass")
            self.assertIn("[timed out after 1 s; interrupted, variables kept]", out)
            self.assertEqual(ps.run("x"), "40")
        self.assertEqual(self.deletes, ["/v1/sandboxes/sr_1"])


class MissingFrameworkTest(unittest.TestCase):
    def test_import_errors_name_the_package(self):
        for fn, mod, pip in ((ig.langchain_tools, "langchain_core", "langchain-core"),
                             (ig.openai_agents_tools, "agents", "openai-agents"),
                             (ig.llamaindex_tools, "llama_index.core", "llama-index-core")):
            if has(mod.split(".")[0]) and has(mod):
                continue
            with self.assertRaises(ImportError) as cm:
                fn(client=FakeClient())
            self.assertIn("pip install " + pip, str(cm.exception))


class FailingClient(FakeClient):
    """A client whose API calls fail, as with a bad key or no credit."""

    def run_code(self, code, language="javascript", timeout_ms=None):
        raise SandrouterError(401, "invalid API key")


class OpenAIToolErrorTest(unittest.TestCase):
    def test_api_errors_raise_others_go_to_the_model(self):
        with self.assertRaises(SandrouterError):
            ig._openai_tool_error(None, SandrouterError(402, "no credit"))
        self.assertEqual(ig._openai_tool_error(None, ValueError("Invalid JSON input for tool run_python")),
                         "An error occurred while running the tool: Invalid JSON input for tool run_python")


def _check_api_error_raises(test, tools, call):
    """An API error (bad key, no credit) raises through the framework instead of
    becoming a tool result the model retries forever."""
    with test.assertRaises(SandrouterError):
        call(tools[0], "1")


def _check_tools(test, tools, sandbox, client, call):
    """call(tool, code) -> str runs a tool the way its framework would."""
    test.assertEqual(len(tools), 2)
    test.assertEqual(call(tools[0], "2 + 2"), "4")
    test.assertEqual(client.runs[-1][0], "2 + 2")
    client.sbx.kernels = [FakeKernel([{"value": "'ok'"}])]
    test.assertEqual(call(tools[1], "'ok'"), "'ok'")
    test.assertIsInstance(sandbox, ig.PythonSandbox)
    sandbox.close()
    test.assertEqual(client.sbx.deleted, 1)


@unittest.skipUnless(has("langchain_core"), "langchain-core not installed")
class LangChainTest(unittest.TestCase):
    def test_tools(self):
        c = FakeClient()
        tools, sandbox = ig.langchain_tools(client=c)
        self.assertEqual([t.name for t in tools], ["run_javascript", "run_python"])
        self.assertIn("code", tools[1].args)
        _check_tools(self, tools, sandbox, c, lambda t, code: t.invoke({"code": code}))
        _check_api_error_raises(self, ig.langchain_tools(client=FailingClient())[0],
                                lambda t, code: t.invoke({"code": code}))


@unittest.skipUnless(has("agents"), "openai-agents not installed")
class OpenAIAgentsTest(unittest.TestCase):
    def test_tools(self):
        from agents.tool_context import ToolContext
        c = FakeClient()
        tools, sandbox = ig.openai_agents_tools(client=c)
        self.assertEqual([t.name for t in tools], ["run_javascript", "run_python"])
        self.assertIn("code", tools[1].params_json_schema["properties"])

        def call(t, code):
            args = json.dumps({"code": code})
            ctx = ToolContext(context=None, tool_name=t.name, tool_call_id="call_1", tool_arguments=args)
            return asyncio.run(t.on_invoke_tool(ctx, args))
        _check_tools(self, tools, sandbox, c, call)
        _check_api_error_raises(self, ig.openai_agents_tools(client=FailingClient())[0], call)
        # a model mistake (wrong argument name) is a result the model can read and fix
        args = json.dumps({"src": "1"})
        ctx = ToolContext(context=None, tool_name="run_python", tool_call_id="call_2", tool_arguments=args)
        out = asyncio.run(tools[1].on_invoke_tool(ctx, args))
        self.assertTrue(out.startswith("An error occurred while running the tool: "), out)


@unittest.skipUnless(has("llama_index") and has("llama_index.core"), "llama-index-core not installed")
class LlamaIndexTest(unittest.TestCase):
    def test_tools(self):
        c = FakeClient()
        tools, sandbox = ig.llamaindex_tools(client=c)
        self.assertEqual([t.metadata.name for t in tools], ["run_javascript", "run_python"])
        _check_tools(self, tools, sandbox, c, lambda t, code: str(t.call(code=code)))
        _check_api_error_raises(self, ig.llamaindex_tools(client=FailingClient())[0],
                                lambda t, code: t.call(code=code))


if __name__ == "__main__":
    unittest.main()
