"""sandrouter.e2b (the E2B-compatible interface) against a fake router that
runs commands, files and processes on this machine (processes and the kernel
reuse the fake from test_kernel, which spawns a real python3)."""

import json
import os
import stat
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlparse

from sandrouter import e2b
from sandrouter.e2b import CodeInterpreter, CommandExitException, Sandbox

from tests import test_kernel

KEY = test_kernel.KEY


class Fake(test_kernel.Fake):
    def __init__(self):
        super().__init__()
        self.creates = []
        self.ttl = None
        self.deleted = False
        self.previews = 0
        self.state = "ready"  # GET's state; pause/resume move it
        self.calls = []  # pause/resume POSTs, in order


def handler(fake):
    base = test_kernel.handler(fake)

    class H(base):
        def _chunked(self, objs):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for o in objs:
                line = (json.dumps(o) + "\n").encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
            self.wfile.write(b"0\r\n\r\n")

        def _raw(self, code, data):
            self.send_response(code)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _route(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            segs = u.path.split("/")  # ['', 'v1', 'sandboxes', id, sub...]
            if self.headers.get("Authorization") != "Bearer " + KEY:
                self._body()
                return self._send(401, {"error": "invalid API key"})
            if u.path == "/v1/sandboxes" and self.command == "POST":
                fake.creates.append(json.loads(self._body()))
                fake.deleted = False
                fake.state = "ready"
                return self._send(201, {"id": "sr_1", "provider": "quicksand", "state": "ready"})
            if len(segs) >= 4 and segs[3] != "sr_1" or fake.deleted:
                self._body()
                return self._send(404, {"error": "no such sandbox"})
            sub = segs[4] if len(segs) > 4 else ""
            if sub == "":
                if self.command == "GET":
                    st = fake.state
                    if st in ("pausing", "resuming"):  # the server's tick finishes it by the next GET
                        # pause_fails: the checkpoint fails and the server puts the sandbox back to ready.
                        fake.state = "paused" if st == "pausing" and not getattr(fake, "pause_fails", False) else "ready"
                    return self._send(200, {"id": "sr_1", "provider": "quicksand", "state": st})
                if self.command == "DELETE":
                    fake.deleted = True
                    return self._send(200, {})
                if self.command == "PATCH":
                    fake.ttl = json.loads(self._body())["ttlSec"]
                    return self._send(200, {"id": "sr_1"})
            if sub in ("pause", "resume") and self.command == "POST":
                self._body()
                fake.calls.append(sub)
                if getattr(fake, "pause_disabled", False):
                    return self._send(400, {"error": "pause is not enabled"})
                if not fake.creates[-1].get("pausable"):
                    return self._send(400, {"error": "sandbox is not pausable"})
                if sub == "pause" and fake.state == "ready":
                    fake.state = "pausing"
                elif sub == "resume" and fake.state == "paused":
                    fake.state = "resuming"
                elif fake.state not in (("pausing", "paused") if sub == "pause" else ("resuming", "ready")):
                    return self._send(409, {"error": "sandbox is " + fake.state})
                return self._send(200, {"id": "sr_1", "provider": "quicksand", "state": fake.state})
            if sub == "exec":
                r = json.loads(self._body())
                env = dict(os.environ, **(r.get("env") or {}))
                if "stream" in q:
                    out = subprocess.run(r["cmd"], cwd=r.get("cwd"), env=env, capture_output=True, text=True)
                    return self._chunked([{"stream": "stdout", "data": l, "offset": 0} for l in out.stdout.splitlines(True)] +
                                         [{"stream": "stderr", "data": out.stderr, "offset": 0}] * bool(out.stderr) +
                                         [{"exit": out.returncode, "offset": 0}])
                try:
                    out = subprocess.run(r["cmd"], cwd=r.get("cwd"), env=env, capture_output=True, text=True,
                                         timeout=r.get("timeoutSec") or 60)
                except subprocess.TimeoutExpired:
                    return self._send(200, {"exitCode": -1, "stdout": "", "stderr": "", "timedOut": True, "durationMs": 1})
                except FileNotFoundError as e:
                    return self._send(200, {"exitCode": -1, "stdout": "", "stderr": "", "error": str(e), "durationMs": 1})
                return self._send(200, {"exitCode": out.returncode, "stdout": out.stdout, "stderr": out.stderr, "durationMs": 1})
            if sub == "files":
                path = q.get("path", [""])[0]
                if len(segs) > 5 and segs[5] == "mkdir":
                    os.makedirs(path, exist_ok=True)
                    return self._send(200, {})
                if self.command == "PUT":
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "wb") as f:
                        f.write(self._body())
                    return self._send(200, {"path": path})
                if not os.path.exists(path):
                    return self._send(404, {"error": "no such file or directory"})
                if self.command == "DELETE":
                    shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
                    return self._send(200, {})
                if "list" in q:
                    ents = []
                    for n in sorted(os.listdir(path)):
                        st = os.stat(os.path.join(path, n))
                        ents.append({"name": n, "path": os.path.join(path, n), "size": st.st_size, "mode": stat.filemode(st.st_mode),
                                     "isDir": os.path.isdir(os.path.join(path, n)), "modTime": "2026-12-08T01:02:03.123456789Z"})
                    return self._send(200, {"entries": ents})
                with open(path, "rb") as f:
                    return self._raw(200, f.read())
            if sub == "previews":
                self._body()
                fake.previews += 1
                return self._send(200, {"url": "https://8080-1-slug.sandrouter.app/", "port": 8080})
            if sub == "processes" and self.command == "POST" and len(segs) == 5:
                r = json.loads(self._body())  # like the agent: cwd and env apply
                cmd = r["cmd"]
                if r.get("cwd"):
                    cmd = ["sh", "-c", 'cd "$0" && exec "$@"', r["cwd"]] + cmd
                pid = "p%d" % (len(fake.procs) + 1)
                fake.procs[pid] = test_kernel.Proc(cmd)
                return self._send(201, {"pid": pid, "running": True})
            if sub == "processes":
                if self.command == "GET" and len(segs) == 5:
                    procs = [{"pid": p, "cmd": pr.p.args, "running": pr.p.poll() is None} for p, pr in fake.procs.items()]
                    return self._send(200, {"processes": procs})
                return base.do_POST(self) if self.command == "POST" else base.do_GET(self)
            self._body()
            self._send(404, {"error": "not found"})

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _route

    return H


class E2BTest(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_port
        self.dir = tempfile.mkdtemp()
        env = mock.patch.dict(os.environ, {"SANDROUTER_API_KEY": KEY})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        for pr in self.fake.procs.values():
            if pr.p.poll() is None:
                pr.p.kill()
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def sbx(self, cls=Sandbox, **kw):
        return cls.create(base_url=self.url, **kw)

    def p(self, name):
        return os.path.join(self.dir, name)

    # sandbox lifecycle

    def test_create_maps_options(self):
        sbx = self.sbx(envs={"A": "1"}, metadata={"team": "x"}, cpu_count=2, memory_mb=1024)
        self.assertEqual(sbx.sandbox_id, "sr_1")
        b = self.fake.creates[0]
        self.assertEqual((b["provider"], b["ttlSec"], b["env"], b["labels"], b["cpuMilli"], b["memoryMiB"]),
                         ("auto", 300, {"A": "1"}, {"team": "x"}, 2000, 1024))
        self.assertNotIn("image", b)
        self.assertNotIn("network", b)  # no internet unless asked (E2B's default is on)
        self.sbx(template="python-3.12", timeout=60, network={"allow_out": ["pypi.org"]})
        b = self.fake.creates[1]
        self.assertEqual((b["image"], b["ttlSec"], b["network"]), ("python-3.12", 60, {"allow": ["pypi.org"]}))
        Sandbox(template="base", base_url=self.url)  # the E2B v1 constructor form creates too
        self.assertEqual(len(self.fake.creates), 3)
        self.sbx(allow_internet_access=True)
        self.assertEqual(self.fake.creates[3]["network"], {"internet": True})
        self.sbx(allow_internet_access=True, network={"allow_out": ["pypi.org"]})  # allow_out narrows it
        self.assertEqual(self.fake.creates[4]["network"], {"allow": ["pypi.org"]})

    def test_api_key(self):
        with mock.patch.dict(os.environ, {"SANDROUTER_API_KEY": "", "E2B_API_KEY": "e2b_x"}):
            with self.assertRaises(e2b.AuthenticationException) as cm:
                self.sbx()
            self.assertIn("SANDROUTER_API_KEY", str(cm.exception))
            with self.assertRaises(e2b.AuthenticationException):
                self.sbx(api_key="sr_wrong")
            self.assertEqual(self.sbx(api_key=KEY).sandbox_id, "sr_1")

    def test_kill_timeout_host_context(self):
        sbx = self.sbx()
        self.assertTrue(sbx.is_running())
        sbx.set_timeout(120)
        self.assertEqual(self.fake.ttl, 120)
        Sandbox.set_timeout("sr_1", 90, base_url=self.url)
        self.assertEqual(self.fake.ttl, 90)
        self.assertEqual(sbx.get_host(8080), "8080-1-slug.sandrouter.app")
        sbx.get_host(8080)
        self.assertEqual(self.fake.previews, 1)  # cached per port
        self.assertEqual(Sandbox.connect("sr_1", base_url=self.url).sandbox_id, "sr_1")
        with self.assertRaises(e2b.SandboxNotFoundException):
            Sandbox.connect("sr_nope", base_url=self.url)
        self.assertTrue(sbx.kill())
        self.assertFalse(sbx.is_running())
        self.assertFalse(sbx.kill())  # already gone
        with self.sbx():
            self.assertFalse(self.fake.deleted)
        self.assertTrue(self.fake.deleted)
        self.sbx()
        self.assertTrue(Sandbox.kill("sr_1", base_url=self.url))
        self.assertFalse(Sandbox.kill("sr_1", base_url=self.url))

    def test_unsupported_names_alternative(self):
        sbx = self.sbx()
        for f in (lambda: sbx.pty, lambda: sbx.git, sbx.get_metrics, Sandbox.list,
                  sbx.create_snapshot, lambda: sbx.download_url("/f"), lambda: sbx.upload_url("/f"),
                  lambda: sbx.files.watch_dir("/")):
            with self.assertRaises(NotImplementedError) as cm:
                f()
            self.assertIn("sandrouter.e2b", str(cm.exception))
        with self.assertRaises(NotImplementedError):
            self.sbx(mcp={"x": {}})

    def test_pause_fails_fast_when_checkpoint_fails(self):
        sbx = self.sbx(pausable=True)
        self.fake.pause_fails = True
        t0 = time.monotonic()
        with self.assertRaises(e2b.SandboxException) as cm:
            sbx.pause()
        self.assertLess(time.monotonic() - t0, 2)  # not the 300 s wait_state timeout
        self.assertIn("pause failed, sandbox still running", str(cm.exception))
        self.assertEqual(self.fake.state, "ready")
        # connect() to a sandbox whose pause then fails connects to the running sandbox, no resume.
        self.fake.state = "pausing"
        self.fake.calls.clear()
        same = Sandbox.connect("sr_1", base_url=self.url)
        self.assertEqual((same.sandrouter.info["state"], self.fake.calls), ("ready", []))

    def test_pause_connect_resume(self):
        sbx = self.sbx(pausable=True)
        self.assertIs(self.fake.creates[0]["pausable"], True)
        self.assertEqual(sbx.pause(), "sr_1")  # waits until paused
        self.assertEqual(self.fake.state, "paused")
        self.assertFalse(sbx.is_running())
        self.assertEqual(sbx.pause(), "sr_1")  # pausing a paused sandbox is a no-op
        # Sandbox.connect resumes a paused sandbox and waits until it is ready (E2B v2).
        same = Sandbox.connect("sr_1", timeout=60, base_url=self.url)
        self.assertEqual((self.fake.state, self.fake.ttl, same.sandrouter.info["state"]), ("ready", 60, "ready"))
        self.assertTrue(same.is_running())
        n = len(self.fake.calls)
        Sandbox.connect("sr_1", base_url=self.url)  # a ready sandbox: no resume call
        self.assertEqual(len(self.fake.calls), n)
        # The class forms and the E2B v1/v2 names.
        self.assertEqual(Sandbox.beta_pause("sr_1", base_url=self.url), "sr_1")
        self.assertEqual(self.fake.state, "paused")
        self.assertIsInstance(Sandbox.resume("sr_1", base_url=self.url), Sandbox)
        self.assertEqual(self.fake.state, "ready")
        sbx.beta_pause()
        self.assertIs(sbx.connect(), sbx)  # instance form resumes this handle
        self.assertEqual(self.fake.state, "ready")
        ci = CodeInterpreter.connect("sr_1", base_url=self.url)
        self.assertIsInstance(ci, CodeInterpreter)
        # A sandbox caught mid-pause is waited for, then resumed.
        self.fake.state = "pausing"
        Sandbox.connect("sr_1", base_url=self.url)
        self.assertEqual((self.fake.state, self.fake.calls[-1]), ("ready", "resume"))

    def test_pause_needs_pausable(self):
        sbx = self.sbx()
        self.assertNotIn("pausable", self.fake.creates[0])
        with self.assertRaises(e2b.InvalidArgumentException) as cm:
            sbx.pause()
        self.assertIn("pausable=True", str(cm.exception))
        with self.assertRaises(e2b.SandboxNotFoundException):
            Sandbox.pause("sr_nope", base_url=self.url)
        with self.assertRaises(NotImplementedError) as cm:
            self.sbx(lifecycle={"on_timeout": "pause"})
        self.assertIn("pausable=True", str(cm.exception))

    def test_pause_disabled_has_no_pausable_hint(self):
        sbx = self.sbx(pausable=True)
        self.fake.pause_disabled = True
        try:
            with self.assertRaises(e2b.InvalidArgumentException) as cm:
                sbx.pause()
        finally:
            self.fake.pause_disabled = False
        self.assertIn("pause is not enabled", str(cm.exception))
        self.assertNotIn("pausable=True", str(cm.exception))

    # commands

    def test_commands_run(self):
        sbx = self.sbx()
        r = sbx.commands.run("echo hi $A; pwd", envs={"A": "there"}, cwd=self.dir)
        self.assertEqual((r.stdout, r.stderr, r.exit_code), ("hi there\n%s\n" % os.path.realpath(self.dir), "", 0))
        with self.assertRaises(CommandExitException) as cm:
            sbx.commands.run("echo out; echo bad >&2; exit 3")
        e = cm.exception
        self.assertEqual((e.exit_code, e.stdout, e.stderr), (3, "out\n", "bad\n"))
        self.assertIsInstance(e, e2b.SandboxException)
        self.assertIn("exited with code 3", str(e))
        with self.assertRaises(e2b.TimeoutException):
            sbx.commands.run("sleep 5", timeout=1)

    def test_commands_run_streams_callbacks(self):
        sbx = self.sbx()
        got = []
        r = sbx.commands.run("echo a; echo b; echo c >&2", on_stdout=got.append, on_stderr=lambda s: got.append("E:" + s))
        self.assertEqual(got, ["a\n", "b\n", "E:c\n"])
        self.assertEqual((r.stdout, r.stderr), ("a\nb\n", "c\n"))
        with self.assertRaises(CommandExitException):
            sbx.commands.run("exit 2", on_stdout=got.append)

    def test_background(self):
        sbx = self.sbx()
        h = sbx.commands.run("echo started; read x; echo got $x", background=True, stdin=True)
        self.assertEqual([p.pid for p in sbx.commands.list()], [h.pid])
        h.send_stdin("42\n")
        out = []
        r = h.wait(on_stdout=out.append)
        self.assertEqual(r.stdout, "started\ngot 42\n")
        self.assertEqual("".join(out), r.stdout)
        h2 = sbx.commands.run("sleep 30", background=True)
        self.assertTrue(h2.kill())
        with self.assertRaises(CommandExitException):
            h2.wait()
        self.assertFalse(sbx.commands.kill("p99"))

    def test_close_stdin_sends_eof(self):
        # close_stdin on the handle and on commands posts ?eof=1, so a reader
        # of stdin sees end of input and the command finishes on its own.
        sbx = self.sbx()
        h = sbx.commands.run("wc -c", background=True, stdin=True)
        h.send_stdin("abc")
        h.close_stdin()
        # Checked before wait(): without EOF, wait() would block, not fail.
        self.assertTrue(self.fake.procs[h.pid].p.stdin.closed)
        self.assertEqual(h.wait().stdout.strip(), "3")
        h2 = sbx.commands.run("cat", background=True, stdin=True)
        sbx.commands.send_stdin(h2.pid, "xy\n")
        sbx.commands.close_stdin(h2.pid)
        self.assertTrue(self.fake.procs[h2.pid].p.stdin.closed)
        self.assertEqual(h2.wait().stdout, "xy\n")
        with self.assertRaises(e2b.NotFoundException):
            sbx.commands.close_stdin("p99")
        h.disconnect()  # a no-op, kept for E2B code that calls it

    # files

    def test_files(self):
        sbx = self.sbx()
        f = self.p("a/b/c.txt")
        info = sbx.files.write(f, "héllo")
        self.assertEqual((info.name, info.type, info.path), ("c.txt", e2b.FileType.FILE, f))
        self.assertEqual(sbx.files.read(f), "héllo")
        self.assertEqual(sbx.files.read(f, format="bytes"), bytearray("héllo".encode()))
        self.assertEqual(b"".join(sbx.files.read(f, format="stream")), "héllo".encode())
        sbx.files.write(self.p("bin"), b"\x00\x01")
        self.assertEqual(sbx.files.read(self.p("bin"), format="bytes"), bytearray(b"\x00\x01"))
        self.assertTrue(sbx.files.exists(f))
        self.assertFalse(sbx.files.exists(self.p("nope")))
        with self.assertRaises(e2b.FileNotFoundException):
            sbx.files.read(self.p("nope"))
        self.assertTrue(sbx.files.make_dir(self.p("d")))
        self.assertFalse(sbx.files.make_dir(self.p("d")))
        names = [(e.name, e.type) for e in sbx.files.list(self.dir)]
        self.assertEqual(names, [("a", "dir"), ("bin", "file"), ("d", "dir")])
        deep = [e.name for e in sbx.files.list(self.dir, depth=3)]
        self.assertEqual(deep, ["a", "b", "c.txt", "bin", "d"])
        e = sbx.files.get_info(f)
        self.assertEqual((e.name, e.size, e.permissions[:2]), ("c.txt", 6, "rw"))
        self.assertEqual(e.modified_time.microsecond, 123456)
        moved = sbx.files.rename(f, self.p("moved.txt"))
        self.assertEqual(moved.name, "moved.txt")
        infos = sbx.files.write_files([{"path": self.p("w/1.txt"), "data": "one"},
                                       {"path": self.p("w/2.bin"), "data": b"\x02"}])
        self.assertEqual([i.name for i in infos], ["1.txt", "2.bin"])
        self.assertEqual(sbx.files.read(self.p("w/1.txt")), "one")
        self.assertEqual(sbx.files.read(self.p("w/2.bin"), format="bytes"), bytearray(b"\x02"))
        sbx.files.remove(self.p("a"))
        self.assertFalse(sbx.files.exists(self.p("a")))
        with self.assertRaises(e2b.FileNotFoundException):
            sbx.files.get_info(self.p("a"))

    # code interpreter

    def test_run_code_persists_state(self):
        with self.sbx(CodeInterpreter) as sbx:
            ex = sbx.run_code("import math\nx = 41\nprint('a')\nprint('b')")
            self.assertEqual((ex.logs.stdout, ex.results, ex.error, ex.text), (["a\n", "b\n"], [], None, None))
            ex = sbx.run_code("x + 1")
            self.assertEqual((ex.text, ex.results[0].text, ex.results[0].is_main_result, ex.execution_count),
                             ("42", "42", True, 2))
            ex = sbx.run_code("1/0")
            self.assertEqual((ex.error.name, ex.error.value), ("ZeroDivisionError", "division by zero"))
            self.assertIn("Traceback", ex.error.traceback)
            self.assertEqual(sbx.run_code("x").text, "41")  # still alive after an error

    def test_run_code_envs_callbacks_timeout(self):
        with self.sbx(CodeInterpreter) as sbx:
            ex = sbx.run_code("import os\nos.environ.get('K')", envs={"K": "v"})
            self.assertEqual(ex.text, "'v'")
            self.assertEqual(sbx.run_code("os.environ.get('K')").text, None)  # restored after the cell
            got = []
            sbx.run_code("import sys\nprint('o')\nprint('e', file=sys.stderr)\n7\nraise ValueError('z')",
                         on_stdout=lambda m: got.append(("out", m.line)), on_stderr=lambda m: got.append(("err", m.line)),
                         on_result=lambda r: got.append(("res", r.text)), on_error=lambda e: got.append(("error", e.name)))
            self.assertEqual(got, [("out", "o\n"), ("err", "e\n"), ("error", "ValueError")])
            sbx.run_code("y = 1")
            with self.assertRaises(e2b.TimeoutException):
                sbx.run_code("import time\nwhile True: time.sleep(0.05)", timeout=0.5)
            self.assertEqual(sbx.run_code("y").text, "1")  # interrupted, state kept

    def test_run_code_contexts_and_languages(self):
        with self.sbx(CodeInterpreter) as sbx:
            sbx.run_code("v = 'default'")
            ctx = sbx.create_code_context(cwd=self.dir)
            self.assertEqual(sbx.run_code("import os\nos.getcwd()", context=ctx).text, repr(self.dir))
            self.assertEqual(sbx.run_code("'v' in globals()", context=ctx).text, "False")
            self.assertEqual(len(sbx.list_code_contexts()), 2)
            sbx.restart_code_context(sbx.DEFAULT_CONTEXT)
            self.assertEqual(sbx.run_code("'v' in globals()").text, "False")
            sbx.remove_code_context(ctx)
            self.assertEqual(len(sbx.list_code_contexts()), 1)
            for lang in ("bash", "javascript", "r"):
                with self.assertRaises(NotImplementedError):
                    sbx.run_code("1", language=lang)
            with self.assertRaises(e2b.InvalidArgumentException):
                sbx.run_code("1", language="python", context=ctx)
        self.assertTrue(self.fake.deleted)


if __name__ == "__main__":
    unittest.main()
