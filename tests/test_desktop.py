"""sandrouter.desktop with a fake sandbox: the commands Desktop sends, the
create-then-delete-on-failure path, and that the embedded helper is valid
Python that refuses to run without a display."""

import ast
import os
import subprocess
import sys
import unittest

from sandrouter import desktop
from sandrouter.client import ExecResult


class FakeSandbox:
    def __init__(self, start_exit=0):
        self.files, self.execs, self.deleted, self.start_exit = {}, [], False, start_exit

    def write_file(self, path, data):
        self.files[path] = data

    def read_file(self, path):
        return b"\x89PNG\r\n\x1a\nfake"

    def exec(self, cmd, timeout_sec=None):
        self.execs.append(cmd)
        if cmd[:2] == ["bash", "-c"]:
            return ExecResult({"exitCode": self.start_exit, "stdout": "" if self.start_exit == 0 else "boom"})
        if cmd[-1] == "size":
            return ExecResult({"exitCode": 0, "stdout": "1280 800\n"})
        return ExecResult({"exitCode": 0})

    def open_preview(self, port):
        assert port == desktop.VIEWER_PORT
        return {"url": "https://p-abc.preview.sandrouter.dev/"}

    def delete(self):
        self.deleted = True


class FakeClient:
    def __init__(self, sbx):
        self.sbx, self.kw = sbx, None

    def create(self, **kw):
        self.kw = kw
        return self.sbx


class DesktopTest(unittest.TestCase):
    def test_create_and_actions(self):
        sbx = FakeSandbox()
        c = FakeClient(sbx)
        d = desktop.Desktop.create(c, ttl_sec=600)
        self.assertEqual(c.kw, {"image": desktop.DESKTOP_IMAGE, "ttl_sec": 600})
        self.assertIn(desktop._HELPER_PATH, sbx.files)
        start = sbx.execs[0]
        self.assertEqual(start[:2], ["bash", "-c"])
        self.assertEqual(start[4:], [d.password, "1280x800"])  # password and resolution are arguments, never in the script text
        self.assertNotIn(d.password, start[2])
        self.assertEqual(len(d.password), 8)
        self.assertEqual(d.size(), (1280, 800))
        d.click(10, 20)
        d.double_click(1, 2)
        d.type("echo hi")
        d.key("ctrl+c")
        helper_calls = [cmd[cmd.index("python3") + 2:] for cmd in sbx.execs[1:]]
        self.assertEqual(helper_calls, [["size"], ["click", "10", "20", "1"], ["dclick", "1", "2"], ["type", "echo hi"], ["key", "ctrl+c"]])
        for cmd in sbx.execs[1:]:
            self.assertIn("DISPLAY=:1", cmd)
        self.assertTrue(d.screenshot().startswith(b"\x89PNG"))
        url = d.viewer_url()
        self.assertTrue(url.startswith("https://p-abc.preview.sandrouter.dev/vnc.html#"), url)
        self.assertNotIn("?", url)  # the password is in the fragment only, never sent to a server
        self.assertIn("password=" + d.password, url)
        with d:
            pass
        self.assertTrue(sbx.deleted)

    def test_resolution_and_custom_password(self):
        with self.assertRaises(ValueError):
            desktop.Desktop(FakeSandbox(), resolution="big")
        d = desktop.Desktop(FakeSandbox(), password="a&b#c")
        self.assertTrue(d.viewer_url().endswith("password=a%26b%23c"))

    def test_failed_start_deletes_the_sandbox(self):
        sbx = FakeSandbox(start_exit=1)
        with self.assertRaises(RuntimeError):
            desktop.Desktop.create(FakeClient(sbx))
        self.assertTrue(sbx.deleted)

    def test_helper_is_valid_python(self):
        ast.parse(desktop._HELPER)
        # Without libX11 or a display, it exits with an error (never hangs).
        r = subprocess.run([sys.executable, "-c", desktop._HELPER, "size"], capture_output=True, text=True, timeout=30,
                           env={"DISPLAY": ":99"})
        self.assertNotEqual(r.returncode, 0)

    @unittest.skipIf(os.environ.get("SANDROUTER_STANDALONE") == "1", "router copy lives in the monorepo")
    def test_helper_matches_router(self):
        # The router serves the same helper (MCP desktop tools); the SDK
        # inlines a copy. Go checks its copy in desktop_test.go.
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 4,
                            "services", "sandrouter", "router", "desktop_helper.py")
        with open(path, encoding="utf-8") as f:
            router = f.read()
        self.assertTrue(desktop._HELPER == router,
                        "desktop._HELPER (%d chars) differs from %s (%d chars): copy the file into the constant"
                        % (len(desktop._HELPER), path, len(router)))

    def test_key_names_map_to_x_keysyms(self):
        # "ctrl+c" is our documented example, but X has no keysym "ctrl":
        # the helper maps common names to keysyms (run without a display).
        tree = ast.parse(desktop._HELPER)
        keep = [n for n in tree.body if (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "KEY_ALIASES")
                or (isinstance(n, ast.FunctionDef) and n.name == "keysym_name")]
        self.assertEqual(len(keep), 2)
        ns = {}
        exec(compile(ast.Module(body=keep, type_ignores=[]), "helper", "exec"), ns)
        name = ns["keysym_name"]
        self.assertEqual([name(k) for k in "ctrl+c".split("+")], ["Control_L", "c"])
        self.assertEqual([name(k) for k in "Alt+F4".split("+")], ["Alt_L", "F4"])
        self.assertEqual(name("Shift"), "Shift_L")
        self.assertEqual(name("enter"), "Return")
        self.assertEqual(name("esc"), "Escape")
        self.assertEqual(name("Control_L"), "Control_L")
        self.assertEqual(name("C"), "C")

if __name__ == "__main__":
    unittest.main()
