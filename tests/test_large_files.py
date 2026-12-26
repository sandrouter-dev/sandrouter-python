"""upload_file / download_file against a fake whose sandbox is a real temp
directory: exec runs sh there, and file requests read and write real files, with
a per-request size cap like the API's 1 GiB (scaled down to keep tests fast)."""

import asyncio
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from urllib.parse import parse_qs, unquote, urlparse

from sandrouter import Client, SandrouterError

KEY = "sr_test_key"
CAP = 1 << 20  # per-request file cap of this fake (the real API: 1 GiB)


class Disk:
    def __init__(self) -> None:
        self.root = tempfile.mkdtemp(prefix="sr-large-")
        self.puts: List[int] = []
        self.gets: List[int] = []
        self.corrupt_next_put = False
        self.corrupt_next_get = False
        self.put_delay = 0.0
        # Non-empty PUTs that fail before they write anything: "drop" closes the
        # connection with no answer, "502" answers 502 (the doctest large_file flake).
        self.fail_puts: List[str] = []
        self.offset = ""  # PUT ?offset=N: "" ignores it (old router), "501", or "ok" (in place)
        self.cmds: List[str] = []
        self.lock = threading.Lock()


def handler(disk: Disk) -> Any:
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, obj: Any = None, raw: bytes = b"") -> None:
            body = raw if obj is None else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes:
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def _route(self) -> None:
            u = urlparse(self.path)
            parts = [unquote(p) for p in u.path.split("/")]
            if u.path == "/v1/sandboxes" and self.command == "POST":
                self._body()
                return self._send(201, {"id": "sr_1", "provider": "quicksand", "state": "running"})
            sub = parts[4] if len(parts) > 4 else ""
            if self.command == "DELETE" and sub == "":
                return self._send(204)
            if sub == "exec":
                r = json.loads(self._body())
                with disk.lock:
                    disk.cmds.append(" ".join(r["cmd"]))
                env = dict(os.environ, HOME=disk.root)
                p = subprocess.run(r["cmd"], cwd=disk.root, env=env, capture_output=True, timeout=60)
                return self._send(200, {"exitCode": p.returncode, "stdout": p.stdout.decode(),
                                        "stderr": p.stderr.decode(), "durationMs": 1})
            if sub == "files":
                path = parse_qs(u.query)["path"][0]
                if self.command == "PUT":
                    data = self._body()
                    if disk.put_delay:
                        time.sleep(disk.put_delay)
                    with disk.lock:
                        fail = disk.fail_puts.pop(0) if data and disk.fail_puts else ""
                    if fail == "drop":
                        self.close_connection = True
                        self.connection.shutdown(2)
                        return
                    if fail == "502":
                        return self._send(502, {"error": "sandbox unreachable"})
                    with disk.lock:
                        disk.puts.append(len(data))
                        if disk.corrupt_next_put and data:
                            disk.corrupt_next_put = False
                            data = bytes([data[0] ^ 0xFF]) + data[1:]  # flip, never a no-op (urandom may start with b"X")
                    if len(data) > CAP:
                        return self._send(413, {"error": "file too large"})
                    off = parse_qs(u.query).get("offset")
                    if off and disk.offset == "501":
                        with open(path, "wb") as f:  # an old agent behind a new router
                            f.write(data)
                        return self._send(501, {"error": "offset writes are not supported"})
                    if off and disk.offset == "ok":
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
                        try:
                            os.pwrite(fd, data, int(off[0]))
                        finally:
                            os.close(fd)
                        return self._send(200, {"path": path, "offset": int(off[0])})
                    with open(path, "wb") as f:
                        f.write(data)
                    return self._send(204)
                if not os.path.exists(path):
                    return self._send(404, {"error": "not found"})
                if os.path.getsize(path) > CAP:
                    return self._send(413, {"error": "file too large"})
                with open(path, "rb") as f:
                    data = f.read()
                with disk.lock:
                    disk.gets.append(len(data))
                    if disk.corrupt_next_get:
                        disk.corrupt_next_get = False
                        data = bytes([data[0] ^ 0xFF]) + data[1:]  # flip, never a no-op (urandom may start with b"X")
                return self._send(200, raw=data)
            return self._send(404, {"error": "no route"})

        do_GET = do_POST = do_PUT = do_DELETE = _route

    return H


class LargeFilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.disk = Disk()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.disk))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        self.sr = Client(api_key=KEY, base_url=self.url)
        self.sbx = self.sr.sandbox("sr_1")
        self.local = tempfile.mkdtemp(prefix="sr-local-")

    def tearDown(self) -> None:
        self.sr.close()
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.disk.root, ignore_errors=True)
        shutil.rmtree(self.local, ignore_errors=True)

    def remote(self, name: str) -> str:
        return os.path.join(self.disk.root, name)

    def leftovers(self) -> List[str]:
        return sorted(n for n in os.listdir(self.disk.root) if ".sr-" in n)

    def test_upload_in_parts_round_trips_and_cleans_up(self) -> None:
        data = os.urandom(5 * CAP + 12345)  # 6 parts of 1 MiB, the last one short
        src = os.path.join(self.local, "big.bin")
        with open(src, "wb") as f:
            f.write(data)
        r = self.sbx.upload_file(src, self.remote("big.bin"), part_mib=1, concurrency=3)
        self.assertEqual(r, {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        with open(self.remote("big.bin"), "rb") as f:
            self.assertEqual(f.read(), data)
        self.assertEqual(sorted(n for n in self.disk.puts if n), [12345] + [CAP] * 5)  # plus the empty offset probe
        self.assertTrue(any('cat "$@"' in c for c in self.disk.cmds))  # joined: this router ignores offset
        self.assertEqual(self.leftovers(), [])

    def test_upload_in_place_when_offset_writes_work(self) -> None:
        for mode, joined in (("ok", False), ("501", True)):
            self.disk.offset, self.disk.cmds = mode, []
            data = os.urandom(5 * CAP + 12345)
            r = self.sbx.upload_file(io.BytesIO(data), self.remote("ip.bin"), part_mib=1, concurrency=3)
            self.assertEqual(r, {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            with open(self.remote("ip.bin"), "rb") as f:
                self.assertEqual(f.read(), data)
            self.assertEqual(any('cat "$@"' in c for c in self.disk.cmds), joined, mode)
            self.assertEqual(self.leftovers(), [])

    def test_upload_in_place_failure_keeps_old_file(self) -> None:
        self.disk.offset = "ok"
        with open(self.remote("keep.bin"), "wb") as f:
            f.write(b"old")

        class Broken(io.RawIOBase):
            n = 0

            def readable(self) -> bool:
                return True

            def read(self, size: int = -1) -> bytes:
                self.n += 1
                if self.n > 2:
                    raise OSError("src broke")
                return b"y" * size

        with self.assertRaises(OSError):
            self.sbx.upload_file(Broken(), self.remote("keep.bin"), part_mib=1, concurrency=2)
        with open(self.remote("keep.bin"), "rb") as f:
            self.assertEqual(f.read(), b"old")
        self.assertEqual(self.leftovers(), [])

    def test_upload_retries_a_dropped_or_502_part(self) -> None:
        # A part PUT writes the same bytes to the same place, so a dropped
        # connection or a 502 is sent again instead of failing the whole upload.
        # Both upload paths (joined parts and in place), both transports.
        for mode in ("", "ok"):
            for pooled in (True, False):
                with self.subTest(offset=mode, pooled=pooled):
                    sr = Client(api_key=KEY, base_url=self.url)
                    if not pooled:
                        sr._pool = None
                    self.disk.offset, self.disk.puts = mode, []
                    self.disk.fail_puts = ["drop", "502"]
                    data = os.urandom(3 * CAP + 7)
                    r = sr.sandbox("sr_1").upload_file(io.BytesIO(data), self.remote("rt.bin"), part_mib=1, concurrency=2)
                    self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
                    with open(self.remote("rt.bin"), "rb") as f:
                        self.assertEqual(f.read(), data)
                    self.assertEqual(self.disk.fail_puts, [])
                    self.assertEqual(len([n for n in self.disk.puts if n]), 4)  # failed tries write nothing
                    self.assertEqual(self.leftovers(), [])
                    sr.close()

    def test_upload_from_file_object_and_small_file_is_one_request(self) -> None:
        self.sbx.upload_file(io.BytesIO(b"hello"), self.remote("small.txt"), part_mib=1)
        with open(self.remote("small.txt"), "rb") as f:
            self.assertEqual(f.read(), b"hello")
        self.assertEqual(self.disk.puts, [5])  # no offset probe for one part

    def test_upload_exact_multiple_of_part(self) -> None:
        data = os.urandom(2 * CAP)
        self.sbx.upload_file(io.BytesIO(data), self.remote("even.bin"), part_mib=1, concurrency=2)
        with open(self.remote("even.bin"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_upload_corruption_is_caught_and_target_untouched(self) -> None:
        with open(self.remote("keep.bin"), "wb") as f:
            f.write(b"old")
        self.disk.corrupt_next_put = True
        with self.assertRaises(SandrouterError) as cm:
            self.sbx.upload_file(io.BytesIO(os.urandom(3 * CAP)), self.remote("keep.bin"), part_mib=1)
        self.assertIn("sha256 mismatch", str(cm.exception))
        with open(self.remote("keep.bin"), "rb") as f:
            self.assertEqual(f.read(), b"old")  # the old file stays until the new one checks out
        self.assertEqual(self.leftovers(), [])

    def test_download_in_parts_round_trips_and_cleans_up(self) -> None:
        data = os.urandom(4 * CAP + 777)
        with open(self.remote("out.bin"), "wb") as f:
            f.write(data)
        dst = os.path.join(self.local, "out.bin")
        r = self.sbx.download_file(self.remote("out.bin"), dst, part_mib=1, concurrency=2)
        self.assertEqual(r, {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        with open(dst, "rb") as f:
            self.assertEqual(f.read(), data)
        self.assertEqual(len(self.disk.gets), 5)
        self.assertFalse(os.path.exists(dst + ".part"))
        self.assertEqual(self.leftovers(), [])

    def test_download_corruption_is_caught_and_no_local_file(self) -> None:
        with open(self.remote("c.bin"), "wb") as f:
            f.write(os.urandom(3 * CAP))
        self.disk.corrupt_next_get = True
        dst = os.path.join(self.local, "c.bin")
        with self.assertRaises(SandrouterError) as cm:
            self.sbx.download_file(self.remote("c.bin"), dst, part_mib=1)
        self.assertIn("sha256 mismatch", str(cm.exception))
        self.assertFalse(os.path.exists(dst))
        self.assertFalse(os.path.exists(dst + ".part"))
        self.assertEqual(self.leftovers(), [])

    def test_download_small_file_and_to_file_object(self) -> None:
        with open(self.remote("s.txt"), "wb") as f:
            f.write(b"abc")
        buf = io.BytesIO()
        self.assertEqual(self.sbx.download_file(self.remote("s.txt"), buf)["bytes"], 3)
        self.assertEqual(buf.getvalue(), b"abc")
        self.assertEqual(self.disk.gets, [3])

    def test_download_missing_file_leaves_no_partial(self) -> None:
        dst = os.path.join(self.local, "none.bin")
        with self.assertRaises(SandrouterError):
            self.sbx.download_file(self.remote("missing.bin"), dst)
        self.assertFalse(os.path.exists(dst))
        self.assertFalse(os.path.exists(dst + ".part"))

    def test_paths_with_spaces_and_quotes(self) -> None:
        name = self.remote("we'ird $name \"x\".bin")
        data = os.urandom(2 * CAP + 1)
        self.sbx.upload_file(io.BytesIO(data), name, part_mib=1)
        buf = io.BytesIO()
        self.sbx.download_file(name, buf, part_mib=1)
        self.assertEqual(buf.getvalue(), data)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores directory permissions")
    def test_download_from_read_only_dir_cuts_parts_under_home(self) -> None:
        ro = self.remote("ro")
        os.mkdir(ro)
        data = os.urandom(2 * CAP + 3)
        with open(os.path.join(ro, "f.bin"), "wb") as f:
            f.write(data)
        os.chmod(ro, 0o555)
        try:
            buf = io.BytesIO()
            self.sbx.download_file(os.path.join(ro, "f.bin"), buf, part_mib=1)
            self.assertEqual(buf.getvalue(), data)
            self.assertEqual(self.leftovers(), [])  # $HOME (= the fake's root) is clean too
        finally:
            os.chmod(ro, 0o755)

    def test_cancelled_async_upload_stops_and_cleans_up(self) -> None:
        from sandrouter import AsyncClient

        self.disk.put_delay = 0.3
        data = os.urandom(8 * CAP)

        async def main() -> None:
            async with AsyncClient(api_key=KEY, base_url=self.url) as sr:
                task = asyncio.ensure_future(sr.sandbox("sr_1").upload_file(
                    io.BytesIO(data), self.remote("c.bin"), part_mib=1, concurrency=1))
                while not self.disk.puts:
                    await asyncio.sleep(0.01)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.sleep(1.5)  # the pool thread stops at the next window and cleans up

        asyncio.run(main())
        self.assertLess(len(self.disk.puts), 8)  # it stopped early
        self.assertEqual(self.leftovers(), [])
        self.assertFalse(os.path.exists(self.remote("c.bin")))

    def test_bad_arguments(self) -> None:
        for kw in ({"part_mib": 0}, {"part_mib": 1025}, {"part_mib": 1.5}, {"concurrency": 0}):
            with self.assertRaises(ValueError):
                self.sbx.upload_file(io.BytesIO(b"x"), self.remote("x"), **kw)  # type: ignore[arg-type]

    def test_async_twins(self) -> None:
        from sandrouter import AsyncClient

        data = os.urandom(2 * CAP + 5)

        async def main() -> Dict[str, Any]:
            async with AsyncClient(api_key=KEY, base_url=self.url) as sr:
                sbx = sr.sandbox("sr_1")
                await sbx.upload_file(io.BytesIO(data), self.remote("a.bin"), part_mib=1)
                buf = io.BytesIO()
                r = await sbx.download_file(self.remote("a.bin"), buf, part_mib=1)
                self.assertEqual(buf.getvalue(), data)
                return r

        self.assertEqual(asyncio.run(main())["bytes"], len(data))


if __name__ == "__main__":
    unittest.main()
