"""process_output(follow=True) reopens a stream that drops before the exit
event, from the last offset (sync and async)."""

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import sandrouter
from sandrouter import AsyncClient, Client, SandrouterError

from tests.test_client import KEY


class Fake:
    def __init__(self, script):
        # script: one list of events per request; None means answer 404.
        self.script = list(script)
        self.paths = []


def handler(fake):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # body ends when the connection closes

        def log_message(self, *a):
            pass

        def do_GET(self):
            fake.paths.append(self.path)
            evs = fake.script.pop(0) if fake.script else []
            if evs is None:
                body = json.dumps({"error": "no such process"}).encode()
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            for ev in evs:
                self.wfile.write(b"\n" if ev == "" else json.dumps(ev).encode() + b"\n")

    return H


TICK = {"stream": "stdout", "data": "a\n", "offset": 2}
TOCK = {"stream": "stdout", "data": "b\n", "offset": 4}
EXIT = {"exit": 0, "offset": 4}


class FollowTest(unittest.TestCase):
    def serve(self, script):
        self.fake = Fake(script)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        return "http://127.0.0.1:%d/" % self.srv.server_address[1]

    def sync_events(self, script, follow=True):
        sr = Client(api_key=KEY, base_url=self.serve(script))
        return list(sr.process_output("sr_a", "p1", follow=follow))

    def async_events(self, script):
        url = self.serve(script)

        async def main():
            async with AsyncClient(api_key=KEY, base_url=url) as ac:
                return [e async for e in ac.sandbox("sr_a").process_output("p1", follow=True)]

        return asyncio.run(main())

    def test_reconnects_from_last_offset(self):
        for name, run in (("sync", self.sync_events), ("async", self.async_events)):
            with self.subTest(name):
                evs = run([[TICK], ["", TOCK, EXIT]])
                self.assertEqual(evs, [TICK, TOCK, EXIT])
                self.assertEqual(self.fake.paths, ["/v1/sandboxes/sr_a/processes/p1/output?offset=0&follow=1",
                                                   "/v1/sandboxes/sr_a/processes/p1/output?offset=2&follow=1"])

    def test_gives_up_after_reconnects_without_events(self):
        n = sandrouter.client.FOLLOW_RECONNECTS
        for name, run in (("sync", self.sync_events), ("async", self.async_events)):
            with self.subTest(name):
                evs = run([[TICK]] + [[]] * (n + 5))
                self.assertEqual(evs, [TICK])
                self.assertEqual(len(self.fake.paths), 1 + n)  # the first stream, then n reopens
                self.assertTrue(self.fake.paths[-1].endswith("offset=2&follow=1"))

    def test_error_on_reopen_raises(self):
        for name, run in (("sync", self.sync_events), ("async", self.async_events)):
            with self.subTest(name):
                with self.assertRaises(SandrouterError) as cm:
                    run([[TICK], None])
                self.assertTrue(cm.exception.not_found)

    def test_no_follow_does_not_reconnect(self):
        self.assertEqual(self.sync_events([[TICK], [TOCK]], follow=False), [TICK])
        self.assertEqual(len(self.fake.paths), 1)


if __name__ == "__main__":
    unittest.main()
