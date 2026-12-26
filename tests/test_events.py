"""sandbox_events: server-sent lifetime events, pings ignored, a "reconnect"
or a dropped stream reopened without repeating events (sync and async)."""

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import sandrouter
from sandrouter import AsyncClient, Client

from tests.test_client import KEY

T1 = "2026-12-24T12:10:00Z"
T2 = "2026-12-24T12:20:00Z"


def ev(typ, **data):
    return "event: %s\ndata: %s\n\n" % (typ, json.dumps(dict({"id": "sr_a"}, **data)))


PING = ": ping\n\n"


class Fake:
    def __init__(self, script):
        self.script = list(script)  # one raw SSE body per request
        self.paths = []


def handler(fake):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # body ends when the connection closes

        def log_message(self, *a):
            pass

        def do_GET(self):
            fake.paths.append(self.path)
            body = fake.script.pop(0) if fake.script else ""
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(body.encode())

    return H


def short(e):
    return " ".join(str(x) for x in (e["type"], (e.get("expiresAt") or "")[11:16] or None, e.get("secondsLeft"), e.get("reason")) if x is not None)


class SandboxEventsTest(unittest.TestCase):
    def serve(self, script):
        self.fake = Fake(script)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.fake))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        return "http://127.0.0.1:%d/" % self.srv.server_address[1]

    def sync_events(self, script, before=None):
        sr = Client(api_key=KEY, base_url=self.serve(script))
        return [short(e) for e in sr.sandbox_events("sr_a", before)]

    def async_events(self, script, before=None):
        url = self.serve(script)

        async def main():
            async with AsyncClient(api_key=KEY, base_url=url) as ac:
                return [short(e) async for e in ac.sandbox("sr_a").sandbox_events(before)]

        return asyncio.run(main())

    RUNS = ("sync", "async")

    def run_(self, name):
        return self.sync_events if name == "sync" else self.async_events

    def test_stream_until_expired(self):
        for name in self.RUNS:
            with self.subTest(name):
                got = self.run_(name)([ev("sandbox", expiresAt=T1) + PING + ev("ttl", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=297)
                                       + PING + ev("expiring", expiresAt=T2, secondsLeft=58) + ev("expired", expiresAt=T2) + ev("ttl", expiresAt=T1)])
                self.assertEqual(got, ["sandbox 12:10", "ttl 12:20", "expiring 12:20 297", "expiring 12:20 58", "expired 12:20"])
                self.assertEqual(self.fake.paths, ["/v1/sandboxes/sr_a/events"])

    def test_reconnect_does_not_repeat(self):
        for name in self.RUNS:
            with self.subTest(name):
                got = self.run_(name)([ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=297) + ev("reconnect"),
                                       ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=180)
                                       + ev("expiring", expiresAt=T2, secondsLeft=58) + ev("deleted", reason="deleted")], [300, 60])
                self.assertEqual(got, ["sandbox 12:20", "expiring 12:20 297", "expiring 12:20 58", "deleted deleted"])
                self.assertEqual(self.fake.paths, ["/v1/sandboxes/sr_a/events?before=300,60"] * 2)

    def test_leads_in_one_poll_stay_apart(self):
        # Two lead times fired in one server poll share secondsLeft; "lead" keeps them apart (product-1 on #3947).
        for name in self.RUNS:
            with self.subTest(name):
                got = self.run_(name)([ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=22, lead=30)
                                       + ev("expiring", expiresAt=T2, secondsLeft=22, lead=25) + ev("reconnect"),
                                       ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=20, lead=25)
                                       + ev("expired", expiresAt=T2)], [30, 25])
                self.assertEqual(got, ["sandbox 12:20", "expiring 12:20 22", "expiring 12:20 22", "expired 12:20"])

    def test_moved_expiry_while_reconnecting_comes_as_ttl(self):
        for name in self.RUNS:
            with self.subTest(name):
                got = self.run_(name)([ev("sandbox", expiresAt=T1) + ev("reconnect"), ev("sandbox", expiresAt=T2) + ev("expired", expiresAt=T2)])
                self.assertEqual(got, ["sandbox 12:10", "ttl 12:20", "expired 12:20"])

    def test_dropped_stream_reopens_then_gives_up(self):
        n = sandrouter.client.FOLLOW_RECONNECTS
        for name in self.RUNS:
            with self.subTest(name):
                got = self.run_(name)([ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=297),
                                       ev("sandbox", expiresAt=T2) + ev("expired", expiresAt=T2)])
                self.assertEqual(got, ["sandbox 12:20", "expiring 12:20 297", "expired 12:20"])
                self.assertEqual(len(self.fake.paths), 2)
                with self.assertRaises(ConnectionError):
                    self.run_(name)([ev("sandbox", expiresAt=T2)])
                self.assertEqual(len(self.fake.paths), 1 + n)

    def test_on_expiring(self):
        url = self.serve([ev("sandbox", expiresAt=T2) + ev("expiring", expiresAt=T2, secondsLeft=58) + ev("expired", expiresAt=T2)] * 2)
        got = []
        Client(api_key=KEY, base_url=url).sandbox("sr_a").on_expiring(60, got.append)

        async def main():
            async with AsyncClient(api_key=KEY, base_url=url) as ac:
                async def cb(e):
                    got.append(e)
                await ac.sandbox("sr_a").on_expiring(60, cb)

        asyncio.run(main())
        self.assertEqual([short(e) for e in got], ["expiring 12:20 58"] * 2)
        self.assertEqual(self.fake.paths, ["/v1/sandboxes/sr_a/events?before=60"] * 2)


if __name__ == "__main__":
    unittest.main()
