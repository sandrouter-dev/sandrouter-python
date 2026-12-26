"""The Python SDK's wire format against the published API description
(services/sandrouter/account/web/openapi.json), the Python counterpart of the
Go (libs/go/sandrouter/openapi_test.go) and TS (tools/apiref/sdkts_test.go)
checks.

Every public Client method that talks to the API is called once with every
optional argument set (test_every_method_called keeps CALLS complete), against
a fake transport that answers each request with a body built from the
operation's documented 2xx schema. The test then checks:

  - each request goes to a documented operation (method + path), with only
    documented query parameters;
  - each JSON body field the SDK sends is documented, with a compatible type;
  - each response field the SDK reads is documented;
  - each documented request field is sent by some call, or listed in
    PY_GAPS with the reason. Stale PY_GAPS entries fail too.

Not covered: streaming responses (exec_stream, process_output) come back
empty, so NDJSON event fields are not checked; port_request goes to the
sandbox's own server through urllib and is not recorded.

Closing a gap = add the argument to the SDK and delete its PY_GAPS line.
"""

import json
import os
import re
import unittest
from typing import Any, Dict, List, Optional, Set, Tuple
from unittest import mock

import sandrouter.client as sc
from sandrouter import Client, SandrouterError

SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 4,
                    "services", "sandrouter", "account", "web", "openapi.json")

# "METHOD /path field.path" -> why the Python SDK does not send it.
PY_GAPS: Dict[str, str] = {
    "POST /v1/sandboxes network.rules": "opt-in, off (400) until the egress rules flag is on; SDK support comes with that flip",
    "POST /v1/sandboxes network.streams": "opt-in, off (400) until the egress streams flag is on; SDK support comes with that flip",
}

# Operations the SDK does not call, with the reason. Stale entries fail.
UNCALLED: Dict[str, str] = {
    "POST /v1/try": "the website's key-less demo; the SDK uses /v1/run",
    "OPTIONS /v1/try": "CORS preflight",
    "POST /mcp": "for MCP clients",
    "GET /v1/sandboxes/{id}/processes/{pid}/stream": "terminal WebSocket (attach_process): an upgrade, not HTTP this recorder checks; tested in test_client",
}


def load_spec() -> Dict[str, Any]:
    with open(SPEC) as f:
        return json.load(f)


class Spec:
    def __init__(self, doc: Dict[str, Any]):
        self.doc = doc
        self.ops: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.params: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self.patterns: List[Tuple[re.Pattern, str]] = []
        for path, item in doc["paths"].items():
            shared = item.get("parameters", [])
            for m, op in item.items():
                if m == "parameters":
                    continue
                key = (m.upper(), path)
                self.ops[key] = op
                self.params[key] = [self.resolve(p) for p in shared + op.get("parameters", [])]
            rx = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(path))
            self.patterns.append((re.compile("^" + rx + "$"), path))
        # Longest template first, so /files/mkdir wins over a {name} segment.
        self.patterns.sort(key=lambda p: -len(p[1]))

    def resolve(self, s: Any) -> Any:
        while isinstance(s, dict) and "$ref" in s:
            node: Any = self.doc
            for part in s["$ref"].lstrip("#/").split("/"):
                node = node[part]
            s = node
        return s

    def match(self, method: str, path: str) -> Optional[Tuple[str, str]]:
        for rx, tpl in self.patterns:
            if rx.match(path) and (method, tpl) in self.ops:
                return (method, tpl)
        return None

    def json_schema(self, content: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        m = content.get("application/json")
        return self.resolve(m["schema"]) if m and "schema" in m else None

    def request_schema(self, key: Tuple[str, str]) -> Optional[Dict[str, Any]]:
        rb = self.resolve(self.ops[key].get("requestBody") or {})
        return self.json_schema(rb.get("content", {}))

    def response_schema(self, key: Tuple[str, str]) -> Optional[Dict[str, Any]]:
        rs = self.ops[key].get("responses", {})
        for code in sorted(rs, key=lambda c: (c != "201", c != "202", c)):
            if code.startswith("2"):
                s = self.json_schema(self.resolve(rs[code]).get("content", {}))
                if s is not None:
                    return s
        return None

    def alternatives(self, s: Any) -> List[Dict[str, Any]]:
        s = self.resolve(s)
        alts = (s.get("oneOf") or []) + (s.get("anyOf") or [])
        if alts:
            return [a for x in alts for a in self.alternatives(x)]
        return [s]

    def properties(self, s: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for a in self.alternatives(s):
            out.update(a.get("properties") or {})
        return out

    def types(self, s: Any) -> Set[str]:
        out: Set[str] = set()
        for a in self.alternatives(s):
            t = a.get("type")
            if isinstance(t, list):
                out.update(t)
            elif isinstance(t, str):
                out.add(t)
            elif "properties" in a:
                out.add("object")
        return out

    def example(self, s: Any, depth: int = 0) -> Any:
        """A value with every documented field set. Enums prefer "ready", so
        create() and create_template() see a finished sandbox or build."""
        a = self.alternatives(s)[0]
        if "enum" in a:
            return "ready" if "ready" in a["enum"] else a["enum"][0]
        types = self.types(a) - {"null"}
        t = sorted(types)[0] if types else "object"
        if t == "object":
            props = self.properties(s)
            if depth > 6:
                return {}
            return {k: self.example(v, depth + 1) for k, v in props.items()}
        if t == "array":
            return [self.example(a.get("items") or {}, depth + 1)]
        return {"string": "x", "integer": 1, "number": 1.5, "boolean": True}.get(t)


def py_type(v: Any) -> str:
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return "null"


class Reads(dict):
    """A dict that records the keys the SDK reads, as dotted paths."""

    def __init__(self, d: Dict[str, Any], prefix: str, log: Set[str]):
        super().__init__({k: wrap(v, prefix + k + ".", log) for k, v in d.items()})
        self._prefix, self._log = prefix, log

    def __getitem__(self, k: Any) -> Any:
        self._log.add(self._prefix + str(k))
        return super().__getitem__(k)

    def get(self, k: Any, default: Any = None) -> Any:
        self._log.add(self._prefix + str(k))
        return super().get(k, default)


def wrap(v: Any, prefix: str, log: Set[str]) -> Any:
    if isinstance(v, dict):
        return Reads(v, prefix, log)
    if isinstance(v, list):
        return [wrap(x, prefix, log) for x in v]
    return v


class Recorder:
    """Stands in for Client._request/_open and json.loads in sandrouter.client."""

    def __init__(self, spec: Spec):
        self.spec = spec
        self.errors: List[str] = []
        self.called: Set[Tuple[str, str]] = set()
        self.sent: Set[str] = set()  # "METHOD /tpl field.path"
        self.current: Optional[Tuple[str, str]] = None
        self.reads: Dict[Tuple[str, str], Set[str]] = {}
        self.pending: List[Tuple[Tuple[str, str], bytes]] = []

    def request(self, method: str, path: str, data: Optional[bytes] = None, ctype: Optional[str] = None,
                extra: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
                idempotent: bool = False) -> bytes:
        key = self.record(method, path, data, ctype)
        if key is None:
            return b""
        schema = self.spec.response_schema(key)
        if schema is None:
            return b""
        raw = json.dumps(self.spec.example(schema)).encode()
        self.pending.append((key, raw))
        return raw

    def open(self, method: str, path: str, data: Optional[bytes] = None, ctype: Optional[str] = None,
             extra: Optional[Dict[str, str]] = None, timeout: Optional[float] = None) -> Any:
        self.record(method, path, data, ctype)
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.__iter__.return_value = iter([])
        resp.read.return_value = b""
        return resp

    def loads(self, raw: Any, *a: Any, **kw: Any) -> Any:
        v = json.loads(raw, *a, **kw)
        if isinstance(raw, str):
            raw = raw.encode()
        for i, (key, body) in enumerate(self.pending):
            if body == raw:
                del self.pending[i]
                return wrap(v, "", self.reads.setdefault(key, set()))
        return v

    def record(self, method: str, path: str, data: Optional[bytes], ctype: Optional[str]) -> Optional[Tuple[str, str]]:
        bare, _, query = path.partition("?")
        key = self.spec.match(method, bare)
        if key is None:
            self.errors.append("%s %s is not an operation in openapi.json" % (method, bare))
            return None
        self.called.add(key)
        op = "%s %s" % key
        params = {p["name"] for p in self.spec.params[key] if p.get("in") == "query"}
        for q in filter(None, query.split("&")):
            name = q.partition("=")[0]
            if name not in params:
                self.errors.append("%s: query parameter %r is not documented" % (op, name))
        if ctype == "application/json" and data:
            schema = self.spec.request_schema(key)
            if schema is None:
                self.errors.append("%s: the SDK sends a JSON body, but none is documented" % op)
            else:
                self.check_body(op, json.loads(data), schema, "")
        return key

    def check_body(self, op: str, value: Dict[str, Any], schema: Any, prefix: str) -> None:
        props = self.spec.properties(schema)
        for k, v in value.items():
            field = prefix + k
            self.sent.add("%s %s" % (op, field))
            if k not in props:
                self.errors.append("%s: the SDK sends %r, which openapi.json does not document" % (op, field))
                continue
            want = self.spec.types(props[k])
            got = py_type(v)
            if want and got not in want and not (got == "integer" and "number" in want):
                self.errors.append("%s: field %r is sent as %s, documented as %s" % (op, field, got, sorted(want)))
            if isinstance(v, dict) and self.spec.properties(props[k]):
                self.check_body(op, v, props[k], field + ".")


# Public Client methods that send no API request of their own, and why.
NO_API_CALL: Dict[str, str] = {
    "sandbox": "builds a handle; no request",
    "close": "closes the kept-alive connection",
    "port_request": "goes to the sandbox's own server via urllib (the ports proxy), not recorded here",
    "upload_file": "composes exec + write_file (both checked here); tested in test_large_files",
    "download_file": "composes exec + read_file (both checked here); tested in test_large_files",
    "wait_state": "polls get (checked here); tested in test_client",
    "attach_process": "a WebSocket upgrade, not a request the spec recorder can check; tested in test_client",
    "wait_hosted_app": "polls get_hosted_app (checked here); tested in test_client",
}


def drain_events(it: Any) -> None:
    """Reads sandbox_events to its end. The fake's streams are empty, so it
    reopens a few times and then gives up with ConnectionError."""
    try:
        list(it)
    except ConnectionError:
        pass


def calls_for(c: Client) -> List[Tuple[str, Any]]:
    """(method name, call) for every public Client method that talks to the
    API, with every optional argument set."""
    sid, pid = "sr_x", "p1"
    return [
        ("run_code", lambda: c.run_code("1", language="python", timeout_ms=100)),
        ("run_batch", lambda: c.run_batch("1", [1, 2], language="python", timeout_ms=100, reuse=True)),
        ("create", lambda: c.create(provider="quicksand", image="python:3.12", ttl_sec=60, cpu_milli=500, memory_mib=512, disk_mib=2048,
                         env={"A": "1"}, labels={"k": "v"}, wait=True, wait_sec=30, network=["pypi.org"],
                         strict=True, idempotency_key="k")),
        ("create", lambda: c.create(template="repo@v1", wait=False, runtime="qsvm")),
        ("create", lambda: c.create(wait=False, learn={"key": "github.com/acme/api", "trusted": True})),
        ("create", lambda: c.create(wait=False, learn={"off": True})),
        ("create", lambda: c.create(provider="quicksand", internet=True, wait=False)),
        ("create", lambda: c.create(wait=False, secrets=[{"name": "GH_TOKEN", "value": "v", "hosts": ["api.github.com"], "header": "Authorization"}])),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", ref="main", wait=True, timeout_sec=0, poll_sec=0)),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", wait=False)),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", wait=False, token="github_pat_x")),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", wait=False, depth=1)),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", wait=False,
                                                      setup={"cmd": ["bun", "install"], "allow": ["registry.npmjs.org"], "timeoutSec": 600, "diskMiB": 8192})),
        ("create_template", lambda: c.create_template("repo", "https://github.com/a/b", wait=False, qsvm_root="docker")),
        ("delete_template", lambda: c.delete_template("repo")),
        ("delete_template_token", lambda: c.delete_template_token("repo")),
        ("get_template", lambda: c.get_template("repo")),
        ("list_templates", lambda: c.list_templates()),
        ("create", lambda: c.create(wait=False, runtime="qsvm", pausable=True)),
        ("pause", lambda: c.pause(sid)),
        ("resume", lambda: c.resume(sid)),
        ("get", lambda: c.get(sid)),
        ("list", lambda: c.list()),
        ("delete", lambda: c.delete(sid)),
        ("exec", lambda: c.exec(sid, ["ls"], env={"A": "1"}, cwd="/", stdin="in", timeout_sec=5)),
        ("exec_stream", lambda: list(c.exec_stream(sid, ["ls"], env={"A": "1"}, cwd="/", timeout_sec=5))),
        ("start_process", lambda: c.start_process(sid, ["sleep", "1"], env={"A": "1"}, cwd="/", stdin=True)),
        ("list_processes", lambda: c.list_processes(sid)),
        ("get_process", lambda: c.get_process(sid, pid)),
        ("process_output", lambda: list(c.process_output(sid, pid, offset=3, follow=True))),
        ("sandbox_events", lambda: drain_events(c.sandbox_events(sid, before=[600, 60]))),
        ("write_stdin", lambda: c.write_stdin(sid, pid, "x", eof=True)),
        ("kill", lambda: c.kill(sid, pid, signal="KILL")),
        ("start_process", lambda: c.start_process(sid, ["bash"], pty=True, cols=100, rows=30)),
        ("resize_process", lambda: c.resize_process(sid, pid, 120, 40)),
        ("fork", lambda: c.fork(sid, ttl_sec=60, idempotency_key="k", path="/home/user/repo")),
        ("fork_many", lambda: c.fork_many(sid, 3, ttl_sec=60, path="/home/user/repo", wait_sec=120)),
        ("save_volume", lambda: c.save_volume(sid, "v")),
        ("restore_volume", lambda: c.restore_volume(sid, "v")),
        ("list_volumes", lambda: c.list_volumes()),
        ("delete_volume", lambda: c.delete_volume("v")),
        ("publish", lambda: c.publish(sid, "web", "python -m http.server 8080", 8080, env={"A": "1"}, access="public", internet=True)),
        ("list_hosted_apps", lambda: c.list_hosted_apps()),
        ("get_hosted_app", lambda: c.get_hosted_app("app_0123456789abcdef")),
        ("stop_hosted_app", lambda: c.stop_hosted_app("app_0123456789abcdef")),
        ("start_hosted_app", lambda: c.start_hosted_app("app_0123456789abcdef")),
        ("delete_hosted_app", lambda: c.delete_hosted_app("app_0123456789abcdef")),
        ("hosted_app_logs", lambda: c.hosted_app_logs("app_0123456789abcdef", tail=50)),
        ("start_app", lambda: c.start_app([["./server"]], 8080, files={"/home/user/a": "x"}, archive=b"\x1f\x8b",
                                          archive_path="/home/user", setup=[["true"]], setup_timeout_sec=30, health_path="/h",
                                          health_timeout_sec=5, preview=True, keep_on_failure=True, ttl_sec=60)),
        ("open_preview", lambda: c.open_preview(sid, 8080)),
        ("open_live_view", lambda: c.open_live_view(sid, "control", ttl_sec=300)),
        ("close_previews", lambda: c.close_previews(sid)),
        ("create_scoped_key", lambda: c.create_scoped_key(sid, "read", name="ci", ttl_seconds=300)),
        ("list_scoped_keys", lambda: c.list_scoped_keys(sid)),
        ("revoke_scoped_key", lambda: c.revoke_scoped_key(sid, "k1")),
        ("set_ttl", lambda: c.set_ttl(sid, 60)),
        ("list_files", lambda: c.list_files(sid, "/tmp")),
        ("delete_file", lambda: c.delete_file(sid, "/tmp/x", recursive=True)),
        ("mkdir", lambda: c.mkdir(sid, "/tmp/d")),
        ("download_archive", lambda: c.download_archive(sid, "/tmp")),
        ("upload_archive", lambda: c.upload_archive(sid, "/tmp", b"\x1f\x8b")),
        ("read_file", lambda: c.read_file(sid, "/tmp/x")),
        ("write_file", lambda: c.write_file(sid, "/tmp/x", "data")),
        ("providers", lambda: c.providers()),
        ("billing", lambda: c.billing("2026-11")),
        ("billing", lambda: c.billing()),
        ("account", lambda: c.account()),
        ("delete_account", lambda: c.delete_account("u_1", forfeit_credit=True)),
    ]


def call_everything(c: Client) -> None:
    for _, call in calls_for(c):
        try:
            call()
        except (SandrouterError, KeyError):
            # create_template's deadline of 0; a KeyError is a read of an
            # undocumented field, reported by test_responses_read_documented.
            pass


@unittest.skipIf(os.environ.get("SANDROUTER_STANDALONE") == "1",
                 "needs monorepo data (router routes / openapi.json); runs in the monorepo")
class OpenAPITest(unittest.TestCase):
    def run_sdk(self) -> Recorder:
        rec = Recorder(Spec(load_spec()))
        shim = mock.MagicMock(wraps=json)
        shim.loads = rec.loads
        shim.dumps = json.dumps
        with mock.patch.object(Client, "_request", lambda self, *a, **kw: rec.request(*a, **kw)), \
                mock.patch.object(Client, "_open", lambda self, *a, **kw: rec.open(*a, **kw)), \
                mock.patch.object(sc, "json", shim), \
                mock.patch.object(sc.time, "sleep", lambda s: None):
            call_everything(Client(api_key="sr_live_test", base_url="http://127.0.0.1:1"))
        return rec

    def test_requests_documented(self):
        rec = self.run_sdk()
        self.assertEqual(rec.errors, [])

    def test_responses_read_documented(self):
        rec = self.run_sdk()
        spec = rec.spec
        bad = []
        for key, reads in sorted(rec.reads.items()):
            schema = spec.response_schema(key)
            for path in sorted(reads):
                s: Any = schema
                for part in path.split("."):
                    props = spec.properties(s) if s is not None else {}
                    items = spec.resolve(s).get("items") if s is not None else None
                    if part not in props and items is not None:
                        props = spec.properties(items)
                    s = props.get(part)
                    if s is None:
                        bad.append("%s %s: the SDK reads %r, which the response schema does not document" % (key + (path,)))
                        break
        self.assertEqual(bad, [])

    def test_documented_fields_sent_or_gap(self):
        rec = self.run_sdk()
        spec = rec.spec
        missing, stale = [], []
        documented = set()
        for key in spec.ops:
            schema = spec.request_schema(key)
            if schema is None:
                continue
            op = "%s %s" % key
            if op in UNCALLED:
                continue

            def walk(s: Any, prefix: str, op: str) -> None:
                for k, v in spec.properties(s).items():
                    documented.add("%s %s" % (op, prefix + k))
                    if spec.properties(v):
                        walk(v, prefix + k + ".", op)
            walk(schema, "", op)
        for f in sorted(documented - rec.sent):
            if f not in PY_GAPS:
                missing.append(f)
        for f in sorted(PY_GAPS):
            if f not in documented or f in rec.sent:
                stale.append(f)
        self.assertEqual((missing, stale), ([], []),
                         "(documented request fields the Python SDK never sends: add them to the SDK or to PY_GAPS "
                         "with the reason; stale PY_GAPS entries, now sent or no longer documented: delete them)")

    def test_operations_called_or_listed(self):
        rec = self.run_sdk()
        names = {"%s %s" % k for k in rec.spec.ops}
        called = {"%s %s" % k for k in rec.called}
        # The ports proxy goes through urllib directly (port_request), so it is not recorded.
        ports = {n for n in names if "/ports/" in n}
        self.assertEqual(sorted(names - called - ports - set(UNCALLED)), [], "operations no SDK method calls")
        self.assertEqual(sorted(k for k in UNCALLED if k not in names or k in called), [], "stale UNCALLED entries")

    def test_every_method_called(self):
        """CALLS covers every public Client method, so a new method can't skip the check."""
        public = {n for n in vars(Client) if not n.startswith("_") and callable(getattr(Client, n))}
        called = {n for n, _ in calls_for(Client.__new__(Client))}
        self.assertEqual(sorted(public - called - set(NO_API_CALL)), [], "public Client methods neither called nor in NO_API_CALL")
        self.assertEqual(sorted((called | set(NO_API_CALL)) - public), [], "CALLS/NO_API_CALL name methods Client no longer has")

    def test_check_bites(self):
        """A field the spec doesn't have is reported (guards against a check that passes on nothing)."""
        rec = Recorder(Spec(load_spec()))
        rec.record("POST", "/v1/sandboxes", json.dumps({"provider": "auto", "bogusField": 1}).encode(), "application/json")
        rec.record("GET", "/v1/nowhere", None, None)
        rec.record("GET", "/v1/sandboxes/sr_x/files?path=a&bogus=1", None, None)
        self.assertEqual(len(rec.errors), 3, rec.errors)


if __name__ == "__main__":
    unittest.main()
