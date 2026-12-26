# Sandrouter Python SDK

Isolated cloud sandboxes for AI agents and code execution, one API key.
Stdlib only, Python 3.8+. API reference: https://sandrouter.dev/docs

```sh
pip install sandrouter                                                        # PyPI, Apache-2.0
export SANDROUTER_API_KEY=sr_live_...                                       # dashboard, or agent sign-up
```

To pin, use the content-versioned wheel listed in https://sandrouter.dev/sdk/sdk.json, with
its sha256. Pinned files never change (`Cache-Control: immutable`). After an SDK change the
old name keeps serving the same bytes (older versions are kept in an archive), so a committed
pin keeps working. The first archived version is `0.1.0+d0e9a93d6a0b`; earlier pins return 404.
Read sdk.json again to upgrade:

```sh
curl -fsS https://sandrouter.dev/sdk/sdk.json | python3 -c 'import json,sys; p=json.load(sys.stdin)["python"]; print("sandrouter @", p["url"], "--hash=sha256:" + p["sha256"])' > requirements.txt
pip install --require-hashes -r requirements.txt
```

Run the `curl` line once and commit `requirements.txt`. CI then runs only the `pip install`
line, so it checks the committed hash. Do not regenerate the file in CI: a hash fetched from
the same server at the same moment as the wheel protects nothing. To upgrade, run the `curl`
line again yourself and review the diff.

```python
import sandrouter

sr = sandrouter.Client()                       # reads SANDROUTER_API_KEY
with sr.create(network=["pypi.org", "files.pythonhosted.org"]) as sbx:   # ready in ~0.15 s; deleted on exit
    sbx.run("python3 -m pip install -q requests")
    sbx.write_file("/home/user/main.py", "import requests; print(requests.__version__)")
    r = sbx.exec(["python3", "/home/user/main.py"])
    print(r.exit_code, r.stdout)
```

## What it can do

| Area | Methods |
|---|---|
| Sandboxes | `create(provider, image, ttl_sec, cpu_milli, memory_mib, env, network, strict, internet, idempotency_key)`, `sr.list(labels={"k": "v"})` (filter by create labels), `sr.get(id)`, `sbx.delete()`, `with ... as sbx` |
| Run code, no sandbox | `sr.run_code(code, language="javascript", timeout_ms=None)` gives `RunResult` (stdout, stderr, exit_code, timed_out, ok); a fresh, isolated environment per call, ~12 ms. `sr.run_batch(code, inputs)` runs it over up to 1,000 inputs in one call (`input` in the code), results in order |
| Commands | `sbx.exec([...])`, `sbx.run("shell line")`, `sbx.exec_stream([...])` (output as it arrives) |
| Background processes | `start_process`, `list_processes`, `get_process`, `process_output(pid, follow=True)`, `write_stdin`, `kill` |
| Warm Python kernel | `k = sbx.kernel()`, `k.run(code)` gives stdout, stderr, value, error (imports and variables persist; ~12-13 ms per call), `k.interrupt()`, `k.close()` |
| Files | `write_file`, `read_file`, `read_text`, `list_files`, `mkdir`, `delete_file(recursive=)`, `upload_archive` / `download_archive` (tar.gz of a folder), `upload_file(local, path)` / `download_file(path, local)` (any size: sent in parts, sha256-checked) |
| Lifetime | `sbx.set_ttl(seconds)` (free credit: at most 1 h from creation) |
| Servers inside | `sbx.port_request(port, path)` (with your key); `sbx.open_preview(port)` gives a public URL (browsers see a one-time warning page; 1 GiB/day per sandbox free, 20 GiB paid), `close_previews()` revokes it |
| Keep work | `sbx.save_volume(name)`, `sbx.restore_volume(name)`, `sr.list_volumes()`, `sr.delete_volume(name)`; `sbx.fork()` copies a sandbox, `sbx.fork_many(n)` makes n copies in one call |
| Network | `network=[...]` on create: package registries only (`sandrouter.PACKAGE_REGISTRIES`); add `strict=True` to block domain fronting (TLS terminated per allowed host, HTTP/1.1 only). `internet=True`: full outbound internet (any host and port; private addresses and SMTP port 25 stay blocked; accounts with internet enabled, else 403; daily outbound byte cap per account, then 429 and cut-off until 00:00 UTC). Code in the sandbox can then send anything it reads anywhere. |
| Repo templates | `sr.create_template(name, git, ref=None)` builds a read-only, packed copy of a public GitHub repo once (waits until ready); `sr.create(template="name")` (or `"name@<version>"`) starts sandboxes from it with the repo at `/tpl/<name>`; `sbx.run("git clone --shared /tpl/<name> ~/<name>")` gives a private worktree in about a second; `sr.get_template(name)` lists versions; `sr.delete_template(name)` deletes it (running sandboxes keep running) |
| asyncio | `sandrouter.AsyncClient(max_workers=16)`: the same methods with `await`; `async with sr.create() as sbx` (or `sbx = await sr.create()`), `async for ev in sbx.exec_stream([...])`, `k = await sbx.kernel()`. Calls run the sync client in a thread pool, so the event loop never blocks and `asyncio.gather` runs them concurrently (stdlib only) |

```python
async with sandrouter.AsyncClient() as sr:          # reads SANDROUTER_API_KEY
    rs = await asyncio.gather(*(sr.run_code(f"{i} * 2") for i in range(20)))
    async with sr.create() as sbx:                   # deleted on exit
        print((await sbx.exec(["python3", "-c", "print(1)"])).stdout)
        async for ev in sbx.exec_stream(["sh", "-c", "echo a; sleep 1; echo b"]):
            print(ev)
```

## Use with LangChain / OpenAI Agents / LlamaIndex

`sandrouter.integrations` gives an agent two code tools in one line: `run_javascript` (a fresh, isolated environment per call, no sandbox) and `run_python` (one sandbox, created on the first call and reused, so variables and imports persist). Each function returns `(tools, sandbox)`; `sandbox.close()` deletes the sandbox when the agent is done.

```python
# LangChain / LangGraph (pip install langchain-core)
from sandrouter.integrations import langchain_tools
tools, sandbox = langchain_tools()                 # reads SANDROUTER_API_KEY
agent = create_react_agent(model, tools)

# OpenAI Agents SDK (pip install openai-agents)
from sandrouter.integrations import openai_agents_tools
tools, sandbox = openai_agents_tools()
agent = Agent(name="analyst", tools=tools)

# LlamaIndex (pip install llama-index-core)
from sandrouter.integrations import llamaindex_tools
tools, sandbox = llamaindex_tools()
agent = FunctionAgent(tools=tools, llm=llm)

sandbox.close()                                    # deletes the Python sandbox
```

- A tool returns one string: stdout, then stderr and the exit code if any, cut at 16 KiB. A failing program is a result the model reads; API errors (bad key, no credit) raise `SandrouterError`.
- `run_python` uses the warm Python kernel; a call longer than `timeout_sec` (60) is interrupted and the variables survive. On E2B or Daytona sandboxes each call runs a fresh `python3` instead. If the sandbox expires (`ttl_sec`), the next call starts a new one and says so.
- Keyword options go to the sandbox: `langchain_tools(timeout_sec=120, network=["pypi.org", "files.pythonhosted.org"])` lets the agent `pip install`.
- The frameworks are optional and imported only when you call their function (a missing one raises `ImportError` with the pip command). Without a framework: `run_javascript(code)` and `with PythonSandbox() as py: py.run(code)`.

## Behaviour to know

- Errors raise `SandrouterError` (`.status`: 401 bad key, 402 credit or free-tier limit, 404 not found, 429 too many sandboxes). A non-zero exit code is a result (`r.exit_code`, `r.ok`), not an exception.
- Each status has a subclass (same names as the TypeScript SDK): `BadRequestError` 400, `AuthenticationError` 401, `PaymentRequiredError` 402, `PermissionDeniedError` 403, `NotFoundError` 404, `ConflictError` 409, `SandboxGoneError` 410 (create a new sandbox), `PayloadTooLargeError` 413, `RateLimitError` 429 (`.retry_after` seconds, if sent), `UnsupportedError` 501, `ServiceUnavailableError` 503 (`.retry_after` too, as on any error whose response sent one), `InternalServerError` other 5xx; `SandboxNotReadyError` (`.sandbox_id`, `.state`) when `create()` gets a sandbox that never became ready; `PauseFailedError` (`.sandbox_id`) when `wait_state("paused")` sees the sandbox back at ready (its checkpoint failed; it is still running); `TemplateBuildError` (`.template`) when `create_template()` sees its build fail. No response at all raises the builtin `ConnectionError`/`TimeoutError`: `Client(timeout=300)` is seconds per socket read, except that `exec(..., timeout_sec=n)` waits at least n + 120 s (the server answers only when the command ends), and `exec_stream(..., timeout_sec=n)` as long for each next event (a silent command sends nothing).
- Retries are safe: every create and fork sends an Idempotency-Key, so a dropped connection never makes a second billed sandbox. 503s are retried; a command is never run twice. Waits honour the server's Retry-After (capped at 30 s, plus up to 0.25 s of jitter), so a `run_code`/`run_batch` 429 can wait up to ~30 s per attempt (`max_retries`, default 2). `Client(max_retries=0)` fails fast and raises `RateLimitError` with `.retry_after` for you to handle.
- Self-hosted installs (direct mode with HTTPS and your own CA): `Client(base_url="https://<your LB>", ssl_context=ssl.create_default_context(cafile="ca.crt"), api_key=get_token)`. `ssl_context` covers every connection the client opens: plain calls, streams, terminals, process stdin, and calls through `HTTPS_PROXY`. `api_key` may be a function that returns the current token (for example a Google ID token, which expires after about an hour). It is called before every request, so cache the token and refresh it shortly before expiry. `AsyncClient` takes the same two arguments.
- `with sr.create() as sbx:` raises (or warns) if the final delete fails, so a leaked, billing sandbox is never silent.
- Limits: free credit 2 sandboxes, each up to 2 vCPU, 4 GiB, 1 h (4 GiB reserved in total: one at 4 GiB or 2 at the default size); disk `/home/user` 1 GiB, `/tmp` 256 MiB; files 1 GiB per request (`upload_file` / `download_file` split bigger ones into parts for you, with bounded memory; the disk is the limit).
- Typed: the package ships `py.typed`, and `client.py` and `aio.py` pass `pyright --strict` for Python 3.8 in CI, so mypy/pyright check your calls against the SDK.
- Async cancellation: cancelling a task (or `wait_for` timing out) mid-stream closes the HTTP stream at once; a cancelled `create()`, `fork()` or `kernel()` cleans up what it made.
- Examples (one per line, sorted; add yours on its own line):
  - `examples/agent_browser.py` runs headless Chromium in a sandbox (a Docker Hub image with Puppeteer) as an agent's browser tool: read a page, fill a form and take a screenshot of an app served inside the sandbox (no open-web access today).
  - `examples/async_agent.py` serves many agent sessions from one event loop with `sandrouter.AsyncClient`: 12 `run_code` tool calls at once with `asyncio.gather` (queued at the 4-runs limit, no 429), two users' sandboxes and warm kernels used at the same time with separate state, `async for` over `exec_stream` while a heartbeat task keeps ticking, and a cancelled request handler whose `async with` deletes its sandbox (production, 2026-12-13 [V]: 5 runs, all PASS; the two timed took 5.1 and 5.3 s).
  - `examples/audit_install.py` installs an npm package in a registry-only sandbox with no secrets and reports what its install scripts changed outside node_modules.
  - `examples/best_of_n.py` sets a repo up once, forks the warm sandbox per candidate fix, runs the tests in each and keeps the one that passes.
  - `examples/ci_matrix.py [dir]` runs a project's pytest suite on several Python versions at once, one sandbox per version, from a CI job; `SANDROUTER_CI_RUNS=N` reruns it to tell flaky from broken, and the table goes to the GitHub Actions job summary.
  - `examples/coding_agent.py [dir] ["task"]` gives Claude shell, read and write tools that all act inside one sandbox, re-runs the tests itself, and writes the accepted change to `agent.patch`; your machine never runs a command the model chose (needs `anthropic` and `ANTHROPIC_API_KEY`).
  - `examples/data_analysis.py [csv]` analyses a CSV step by step in the warm kernel (no network).
  - `examples/flaky_test.py` tells a flaky test from a broken one: it runs the suite 30 times across forks of one warm sandbox, prints per-test pass rates, and checks whether each flaky test depends on the hash seed.
  - `examples/git_bisect.py [repo good bad cmd]` finds the commit that broke a test: `git bisect run` in a no-network sandbox (each step time-limited), printing every step, the bad commit's diff and the failing output; your checkout is never touched.
  - `examples/grade_batch.py` grades 1,000 model-written functions with one `run_batch` call (each answer in its own fresh environment, a 1 s limit each, expected outputs kept outside); crashes and infinite loops fail only their own result.
  - `examples/grade_submissions.py` grades untrusted code, one no-network, CPU-, memory- and time-limited sandbox per submission, with the expected answers kept outside the sandbox.
  - `examples/large_file.py [FILE] [--cmd CMD]` processes a large file in a no-network sandbox: uploads it in 64 MiB parts, verifies it by sha256, runs a job on it and returns the job's output; with no FILE it runs a 1 GiB demo and checks the result locally (80-93 s on 1 vCPU).
  - `examples/fast_scripts.py` runs users' Python formulas with `run_code` and `run_batch` (no sandbox to create; about 10 ms a call): 300 rows in one call, a bad row fails alone, an endless loop stops at its timeout, and files and the network are out of reach.
  - `examples/e2b_migration.py` is an E2B code-interpreter program that runs on Sandrouter with only the import changed (`from sandrouter.e2b import CodeInterpreter as Sandbox`): `run_code` keeps state and reports a `ZeroDivisionError`, `commands.run` raises `CommandExitException` on a non-zero exit, `files.*`, a background `http.server` made public with `get_host(8000)`, `kill` (production run 2026-12-13 [V]).
  - `examples/docker_build.py` runs `docker build` and `docker run` in a `qsvm` microVM whose root is docker:dind (`create_template(..., qsvm_root="docker")`, `runtime="qsvm"`, only Docker Hub on the allowlist, through Sandrouter's mirror): a two-stage Dockerfile runs the unit tests in the build, the container answers on its published port, a one-line change rebuilds from cache, and a failing test fails the build with no image (two runs, 2026-12-14 [V], bench account: 11.0 s reusing the template, 34.9 s with a fresh template build). `qsvm` is not open on every account yet (400 otherwise).
  - `examples/internet.py` turns on `internet=True` and checks from inside the sandbox what it can reach (a GitLab clone, `pip install git+https://...`, SSH to github.com:22) and what stays closed (metadata server, private addresses, SMTP port 25).
  - `examples/investigate.py [pattern] [--template NAME | --repo URL] [-n N]` is an on-call investigation per sandbox (get the repo, `git grep`, `git log -G`, a Python helper, delete) and prints the time and cost of each step; `-n` runs N at once.
  - `examples/mcp_agent.py` gives Claude sandbox tools straight from Sandrouter's MCP server (`tools/list`, then `tools/call` for each tool_use) with only the standard library, no SDK; the script scopes the agent: 6 of the server's tools, a 15-min TTL cap, only sandboxes it created, all deleted on exit (production, 2026-12-12: PASS, 29.7 s, 6 tool calls; needs `ANTHROPIC_API_KEY`).
  - `examples/openai_agents_agent.py` runs an OpenAI Agents SDK agent on Claude (the SDK's LiteLLM adapter, `pip install "openai-agents[litellm]"`, no OpenAI key, tracing off) whose tools come from `openai_agents_tools()`: Claude counts and sums the primes below 5,000,000 and finds the longest Collatz chain below 1,000,000 in a sandboxed Python notebook, and the script checks the answer against its own computation (production, 2026-12-14, 6 runs: PASS, 10.8 to 13.0 s; needs `ANTHROPIC_API_KEY`).
  - `examples/llamaindex_agent.py` runs a LlamaIndex `FunctionAgent` on Claude (`pip install llama-index-core llama-index-llms-anthropic`) whose tools come from `llamaindex_tools()`, with the same question as `openai_agents_agent.py`; LlamaIndex hands tool exceptions back to the model, so the script stops on a Sandrouter API error such as a bad key instead of letting the agent retry (production, 2026-12-14, 7 runs: PASS, 12.0 to 12.6 s; needs `ANTHROPIC_API_KEY`).
  - `examples/rl_rollouts.py` collects RL rollouts: N multi-step Claude episodes on one task, each in its own fork of a warm base sandbox (CONCURRENCY at a time, each fork deleted after its episode); the policy gets one shell tool and 10 steps; the reward cannot be hacked from inside the episode: only the policy's `text.py` goes into a fresh fork, which prints what `slugify` returns on hidden inputs, and the script compares with expected answers that never enter a sandbox; trajectories and rewards go to `rollouts.jsonl`; standard library for Claude, no SDK (production, 2026-12-12: 4 episodes, 2 at a time, 6/6 each, 26.7 s; a scripted policy that plants a pass-everything conftest.py and a fake python3 scores 0/6, a half-fixed slugify 4/6; needs `ANTHROPIC_API_KEY`).
  - `examples/parallel.py` runs many jobs at once, one sandbox each.
  - `examples/persistent_shell.py` keeps one bash running in a sandbox and sends each command to its stdin, so `cd`, exports, functions and `source .venv/bin/activate` carry over like in a terminal; output and exit code come back per command, and a hung command is stopped after a timeout without losing the shell (about 16 ms a command).
  - `examples/resume_session.py` saves an agent's workspace (virtualenv, SQLite state, notes) as a volume, deletes the sandbox, and restores it into a fresh no-network sandbox in the next session.
  - `examples/remote_desktop.py` gives a person a Linux desktop (XFCE, Firefox, a terminal) in their browser through a noVNC preview URL, saves their Documents folder as a volume at the end of the session, and restores it into a fresh desktop in the next one.
  - `examples/scoped_key.py` gives a worker an API key limited to one sandbox (`create_scoped_key`): a "full" key runs commands there but gets 403 on other sandboxes, delete and create; a "read" key reads files but cannot write or run; `list_scoped_keys` never shows secrets; a revoked key is refused within 30 s (16.3 s measured on production, 2026-12-12).
  - `examples/test_repo.py [dir]` runs a project's pytest suite in a fresh sandbox (PyPI-only network) and exits with pytest's code.
  - `examples/repo_template.py [github-url] [ref] [shards]` builds a repo template once (about 5 s for pallets/click), starts N sandboxes from it in parallel and runs one pytest shard in each; nothing is cloned or uploaded per sandbox, and the exit code is 0 only if every shard passed (click 8.1.7: 589 tests in 4 shards, 10-11 s wall).
  - `examples/version_matrix.py` runs one project's tests on python:3.9 to 3.13 at once, one no-network sandbox per image, and prints a pass/fail table with the first error per version.
  - `examples/web_preview.py` starts a server, checks it with `port_request` and opens a public preview URL.
  - `examples/start_app.py` starts a to-do web app (page + SQLite API) in one `start_app` call and checks it through the private URL and the public preview URL.

Tests: `bazel test //libs/python/sandrouter:sdk_test` or `./run_tests.sh` (fake router, no network); types: `bazel test //libs/python/sandrouter:typecheck_test` (downloads pinned pyright from npm).
