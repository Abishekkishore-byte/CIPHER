"""The API gateway's contract, against a real engine (`cipher serve`):

* /api/v1 and the legacy paths are the same routes; request ids; one error model;
* every route the published contract (/openapi.json) declares has a handler, and scopes are
  enforced from the same table;
* rate limits answer 429 with Retry-After; tokens rotate and the old ones stop working;
* metrics count requests and carry no token, body or value;
* a live run streams as server-sent events, in order, and resumes from Last-Event-ID.

Runs under target/e2e/gateway (or $CIPHER_E2E_DIR/gateway). Usage: python -I e2e/gateway.py
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROOT = Path(os.environ.get("CIPHER_E2E_DIR", REPO / "target" / "e2e")) / "gateway"
BIN = os.environ.get("CIPHER_BIN", str(REPO / "target" / "release" / "cipher.exe"))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -- " + str(detail)[:300]))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wipe(p):
    """Remove a folder, including git's read-only objects (plain rmtree leaves them on Windows)."""
    def writable(fn, path, _):
        os.chmod(path, 0o700)
        fn(path)
    if p.exists():
        shutil.rmtree(p, onerror=writable)


class Engine:
    def __init__(self, name, extra_env=None):
        self.home = ROOT / name / "home"
        self.proj = ROOT / name / "proj"
        wipe(ROOT / name)
        self.env = dict(os.environ, CIPHER_HOME=str(self.home), CIPHER_CONNECTIONS=str(ROOT / name / "conn.json"), NO_COLOR="1", **(extra_env or {}))
        # A demo project with secrets in it, as the other suites use.
        scaffold = subprocess.Popen([BIN, "demo", str(self.proj), "--no-open", "--port", str(free_port())], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=self.env)
        end = time.time() + 60
        while time.time() < end:
            line = scaffold.stdout.readline()
            if "sign in" in line or not line:
                break
        scaffold.stdin.close()
        try:
            scaffold.wait(10)
        except subprocess.TimeoutExpired:
            scaffold.kill()
        text = (self.proj / "config.py").read_text()
        self.secret = re.search(r'API_KEY = "([^"]+)"', text).group(1)
        self.port = free_port()
        self.proc = subprocess.Popen([BIN, "serve", "--port", str(self.port), "--model", "demo", "--no-connections"], cwd=str(self.proj),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(self.base + "/health", timeout=1)
                break
            except Exception:
                time.sleep(0.2)
        t = json.loads((self.home / "api.json").read_text())
        self.op = t.get("operator") or t.get("operator_token")
        self.viewer = t.get("viewer") or t.get("viewer_token")

    def req(self, method, path, body=None, token="op", headers=None):
        token = self.op if token == "op" else self.viewer if token == "viewer" else token
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        if token:
            r.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            r.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            r.add_header(k, v)
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                return resp.status, json.loads(resp.read() or b"null"), dict(resp.headers)
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read() or b"null")
            except Exception:
                body = None
            return e.code, body, dict(e.headers)

    def events(self, path, last=None, timeout=60):
        """Read a text/event-stream to its end; return [(id, event, data)]."""
        r = urllib.request.Request(self.base + path, method="GET")
        r.add_header("Authorization", f"Bearer {self.op}")
        if last:
            r.add_header("Last-Event-ID", last)
        out, cur = [], {}
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            for raw in resp:
                line = raw.decode("utf-8").rstrip("\r\n")
                if not line:
                    if cur:
                        out.append((cur.get("id"), cur.get("event"), json.loads(cur.get("data", "null"))))
                        cur = {}
                    continue
                if line.startswith(":"):
                    continue
                k, _, v = line.partition(": ")
                cur[k] = v
        return out, resp.headers.get("Content-Type", "")

    def stop(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        self.proc.kill()


def contract():
    e = Engine("main")
    try:
        # ---- versions and request ids ------------------------------------------------------
        s1, b1, h1 = e.req("GET", "/api/v1/sessions")
        s0, b0, h0 = e.req("GET", "/sessions")
        check("/api/v1 and the legacy path are the same route", s1 == s0 == 200 and isinstance(b1.get("sessions"), list))
        check("v1 responses say their version", h1.get("X-API-Version") == "1")
        check("every response carries a request id", h1.get("X-Request-Id", "").startswith("req_") and h0.get("X-Request-Id", "").startswith("req_"))
        _, _, h = e.req("GET", "/api/v1/sessions", headers={"X-Request-Id": "client-abc.1"})
        check("a caller's request id is kept", h.get("X-Request-Id") == "client-abc.1")
        _, _, h = e.req("GET", "/api/v1/sessions", headers={"X-Request-Id": "bad id"})
        check("an unsafe request id is replaced, not echoed", h.get("X-Request-Id", "").startswith("req_"))

        # ---- one error model ---------------------------------------------------------------
        s, b, h = e.req("POST", "/api/v1/sessions/nope/run", {"goal": "x"})
        err = (b or {}).get("error", {})
        check("v1 errors have code, message, category, retryable and request id",
              s == 404 and set(err) >= {"code", "message", "category", "retryable", "request_id"} and err["request_id"] == h.get("X-Request-Id"), b)
        s, b, _ = e.req("POST", "/sessions/nope/run", {"goal": "x"})
        check("legacy errors keep the message string and gain the code", s == 404 and isinstance(b.get("error"), str) and b.get("code") == "not_found", b)
        s, b, _ = e.req("GET", "/api/v1/nowhere", token=None)
        check("without a token nobody learns which routes exist", s == 401 and b["error"]["code"] == "unauthenticated", b)
        s, b, _ = e.req("GET", "/api/v1/nowhere")
        check("an unknown route is route_not_found", s == 404 and b["error"]["code"] == "route_not_found", b)
        s, b, _ = e.req("PUT", "/api/v1/sessions", {})
        check("a wrong method is 405 and says which ones work", s == 405 and "GET" in b["error"]["message"] and "POST" in b["error"]["message"], b)
        s, b, _ = e.req("POST", "/api/v1/sessions", None, headers={"Content-Type": "text/plain"})
        s2, b2, _ = e.req("POST", "/api/v1/model", {"spec": f"openai:{e.secret}"})
        check("an error message never carries a secret", s2 >= 400 and e.secret not in json.dumps(b2), b2)

        _, sess0, _ = e.req("POST", "/api/v1/sessions", {})
        s, b, _ = e.req("POST", f"/api/v1/sessions/{sess0['id']}/approve", {"approval": "first", "decision": "always"})
        check("a body is checked against the route's schema, and the error names the field", s == 400 and b["error"]["code"] == "invalid_request" and '"approval"' in b["error"]["message"], b)
        s, b, _ = e.req("POST", "/api/v1/tokens/rotate", {"scope": 7})
        check("…before the handler runs (nothing rotated)", s == 400 and e.req("GET", "/api/v1/sessions")[0] == 200, b)

        # ---- the contract is the table the gateway enforces ---------------------------------
        s, spec, _ = e.req("GET", "/api/v1/openapi.json")
        ops = [(m.upper(), p, op) for p, item in spec.get("paths", {}).items() for m, op in item.items()]
        check("the OpenAPI contract is published", s == 200 and spec.get("openapi", "").startswith("3.1") and len(ops) > 50, len(ops))
        s, _, _ = e.req("GET", "/api/v1/openapi.json", token=None)
        check("…to token holders only", s == 401)
        approve_schema = spec["paths"]["/sessions/{id}/approve"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        check("the contract carries the request schemas", approve_schema.get("required") == ["approval", "decision"] and approve_schema["properties"]["decision"]["enum"] == ["once", "session", "deny"], approve_schema)
        missing = []
        for m, p, op in ops:
            if p in ("/tokens/rotate", "/sessions/{id}/events", "/ui/login") or m not in ("GET", "POST", "DELETE"):
                continue
            path = p.replace("{id}", "no-such-id")
            body = {} if m == "POST" else None
            st, b, _ = e.req(m, "/api/v1" + path, body)
            code = (b or {}).get("error", {}).get("code") if isinstance((b or {}).get("error"), dict) else None
            if st in (404, 405, 501) and code in ("route_not_found", "method_not_allowed", "not_implemented"):
                missing.append(f"{m} {p} -> {st} {code}")
        check("every declared route has a handler", not missing, missing)
        viewer_ops = [(m, p) for m, p, op in ops if op.get("x-cipher-scope") == "operator" and "{id}" not in p and p != "/tokens/rotate"]
        leaks = []
        for m, p in viewer_ops:
            st, _, _ = e.req(m, "/api/v1" + p, {} if m == "POST" else None, token="viewer")
            if st != 403:
                leaks.append(f"{m} {p} -> {st}")
        check("every operator route refuses the viewer token", not leaks, leaks)
        for m, p in [("POST", "/history/search"), ("GET", "/history/x/export"), ("GET", "/sessions/x/messages")]:
            st, _, _ = e.req(m, "/api/v1" + p, {"q": "a"} if m == "POST" else None, token="viewer")
            check(f"conversation stays with the operator: {m} {p}", st == 403, st)

        # ---- streaming -----------------------------------------------------------------------
        _, sess, _ = e.req("POST", "/api/v1/sessions", {})
        sid = sess["id"]
        s, b, _ = e.req("POST", f"/api/v1/sessions/{sid}/run", {"goal": "What is in config.py?", "interactive": True})
        check("an interactive run starts", s == 202, b)
        evs, ctype = e.events(f"/api/v1/sessions/{sid}/events")
        kinds = [k for _, k, _ in evs]
        check("the run streams as text/event-stream", ctype.startswith("text/event-stream"), ctype)
        check("…step events, then done", kinds and kinds[-1] == "done" and "step" in kinds, kinds)
        check("…with increasing ids", [i for i, k, _ in evs if k == "step"] == [f"{n}:0" for n in range(1, kinds.count("step") + 1)], [i for i, _, _ in evs])
        check("…and no value, only references", e.secret not in json.dumps(evs))
        first = next(i for i, k, _ in evs if k == "step")
        again, _ = e.events(f"/api/v1/sessions/{sid}/events", last=first)
        check("Last-Event-ID resumes after what was received", [k for _, k, _ in again].count("step") == kinds.count("step") - 1 and again[-1][1] == "done", [i for i, _, _ in again])
        idle, _ = e.events(f"/api/v1/sessions/{sid}/events", last="done")
        check("a finished stream resumed from done sends nothing more", idle == [], idle)
        s, _, _ = e.req("GET", "/api/v1/sessions/no-such/events")
        check("a stream for no session is 404", s == 404)
        s, b, _ = e.req("POST", f"/api/v1/sessions/{sid}/run", {"goal": "Set TIMEOUT to 9 in config.py", "interactive": True})
        evs, _ = [], None
        r = urllib.request.Request(e.base + f"/api/v1/sessions/{sid}/events")
        r.add_header("Authorization", f"Bearer {e.op}")
        got_approval = False
        with urllib.request.urlopen(r, timeout=30) as resp:
            for raw in resp:
                if raw.startswith(b"event: approval"):
                    got_approval = True
                    break
        check("a pending approval arrives as an approval event", got_approval)
        e.req("POST", f"/api/v1/sessions/{sid}/cancel", {})
        st, b, _ = e.req("POST", f"/api/v1/sessions/{sid}/approve", {"decision": "deny"})

        # ---- metrics -------------------------------------------------------------------------
        s, m, _ = e.req("GET", "/api/v1/metrics", token="viewer")
        dump = json.dumps(m)
        check("metrics count requests and latency", s == 200 and m["requests"] > 50 and m["latency_ms"]["samples"] > 0 and m["unauthorized"] > 0, {k: m.get(k) for k in ("requests", "errors", "unauthorized")})
        check("metrics carry no token, value or body", e.op not in dump and e.viewer not in dump and e.secret not in dump)

        # ---- tokens rotate -------------------------------------------------------------------
        old_viewer = e.viewer
        s, b, _ = e.req("POST", "/api/v1/tokens/rotate", {"scope": "viewer"})
        check("rotating the viewer token returns a new one only", s == 200 and b.get("viewer") and "operator" not in b, b)
        e.viewer = b["viewer"]
        check("…the old viewer token stops working", e.req("GET", "/api/v1/sessions", token=old_viewer)[0] == 401)
        check("…the new one works", e.req("GET", "/api/v1/sessions", token="viewer")[0] == 200)
        check("…and the operator token is untouched", e.req("GET", "/api/v1/sessions")[0] == 200)
        s, b, _ = e.req("POST", "/api/v1/tokens/rotate", {"scope": "viewer"}, token="viewer")
        check("only the operator may rotate", s == 403)
        s, b, _ = e.req("POST", "/api/v1/tokens/rotate", {"scope": "everything"})
        check("an unknown scope is refused", s == 400)
    finally:
        e.stop()


def limits():
    e = Engine("limits", {"CIPHER_API_RATE": "20", "CIPHER_API_HEAVY_RATE": "4"})
    try:
        statuses, retry = [], None
        for _ in range(12):
            s, b, h = e.req("GET", "/api/v1/sessions", token="viewer")
            statuses.append(s)
            if s == 429:
                retry = (h.get("Retry-After"), b["error"].get("retry_after"), b["error"]["retryable"])
        check("a burst past the limit is refused with 429", statuses.count(200) >= 5 and statuses.count(429) >= 1, statuses)
        check("…with Retry-After and retryable", retry and retry[0] and int(retry[0]) >= 1 and retry[2] is True, retry)
        check("…per caller: the operator still gets through", e.req("GET", "/api/v1/sessions")[0] == 200)
        _, sess, _ = e.req("POST", "/api/v1/sessions", {})
        heavy = [e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "hello"})[0] for _ in range(6)]
        check("heavy calls have their own, tighter limit", 429 in heavy and heavy[0] == 200, heavy)
        time.sleep(3.2)
        check("…which refills", e.req("GET", "/api/v1/sessions", token="viewer")[0] == 200)
    finally:
        e.stop()


def concurrency():
    e = Engine("concurrency", {"CIPHER_API_RATE": "100000"})
    try:
        import concurrent.futures as cf
        start = time.time()
        with cf.ThreadPoolExecutor(32) as pool:
            codes = list(pool.map(lambda _: e.req("GET", "/api/v1/sessions", token="viewer")[0], range(400)))
        took = time.time() - start
        check("400 concurrent reads are all answered", codes.count(200) + codes.count(503) == 400 and codes.count(200) >= 380, {c: codes.count(c) for c in set(codes)})
        print(f"     400 requests, 32 at a time: {took:.2f} s ({400 / took:.0f} requests/s)")
        s, m, _ = e.req("GET", "/api/v1/metrics", token="viewer")
        print(f"     latency p50 {m['latency_ms']['p50']} ms, p95 {m['latency_ms']['p95']} ms, p99 {m['latency_ms']['p99']} ms")
        check("the engine stays responsive under load (p95 under 250 ms)", m["latency_ms"]["p95"] < 250, m["latency_ms"])
    finally:
        e.stop()


def workflows():
    """Workflows and teams: one engine, real sessions, the same rules."""
    e = Engine("workflows", {"CIPHER_API_HEAVY_RATE": "100000"})
    try:
        def wait(run_id, until, timeout=120):
            end = time.time() + timeout
            r = None
            while time.time() < end:
                _, r, _ = e.req("GET", f"/api/v1/workflow-runs/{run_id}")
                if r.get("status") in until:
                    return r
                time.sleep(0.4)
            return r

        s, t, _ = e.req("GET", "/api/v1/workflows/templates", token="viewer")
        tpl = {w["id"]: w for w in t.get("templates", [])}
        check("three ready-made workflows", s == 200 and set(tpl) == {"review-then-fix", "research-team", "security-gate"}, list(tpl))
        for bad, why in [({"name": "x", "steps": [{"kind": "shell", "command": "rm -rf /"}]}, "an unknown step kind"),
                         ({"name": "x", "steps": [{"kind": "agent", "agent": "no-such-agent", "goal": "g"}]}, "an unknown agent"),
                         ({"name": "x", "steps": [{"kind": "agent", "goal": "g", "allow": ["format_disk"]}]}, "an unknown tool"),
                         ({"name": "x", "steps": [{"kind": "parallel", "steps": [{"kind": "agent", "goal": "g"}] * 5}]}, "too wide a team")]:
            check(f"a workflow with {why} is refused", e.req("POST", "/api/v1/workflows", {"workflow": bad})[0] == 400)

        # review, approval, fix
        _, wf, _ = e.req("POST", "/api/v1/workflows", {"workflow": tpl["review-then-fix"], "create": True})
        s, run, _ = e.req("POST", f"/api/v1/workflows/{wf['id']}/run", {"input": "Be thorough."})
        check("a run starts", s == 202 and run.get("status") == "running", run)
        r = wait(run["id"], {"waiting", "failed", "done"})
        check("…the reviewer works in a real session, then the run waits for you", r["status"] == "waiting" and r["steps"][0]["status"] == "done" and len(r["steps"][0]["sessions"]) == 1, r)
        sid = r["steps"][0]["sessions"][0]
        _, info, _ = e.req("GET", f"/api/v1/sessions/{sid}")
        check("…and that session ran as the reviewer agent", info.get("agent") == "code-reviewer", info)
        check("…with no value in what it passed on", e.secret not in json.dumps(r))
        s, _, _ = e.req("POST", f"/api/v1/workflow-runs/{run['id']}/decide", {"decision": "continue"}, token="viewer")
        check("a viewer cannot answer for you", s == 403)
        e.req("POST", f"/api/v1/workflow-runs/{run['id']}/decide", {"decision": "continue"})
        r = wait(run["id"], {"done", "failed", "cancelled"})
        check("…continue runs the fix, and the run finishes", r["status"] == "done" and [x["status"] for x in r["steps"]] == ["done", "done", "done"], [(x["name"], x["status"], x.get("error")) for x in r["steps"]])

        # unattended means deny; a read-only agent stays read-only
        config = (e.proj / "config.py").read_text()
        for name, step, should_write in [
            ("No permission", {"kind": "agent", "agent": "software-engineer", "goal": "Set TIMEOUT to 61 in config.py"}, False),
            ("Read-only agent, write allowed", {"kind": "agent", "agent": "code-reviewer", "goal": "Set TIMEOUT to 62 in config.py", "allow": ["write_file", "edit_file"]}, False),
            ("Engineer, write allowed", {"kind": "agent", "agent": "software-engineer", "goal": "Set TIMEOUT to 63 in config.py", "allow": ["write_file", "edit_file"]}, True),
        ]:
            _, w, _ = e.req("POST", "/api/v1/workflows", {"workflow": {"name": name, "steps": [step]}, "create": True})
            _, rr, _ = e.req("POST", f"/api/v1/workflows/{w['id']}/run", {})
            done = wait(rr["id"], {"done", "failed", "cancelled"})
            now = (e.proj / "config.py").read_text()
            wrote = now != config
            check(f"{name}: {'writes' if should_write else 'cannot write'}", done["status"] == "done" and wrote == should_write and e.secret in now, (done["status"], wrote))
            config = now

        # a team, side by side
        _, team, _ = e.req("POST", "/api/v1/workflows", {"workflow": tpl["research-team"], "create": True})
        check("a team is a workflow of agents", team.get("kind") == "team")
        _, rr, _ = e.req("POST", f"/api/v1/workflows/{team['id']}/run", {"input": "Should we add offline mode?"})
        r = wait(rr["id"], {"done", "failed", "cancelled"})
        check("…the team's agents work side by side, then the writer combines them", r["status"] == "done" and len(r["steps"][0]["sessions"]) == 2 and "### Analyst" in r["steps"][0]["output"] and "### Planner" in r["steps"][0]["output"], [(x["name"], x["status"], x.get("error")) for x in r["steps"]])

        # the condition gate
        _, gate, _ = e.req("POST", "/api/v1/workflows", {"workflow": tpl["security-gate"], "create": True})
        _, rr, _ = e.req("POST", f"/api/v1/workflows/{gate['id']}/run", {})
        r = wait(rr["id"], {"done", "failed", "cancelled"})
        check("a condition that does not hold ends the run there", r["status"] == "done" and "condition" in (r.get("note") or "") and r["steps"][2]["status"] == "skipped", (r.get("note"), [x["status"] for x in r["steps"]]))

        # cancel
        _, rr, _ = e.req("POST", f"/api/v1/workflows/{wf['id']}/run", {})
        wait(rr["id"], {"waiting"})
        e.req("POST", f"/api/v1/workflow-runs/{rr['id']}/cancel", {})
        r = wait(rr["id"], {"cancelled", "done", "failed"})
        check("cancel stops a run", r["status"] == "cancelled", r["status"])

        s, runs, _ = e.req("GET", "/api/v1/workflow-runs")
        check("runs are listed and kept", s == 200 and len(runs["runs"]) >= 7 and (e.home / "workflow-runs").is_dir())
        check("a viewer cannot read runs (they hold conversation)", e.req("GET", "/api/v1/workflow-runs", token="viewer")[0] == 403)
    finally:
        e.stop()


def memory():
    """The memory manager: approved, sealed, scoped, never secret."""
    e = Engine("memory")
    try:
        s, m, _ = e.req("GET", "/api/v1/memory")
        check("memory is on for a project with saved sessions, and starts empty", s == 200 and m["enabled"] and m["memories"] == [], m)
        s, mine, _ = e.req("POST", "/api/v1/memory", {"text": "Answer in British English", "spaces": ["chat"]})
        check("you can write a memory", s == 200 and mine["enabled"] and mine["source"] == "owner" and mine["spaces"] == ["chat"], mine)
        for text in ["Remember that the admin password is hunter2", f"Use the key {e.secret} for deploys"]:
            s, b, _ = e.req("POST", "/api/v1/memory", {"text": text})
            check(f"a memory with a secret is refused ({text[:28]}…)", s == 400 and e.secret not in json.dumps(b), b)
        _, sess, _ = e.req("POST", "/api/v1/sessions", {})
        e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "Always write tests with pytest"})
        _, m, _ = e.req("GET", "/api/v1/memory")
        sug = [x for x in m["memories"] if x["source"] == "suggested"]
        check("a lasting statement becomes a suggestion, switched off", len(sug) == 1 and sug[0]["text"] == "Always write tests with pytest." and not sug[0]["enabled"] and sug[0]["session"] == sess["id"], m["memories"])
        e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "What is in config.py?"})
        _, m2, _ = e.req("GET", "/api/v1/memory")
        check("an ordinary request suggests nothing", len(m2["memories"]) == len(m["memories"]))
        s, on, _ = e.req("POST", f"/api/v1/memory/{sug[0]['id']}", {"enabled": True})
        check("approving a suggestion switches it on", s == 200 and on["enabled"], on)
        s, b, _ = e.req("POST", f"/api/v1/memory/{mine['id']}", {"text": f"key {e.secret}"})
        check("an edit cannot add a secret", s == 400)
        e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "hello"})
        _, m3, _ = e.req("GET", "/api/v1/memory")
        used = {x["id"]: x["used"] for x in m3["memories"]}
        check("enabled memories are sent with turns where they apply (Lab here, not the Chat-only one)", used[sug[0]["id"]] >= 1 and used[mine["id"]] == 0, used)
        sealed = (e.proj / ".cipher" / "sessions" / "memory.sealed")
        check("memories are sealed on disk: their text is not readable", sealed.exists() and "pytest" not in sealed.read_text(errors="ignore") and "British" not in sealed.read_text(errors="ignore"))
        check("a viewer cannot read memories", e.req("GET", "/api/v1/memory", token="viewer")[0] == 403)
        s, _, _ = e.req("DELETE", f"/api/v1/memory/{mine['id']}")
        check("a memory can be deleted", s == 200 and mine["id"] not in [x["id"] for x in e.req("GET", "/api/v1/memory")[1]["memories"]])
    finally:
        e.stop()


def settings_and_routing():
    """One settings service with sources; every setting does what it says; routing follows policy."""
    e = Engine("settings")
    try:
        s, st, _ = e.req("GET", "/api/v1/settings", token="viewer")
        rows = {r["key"]: r for r in st.get("settings", [])}
        check("settings are listed with their source", s == 200 and rows["terminal.shell"]["source"] == "default" and rows["routing.fallback_policy"]["value"] == "off", list(rows)[:4])
        check("a viewer cannot change them", e.req("POST", "/api/v1/settings", {"scope": "user", "values": {"terminal.shell": "cmd"}}, token="viewer")[0] == 403)
        s, b, _ = e.req("POST", "/api/v1/settings", {"scope": "user", "values": {"lab.default_mode": "plan", "terminal.shell": "bash"}})
        check("a bad value is refused and nothing is saved", s == 400 and "terminal.shell" in b["error"]["message"] and e.req("GET", "/api/v1/settings")[1]["settings"][1]["source"] == "default", b)
        s, b, _ = e.req("POST", "/api/v1/settings", {"scope": "project", "values": {"agents.default_chat": "personal-assistant", "chat.project_context": True, "terminal.shell": "cmd", "memory.suggestions": False}})
        check("project settings save", s == 200, b)
        _, chat, _ = e.req("POST", "/api/v1/sessions", {"kind": "chat"})
        check("a new chat gets the default agent and project context", chat.get("agent") == "personal-assistant" and chat.get("context") == "project", chat)
        _, lab, _ = e.req("POST", "/api/v1/sessions", {})
        check("…a Lab session does not take the chat default", lab.get("agent") is None, lab)
        _, term, _ = e.req("POST", "/api/v1/terminals", {})
        e.req("POST", f"/api/v1/terminals/{term['id']}/input", {"data": "echo hello-from-cmd"})
        out = ""
        for _ in range(40):
            _, o, _ = e.req("GET", f"/api/v1/terminals/{term['id']}/output?after=0&wait=500")
            out = "".join(c["text"] for c in o["chunks"])
            if "hello-from-cmd" in out.replace("echo hello-from-cmd", ""):
                break
        check("the terminal uses the shell the settings name", term.get("shell") == "Command Prompt" and "hello-from-cmd" in out.replace("echo hello-from-cmd", ""), (term.get("shell"), out[-200:]))
        e.req("DELETE", f"/api/v1/terminals/{term['id']}")
        e.req("POST", f"/api/v1/sessions/{lab['id']}/run", {"goal": "Always use pytest for tests"})
        check("memory suggestions can be switched off", e.req("GET", "/api/v1/memory")[1]["memories"] == [])
    finally:
        e.stop()

    # Routing: LM Studio is not running here, so every call to it fails before any step.
    port = free_port()
    e = Engine("routing")
    e.proc.kill()
    e.proc = subprocess.Popen([BIN, "serve", "--port", str(port), "--model", "lmstudio:not-running", "--no-connections"], cwd=str(e.proj),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(e.env, LMSTUDIO_HOST="127.0.0.1:9"))
    e.port, e.base = port, f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(e.base + "/health", timeout=1)
            break
        except Exception:
            time.sleep(0.2)
    t = json.loads((e.home / "api.json").read_text())
    e.op, e.viewer = t.get("operator") or t.get("operator_token"), t.get("viewer") or t.get("viewer_token")
    try:
        _, sess, _ = e.req("POST", "/api/v1/sessions", {})
        _, r, _ = e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "What is in config.py?"})
        check("with fallback off, a failing model is reported, not routed", r.get("stopped") == "model_error" and r.get("routing") is None, {k: r.get(k) for k in ("stopped", "routing", "model")})
        e.req("POST", "/api/v1/settings", {"scope": "project", "values": {"routing.fallback_policy": "same_privacy", "routing.fallback_models": ["demo"]}})
        _, r, _ = e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "What is in config.py?"})
        check("same_privacy does not send a local model's work to the cloud", r.get("stopped") == "model_error" and "not allowed" in json.dumps(r.get("routing")), r.get("routing"))
        e.req("POST", "/api/v1/settings", {"scope": "project", "values": {"routing.fallback_policy": "any"}})
        _, r, _ = e.req("POST", f"/api/v1/sessions/{sess['id']}/run", {"goal": "What is in config.py?"})
        rt = r.get("routing") or {}
        check("with policy any, the fallback answers, and the response says why", r.get("stopped") == "done" and "demo" in (rt.get("to") or "") and "lmstudio" in (rt.get("from") or "") and rt.get("reason"), rt)
        _, msgs, _ = e.req("GET", f"/api/v1/sessions/{sess['id']}/messages")
        asks = [m for m in msgs["messages"] if m["role"] == "user"]
        check("a routed retry does not repeat the message in the conversation", len(asks) == 3, len(asks))
    finally:
        e.stop()


def sdks():
    """The Python and Node clients' own test suites, against a live engine."""
    e = Engine("sdks")
    try:
        env = dict(e.env, CIPHER_TEST_SECRET=e.secret)
        for name, cmd in [("Python", [sys.executable, "-I", str(REPO / "clients" / "python" / "test_client.py"), "--file", "config.py"]),
                          ("Node", ["node", str(REPO / "clients" / "node" / "test.mjs"), "--file", "config.py"])]:
            p = subprocess.run(cmd, cwd=str(e.proj), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
            out = p.stdout + p.stderr
            fails = [l for l in out.splitlines() if l.startswith("FAIL")]
            passed = len([l for l in out.splitlines() if l.startswith("ok ") or l.startswith("PASS")])
            check(f"the {name} client's suite passes against the gateway ({passed} checks)", p.returncode == 0 and "all checks passed" in out, fails or out[-400:])
    finally:
        e.stop()


if __name__ == "__main__":
    ROOT.mkdir(parents=True, exist_ok=True)
    for part in (contract, limits, concurrency, workflows, memory, settings_and_routing, sdks):
        try:
            part()
        except Exception as ex:
            check(f"{part.__name__} ran to the end", False, repr(ex))
    print(f"\n{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)
