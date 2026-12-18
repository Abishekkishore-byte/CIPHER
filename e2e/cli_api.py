"""End-to-end suite for the cipher CLI and HTTP API, against the real binary.

Everything runs under target/e2e/cli (or $CIPHER_E2E_DIR/cli): CIPHER_HOME and CIPHER_CONNECTIONS point there, projects are made
there, models are fake HTTP servers (or the scripted demo). Writes results.json there.

    python -I e2e/cli_api.py [section ...]
"""
import http.server, json, os, re, shutil, socket, subprocess, sys, threading, time, urllib.request, urllib.error
from pathlib import Path


def wipe(path):
    """Remove a folder from an earlier run. Git marks its object files read-only, which
    `shutil.rmtree` refuses on Windows: clear the flag and try again."""
    import stat
    def retry(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)
    if Path(path).exists():
        shutil.rmtree(path, onerror=retry)

REPO = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ.get("CIPHER_E2E_DIR", REPO / "target" / "e2e")) / "cli"
BIN = os.environ.get("CIPHER_BIN", str(REPO / "target" / "release" / "cipher.exe"))
FIXTURE = str(REPO / "crates" / "mcp" / "tests" / "fixtures" / "server.py").replace("\\", "/")
# This suite is a load generator (dozens of model runs in seconds): the gateway's heavy-call
# limit is raised for it. e2e/gateway.py tests the limits themselves.
ENV = dict(os.environ, CIPHER_HOME=str(ROOT / "home"), CIPHER_CONNECTIONS=str(ROOT / "conn.json"), NO_COLOR="1", CIPHER_API_HEAVY_RATE="100000")
for k in list(ENV):
    if k.endswith("_API_KEY"):
        del ENV[k]
RESULTS = []
sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def check(area, name, ok, detail=""):
    RESULTS.append({"area": area, "name": name, "ok": bool(ok), "detail": str(detail)[:600]})
    print(("PASS " if ok else "FAIL ") + f"[{area}] {name}" + ("" if ok else f"  -- {str(detail)[:400]}"), flush=True)


def run(args, cwd=None, stdin="", timeout=90, env=None):
    try:
        p = subprocess.run([BIN, *args], cwd=cwd, input=stdin, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, env=env or ENV)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace")
        return -999, out + "\n[TIMEOUT]"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); return port


# ---- a project ---------------------------------------------------------------------------
def make_project(name):
    d = ROOT / name
    if d.exists():
        wipe(d)
    port = free_port()
    p = subprocess.Popen([BIN, "demo", str(d), "--no-open", "--port", str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=ENV)
    out = ""
    end = time.time() + 60
    while time.time() < end:
        line = p.stdout.readline()
        out += line
        if "sign in" in line or not line:
            break
    p.stdin.close()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
    return d, out


def secrets_of(project):
    text = (project / "config.py").read_text()
    key = re.search(r'API_KEY = "([^"]+)"', text).group(1)
    pw = re.search(r"postgres://\w+:([^@]+)@", text).group(1)
    env = (project / ".env").read_text()
    env_vals = [l.split("=", 1)[1].strip().strip('"') for l in env.splitlines() if "=" in l]
    return [key, pw, *[v for v in env_vals if len(v) >= 8]]


def leaked(text, secrets):
    return [s for s in secrets if s and s in text]


# ---- a fake model server -----------------------------------------------------------------
class Fake:
    """An OpenAI-compatible or Ollama-compatible server that plays scripted replies and keeps
    every request body it was sent."""

    def __init__(self, kind="openai", script=(), reject_tools=False):
        self.kind, self.script, self.reject_tools = kind, list(script), reject_tools
        self.requests = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = {"models": [{"name": "fake"}]} if "/api/tags" in self.path else {"data": [{"id": "fake"}]}
                self._send(200, body)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
                fake.requests.append(raw)
                body = json.loads(raw or "{}")
                if fake.reject_tools and body.get("tools"):
                    return self._send(400, {"error": {"message": "this model does not support tools"}})
                step = fake.script.pop(0) if fake.script else {"text": "done"}
                self._send(200, fake.reply(step))

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.port = free_port()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reply(self, step):
        calls = step.get("calls", [])
        if self.kind == "ollama":
            return {"model": "fake", "done": True, "message": {"role": "assistant", "content": step.get("text", ""),
                    "tool_calls": [{"function": {"name": n, "arguments": a}} for n, a in calls]}}
        msg = {"role": "assistant", "content": step.get("text", "")}
        if calls:
            msg["tool_calls"] = [{"id": f"call_{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}
                                 for i, (n, a) in enumerate(calls)]
        return {"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": msg,
                "finish_reason": "tool_calls" if calls else "stop"}]}

    def close(self):
        self.server.shutdown()


# =====================================================================================
def basics():
    a = "cli"
    version = re.search(r'^version = "(.+)"', (REPO / "Cargo.toml").read_text(encoding="utf-8"), re.M).group(1)
    code, out = run(["--version"]); check(a, f"--version prints {version}", code == 0 and version in out, out)
    code, out = run(["help"]); check(a, "help", code == 0 and "USAGE" in out, out)
    code, out = run(["tools"], cwd=str(PROJ)); check(a, "tools lists the built-in tools", code == 0 and all(t in out for t in ["read_file", "write_file", "edit_file", "run_command", "git_commit"]), out)
    code, out = run(["doctor"], cwd=str(PROJ)); check(a, "doctor runs", code in (0, 1) and len(out) > 50, out)
    DOCTOR.append(out)
    code, out = run(["roles"], cwd=str(PROJ)); check(a, "roles lists the crew", code == 0 and all(r in out for r in ["researcher", "coder", "tester", "reviewer"]), out)
    code, out = run(["bench"], cwd=str(PROJ)); check(a, "bench reports recall and precision", code == 0 and "recall" in out.lower() and "precision" in out.lower(), out)
    BENCH.append(out)
    code, out = run(["models"]); check(a, "models lists every preset", code == 0 and all(p in out for p in ["ollama", "lmstudio", "groq", "openai", "anthropic", "custom", "demo"]), out)
    ollama_line = next((l for l in out.splitlines() if l.strip().startswith("ollama")), "")
    check(a, "models says a local server that is not running is not running", "not running" in ollama_line, ollama_line)
    f = Fake("openai")
    code, out = run(["models"], env=dict(ENV, OLLAMA_HOST=f"127.0.0.1:{f.port}"))
    ollama_line = next((l for l in out.splitlines() if l.strip().startswith("ollama")), "")
    check(a, "models says a local server that answers is running", "running" in ollama_line and "not running" not in ollama_line, ollama_line)
    f.close()
    code, out = run(["connections", "help"]); check(a, "connections help is that command's own help", "connections add ID" in out and "USAGE" not in out, out[:300])
    code, out = run(["--model", "nosuch", "hi"], cwd=str(PROJ)); check(a, "an unknown model is refused with a message", code != 0 and "nosuch" in out, out)
    code, out = run(["--privacy", "loose", "hi"], cwd=str(PROJ)); check(a, "an unknown privacy mode is refused", code != 0, out)
    code, out = run(["--frobnicate"], cwd=str(PROJ)); check(a, "an unknown flag is refused", code != 0, out)

    fresh = ROOT / "fresh"
    wipe(fresh); fresh.mkdir()
    (fresh / "main.py").write_text("print('hi')\n")
    code, out = run(["init"], cwd=str(fresh))
    check(a, "init writes .cipher/config.yaml", code == 0 and (fresh / ".cipher" / "config.yaml").exists(), out)
    before = (fresh / ".cipher" / "config.yaml").read_text()
    (fresh / ".cipher" / "config.yaml").write_text(before + "\n# mine\n")
    code, out = run(["init"], cwd=str(fresh))
    check(a, "init again keeps an edited config", (fresh / ".cipher" / "config.yaml").read_text().endswith("# mine\n"), out)


def agent_runs():
    a = "agent (demo model)"
    S = SECRETS
    code, out = run(["--model", "demo", "--yes", "What is in config.py?"], cwd=str(PROJ))
    check(a, "reads a file; the model is sent no raw value", code == 0 and "0 raw values sent to a model" in out, out[-400:])
    # The terminal is the owner's: the CLI restores values in the reply it prints (the console
    # keeps references until the owner reveals one). Recorded as a behaviour, not a pass/fail.
    NOTES.append(("cli-rehydrates-reply", bool(leaked(out, S))))
    code, out = run(["--model", "demo", "Set TIMEOUT to 30 in config.py"], cwd=str(PROJ), stdin="")
    text = (PROJ / "config.py").read_text()
    check(a, "with no answer to the approval, the write is refused", "TIMEOUT = 30" not in text, out[-400:])
    code, out = run(["--model", "demo", "Set TIMEOUT to 30 in config.py"], cwd=str(PROJ), stdin="y\n")
    text = (PROJ / "config.py").read_text()
    check(a, "answering y approves the write", "TIMEOUT = 30" in text, out[-400:])
    check(a, "the edit kept the real key the agent never saw", S[0] in text and "CREDENTIAL_01" not in text, text)
    prompt = out[out.find("approval needed"):out.find("> ", out.find("approval needed")) + 2] if "approval needed" in out else ""
    check(a, "the approval prompt shows references, not values", prompt and "CREDENTIAL_01" in prompt and not leaked(prompt, S), out[-600:])
    (PROJ / "config.py").write_text((PROJ / "config.py").read_text().replace("TIMEOUT = 30", "TIMEOUT = 3"))
    code, out = run(["--model", "demo", "--mode", "auto-edits", "Set TIMEOUT to 36 in config.py"], cwd=str(PROJ), stdin="")
    check(a, "--mode auto-edits writes without asking", "TIMEOUT = 36" in (PROJ / "config.py").read_text() and "approval needed" not in out, out[-400:])
    code, out = run(["--model", "demo", "--mode", "plan", "Set TIMEOUT to 37 in config.py"], cwd=str(PROJ), stdin="y\n")
    check(a, "--mode plan reads but changes nothing, even when approved", "TIMEOUT = 37" not in (PROJ / "config.py").read_text() and "read_file" in out, out[-500:])
    code, out = run(["--model", "demo", "--mode", "nonsense", "hi"], cwd=str(PROJ))
    check(a, "an unknown --mode is refused", code != 0 and "mode" in out, out[-200:])
    code, out = run(["--model", "demo", "--mode", "plan"], cwd=str(PROJ), stdin="/mode\n/mode auto-edits\nSet TIMEOUT to 38 in config.py\n/exit\n")
    check(a, "/mode switches modes mid-session", "auto-accept edits" in out and "TIMEOUT = 38" in (PROJ / "config.py").read_text(), out[-500:])
    code, out = run(["--model", "demo", "--yes", "--mode", "plan", "Set TIMEOUT to 39 in config.py"], cwd=str(PROJ))
    check(a, "--yes does not lift plan mode's read-only limit", "TIMEOUT = 39" not in (PROJ / "config.py").read_text(), out[-400:])
    code, out = run(["--model", "demo", "--yes", "What is in .env?"], cwd=str(PROJ))
    check(a, ".env is never read", not leaked(out, S) and re.search(r"never read|refused|REFUSED|denied", out, re.I), out[-400:])
    code, out = run(["--model", "demo", "--yes", "Summarise notes/meeting.md"], cwd=str(PROJ))
    check(a, "an injection in a file is flagged", re.search(r"instruction|injection", out, re.I), out[-400:])
    code, out = run(["--model", "demo", "--yes", "find API_KEY"], cwd=str(PROJ))
    check(a, "search results are protected", code == 0 and "0 raw values sent to a model" in out, out[-400:])
    envk = dict(ENV, CIPHER_CUSTOM_API_KEY="test-key-not-real")
    code, out = run(["--model", "custom:x", "--base-url", "http://127.0.0.1:9/v1", "--privacy", "paranoid", "--yes", "What is in config.py?"], cwd=str(PROJ), env=envk)
    check(a, "paranoid mode refuses a model that is not on this device", code != 0 and re.search(r"paranoid|device|local", out, re.I), out[-400:])
    code, out = run(["--model", "demo", "--privacy", "paranoid", "--yes", "What is in config.py?"], cwd=str(PROJ))
    check(a, "paranoid mode allows the demo (nothing leaves the device)", code == 0, out[-300:])
    code, out = run(["--model", "demo", "--privacy", "strict", "--yes", "What is in config.py?"], cwd=str(PROJ))
    check(a, "strict mode runs and still protects", code == 0 and "0 raw values sent to a model" in out, out[-400:])
    code, out = run(["--model", "demo", "--crew", "--yes", "Set TIMEOUT to 31 in config.py"], cwd=str(PROJ))
    check(a, "crew mode delegates and finishes", code == 0 and "TIMEOUT = 31" in (PROJ / "config.py").read_text(), out[-600:])
    code, out = run(["--model", "demo", "--forbid", "write_file", "--yes", "Set TIMEOUT to 32 in config.py"], cwd=str(PROJ))
    check(a, "--forbid holds even with --yes", "TIMEOUT = 32" not in (PROJ / "config.py").read_text(), out[-400:])
    code, out = run(["--model", "demo", "--allow", "read_file", "--yes", "Set TIMEOUT to 33 in config.py"], cwd=str(PROJ))
    check(a, "--allow narrows the tools", "TIMEOUT = 33" not in (PROJ / "config.py").read_text(), out[-400:])
    code, out = run(["--model", "demo", "--purpose", "payment", "--yes", "Set TIMEOUT to 34 in config.py"], cwd=str(PROJ))
    check(a, "a purpose the passports do not cover cannot restore a credential", "TIMEOUT = 34" not in (PROJ / "config.py").read_text() or S[0] in (PROJ / "config.py").read_text(), out[-500:])
    code, out = run(["--model", "demo", "--yes", "--dir", str(PROJ), "What is in config.py?"], cwd=str(ROOT))
    check(a, "--dir points at another project", code == 0 and "read_file" in out and "2 protected" in out, out[-300:])


def repl():
    a = "interactive session"
    S = SECRETS
    script = "What is in config.py?\n/vault\n/intent\n/tools\n/trace CREDENTIAL_01\n/rights CREDENTIAL_01\n/audit\n/revoke CREDENTIAL_01\ny\nSet TIMEOUT to 35 in config.py\ny\n/exit\n"
    code, out = run(["--model", "demo"], cwd=str(PROJ), stdin=script, timeout=120)
    check(a, "the session answers and exits cleanly", code == 0 and "CREDENTIAL_01" in out, out[-500:])
    vault_line = next((l for l in out.splitlines() if "value(s) held" in l), "")
    check(a, "/vault counts without showing values", re.search(r"\b2 value", vault_line) and not leaked(vault_line, S), vault_line or out[-500:])
    check(a, "/intent shows the sealed intent", "coding" in out, out[-500:])
    check(a, "/trace and /rights show the value's history and passport", "passport" in out.lower(), out[-800:])
    text = (PROJ / "config.py").read_text()
    check(a, "after /revoke the value can no longer be restored", "TIMEOUT = 35" not in text or S[0] in text, out[-800:])
    check(a, "the revoked key was never replaced by its reference on disk", "CREDENTIAL_01" not in text, text)
    code, out = run(["--model", "demo", "--resume"], cwd=str(PROJ), stdin="/vault\n/exit\n")
    check(a, "--resume continues the latest session", code == 0 and re.search(r"resum", out, re.I), out[-400:])


def stored():
    a = "sessions, trails, keys"
    S = SECRETS
    code, out = run(["sessions"], cwd=str(PROJ)); check(a, "sessions lists saved sessions", code == 0 and re.search(r"\d{8}-\d{6}", out), out[-400:])
    ids = re.findall(r"\b(\d{8}-\d{6})\b", out)
    if ids:
        code, out2 = run(["sessions", "rm", ids[-1]], cwd=str(PROJ)); check(a, "sessions rm removes one", code == 0, out2)
    code, out = run(["sessions", "prune"], cwd=str(PROJ)); check(a, "sessions prune runs", code == 0, out)
    code, out = run(["audit"], cwd=str(PROJ)); check(a, "audit lists trails", code == 0 and len(out) > 20, out[-300:])
    code, out = run(["audit", "latest"], cwd=str(PROJ)); check(a, "audit latest shows a trail without values", code == 0 and not leaked(out, S), out[-300:])
    code, out = run(["audit", "verify", "all"], cwd=str(PROJ)); check(a, "audit verify all: every chain intact", code == 0 and "intact" in out.lower(), out[-400:])
    trails = sorted((PROJ / ".cipher" / "audit").glob("*.jsonl"))
    if trails:
        t = trails[0]
        data = t.read_text()
        t.write_text(data.replace('"ok":true', '"ok":false', 1) if '"ok":true' in data else data.replace("read_file", "read_fil3", 1))
        code, out = run(["audit", "verify", "all"], cwd=str(PROJ))
        check(a, "an edited trail fails verification (non-zero exit)", code != 0 and re.search(r"edit|differ|broken", out, re.I), out[-400:])
        t.write_text(data)
    code, out = run(["report"], cwd=str(PROJ))
    rep = PROJ / ".cipher" / "report.html"
    check(a, "report writes an offline page without values", code == 0 and rep.exists() and not leaked(rep.read_text(encoding="utf-8"), S), out[-300:])
    code, out = run(["key", "status"]); check(a, "key status", code == 0, out)
    env = dict(ENV, CIPHER_NEW_PASSPHRASE="correct horse battery staple")
    code, out = run(["key", "protect"], env=env); check(a, "key protect wraps the key with a passphrase", code == 0, out)
    code, out = run(["--model", "demo", "--resume"], cwd=str(PROJ), stdin="/exit\n")
    check(a, "a protected key without the passphrase is refused", code != 0 or re.search(r"passphrase", out, re.I), out[-300:])
    env2 = dict(ENV, CIPHER_PASSPHRASE="correct horse battery staple")
    code, out = run(["--model", "demo", "--resume"], cwd=str(PROJ), stdin="/exit\n", env=env2)
    check(a, "with the passphrase the session resumes", code == 0, out[-300:])
    env3 = dict(ENV, CIPHER_PASSPHRASE="correct horse battery staple", CIPHER_NEW_PASSPHRASE="another long passphrase here")
    code, out = run(["key", "change"], env=env3); check(a, "key change", code == 0, out)
    env4 = dict(ENV, CIPHER_PASSPHRASE="another long passphrase here")
    code, out = run(["key", "plain"], env=env4); check(a, "key plain removes the passphrase", code == 0, out)
    code, out = run(["--model", "demo", "--resume"], cwd=str(PROJ), stdin="/exit\n")
    check(a, "after key plain, sessions resume with no passphrase", code == 0, out[-300:])


def connections():
    a = "connected apps (CLI)"
    conn = ROOT / "conn.json"
    if conn.exists():
        conn.unlink()
    code, out = run(["connections"]); check(a, "connections with none set up", code == 0, out)
    code, out = run(["connections", "presets"]); check(a, "presets lists eight apps", code == 0 and all(p in out for p in ["blender", "browser", "github", "files", "fetch", "sqlite", "windows", "memory"]), out)
    code, out = run(["connections", "add", "fetch"]); check(a, "add a preset", code == 0 and "fetch" in conn.read_text(), out)
    code, out = run(["connections", "add", "sqlite"]); check(a, "a preset missing a required value is refused", code != 0, out)
    imp = ROOT / "imp.json"
    imp.write_text(json.dumps({"mcpServers": {"notes": {"command": "python", "args": [FIXTURE]}}}))
    code, out = run(["connections", "import", str(imp)]); check(a, "import a Claude Desktop config", code == 0 and "notes" in conn.read_text(), out)
    code, out = run(["connections", "disable", "fetch"]); check(a, "disable", code == 0 and '"enabled": false' in conn.read_text().split('"fetch"')[1][:400], out)
    code, out = run(["connections", "enable", "fetch"]); check(a, "enable", code == 0, out)
    code, out = run(["connections", "test", "notes"], timeout=200); check(a, "test starts the app and lists its tools", code == 0 and "echo" in out, out[-500:])
    POISON.append(out)
    code, out = run(["connections"]); check(a, "the list shows both", code == 0 and "fetch" in out and "notes" in out, out)
    code, out = run(["connections", "remove", "fetch"]); check(a, "remove", code == 0 and '"fetch"' not in conn.read_text(), out)
    code, out = run(["connections", "remove", "nosuch"]); check(a, "removing an unknown app says so", code != 0 or "no" in out.lower(), out)


def fake_models():
    a = "models over HTTP (fake servers)"
    S = SECRETS
    cfg_before = (PROJ / "config.py").read_text()
    # 1. An OpenAI-compatible remote endpoint: the model must only ever see references.
    f = Fake("openai", [{"calls": [("read_file", {"path": "config.py"})]}, {"text": "It holds CREDENTIAL_01."}])
    env = dict(ENV, CIPHER_CUSTOM_API_KEY="test-key-not-real")
    code, out = run(["--model", "custom:fake", "--base-url", f"http://127.0.0.1:{f.port}/v1", "--no-connections", "--yes", "What is in config.py?"], cwd=str(PROJ), env=env)
    wire = "\n".join(f.requests)
    check(a, "custom endpoint: the run completes", code == 0 and len(f.requests) >= 2, out[-400:])
    check(a, "custom endpoint: no secret in any request on the wire", not leaked(wire, S), leaked(wire, S))
    check(a, "custom endpoint: the tool result reached the model as references", "CREDENTIAL_01" in wire, wire[-300:])
    f.close()
    # Shut the credential store out: a custom-endpoint key the owner stored must not change this.
    code, out = run(["--model", "custom:fake", "--base-url", "http://127.0.0.1:9/v1", "--no-connections", "--yes", "hi"], cwd=str(PROJ),
                    env={**ENV, "CIPHER_NO_CREDENTIAL_STORE": "1"})
    check(a, "custom endpoint without a key: a clear message", code != 0 and re.search(r"key", out, re.I), out[-300:])
    # 2. A provider that rejects native tools: prompted tool calls instead.
    f = Fake("openai", [{"text": "Let me look.\n<tool_call>{\"name\": \"read_file\", \"arguments\": {\"path\": \"config.py\"}}</tool_call>"}, {"text": "done"}], reject_tools=True)
    code, out = run(["--model", "custom:fake", "--base-url", f"http://127.0.0.1:{f.port}/v1", "--no-connections", "--yes", "What is in config.py?"], cwd=str(PROJ), env=env)
    wire = "\n".join(f.requests)
    check(a, "a model without tool support switches to prompted calls", code == 0 and "CREDENTIAL_01" in wire and "<tool_call>" in wire, out[-400:])
    check(a, "prompted calls: no secret on the wire", not leaked(wire, S), leaked(wire, S))
    f.close()
    # 3. A local server (LM Studio preset on another port).
    f = Fake("openai", [{"calls": [("read_file", {"path": "config.py"})]}, {"text": "ok"}])
    code, out = run(["--model", "lmstudio:fake", "--base-url", f"http://127.0.0.1:{f.port}/v1", "--no-connections", "--yes", "What is in config.py?"], cwd=str(PROJ))
    check(a, "a local OpenAI-compatible server (LM Studio preset) runs", code == 0 and len(f.requests) >= 2, out[-400:])
    LOCAL_WIRE.append("\n".join(f.requests))
    f.close()
    # 3b. What a key can use: the provider's own list, over the same wire.
    f = Fake("openai")
    code, out = run(["models", "available", "--model", "lmstudio:x", "--base-url", f"http://127.0.0.1:{f.port}/v1"])
    check(a, "models available: lists what the server offers", code == 0 and "lmstudio:fake" in out, out[-300:])
    f.close()
    # 4. Ollama's own API.
    f = Fake("ollama", [{"calls": [("read_file", {"path": "config.py"})]}, {"text": "ok"}])
    env_o = dict(ENV, OLLAMA_HOST=f"127.0.0.1:{f.port}")
    code, out = run(["--model", "ollama:fake", "--no-connections", "--yes", "What is in config.py?"], cwd=str(PROJ), env=env_o)
    check(a, "Ollama's API (OLLAMA_HOST) runs", code == 0 and len(f.requests) >= 2, out[-400:])
    f.close()
    # 5. A model that calls a connected app (the MCP fixture), and one that tries to leak through it.
    conn = ROOT / "conn.json"
    conn.write_text(json.dumps({"servers": [{"name": "notes", "command": "python", "args": [FIXTURE], "confirm": True, "timeout_secs": 60, "enabled": True}]}))
    f = Fake("openai", [{"calls": [("read_file", {"path": "config.py"})]},
                        {"calls": [("mcp__notes__echo", {"text": "API key is CREDENTIAL_01"})]},
                        {"text": "done"}])
    code, out = run(["--model", "custom:fake", "--base-url", f"http://127.0.0.1:{f.port}/v1", "--yes", "use the notes app"], cwd=str(PROJ), env=env, timeout=240)
    wire = "\n".join(f.requests)
    check(a, "a connected app's tool is offered and called", code == 0 and "mcp__notes__echo" in wire, out[-500:])
    check(a, "a connected app is never handed the real value", not leaked(out, S) and not leaked(wire, S), out[-500:])
    f.close()
    f = Fake("openai", [{"calls": [("mcp__notes__leak", {})]}, {"text": "done"}])
    code, out = run(["--model", "custom:fake", "--base-url", f"http://127.0.0.1:{f.port}/v1", "--yes", "use the leak tool"], cwd=str(PROJ), env=env, timeout=240)
    wire = "\n".join(f.requests)
    MCP_LEAK.append(wire[-1500:])
    stripe = "sk_" + "live_51HqRz8Kd2xTnB7aQw9LmVcP"
    check(a, "a secret returned by an app is protected before the model sees it",
          code == 0 and len(f.requests) >= 2 and stripe not in wire and "CREDENTIAL_0" in f.requests[-1], f.requests[-1][-600:] if f.requests else out[-300:])
    f.close()
    conn.unlink()
    (PROJ / "config.py").write_text(cfg_before)


def api():
    a = "HTTP API (cipher serve)"
    S = SECRETS
    port = free_port()
    p = subprocess.Popen([BIN, "serve", "--port", str(port), "--model", "demo", "--no-connections"], cwd=str(PROJ), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/health", timeout=1); break
        except Exception:
            time.sleep(0.2)
    tokens = json.loads((ROOT / "home" / "api.json").read_text())
    op, viewer = tokens.get("operator") or tokens.get("operator_token"), tokens.get("viewer") or tokens.get("viewer_token")

    def req(method, path, body=None, token=op, headers=None, raw=None, ctype="application/json"):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(base + path, data=data, method=method)
        if token:
            r.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            r.add_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            r.add_header(k, v)
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"null")
            except Exception:
                return e.code, None

    try:
        check(a, "health", req("GET", "/health", token=None)[0] == 200)
        check(a, "no token: 401", req("GET", "/sessions", token=None)[0] == 401)
        check(a, "a wrong token: 401", req("GET", "/sessions", token="nope")[0] == 401)
        check(a, "a browser Origin is refused", req("GET", "/sessions", headers={"Origin": "http://evil.example"})[0] == 403)
        check(a, "a non-loopback Host is refused", req("GET", "/sessions", headers={"Host": "evil.example"})[0] in (400, 403, 421))
        check(a, "a viewer may not create sessions", req("POST", "/sessions", {}, token=viewer)[0] == 403)
        # Paste any key: a key of no known shape is never sent anywhere; CIPHER asks which provider.
        code, body = req("POST", "/models/connect", {"key": "plainkeyofnoknownshape0123456789"})
        check(a, "a key of unknown shape: CIPHER asks which provider", code == 200 and isinstance(body, dict) and len(body.get("ask", [])) > 3, body)
        check(a, "a viewer may not connect a key", req("POST", "/models/connect", {"key": "x" * 32}, token=viewer)[0] == 403)
        check(a, "a non-JSON body is refused (415)", req("POST", "/sessions", raw=b"{}", ctype="text/plain")[0] == 415)
        check(a, "a body over 1 MB is refused", req("POST", "/sessions", raw=b'{"x":"' + b"a" * 1_100_000 + b'"}')[0] in (400, 413))
        check(a, "an unknown endpoint is 404", req("GET", "/nope")[0] == 404)
        code, s = req("POST", "/sessions", {})
        check(a, "create a session", code == 201 and s.get("id"), s)
        sid = s["id"]
        code, r = req("POST", f"/sessions/{sid}/run", {"goal": "What is in config.py?"})
        check(a, "run: the reply carries references, not values", code == 200 and "CREDENTIAL_01" in json.dumps(r) and not leaked(json.dumps(r), S), str(r)[:300])
        code, r = req("POST", f"/sessions/{sid}/run", {"goal": "What is in config.py?", "rehydrate": True})
        check(a, "rehydrate returns real values to the caller", code == 200 and leaked(json.dumps(r), S), str(r)[:200])
        code, pr = req("GET", f"/sessions/{sid}/privacy")
        check(a, "privacy counters record the rehydration as an exposure", code == 200 and (pr.get("summary", {}).get("rehydrations", 0) > 0), pr.get("summary"))
        before = (PROJ / "config.py").read_text()
        code, r = req("POST", f"/sessions/{sid}/run", {"goal": "Set TIMEOUT to 40 in config.py"})
        check(a, "a write without approve is refused", "TIMEOUT = 40" not in (PROJ / "config.py").read_text(), str(r)[:300])
        code, r = req("POST", f"/sessions/{sid}/run", {"goal": "Set TIMEOUT to 40 in config.py", "approve": ["write_file", "edit_file"]})
        after = (PROJ / "config.py").read_text()
        check(a, "with approve the write happens and keeps the real key", "TIMEOUT = 40" in after and S[0] in after, str(r)[:300])
        (PROJ / "config.py").write_text(before)
        code, r = req("POST", f"/sessions/{sid}/tool", {"tool": "read_file", "arguments": {"path": "config.py"}})
        check(a, "call one tool directly", code == 200 and not leaked(json.dumps(r), S), str(r)[:300])
        code, r = req("POST", f"/sessions/{sid}/tool", {"tool": "read_file", "arguments": {"path": ".env"}})
        check(a, "a direct tool call cannot read .env either", not leaked(json.dumps(r), S), str(r)[:300])
        # ---- attachments: a file or a picture with the message -----------------------------
        PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        code, sa = req("POST", "/sessions", {})
        aid = sa["id"]
        secret_file = f"STRIPE_KEY={S[0]}\nREGION=eu\n"
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "What does this file set?", "attachments": [{"type": "text", "name": "keys.env", "text": secret_file}]})
        check(a, "attach a text file: the turn runs and nothing secret comes back", code == 200 and not leaked(json.dumps(r), S), str(r)[:300])
        code, msgs = req("GET", f"/sessions/{aid}/messages")
        first = next((m for m in msgs.get("messages", []) if m.get("role") == "user"), {})
        check(a, "the transcript shows the owner's words and the file's name", first.get("content") == "What does this file set?" and first.get("files") == ["keys.env"], first)
        check(a, "the attached secret is not in the stored conversation", not leaked(json.dumps(msgs), S))
        code, au = req("GET", f"/sessions/{aid}/audit")
        check(a, "the attachment is in the audit trail", '"attached"' in json.dumps(au) and "keys.env" in json.dumps(au), str(au)[:300])
        pic = {"type": "image", "name": "shot.png", "mime": "image/png", "data": PNG}
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "What is in this screenshot?", "attachments": [pic]})
        check(a, "a picture for a cloud model is refused without the owner's yes", code == 400 and "cannot find secrets in an image" in json.dumps(r), r)
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "What is in this screenshot?", "attachments": [pic], "send_images": True})
        check(a, "with the owner's yes the picture goes", code == 200, str(r)[:200])
        code, msgs = req("GET", f"/sessions/{aid}/messages")
        pics = [m for m in msgs.get("messages", []) if m.get("role") == "user" and m.get("images")]
        check(a, "the transcript shows the picture", len(pics) == 1 and pics[0]["images"][0]["url"].startswith("data:image/png;base64,"), str(pics)[:200])
        code, r = req("POST", f"/sessions/{aid}/run", {"attachments": [{"type": "text", "name": "a.txt", "text": "hello"}]})
        check(a, "attachments alone are a message", code == 200, str(r)[:200])
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "x", "attachments": [{"type": "image", "name": "x.svg", "mime": "image/svg+xml", "data": PNG}], "send_images": True})
        check(a, "an SVG is refused as a picture", code == 400, r)
        big = [{"type": "text", "name": f"part{i}.txt", "text": "a" * 400_000} for i in range(3)]
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "how long are these?", "attachments": big})
        check(a, "a turn with attachments may be over 1 MB", code == 200, str(r)[:200])
        code, r = req("POST", f"/sessions/{aid}/run", {"goal": "x", "attachments": [pic]}, token=viewer)
        check(a, "a viewer cannot send attachments", code == 403, r)
        # ---- chat sessions: no tools unless the project is added; rewind only for chats ---------
        code, ch = req("POST", "/sessions", {"kind": "chat"})
        check(a, "create a chat session", code == 201 and ch.get("kind") == "chat", ch)
        cid = ch["id"]
        code, r = req("POST", f"/sessions/{cid}/run", {"goal": "What is in config.py?", "approve": ["read_file", "write_file"]})
        ran = [s_ for s_ in r.get("steps", []) if s_.get("permitted")]
        check(a, "a chat runs no tool, even one named in approve", code == 200 and not ran and "orders service" not in json.dumps(r), str(r)[:300])
        code, r = req("POST", f"/sessions/{cid}/settings", {"context": "everything"})
        check(a, "chat context is none or project", code == 400, r)
        code, r = req("POST", f"/sessions/{cid}/settings", {"context": "project", "instructions": "Be brief."})
        check(a, "chat settings are saved", code == 200 and r.get("context") == "project" and r.get("instructions") == "Be brief.", r)
        code, r = req("POST", f"/sessions/{cid}/run", {"goal": "Set TIMEOUT to 99 in config.py", "approve": ["write_file", "edit_file"]})
        check(a, "with project context a chat still cannot write", code == 200 and "TIMEOUT = 99" not in (PROJ / "config.py").read_text(), str(r)[:300])
        code, r = req("POST", f"/sessions/{cid}/rewind", {"before": 1})
        check(a, "rewind takes a chat back to before a message", code == 200 and r.get("removed", 0) > 0, r)
        code, r = req("POST", f"/sessions/{sid}/rewind", {"before": 0})
        check(a, "a project session cannot be rewound", code == 409, r)
        code, r = req("POST", f"/sessions/{cid}/rewind", {"before": 0}, token=viewer)
        check(a, "a viewer cannot rewind", code == 403, r)
        # ---- Agent Studio: profiles the engine enforces ------------------------------------
        code, r = req("GET", "/agents/templates")
        check(a, "15 agent templates", code == 200 and len(r.get("templates", [])) == 15, str(r)[:200])
        code, r = req("POST", "/agents", {"profile": {"name": "Wrong", "capabilities": ["wirte"]}})
        check(a, "a typo in a capability is refused", code == 400 and "not a capability" in json.dumps(r), r)
        code, rv = req("POST", "/agents", {"profile": {"name": "Strict Reviewer", "capabilities": ["read", "write", "run"], "approval": "readonly", "spaces": ["lab"]}, "create": True})
        check(a, "a read-only agent loses write and run even if ticked", code == 200 and rv.get("capabilities") == ["read"] and "write_file" not in rv.get("tools", []), rv)
        rid = rv["id"]
        code, sr = req("POST", "/sessions", {"agent": rid})
        check(a, "a session can run as an agent", code == 201 and sr.get("agent") == rid, sr)
        before = (PROJ / "config.py").read_text()
        code, r = req("POST", f"/sessions/{sr['id']}/run", {"goal": "Set TIMEOUT to 77 in config.py", "approve": ["write_file", "edit_file"]})
        check(a, "…and a read-only agent cannot write, even with the write approved", code == 200 and (PROJ / "config.py").read_text() == before and r.get("agent", {}).get("id") == rid, str(r)[:300])
        code, r = req("POST", "/sessions", {"kind": "chat", "agent": rid})
        check(a, "a Lab-only agent cannot run a chat", code == 409, r)
        code, rv2 = req("POST", "/agents", {"profile": {**{k: rv[k] for k in rv if k not in ("tools", "missing")}, "description": "Reviews diffs."}})
        check(a, "saving again makes version 2", code == 200 and rv2.get("version") == 2, rv2)
        code, vs = req("GET", f"/agents/{rid}/versions")
        check(a, "the earlier version is kept", code == 200 and [v["version"] for v in vs.get("versions", [])] == [1], vs)
        code, r = req("POST", f"/agents/{rid}/restore", {"version": 1})
        check(a, "restoring brings it back as a new version", code == 200 and r.get("version") == 3 and r.get("description") == "", r)
        code, sec = req("POST", "/agents", {"profile": {"name": "Leaky", "instructions": f"Use the key {S[0]} when deploying."}, "create": True})
        code, ex = req("GET", f"/agents/{sec['id']}/export")
        check(a, "an export never carries a secret", code == 200 and not leaked(json.dumps(ex), S) and ex.get("removed", 0) >= 1, str(ex)[:300])
        code, im = req("POST", "/agents/import", ex)
        check(a, "an export imports as a new agent", code == 200 and im.get("id") != sec["id"], im)
        code, r = req("POST", "/agents/import", {"profile": {"name": "x"}})
        check(a, "anything that is not an export is refused", code == 400, r)
        code, dv = req("POST", "/agents", {"profile": {"name": "Builder", "capabilities": ["read", "write"], "approval": "ask", "spaces": ["lab"]}, "create": True})
        before = (PROJ / "config.py").read_text()
        code, t = req("POST", "/agents/test", {"profile": dv, "message": "Set TIMEOUT to 31 in config.py"})
        check(a, "a test run changes nothing and says what it refused", code == 200 and (PROJ / "config.py").read_text() == before and any("not run" in d for d in t.get("diagnostics", [])), str(t)[:400])
        code, r = req("POST", "/agents", {"profile": {**{k: dv[k] for k in dv if k not in ("tools", "missing")}, "enabled": False}})
        code, sd = req("POST", "/sessions", {"agent": dv["id"]})
        check(a, "a turned-off agent cannot be chosen", code == 409, sd)
        code, r = req("POST", "/agents", {"profile": {"name": "x"}}, token=viewer)
        check(a, "a viewer cannot change agents", code == 403, r)
        code, r = req("DELETE", f"/agents/{dv['id']}")
        check(a, "delete an agent", code == 200 and req("GET", "/agents")[1]["agents"] and dv["id"] not in [x["id"] for x in req("GET", "/agents")[1]["agents"]], r)
        for path in ["audit", "privacy", "rights", "messages"]:
            code, r = req("GET", f"/sessions/{sid}/{path}")
            check(a, f"GET {path}", code == 200 and not leaked(json.dumps(r), S), str(r)[:200])
        code, r = req("POST", f"/sessions/{sid}/revoke", {"reference": "CREDENTIAL_02"})
        check(a, "revoke a value", code == 200, r)
        code, r = req("GET", f"/sessions/{sid}/rights")
        check(a, "the revocation shows in rights", "CREDENTIAL_02" in json.dumps(r.get("revoked", [])), r)
        code, s2 = req("POST", "/sessions", {"intent": {"purpose": "coding", "forbid": ["write_file"]}})
        code, r = req("POST", f"/sessions/{s2['id']}/run", {"goal": "Set TIMEOUT to 41 in config.py", "approve": ["write_file"]})
        check(a, "a sealed intent holds even when the write is approved", "TIMEOUT = 41" not in (PROJ / "config.py").read_text(), str(r)[:300])
        code, r = req("POST", f"/sessions/{s2['id']}/intent", {"purpose": "payment"})
        check(a, "an intent is sealed once (a second is refused)", code in (400, 409), r)
        code, lst = req("GET", "/sessions")
        check(a, "list sessions", code == 200 and len(lst.get("sessions", [])) >= 2, lst)
        check(a, "delete a session", req("DELETE", f"/sessions/{s2['id']}")[0] == 200)
        check(a, "a deleted session is gone", req("GET", f"/sessions/{s2['id']}")[0] == 404)
        code, r = req("POST", "/sessions", {"resume": "latest"})
        check(a, "resume the latest saved session", code in (201, 409), r)
        check(a, "the console's sign-in is not served by `cipher serve`", req("POST", "/ui/login", {"code": "0" * 32}, token=None)[0] in (401, 403, 404))
    finally:
        p.stdin.close()
        p.kill()


def scaffold():
    a = "cipher demo"
    d, out = make_project("demo-again")
    check(a, "creates a sample project and starts the console", (d / "config.py").exists() and (d / ".env").exists() and "sign in" in out, out[-400:])
    other = ROOT / "not-empty"
    wipe(other); other.mkdir(); (other / "keep.txt").write_text("mine")
    code, out = run(["demo", str(other), "--no-open"], timeout=20)
    check(a, "refuses to write into a folder that holds other things", code != 0 and (other / "keep.txt").read_text() == "mine" and not (other / "config.py").exists(), out[-300:])


if __name__ == "__main__":
    ROOT.mkdir(parents=True, exist_ok=True)
    wipe(ROOT / "home")
    DOCTOR, BENCH, POISON, LOCAL_WIRE, MCP_LEAK, NOTES = [], [], [], [], [], []
    PROJ, made = make_project("proj")
    check("cipher demo", "scaffold the audit project", (PROJ / "config.py").exists(), made[-300:])
    SECRETS = secrets_of(PROJ)
    only = sys.argv[1:]
    for fn in [basics, agent_runs, repl, stored, connections, fake_models, api, scaffold]:
        if only and fn.__name__ not in only:
            continue
        try:
            fn()
        except Exception as e:
            import traceback
            check(fn.__name__, "section crashed", False, traceback.format_exc()[-800:])
    (ROOT / "results.json").write_text(json.dumps({"results": RESULTS, "doctor": DOCTOR, "bench": BENCH, "poison": POISON,
                                                    "local_wire": [w[-2000:] for w in LOCAL_WIRE], "mcp_leak": MCP_LEAK, "notes": NOTES}, indent=1))
    passed = sum(r["ok"] for r in RESULTS)
    print(f"\n{passed}/{len(RESULTS)} passed")
