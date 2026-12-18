"""Checks the Python client against a live `cipher serve`.

    cd some-project && cipher serve &
    CIPHER_TEST_SECRET=sk-live-... python clients/python/test_client.py

It needs a real server because the interesting part is not the JSON shaping, it is that what
comes back through this client is still references. `CIPHER_TEST_SECRET`, if set, is a secret
that lives in the project: every response is searched for it, and finding it fails the run.

The project needs a file with a secret in it; the checks below read `app/config.py`, so pass
`--file` if yours is elsewhere. Nothing here writes to the project.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cipher_client import Cipher, CipherError  # noqa: E402

SECRET = os.environ.get("CIPHER_TEST_SECRET")
TARGET = "app/config.py"
failures: list[str] = []


def check(name: str, condition: bool, detail: object = "") -> None:
    print(f"{'ok  ' if condition else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))
    if not condition:
        failures.append(name)


def no_secret(name: str, payload: object) -> None:
    """The whole point: nothing this client hands back contains the value."""
    if SECRET:
        check(f"{name} carries no secret", SECRET not in json.dumps(payload, default=str))


def main() -> int:
    global TARGET
    if "--file" in sys.argv:
        TARGET = sys.argv[sys.argv.index("--file") + 1]

    # A URL that is not loopback is refused before any request is made — no server needed.
    try:
        Cipher("http://cipher.example.com:8787", "token-that-must-not-travel")
        check("a remote URL is refused", False, "it was accepted")
    except CipherError as e:
        check("a remote URL is refused", "loopback-only" in str(e), e)

    try:
        Cipher.from_token_file("admin")
        check("an unknown scope is refused", False, "it was accepted")
    except CipherError as e:
        check("an unknown scope is refused", "operator" in str(e))

    operator = Cipher.from_token_file("operator")
    viewer = Cipher.from_token_file("viewer")
    check("the token is not in repr", "Bearer" not in repr(operator) and "token" not in repr(operator), repr(operator))

    health = operator.health()
    check("health answers", health.get("ok") is True, health)

    with operator.session() as s:
        check("a session was created", bool(s.id), s.id)
        check("it is listed", any(x.get("id") == s.id for x in operator.sessions()))

        # A tool call, straight through the gate.
        step = s.tool("read_file", {"path": TARGET}, approve=["read_file"])
        check("read_file ran", step.permitted and step.ok, step.denial_reason or step.observed[:60])
        check("the file came back as a reference", "CREDENTIAL_" in step.observed, step.observed[:80])
        no_secret("the tool result", step.observed)

        # References are the default, not the only option: asking for the value gets the
        # value, and the trail says it happened. A check worth having, because "it is all
        # references" is easy to achieve by accident with a client that simply cannot ask.
        if SECRET:
            real = s.tool("read_file", {"path": TARGET}, approve=["read_file"], rehydrate=True)
            check("rehydrate returns the value", SECRET in real.observed, real.observed[:60])
            check("the rehydration was recorded", s.privacy().get("summary", {}).get("rehydrations", 0) >= 1,
                  s.privacy().get("summary"))

        # Without approval the same call is refused, and says so rather than raising.
        denied = s.tool("write_file", {"path": TARGET, "content": "x"})
        check("an unapproved write is refused", not denied.permitted, denied.denial_reason)

        # The agent's own loop.
        result = s.run("what does config.py do?", approve=["read_file"])
        check("the run finished", result.finished, result.stopped)
        check("the model saw a reference", "CREDENTIAL_" in result.reply, result.reply[:90])
        no_secret("the reply", result.reply)
        check("a step was recorded", len(result.steps) >= 1, [x.tool for x in result.steps])

        records = s.audit()
        check("the audit has records", len(records) > 0, len(records))
        no_secret("the audit", records)

        privacy = s.privacy()
        protected = privacy.get("summary", {}).get("protected", 0)
        check("a value was protected", protected >= 1, privacy.get("summary"))
        check("no raw value reached the model", privacy.get("summary", {}).get("raw_values_exposed") == 0,
              privacy.get("summary"))
        no_secret("the privacy report", privacy)

        # The viewer token reads, and cannot act.
        check("a viewer can read the audit", len(viewer.open(s.id).audit()) > 0)
        try:
            viewer.open(s.id).run("do something", approve=["read_file"])
            check("a viewer cannot run", False, "it was allowed")
        except CipherError as e:
            check("a viewer cannot run", e.status == 403, e)

    check("the session is gone after the block", not any(x.get("id") == s.id for x in operator.sessions()))

    # Rights: an intent the session is held to, a passport per value, revocation for good.
    rule = {"kinds": ["credential"], "purposes": ["coding"], "act": ["write_file"], "acts": 1}
    with operator.session(intent={"purpose": "coding", "forbid": ["git_commit"]}, passports=[rule]) as s:
        r = s.rights()
        check("the intent is sealed", r.get("intent", {}).get("purpose") == "coding", r.get("intent"))
        commit = s.tool("git_commit", {"message": "x"}, approve=["git_commit"])
        check("a forbidden tool is refused though approved", not commit.permitted, commit.denial_reason)
        s.tool("read_file", {"path": TARGET}, approve=["read_file"])
        passports = s.rights().get("passports", {})
        ref = next(iter(passports), None)
        check("reading the file issued a passport", ref is not None and passports[ref][0]["status"] == "live", passports)
        no_secret("the rights view", s.rights())
        try:
            s.issue_passport(ref or "CREDENTIAL_01", purposes=["coding"], act=["write_file"], acts=9)
            check("a second passport is refused", False, "it was issued")
        except CipherError as e:
            check("a second passport is refused", e.status == 409, e)
        check("revocation kills the live passport", s.revoke(ref or "CREDENTIAL_01") == 1)
        check("the value is listed as revoked", ref in s.rights().get("revoked", []))
        try:
            s.seal_intent("payment")
            check("an intent is sealed once", False, "it was sealed again")
        except CipherError as e:
            check("an intent is sealed once", e.status == 409, e)
        try:
            viewer.open(s.id).revoke(ref or "CREDENTIAL_01")
            check("a viewer cannot revoke", False, "it was allowed")
        except CipherError as e:
            check("a viewer cannot revoke", e.status == 403, e)

    # The gateway: error model, request ids, the contract, metrics, a live run streamed.
    try:
        operator.open("no-such-session").info()
        check("a missing session is an error", False, "it was found")
    except CipherError as e:
        check("errors carry a code and a request id", e.code == "not_found" and bool(e.request_id) and e.status == 404, (e.code, e.request_id))
    spec = operator.openapi()
    check("the contract is published", spec.get("openapi", "").startswith("3.1") and "/sessions/{id}/events" in spec.get("paths", {}))
    m = viewer.metrics()
    check("metrics count requests", m.get("requests", 0) > 0, m.get("requests"))
    with operator.session() as s:
        s.start(f"Set TIMEOUT to 41 in {TARGET}")
        kinds, seen, answered = [], [], False
        for ev in s.events():
            kinds.append(ev["event"])
            seen.append(ev)
            if ev["event"] == "approval" and not answered:
                answered = True
                s.answer(ev["data"], "deny")
        check("a live run streams steps, an approval and done", "approval" in kinds and kinds[-1] == "done", kinds)
        no_secret("the event stream", seen)

    print()
    if failures:
        print(f"{len(failures)} failed: {', '.join(failures)}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
