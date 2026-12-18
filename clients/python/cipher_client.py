"""A small client for CIPHER's local HTTP API.

No dependencies: the standard library is enough, and a security tool should not ask you to
install a dependency tree to talk to it.

    from cipher_client import Cipher

    cipher = Cipher.from_token_file("operator")
    with cipher.session() as s:
        result = s.run("fix the failing test")
        print(result.reply)          # references, not secrets
        print(s.privacy()["summary"])

Two rules this client keeps for you:

* **It will not send a token anywhere but loopback.** The API binds `127.0.0.1` and there is
  no TLS, so a token addressed anywhere else is a token in the clear. A stale or edited
  `api.json` cannot make this client walk your operator token off the machine.
* **Scope is explicit.** You ask for `"operator"` or `"viewer"`; there is no default that
  quietly hands a script the power to run tools.

Replies and tool results come back as references (`CREDENTIAL_01`), not values, unless you
pass ``rehydrate=True``. Programs log what they receive, so that stays a decision you make.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

__all__ = ["Cipher", "Session", "RunResult", "Step", "CipherError"]

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
DEFAULT_TIMEOUT = 600.0


API = "/api/v1"
"""The versioned surface. The unprefixed paths still work; this client uses the stable one."""


class CipherError(RuntimeError):
    """An error from the API, or a refusal by this client.

    `code` is the API's error code (``not_found``, ``forbidden``, ``rate_limited`` …),
    `request_id` the id to quote when reporting it, `retryable` whether trying again later can
    help, and `retry_after` how many seconds the server asked to wait.
    """

    def __init__(
        self,
        message: str,
        status: int | None = None,
        *,
        code: str | None = None,
        request_id: str | None = None,
        retryable: bool = False,
        retry_after: int | None = None,
    ):
        super().__init__(message if status is None else f"{status}: {message}")
        self.status = status
        self.message = message
        self.code = code
        self.request_id = request_id
        self.retryable = retryable
        self.retry_after = retry_after


def _error_from(status: int, detail: str, request_id: str | None) -> CipherError:
    """Read either error shape: v1's ``{"error": {code, message, …}}`` or the legacy string."""
    try:
        body = json.loads(detail)
    except ValueError:
        return CipherError(detail, status=status, request_id=request_id)
    err = body.get("error", detail) if isinstance(body, dict) else detail
    if isinstance(err, dict):
        return CipherError(
            err.get("message", ""), status=status, code=err.get("code"), request_id=err.get("request_id", request_id),
            retryable=bool(err.get("retryable")), retry_after=err.get("retry_after"),
        )
    return CipherError(
        str(err), status=status, code=body.get("code") if isinstance(body, dict) else None,
        request_id=(body.get("request_id") if isinstance(body, dict) else None) or request_id,
        retryable=bool(body.get("retryable")) if isinstance(body, dict) else False,
        retry_after=body.get("retry_after") if isinstance(body, dict) else None,
    )


def _token_file() -> Path:
    home = os.environ.get("CIPHER_HOME")
    if home and home.strip():
        return Path(home) / "api.json"
    profile = os.environ.get("USERPROFILE") or os.environ.get("HOME") or "~"
    return Path(profile).expanduser() / ".cipher" / "api.json"


def _is_loopback(url: str) -> bool:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    return host in LOOPBACK_HOSTS


@dataclass(frozen=True)
class Step:
    """One tool call the agent made."""

    tool: str
    permitted: bool
    ok: bool
    denial_reason: str | None
    observed: str
    injection_signals: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def _from(cls, d: dict[str, Any]) -> "Step":
        return cls(
            tool=d.get("tool", ""),
            permitted=bool(d.get("permitted")),
            ok=bool(d.get("ok")),
            denial_reason=d.get("denial_reason"),
            observed=d.get("observed", ""),
            injection_signals=d.get("injection_signals") or [],
        )

    @property
    def flagged(self) -> bool:
        """Whether this result carried instruction-shaped content."""
        return bool(self.injection_signals)


@dataclass(frozen=True)
class RunResult:
    reply: str
    stopped: str
    rehydrated: bool
    steps: list[Step]
    privacy: dict[str, Any]

    @classmethod
    def _from(cls, d: dict[str, Any]) -> "RunResult":
        return cls(
            reply=d.get("reply", ""),
            stopped=d.get("stopped", ""),
            rehydrated=bool(d.get("rehydrated")),
            steps=[Step._from(s) for s in d.get("steps") or []],
            privacy=d.get("privacy") or {},
        )

    @property
    def finished(self) -> bool:
        """False when a budget, a refusal or an unreachable model ended the run."""
        return self.stopped == "done"

    @property
    def refused(self) -> list[Step]:
        return [s for s in self.steps if not s.permitted]


class Cipher:
    """A connection to one `cipher serve`."""

    def __init__(self, url: str, token: str, timeout: float = DEFAULT_TIMEOUT):
        url = url.rstrip("/")
        if not _is_loopback(url):
            raise CipherError(
                f"refusing to send a token to {url!r}: the CIPHER API is loopback-only and "
                "unencrypted, so a token addressed elsewhere would cross the network in the clear"
            )
        self.url = url
        self._token = token
        self.timeout = timeout

    @classmethod
    def from_token_file(
        cls, scope: str, path: str | os.PathLike[str] | None = None, timeout: float = DEFAULT_TIMEOUT
    ) -> "Cipher":
        """Read `~/.cipher/api.json` (or `$CIPHER_HOME/api.json`), written by `cipher serve`.

        `scope` is `"operator"` (runs things) or `"viewer"` (reads only) — there is no default.
        """
        if scope not in ("operator", "viewer"):
            raise CipherError("scope must be 'operator' or 'viewer'")
        p = Path(path) if path else _token_file()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise CipherError(f"no API tokens at {p} — is `cipher serve` running?") from None
        except (OSError, ValueError) as e:
            raise CipherError(f"could not read {p}: {e}") from None
        if scope not in data or "url" not in data:
            raise CipherError(f"{p} does not contain a url and a {scope} token")
        return cls(data["url"], data[scope], timeout=timeout)

    # ---- plumbing --------------------------------------------------------------------
    def _request(self, method: str, path: str, body: dict[str, Any] | None = None, *, retries: int = 3) -> Any:
        """One call. Reads (GET) that hit a rate limit or a busy engine are retried after the
        server's Retry-After, a few times; anything that changes or runs something is never
        retried, because the first attempt may have done it."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        request_id = "py-" + uuid.uuid4().hex[:16]
        for attempt in range(retries + 1):
            request = urllib.request.Request(f"{self.url}{API}{path}", data=data, method=method)
            request.add_header("Authorization", f"Bearer {self._token}")
            request.add_header("X-Request-Id", request_id)
            if data is not None:
                request.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read().decode("utf-8") or "{}")
            except urllib.error.HTTPError as e:
                error = _error_from(e.code, e.read().decode("utf-8", "replace"), e.headers.get("X-Request-Id") or request_id)
                if method == "GET" and error.status in (429, 503) and attempt < retries:
                    time.sleep(min(float(error.retry_after or e.headers.get("Retry-After") or 1), 30.0))
                    continue
                raise error from None
            except urllib.error.URLError as e:
                raise CipherError(f"{self.url} is not answering: {e.reason}", request_id=request_id) from None
        raise CipherError("unreachable")

    def _events(self, path: str, last_event_id: str | None = None) -> Iterable[dict[str, Any]]:
        """Read a server-sent event stream: yields {"id", "event", "data"} as each arrives."""
        request = urllib.request.Request(f"{self.url}{API}{path}", method="GET")
        request.add_header("Authorization", f"Bearer {self._token}")
        request.add_header("X-Request-Id", "py-" + uuid.uuid4().hex[:16])
        if last_event_id:
            request.add_header("Last-Event-ID", last_event_id)
        try:
            response = urllib.request.urlopen(request, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            raise _error_from(e.code, e.read().decode("utf-8", "replace"), e.headers.get("X-Request-Id")) from None
        with response:
            event: dict[str, str] = {}
            for raw in response:
                line = raw.decode("utf-8").rstrip("\r\n")
                if not line:
                    if event:
                        yield {"id": event.get("id"), "event": event.get("event"), "data": json.loads(event.get("data", "null"))}
                        event = {}
                    continue
                if line.startswith(":"):
                    continue
                key, _, value = line.partition(": ")
                event[key] = value

    def __repr__(self) -> str:  # never print the token
        return f"Cipher(url={self.url!r})"

    # ---- endpoints -------------------------------------------------------------------
    def health(self) -> dict[str, Any]:
        """The one endpoint that needs no token."""
        return self._request("GET", "/health")

    def sessions(self) -> list[dict[str, Any]]:
        return self._request("GET", "/sessions").get("sessions", [])

    def metrics(self) -> dict[str, Any]:
        """Request counts, latency, limits hit, runs and streams. Never a body or a value."""
        return self._request("GET", "/metrics")

    def openapi(self) -> dict[str, Any]:
        """The API's contract, generated from the table the gateway enforces."""
        return self._request("GET", "/openapi.json")

    def rotate(self, scope: str = "both") -> dict[str, str]:
        """Replace the viewer token, the operator token or both (operator only). The old ones
        stop working at once; if you rotate your own, this client switches to the new one."""
        fresh = self._request("POST", "/tokens/rotate", {"scope": scope})
        if "operator" in fresh:
            self._token = fresh["operator"]
        return fresh

    def session(
        self,
        resume: str | None = None,
        *,
        intent: dict[str, Any] | None = None,
        passports: list[dict[str, Any]] | None = None,
        require_passports: bool = False,
    ) -> "Session":
        """Create a session, or reopen a saved one (`"latest"` or an id).

        `intent` seals the session to a purpose and a set of tools, e.g.
        `{"purpose": "coding", "forbid": ["git_commit"]}`; it is combined with the server's own
        intent so that both apply. `passports` are rules for values as they are found, e.g.
        `[{"kinds": ["credential"], "purposes": ["coding"], "act": ["write_file"], "acts": 2}]`.
        """
        body: dict[str, Any] = {}
        if resume:
            body["resume"] = resume
        if intent is not None:
            body["intent"] = intent
        if passports is not None:
            body["passports"] = passports
        if require_passports:
            body["require_passports"] = True
        return Session(self, self._request("POST", "/sessions", body)["id"])

    def open(self, session_id: str) -> "Session":
        """A handle to a session that already exists, without creating one."""
        return Session(self, session_id)


class Session:
    """One conversation. Also a context manager: leaving the block deletes it from the
    server's memory (a sealed copy on disk, if sessions are saved, is left alone)."""

    def __init__(self, cipher: Cipher, session_id: str):
        self.cipher = cipher
        self.id = session_id

    def __repr__(self) -> str:
        return f"Session(id={self.id!r})"

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            self.delete()
        except CipherError:
            pass  # leaving the block should not raise over a session that is already gone

    def info(self) -> dict[str, Any]:
        return self.cipher._request("GET", f"/sessions/{self.id}")

    def run(
        self,
        goal: str,
        *,
        approve: Iterable[str] = (),
        rehydrate: bool = False,
        crew: bool = False,
    ) -> RunResult:
        """Give the agent a goal.

        `approve` names the tools that may run without a human. Nothing is approved by
        default, and over the API that is a real allowlist: no tool that can change the
        project or run a command will be used unless you name it. `rehydrate=True` returns
        real values instead of references. `crew=True` runs a planner with scoped workers.
        """
        body = {"goal": goal, "approve": list(approve), "rehydrate": rehydrate, "crew": crew}
        return RunResult._from(self.cipher._request("POST", f"/sessions/{self.id}/run", body))

    def start(self, goal: str, *, approve: Iterable[str] = (), mode: str = "ask") -> None:
        """Start a goal and return at once; follow it with :meth:`events`. Approvals arrive as
        ``approval`` events and are answered with :meth:`answer`."""
        body = {"goal": goal, "approve": list(approve), "interactive": True, "mode": mode}
        self.cipher._request("POST", f"/sessions/{self.id}/run", body)

    def events(self, last_event_id: str | None = None) -> Iterable[dict[str, Any]]:
        """The current run as it happens: ``step``, ``approval`` and finally ``done`` events.
        Pass the last id you saw to pick up where a dropped connection left off."""
        return self.cipher._events(f"/sessions/{self.id}/events", last_event_id)

    def answer(self, approval: dict[str, Any] | int, decision: str) -> dict[str, Any]:
        """Answer a pending approval (the ``data`` of an ``approval`` event, or its id):
        ``"once"``, ``"session"`` or ``"deny"``."""
        approval_id = approval["id"] if isinstance(approval, dict) else approval
        return self.cipher._request("POST", f"/sessions/{self.id}/approve", {"approval": approval_id, "decision": decision})

    def cancel(self) -> dict[str, Any]:
        return self.cipher._request("POST", f"/sessions/{self.id}/cancel", {})

    def tool(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        approve: Iterable[str] = (),
        rehydrate: bool = False,
    ) -> Step:
        """Call one tool directly. It goes through the same gate as the agent's own calls,
        and does not become part of the conversation the model is shown."""
        body = {
            "tool": tool,
            "arguments": arguments or {},
            "approve": list(approve),
            "rehydrate": rehydrate,
        }
        return Step._from(self.cipher._request("POST", f"/sessions/{self.id}/tool", body))

    def audit(self) -> list[dict[str, Any]]:
        """Every privacy decision, oldest first. Never contains a protected value."""
        return self.cipher._request("GET", f"/sessions/{self.id}/audit").get("records", [])

    def privacy(self) -> dict[str, Any]:
        """Counters, and a trace per reference: where each value came from and went."""
        return self.cipher._request("GET", f"/sessions/{self.id}/privacy")

    # ---- rights ------------------------------------------------------------------------
    def rights(self) -> dict[str, Any]:
        """The sealed intent, the passport rules, every passport and every revoked value.
        Counts and references only, never a value."""
        return self.cipher._request("GET", f"/sessions/{self.id}/rights")

    def seal_intent(self, purpose: str, **terms: Any) -> dict[str, Any]:
        """Seal the intent, once. `terms` are `allow`, `forbid`, `bind`, `pin`."""
        return self.cipher._request("POST", f"/sessions/{self.id}/intent", {"purpose": purpose, **terms})

    def issue_passport(
        self,
        reference: str,
        *,
        purposes: Iterable[str],
        act: Iterable[str] = (),
        ttl_secs: int | None = None,
        acts: int | None = None,
    ) -> dict[str, Any]:
        """Issue a value's passport. A value gets one: a second, or one for a revoked value,
        is refused with 409."""
        body: dict[str, Any] = {"reference": reference, "purposes": list(purposes), "act": list(act)}
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        if acts is not None:
            body["acts"] = acts
        return self.cipher._request("POST", f"/sessions/{self.id}/passports", body)

    def revoke(self, reference: str) -> int:
        """Withdraw every right over a value, for good. Returns how many live passports died."""
        return self.cipher._request("POST", f"/sessions/{self.id}/revoke", {"reference": reference})[
            "revoked_passports"
        ]

    def delete(self) -> None:
        self.cipher._request("DELETE", f"/sessions/{self.id}")
