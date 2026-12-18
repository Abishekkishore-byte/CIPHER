/**
 * A small client for CIPHER's local HTTP API.
 *
 * No dependencies: `fetch` and `node:fs` are enough, and a security tool should not ask you to
 * install a dependency tree to talk to it. Needs Node 18+ for global `fetch`.
 *
 *   import { Cipher } from "./cipher.mjs";
 *
 *   const cipher = Cipher.fromTokenFile("operator");
 *   const session = await cipher.session();
 *   try {
 *     const result = await session.run("fix the failing test");
 *     console.log(result.reply);              // references, not secrets
 *     console.log((await session.privacy()).summary);
 *   } finally {
 *     await session.delete();
 *   }
 *
 * Two rules this client keeps for you:
 *
 * - **It will not send a token anywhere but loopback.** The API binds 127.0.0.1 and there is no
 *   TLS, so a token addressed anywhere else is a token in the clear. A stale or edited
 *   `api.json` cannot make this client walk your operator token off the machine.
 * - **Scope is explicit.** You ask for "operator" or "viewer"; there is no default that quietly
 *   hands a script the power to run tools.
 *
 * Replies and tool results come back as references (`CREDENTIAL_01`), not values, unless you
 * pass `rehydrate: true`. Programs log what they receive, so that stays a decision you make.
 */

import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const DEFAULT_TIMEOUT_MS = 600_000;

/** The versioned surface. The unprefixed paths still work; this client uses the stable one. */
export const API = "/api/v1";

/**
 * An error from the API, or a refusal by this client. `code` is the API's error code
 * (`not_found`, `forbidden`, `rate_limited` …), `requestId` the id to quote when reporting it,
 * `retryable` whether trying again later can help, `retryAfter` the seconds the server asked for.
 */
export class CipherError extends Error {
  constructor(message, status, { code, requestId, retryable = false, retryAfter } = {}) {
    super(status === undefined ? message : `${status}: ${message}`);
    this.name = "CipherError";
    this.status = status;
    this.detail = message;
    this.code = code;
    this.requestId = requestId;
    this.retryable = retryable;
    this.retryAfter = retryAfter;
  }
}

/** Read either error shape: v1's `{error: {code, message, …}}` or the legacy string. */
function errorFrom(status, parsed, text, requestId) {
  const err = parsed?.error;
  if (err && typeof err === "object") {
    return new CipherError(err.message ?? "", status, { code: err.code, requestId: err.request_id ?? requestId, retryable: !!err.retryable, retryAfter: err.retry_after });
  }
  return new CipherError(err ?? text ?? "request failed", status, {
    code: parsed?.code, requestId: parsed?.request_id ?? requestId, retryable: !!parsed?.retryable, retryAfter: parsed?.retry_after,
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function tokenFile() {
  const home = process.env.CIPHER_HOME;
  if (home && home.trim()) return join(home, "api.json");
  return join(homedir(), ".cipher", "api.json");
}

function isLoopback(url) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  return LOOPBACK_HOSTS.has(host);
}

/** One tool call: what was asked, whether the gate allowed it, what came back. */
export class Step {
  constructor(d) {
    this.tool = d.tool ?? "";
    this.permitted = Boolean(d.permitted);
    this.ok = Boolean(d.ok);
    this.denialReason = d.denial_reason ?? null;
    this.observed = d.observed ?? "";
    this.injectionSignals = d.injection_signals ?? [];
  }

  /** Whether this result carried instruction-shaped content. */
  get flagged() {
    return this.injectionSignals.length > 0;
  }
}

export class RunResult {
  constructor(d) {
    this.reply = d.reply ?? "";
    this.stopped = d.stopped ?? "";
    this.rehydrated = Boolean(d.rehydrated);
    this.steps = (d.steps ?? []).map((s) => new Step(s));
    this.privacy = d.privacy ?? {};
  }

  /** False when a budget, a refusal or an unreachable model ended the run. */
  get finished() {
    return this.stopped === "done";
  }

  get refused() {
    return this.steps.filter((s) => !s.permitted);
  }
}

/** A connection to one `cipher serve`. */
export class Cipher {
  #token;

  constructor(url, token, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    url = url.replace(/\/+$/, "");
    if (!isLoopback(url)) {
      throw new CipherError(
        `refusing to send a token to ${JSON.stringify(url)}: the CIPHER API is loopback-only ` +
          `and unencrypted, so a token addressed elsewhere would cross the network in the clear`,
      );
    }
    this.url = url;
    this.#token = token;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Read `~/.cipher/api.json` (or `$CIPHER_HOME/api.json`), written by `cipher serve`.
   * `scope` is "operator" (runs things) or "viewer" (reads only) — there is no default.
   */
  static fromTokenFile(scope, { path, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (scope !== "operator" && scope !== "viewer") {
      throw new CipherError(`scope must be "operator" or "viewer"`);
    }
    const p = path ?? tokenFile();
    let data;
    try {
      data = JSON.parse(readFileSync(p, "utf8"));
    } catch (e) {
      if (e.code === "ENOENT") {
        throw new CipherError(`no API tokens at ${p} — is \`cipher serve\` running?`);
      }
      throw new CipherError(`could not read ${p}: ${e.message}`);
    }
    if (!data.url || !data[scope]) {
      throw new CipherError(`${p} does not contain a url and a ${scope} token`);
    }
    return new Cipher(data.url, data[scope], { timeoutMs });
  }

  /** Keeps the token out of `console.log` and stack traces. */
  toJSON() {
    return { url: this.url };
  }

  /**
   * One call. Reads (GET) that hit a rate limit or a busy engine are retried after the server's
   * Retry-After, a few times; anything that changes or runs something is never retried, because
   * the first attempt may have done it.
   */
  async request(method, path, body, { retries = 3 } = {}) {
    const requestId = "js-" + randomUUID().replaceAll("-", "").slice(0, 16);
    const headers = { Authorization: `Bearer ${this.#token}`, "X-Request-Id": requestId };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    for (let attempt = 0; ; attempt++) {
      let response;
      try {
        response = await fetch(`${this.url}${API}${path}`, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch (e) {
        throw new CipherError(`${this.url} is not answering: ${e.message}`, undefined, { requestId });
      }
      const text = await response.text();
      let parsed;
      try {
        parsed = text ? JSON.parse(text) : {};
      } catch {
        parsed = null;
      }
      if (!response.ok) {
        const error = errorFrom(response.status, parsed, text, response.headers.get("X-Request-Id") ?? requestId);
        if (method === "GET" && (error.status === 429 || error.status === 503) && attempt < retries) {
          await sleep(Math.min(Number(error.retryAfter ?? response.headers.get("Retry-After") ?? 1), 30) * 1000);
          continue;
        }
        throw error;
      }
      if (parsed === null) throw new CipherError(`${path} did not return JSON`, response.status, { requestId });
      return parsed;
    }
  }

  /** Read a server-sent event stream: yields `{id, event, data}` as each arrives. */
  async *events(path, lastEventId) {
    const headers = { Authorization: `Bearer ${this.#token}`, "X-Request-Id": "js-" + randomUUID().replaceAll("-", "").slice(0, 16) };
    if (lastEventId) headers["Last-Event-ID"] = lastEventId;
    const response = await fetch(`${this.url}${API}${path}`, { headers, signal: AbortSignal.timeout(this.timeoutMs) });
    if (!response.ok) {
      const text = await response.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      throw errorFrom(response.status, parsed, text, response.headers.get("X-Request-Id"));
    }
    const decoder = new TextDecoder();
    let buffer = "";
    for await (const chunk of response.body) {
      buffer += decoder.decode(chunk, { stream: true });
      let end;
      while ((end = buffer.indexOf("\n\n")) >= 0) {
        const block = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        const ev = {};
        for (const line of block.split("\n")) {
          if (!line || line.startsWith(":")) continue;
          const at = line.indexOf(": ");
          ev[at < 0 ? line : line.slice(0, at)] = at < 0 ? "" : line.slice(at + 2);
        }
        if (ev.event) yield { id: ev.id, event: ev.event, data: JSON.parse(ev.data ?? "null") };
      }
    }
  }

  /** Request counts, latency, limits hit, runs and streams. Never a body or a value. */
  metrics() {
    return this.request("GET", "/metrics");
  }

  /** The API's contract, generated from the table the gateway enforces. */
  openapi() {
    return this.request("GET", "/openapi.json");
  }

  /** Replace the viewer token, the operator token or both (operator only). */
  async rotate(scope = "both") {
    const fresh = await this.request("POST", "/tokens/rotate", { scope });
    if (fresh.operator) this.#token = fresh.operator;
    return fresh;
  }

  /** The one endpoint that needs no token. */
  health() {
    return this.request("GET", "/health");
  }

  async sessions() {
    return (await this.request("GET", "/sessions")).sessions ?? [];
  }

  /**
   * Create a session, or reopen a saved one ("latest" or an id). `intent` seals it to a purpose
   * and a set of tools, combined with the server's own so that both apply; `passports` are rules
   * for values as they are found; `requirePassports` refuses to act on a value without one.
   */
  async session({ resume, intent, passports, requirePassports = false } = {}) {
    const body = {};
    if (resume) body.resume = resume;
    if (intent !== undefined) body.intent = intent;
    if (passports !== undefined) body.passports = passports;
    if (requirePassports) body.require_passports = true;
    const { id } = await this.request("POST", "/sessions", body);
    return new Session(this, id);
  }

  /** A handle to a session that already exists, without creating one. */
  open(id) {
    return new Session(this, id);
  }
}

/** One conversation. */
export class Session {
  constructor(cipher, id) {
    this.cipher = cipher;
    this.id = id;
  }

  info() {
    return this.cipher.request("GET", `/sessions/${this.id}`);
  }

  /**
   * Give the agent a goal. `approve` names the tools that may run without a human. Nothing is
   * approved by default, and over the API that is a real allowlist: no tool that can change the
   * project or run a command will be used unless you name it. `rehydrate` returns real values
   * instead of references; `crew` runs a planner with scoped workers.
   */
  async run(goal, { approve = [], rehydrate = false, crew = false } = {}) {
    const body = { goal, approve: [...approve], rehydrate, crew };
    return new RunResult(await this.cipher.request("POST", `/sessions/${this.id}/run`, body));
  }

  /**
   * Call one tool directly. It goes through the same gate as the agent's own calls, and does
   * not become part of the conversation the model is shown.
   */
  /** Start a goal and return at once; follow it with `events()`. */
  async start(goal, { approve = [], mode = "ask" } = {}) {
    await this.cipher.request("POST", `/sessions/${this.id}/run`, { goal, approve: [...approve], interactive: true, mode });
  }

  /** The current run as it happens: `step`, `approval` and finally `done`. Resumable by id. */
  events(lastEventId) {
    return this.cipher.events(`/sessions/${this.id}/events`, lastEventId);
  }

  /** Answer a pending approval (an `approval` event's data, or its id): once, session or deny. */
  answer(approval, decision) {
    return this.cipher.request("POST", `/sessions/${this.id}/approve`, { approval: typeof approval === "object" ? approval.id : approval, decision });
  }

  cancel() {
    return this.cipher.request("POST", `/sessions/${this.id}/cancel`, {});
  }

  async tool(tool, args = {}, { approve = [], rehydrate = false } = {}) {
    const body = { tool, arguments: args, approve: [...approve], rehydrate };
    return new Step(await this.cipher.request("POST", `/sessions/${this.id}/tool`, body));
  }

  /** Every privacy decision, oldest first. Never contains a protected value. */
  async audit() {
    return (await this.cipher.request("GET", `/sessions/${this.id}/audit`)).records ?? [];
  }

  /** Counters, and a trace per reference: where each value came from and went. */
  privacy() {
    return this.cipher.request("GET", `/sessions/${this.id}/privacy`);
  }

  /** The sealed intent, the passport rules, every passport and every revoked value. */
  rights() {
    return this.cipher.request("GET", `/sessions/${this.id}/rights`);
  }

  /** Seal the intent, once. `terms` are `allow`, `forbid`, `bind`, `pin`. */
  sealIntent(purpose, terms = {}) {
    return this.cipher.request("POST", `/sessions/${this.id}/intent`, { purpose, ...terms });
  }

  /** Issue a value's passport. A value gets one: a second, or one for a revoked value, is a 409. */
  issuePassport(reference, { purposes, act = [], ttlSecs, acts } = {}) {
    const body = { reference, purposes: [...purposes], act: [...act] };
    if (ttlSecs !== undefined) body.ttl_secs = ttlSecs;
    if (acts !== undefined) body.acts = acts;
    return this.cipher.request("POST", `/sessions/${this.id}/passports`, body);
  }

  /** Withdraw every right over a value, for good. Resolves to how many live passports died. */
  async revoke(reference) {
    return (await this.cipher.request("POST", `/sessions/${this.id}/revoke`, { reference })).revoked_passports;
  }

  /** Forget the session on the server. A sealed copy on disk, if any, is left alone. */
  async delete() {
    await this.cipher.request("DELETE", `/sessions/${this.id}`);
  }
}
