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

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const DEFAULT_TIMEOUT_MS = 600_000;

export class CipherError extends Error {
  constructor(message, status) {
    super(status === undefined ? message : `${status}: ${message}`);
    this.name = "CipherError";
    this.status = status;
    this.detail = message;
  }
}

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

  async request(method, path, body) {
    const headers = { Authorization: `Bearer ${this.#token}` };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let response;
    try {
      response = await fetch(`${this.url}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      throw new CipherError(`${this.url} is not answering: ${e.message}`);
    }
    const text = await response.text();
    let parsed;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = null;
    }
    if (!response.ok) {
      throw new CipherError(parsed?.error ?? text ?? response.statusText, response.status);
    }
    if (parsed === null) throw new CipherError(`${path} did not return JSON`, response.status);
    return parsed;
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
