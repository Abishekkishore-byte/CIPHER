/**
 * Checks the Node client against a live `cipher serve`.
 *
 *   cd some-project && cipher serve &
 *   CIPHER_TEST_SECRET=sk-live-... node clients/node/test.mjs
 *
 * It needs a real server because the interesting part is not the JSON shaping, it is that what
 * comes back through this client is still references. `CIPHER_TEST_SECRET`, if set, is a secret
 * that lives in the project: every response is searched for it, and finding it fails the run.
 *
 * The checks read `app/config.py`; pass `--file <path>` if yours is elsewhere. Nothing here
 * writes to the project.
 */

import { Cipher, CipherError } from "./cipher.mjs";

const SECRET = process.env.CIPHER_TEST_SECRET;
const fileArg = process.argv.indexOf("--file");
const TARGET = fileArg === -1 ? "app/config.py" : process.argv[fileArg + 1];
const failures = [];

function check(name, condition, detail = "") {
  console.log(`${condition ? "ok  " : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!condition) failures.push(name);
}

/** The whole point: nothing this client hands back contains the value. */
function noSecret(name, payload) {
  if (SECRET) check(`${name} carries no secret`, !JSON.stringify(payload).includes(SECRET));
}

// A URL that is not loopback is refused before any request is made — no server needed.
try {
  new Cipher("http://cipher.example.com:8787", "token-that-must-not-travel");
  check("a remote URL is refused", false, "it was accepted");
} catch (e) {
  check("a remote URL is refused", e instanceof CipherError && e.message.includes("loopback-only"), e.message);
}

try {
  Cipher.fromTokenFile("admin");
  check("an unknown scope is refused", false, "it was accepted");
} catch (e) {
  check("an unknown scope is refused", e.message.includes("operator"));
}

const operator = Cipher.fromTokenFile("operator");
const viewer = Cipher.fromTokenFile("viewer");
check("the token is not serialised", !JSON.stringify(operator).includes("Bearer") && !("token" in operator.toJSON()));

const health = await operator.health();
check("health answers", health.ok === true, JSON.stringify(health));

const s = await operator.session();
try {
  check("a session was created", Boolean(s.id), s.id);
  check("it is listed", (await operator.sessions()).some((x) => x.id === s.id));

  // A tool call, straight through the gate.
  const step = await s.tool("read_file", { path: TARGET }, { approve: ["read_file"] });
  check("read_file ran", step.permitted && step.ok, step.denialReason ?? step.observed.slice(0, 60));
  check("the file came back as a reference", step.observed.includes("CREDENTIAL_"), step.observed.slice(0, 80));
  noSecret("the tool result", step.observed);

  // References are the default, not the only option: asking for the value gets the value, and
  // the trail says it happened. A check worth having, because "it is all references" is easy to
  // achieve by accident with a client that simply cannot ask.
  if (SECRET) {
    const real = await s.tool("read_file", { path: TARGET }, { approve: ["read_file"], rehydrate: true });
    check("rehydrate returns the value", real.observed.includes(SECRET), real.observed.slice(0, 60));
    const after = await s.privacy();
    check("the rehydration was recorded", (after.summary?.rehydrations ?? 0) >= 1, JSON.stringify(after.summary));
  }

  // Without approval the same call is refused, and says so rather than throwing.
  const denied = await s.tool("write_file", { path: TARGET, content: "x" });
  check("an unapproved write is refused", !denied.permitted, denied.denialReason);

  // The agent's own loop.
  const result = await s.run("what does config.py do?", { approve: ["read_file"] });
  check("the run finished", result.finished, result.stopped);
  check("the model saw a reference", result.reply.includes("CREDENTIAL_"), result.reply.slice(0, 90));
  noSecret("the reply", result.reply);
  check("a step was recorded", result.steps.length >= 1, result.steps.map((x) => x.tool).join(", "));

  const records = await s.audit();
  check("the audit has records", records.length > 0, records.length);
  noSecret("the audit", records);

  const privacy = await s.privacy();
  check("a value was protected", (privacy.summary?.protected ?? 0) >= 1, JSON.stringify(privacy.summary));
  check("no raw value reached the model", privacy.summary?.raw_values_exposed === 0, JSON.stringify(privacy.summary));
  noSecret("the privacy report", privacy);

  // The viewer token reads, and cannot act.
  check("a viewer can read the audit", (await viewer.open(s.id).audit()).length > 0);
  try {
    await viewer.open(s.id).run("do something", { approve: ["read_file"] });
    check("a viewer cannot run", false, "it was allowed");
  } catch (e) {
    check("a viewer cannot run", e.status === 403, e.message);
  }
} finally {
  await s.delete();
}

check("the session is gone after delete", !(await operator.sessions()).some((x) => x.id === s.id));

// Rights: an intent the session is held to, a passport per value, revocation for good.
const rule = { kinds: ["credential"], purposes: ["coding"], act: ["write_file"], acts: 1 };
const r = await operator.session({ intent: { purpose: "coding", forbid: ["git_commit"] }, passports: [rule] });
try {
  const view = await r.rights();
  check("the intent is sealed", view.intent?.purpose === "coding", JSON.stringify(view.intent));
  const commit = await r.tool("git_commit", { message: "x" }, { approve: ["git_commit"] });
  check("a forbidden tool is refused though approved", !commit.permitted, commit.denialReason);
  await r.tool("read_file", { path: TARGET }, { approve: ["read_file"] });
  const passports = (await r.rights()).passports ?? {};
  const ref = Object.keys(passports)[0];
  check("reading the file issued a passport", ref !== undefined && passports[ref][0].status === "live", JSON.stringify(passports));
  noSecret("the rights view", await r.rights());
  try {
    await r.issuePassport(ref ?? "CREDENTIAL_01", { purposes: ["coding"], act: ["write_file"], acts: 9 });
    check("a second passport is refused", false, "it was issued");
  } catch (e) {
    check("a second passport is refused", e.status === 409, e.message);
  }
  check("revocation kills the live passport", (await r.revoke(ref ?? "CREDENTIAL_01")) === 1);
  check("the value is listed as revoked", ((await r.rights()).revoked ?? []).includes(ref));
  try {
    await r.sealIntent("payment");
    check("an intent is sealed once", false, "it was sealed again");
  } catch (e) {
    check("an intent is sealed once", e.status === 409, e.message);
  }
  try {
    await viewer.open(r.id).revoke(ref ?? "CREDENTIAL_01");
    check("a viewer cannot revoke", false, "it was allowed");
  } catch (e) {
    check("a viewer cannot revoke", e.status === 403, e.message);
  }
} finally {
  await r.delete();
}

// The gateway: error model, request ids, the contract, metrics, a live run streamed.
try {
  await operator.open("no-such-session").info();
  check("a missing session is an error", false, "it was found");
} catch (e) {
  check("errors carry a code and a request id", e.code === "not_found" && !!e.requestId && e.status === 404, `${e.code} ${e.requestId}`);
}
const spec = await operator.openapi();
check("the contract is published", String(spec.openapi).startsWith("3.1") && "/sessions/{id}/events" in (spec.paths ?? {}));
check("metrics count requests", ((await viewer.metrics()).requests ?? 0) > 0);
const live = await operator.session();
try {
  await live.start(`Set TIMEOUT to 41 in ${TARGET}`);
  const kinds = [];
  const seen = [];
  let answered = false;
  for await (const ev of live.events()) {
    kinds.push(ev.event);
    seen.push(ev);
    if (ev.event === "approval" && !answered) {
      answered = true;
      await live.answer(ev.data, "deny");
    }
  }
  check("a live run streams steps, an approval and done", kinds.includes("approval") && kinds.at(-1) === "done", kinds.join(","));
  noSecret("the event stream", seen);
} finally {
  await live.delete();
}

console.log();
if (failures.length) {
  console.log(`${failures.length} failed: ${failures.join(", ")}`);
  // exitCode rather than exit(): `process.exit` tears the loop down under open keep-alive
  // sockets, which aborts the process on Windows before the output is flushed.
  process.exitCode = 1;
} else {
  console.log("all checks passed");
}
