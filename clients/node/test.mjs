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

console.log();
if (failures.length) {
  console.log(`${failures.length} failed: ${failures.join(", ")}`);
  // exitCode rather than exit(): `process.exit` tears the loop down under open keep-alive
  // sockets, which aborts the process on Windows before the output is flushed.
  process.exitCode = 1;
} else {
  console.log("all checks passed");
}
