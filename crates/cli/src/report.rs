//! `cipher report` — the saved trails as one self-contained page.
//!
//! Everything shown is read from `.cipher/audit/*.jsonl`. Nothing is computed that the trail
//! does not record, and there is no "privacy score": a number nobody can define is worse than
//! the counts it would be averaging. The page is a single file with the data embedded, so it
//! works offline and can be attached to a review without a server.
//!
//! The trail cannot contain a protected value (the event type has nowhere to put one), but it
//! does contain strings a model or a repository chose — a tool name the model invented, a
//! file path. So the data is embedded as escaped JSON and every string reaches the page
//! through `textContent`, never `innerHTML`.

use std::path::Path;

use cipher_core::audit::{Audit, Event, Record};
use serde_json::{json, Value};

/// Which band of the timeline an event belongs to. Drives colour and the filter chips.
fn group(event: &Event) -> &'static str {
    use Event::*;
    match event {
        ContextDetected { .. } | VaultStored { .. } | Minimized { .. } | Classified { .. }
        | OutputRedacted { .. } => "protect",
        CapabilityIssued { .. } | CapabilityRedeemed { .. } | Rehydrated { .. } => "grant",
        CapabilityRefused { .. } | ToolDenied { .. } | ExposureDenied { .. } => "refuse",
        InjectionBlocked { .. } | FlowGuarded { .. } => "warn",
        Erased { .. } | Attached { .. } => "owner",
        ModelRequest { .. } | ModelResponse { .. } => "model",
        ToolRequest { .. } | ToolCompleted { .. } => "tool",
        ConfirmationRequested { .. } | ConfirmationResolved { .. } => "owner",
        AgentStep { .. } | AgentCompleted { .. } | Delegated { .. } | Returned { .. } => "agent",
        IntentLocked { .. } => "owner",
        PassportIssued { .. } | RightsExercised { .. } => "grant",
        IntentRefused { .. } | RightsRefused { .. } | PassportRevoked { .. } => "refuse",
    }
}

/// The stage of a value's life an event represents, for the trace view.
fn stage(event: &Event) -> Option<&'static str> {
    use Event::*;
    Some(match event {
        ContextDetected { .. } => "detected",
        VaultStored { .. } => "stored in the vault",
        Classified { .. } => "classified",
        Minimized { .. } => "dropped as unnecessary",
        CapabilityIssued { .. } => "granted",
        CapabilityRedeemed { .. } => "grant spent",
        Rehydrated { .. } => "resolved for a tool",
        CapabilityRefused { .. } => "refused",
        PassportIssued { .. } => "passport issued",
        RightsExercised { .. } => "right exercised",
        RightsRefused { .. } => "rights refused",
        IntentRefused { .. } => "refused by the owner's intent",
        PassportRevoked { .. } => "revoked",
        _ => return None,
    })
}

fn kind(event: &Event) -> String {
    serde_json::to_value(event)
        .ok()
        .and_then(|v| v.get("event").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default()
}

fn session(id: &str, records: &[Record]) -> Value {
    let mut audit = Audit::new();
    let events: Vec<Value> = records
        .iter()
        .map(|r| {
            audit.record(r.event.clone());
            json!({
                "t": crate::stamp(r.at).split('-').nth(1).unwrap_or("").to_string(),
                "kind": kind(&r.event),
                "group": group(&r.event),
                "stage": stage(&r.event),
                "text": crate::summarize(&r.event),
                "ref": r.event.reference().map(|x| x.0.clone()),
            })
        })
        .collect();
    json!({ "id": id, "events": events, "summary": audit.summary() })
}

/// Build the page. `sessions` is (id, records), oldest first.
pub fn render(project: &Path, sessions: &[(String, Vec<Record>)]) -> String {
    let data = json!({
        "project": project.to_string_lossy(),
        "generated": crate::stamp(cipher_core::capability::now()),
        "sessions": sessions.iter().map(|(id, r)| session(id, r)).collect::<Vec<_>>(),
    });
    // Safe inside <script type="application/json">: nothing in the data can close the tag or
    // start markup, whatever a model put in a tool name.
    let embedded = data
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    TEMPLATE.replace("__CIPHER_DATA__", &embedded)
}

const TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CIPHER Privacy Report</title>
<style>
:root {
  --bg: #f6f7f9; --panel: #ffffff; --ink: #16181d; --muted: #5d6573; --line: #e3e6eb;
  --accent: #2f5bd3; --ok: #1f7a4d; --ok-bg: #e5f4ec; --bad: #b3261e; --bad-bg: #fbe9e7;
  --protect: #2f5bd3; --grant: #1f7a4d; --refuse: #b3261e; --warn: #9a6200;
  --model: #6b4fbb; --tool: #3d4a5c; --owner: #0b7285; --agent: #8a8f98;
  --mono: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #111317; --panel: #181b21; --ink: #e8eaee; --muted: #9aa3b2; --line: #2a2f38;
    --accent: #7ea2ff; --ok: #5fcf95; --ok-bg: #16301f; --bad: #ff8a80; --bad-bg: #3a1a18;
    --protect: #7ea2ff; --grant: #5fcf95; --refuse: #ff8a80; --warn: #f0b44c;
    --model: #b39dff; --tool: #aab6c8; --owner: #5cc6d6; --agent: #7d8490;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header { padding: 28px 24px 8px; max-width: 1200px; margin: 0 auto; }
h1 { margin: 0; font-size: 22px; letter-spacing: -0.01em; }
.sub { color: var(--muted); font-size: 13px; margin-top: 4px; word-break: break-all; }
main { max-width: 1200px; margin: 0 auto; padding: 8px 24px 48px; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 16px 0 24px; }
.stat { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.stat b { display: block; font-size: 26px; font-variant-numeric: tabular-nums; }
.stat span { color: var(--muted); font-size: 13px; }
.stat.headline.clean { background: var(--ok-bg); border-color: transparent; }
.stat.headline.clean b { color: var(--ok); }
.stat.headline.dirty { background: var(--bad-bg); border-color: transparent; }
.stat.headline.dirty b { color: var(--bad); }
.layout { display: grid; grid-template-columns: 260px 1fr; gap: 20px; align-items: start; }
@media (max-width: 760px) { .layout { grid-template-columns: 1fr; } header, main { padding-left: 16px; padding-right: 16px; } }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; }
.panel h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted);
  margin: 0; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.sessions button { display: block; width: 100%; text-align: left; border: 0; background: none; color: inherit;
  padding: 10px 16px; border-bottom: 1px solid var(--line); cursor: pointer; font: inherit; }
.sessions button:last-child { border-bottom: 0; }
.sessions button[aria-current="true"] { background: color-mix(in srgb, var(--accent) 12%, transparent); }
.sessions .id { font-family: var(--mono); font-size: 13px; }
.sessions .meta { color: var(--muted); font-size: 12px; }
.bar { display: flex; flex-wrap: wrap; gap: 6px; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.chip { border: 1px solid var(--line); background: none; color: inherit; border-radius: 999px;
  padding: 3px 10px; font: inherit; font-size: 12px; cursor: pointer; display: inline-flex; gap: 6px; align-items: center; }
.chip[aria-pressed="false"] { opacity: 0.45; }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex: none; }
.refs { display: flex; flex-wrap: wrap; gap: 6px; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.refs .chip { font-family: var(--mono); }
.refs .chip[aria-pressed="true"] { border-color: var(--accent); color: var(--accent); }
.empty { color: var(--muted); padding: 16px; font-size: 14px; }
.trace { padding: 16px; border-bottom: 1px solid var(--line); }
.trace h3 { margin: 0 0 12px; font-size: 15px; font-family: var(--mono); }
.trace ol { list-style: none; margin: 0; padding: 0; }
.trace li { position: relative; padding: 0 0 14px 22px; }
.trace li::before { content: ""; position: absolute; left: 4px; top: 7px; width: 9px; height: 9px; border-radius: 50%; background: var(--c); }
.trace li:not(:last-child)::after { content: ""; position: absolute; left: 8px; top: 18px; bottom: 0; width: 1px; background: var(--line); }
.trace .stage { font-weight: 600; }
.trace .what { color: var(--muted); font-size: 13px; }
table { width: 100%; border-collapse: collapse; }
td { padding: 7px 16px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 14px; }
tr:last-child td { border-bottom: 0; }
td.t { font-family: var(--mono); color: var(--muted); font-size: 12px; white-space: nowrap; width: 1%; }
td.g { width: 1%; padding-right: 0; }
td.x { word-break: break-word; }
.note { color: var(--muted); font-size: 13px; margin-top: 24px; max-width: 72ch; }
</style>
</head>
<body>
<header>
  <h1>CIPHER privacy report</h1>
  <div class="sub" id="sub"></div>
</header>
<main>
  <section class="stats" id="stats" aria-label="Totals across all sessions"></section>
  <div class="layout">
    <nav class="panel sessions" aria-label="Sessions"><h2>Sessions</h2><div id="sessions"></div></nav>
    <section class="panel" aria-live="polite">
      <h2 id="title">Timeline</h2>
      <div class="bar" id="filters" role="group" aria-label="Filter events"></div>
      <div class="refs" id="refs" role="group" aria-label="Protected references"></div>
      <div id="trace"></div>
      <table><tbody id="timeline"></tbody></table>
    </section>
  </div>
  <p class="note">Counts come straight from the saved trails. A trail names references
  (CREDENTIAL_01) and never holds the value behind one — the event type has no field that
  could. "Raw values sent to a model" is measured on every request; a request carrying one
  to a remote model is refused before it is sent and appears under refusals instead.</p>
</main>
<script type="application/json" id="data">__CIPHER_DATA__</script>
<script>
(() => {
  const data = JSON.parse(document.getElementById("data").textContent);
  const GROUPS = [
    ["protect", "protected"], ["grant", "granted & resolved"], ["refuse", "refused"],
    ["warn", "injection signals"], ["model", "model"], ["tool", "tools"],
    ["owner", "owner"], ["agent", "agent"],
  ];
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "text") n.textContent = v;
      else if (k === "style") n.setAttribute("style", v);
      else n.setAttribute(k, v);
    }
    for (const kid of kids) if (kid) n.append(kid);
    return n;
  };
  const dot = g => el("span", { class: "dot", style: `background: var(--${g})` });

  document.getElementById("sub").textContent =
    `${data.project} · generated ${data.generated} UTC · ${data.sessions.length} session(s)`;

  const total = data.sessions.reduce((a, s) => {
    for (const [k, v] of Object.entries(s.summary)) a[k] = (a[k] || 0) + v;
    return a;
  }, {});
  const stats = document.getElementById("stats");
  const raw = total.raw_values_exposed || 0;
  stats.append(
    el("div", { class: `stat headline ${raw === 0 ? "clean" : "dirty"}` },
      el("b", { text: String(raw) }), el("span", { text: "raw values sent to a model" })),
    ...[
      ["protected", "values protected"],
      ["capabilities_issued", "grants issued"],
      ["rehydrations", "resolved for a tool"],
      ["refusals", "capability refusals"],
      ["blocked", "calls or sends blocked"],
      ["injections_blocked", "injection signals"],
    ].map(([k, label]) => el("div", { class: "stat" },
      el("b", { text: String(total[k] || 0) }), el("span", { text: label }))),
  );

  if (data.sessions.length === 0) {
    document.getElementById("timeline").append(
      el("tr", {}, el("td", { class: "empty", text: "No saved sessions yet." })));
    return;
  }

  let current = data.sessions.length - 1;
  let traced = null;
  const shown = new Set(GROUPS.map(([g]) => g));

  const list = document.getElementById("sessions");
  const buttons = data.sessions.map((s, i) => {
    const b = el("button", { type: "button" },
      el("div", { class: "id", text: s.id }),
      el("div", { class: "meta",
        text: `${s.events.length} events · ${s.summary.protected} protected · ${s.summary.refusals + s.summary.blocked} refused` }));
    b.addEventListener("click", () => { current = i; traced = null; draw(); });
    list.append(b);
    return b;
  }).reverse();
  list.append(...buttons);

  const filters = document.getElementById("filters");
  for (const [g, label] of GROUPS) {
    const c = el("button", { type: "button", class: "chip", "aria-pressed": "true" }, dot(g), el("span", { text: label }));
    c.addEventListener("click", () => {
      shown.has(g) ? shown.delete(g) : shown.add(g);
      c.setAttribute("aria-pressed", String(shown.has(g)));
      draw();
    });
    filters.append(c);
  }

  function draw() {
    const s = data.sessions[current];
    data.sessions.forEach((_, i) =>
      buttons[data.sessions.length - 1 - i].setAttribute("aria-current", String(i === current)));
    document.getElementById("title").textContent = `Session ${s.id}`;

    const refs = [...new Set(s.events.map(e => e.ref).filter(Boolean))].sort();
    const refBox = document.getElementById("refs");
    refBox.replaceChildren();
    if (refs.length === 0) {
      refBox.append(el("span", { class: "empty", style: "padding:0", text: "No protected values in this session." }));
    }
    for (const r of refs) {
      const c = el("button", { type: "button", class: "chip", "aria-pressed": String(r === traced), text: r });
      c.addEventListener("click", () => { traced = traced === r ? null : r; draw(); });
      refBox.append(c);
    }

    const trace = document.getElementById("trace");
    trace.replaceChildren();
    if (traced) {
      const steps = s.events.filter(e => e.ref === traced);
      const ol = el("ol");
      for (const e of steps) {
        ol.append(el("li", { style: `--c: var(--${e.group})` },
          el("div", { class: "stage", text: `${e.t}  ${e.stage || e.kind}` }),
          el("div", { class: "what", text: e.text })));
      }
      trace.append(el("div", { class: "trace" }, el("h3", { text: `Trace · ${traced}` }), ol));
    }

    const body = document.getElementById("timeline");
    body.replaceChildren();
    const rows = s.events.filter(e => shown.has(e.group));
    if (rows.length === 0) {
      body.append(el("tr", {}, el("td", { class: "empty", text: "No events match the filters." })));
    }
    for (const e of rows) {
      body.append(el("tr", {},
        el("td", { class: "t", text: e.t }),
        el("td", { class: "g" }, dot(e.group)),
        el("td", { class: "x", text: e.text })));
    }
  }
  draw();
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::context_ir::{EntityKind, EntityRef};

    fn record(event: Event) -> Record {
        Record { at: 1_790_000_000, event }
    }

    #[test]
    fn model_chosen_text_cannot_break_out_of_the_embedded_data() {
        let hostile = "</script><script>alert(1)</script>";
        let sessions = vec![(
            "s1".to_string(),
            vec![record(Event::ToolDenied { tool: hostile.into(), reason: "no such tool".into() })],
        )];
        let page = render(Path::new("/p"), &sessions);
        assert_eq!(page.matches("</script>").count(), 2, "only the page's own two script tags");
        assert!(!page.contains("<script>alert"));
    }

    #[test]
    fn each_event_carries_its_reference_and_trace_stage() {
        let r = EntityRef("CREDENTIAL_01".into());
        let v = session(
            "s1",
            &[
                record(Event::VaultStored { reference: r.clone(), kind: EntityKind::Credential }),
                record(Event::Rehydrated { reference: r, target: "tool:write_file".into() }),
            ],
        );
        assert_eq!(v["events"][0]["ref"], "CREDENTIAL_01");
        assert_eq!(v["events"][0]["stage"], "stored in the vault");
        assert_eq!(v["events"][1]["group"], "grant");
        assert_eq!(v["summary"]["protected"], 1);
        assert_eq!(v["summary"]["rehydrations"], 1);
    }

    #[test]
    fn an_empty_project_still_renders() {
        let page = render(Path::new("/p"), &[]);
        assert!(page.contains("\"sessions\":[]"));
    }
}
