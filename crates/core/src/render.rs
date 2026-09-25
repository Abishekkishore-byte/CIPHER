//! Turning an [`ExposedContext`] into the compact representation a model or tool receives.
//!
//! Note what this is *not*: it is not the user's sentence with some words blacked out. It is
//! built from the governed structure, so anything not present in the exposed context cannot
//! appear here by construction — there is no raw string to leak from.

use crate::firewall::ExposedContext;

/// A one-line-per-element prompt. Refs, generalizations and (for trusted targets) real values
/// appear exactly as the firewall permitted them.
pub fn to_prompt(ctx: &ExposedContext) -> String {
    let mut lines = vec![format!("intent: {}", ctx.intent)];
    for e in &ctx.entities {
        let shown = e.shown.clone().unwrap_or_else(|| "[redacted]".into());
        lines.push(format!("{}: {}", e.kind.tag().to_lowercase(), shown));
    }
    if !ctx.temporal.is_empty() {
        lines.push(format!("when: {}", ctx.temporal.join(", ")));
    }
    if !ctx.minimized_away.is_empty() {
        lines.push(format!(
            "(omitted {} detail(s) the task did not need)",
            ctx.minimized_away.len()
        ));
    }
    if !ctx.blocked.is_empty() {
        lines.push(format!("(withheld {} protected value(s))", ctx.blocked.len()));
    }
    lines.join("\n")
}
