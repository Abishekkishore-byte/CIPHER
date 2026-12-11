//! What a tool is, and what it is allowed to be told.
//!
//! A tool is named, described, and takes **structured arguments**. That last part is the
//! difference between a harness that can move money and one that can also edit a file: an
//! entity-driven signature (`&[(EntityKind, String)]`) can express "the payments tool needs an
//! account and an amount", but it cannot express `read_file(path)` — there is no entity kind
//! for "the second positional argument is a path".
//!
//! So arguments are JSON, and a tool declares their shape. This is also what lets a *model*
//! drive the harness: the model is handed each tool's schema and replies with a call. What it
//! may put in those arguments is then the whole question, and the answer is [`crate::gate`] —
//! a model may name a ref, but only the harness decides whether that ref becomes a real value
//! for this particular tool.
//!
//! Least privilege is declared here, up front, in [`ToolSpec::may_resolve`]: the kinds of
//! value a tool can *ever* have re-hydrated for it. A search tool that declares nothing can
//! never receive a credential, whatever a model asks for and whatever a file contains.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::Risk;
use crate::context_ir::EntityKind;
use crate::trust::Provenance;

/// A tool's public contract: what it is called, what it does, what it takes, and what it
/// could cost if it were the wrong call.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ToolSpec {
    pub name: String,
    /// Written for a model to read. One line on what it does, one on when to reach for it.
    pub description: String,
    /// JSON Schema for the arguments. Handed to the model verbatim.
    pub parameters: Value,
    pub risk: Risk,
    /// Whether the owner must approve each call. Independent of `risk` because some low-risk
    /// actions are still nobody's business but the owner's.
    pub requires_confirmation: bool,
    /// The only entity kinds this tool may ever have resolved for it. Empty means the tool
    /// never needs a real protected value — the safest and most common case.
    pub may_resolve: Vec<EntityKind>,
    /// The operation name capabilities are matched against.
    pub operation: String,
}

impl ToolSpec {
    /// A tool that reads and needs no protected values — the default shape.
    pub fn reader(name: &str, description: &str, parameters: Value) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            parameters,
            risk: Risk::Safe,
            requires_confirmation: false,
            may_resolve: Vec::new(),
            operation: "read".into(),
        }
    }

    pub fn risk(mut self, risk: Risk) -> Self {
        self.risk = risk;
        self
    }

    pub fn operation(mut self, operation: &str) -> Self {
        self.operation = operation.into();
        self
    }

    pub fn confirm(mut self) -> Self {
        self.requires_confirmation = true;
        self
    }

    /// Declare the kinds this tool is permitted to have re-hydrated.
    pub fn may_resolve(mut self, kinds: &[EntityKind]) -> Self {
        self.may_resolve = kinds.to_vec();
        self
    }
}

/// One requested invocation: a tool name and its arguments, before the gate has touched them.
/// The arguments at this point may contain refs (`CREDENTIAL_01`) and must not be executed on.
///
/// `Deserialize` because this is precisely what a model sends back, and parsing it is how a
/// model drives the harness.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub tool: String,
    pub arguments: Value,
    /// Set when a model asked for this call, so the outcome can be reported back to it.
    pub id: Option<String>,
    /// Data a provider attached to its call and requires back with the history, such as Gemini's
    /// `thought_signature`. Opaque to the harness: never read, never executed, sent back only to
    /// the provider that issued it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_data: Option<Value>,
}

impl ToolCall {
    pub fn new(tool: &str, arguments: Value) -> Self {
        Self { tool: tool.into(), arguments, id: None, provider_data: None }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }
}

/// What a tool did. `content` is untrusted by construction — see [`ToolResult::provenance`] —
/// and goes back through the context engine and the trust layer before it reaches a model.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ToolResult {
    pub ok: bool,
    pub content: String,
    pub provenance: Provenance,
}

impl ToolResult {
    pub fn ok(content: impl Into<String>, provenance: Provenance) -> Self {
        Self { ok: true, content: content.into(), provenance }
    }

    /// A failure the model should see and can act on — a missing file, a failing command.
    /// Errors are returned, not panicked, because recovering from them is the agent's job.
    pub fn err(tool: &str, message: impl std::fmt::Display) -> Self {
        Self {
            ok: false,
            content: message.to_string(),
            provenance: Provenance::ToolOutput { tool: tool.into() },
        }
    }
}

/// What a tool is handed at execution time: its arguments with every permitted ref already
/// resolved, and the workspace it is confined to.
pub struct ToolCx<'a> {
    /// Absolute path of the directory the tool may not escape.
    pub workspace: &'a std::path::Path,
    /// Where a tool that changes a file records what was there, so it can be undone. `None`
    /// outside a session (a test, a one-off call).
    pub journal: Option<&'a mut crate::checkpoint::Journal>,
}

impl<'a> ToolCx<'a> {
    /// A context with no journal.
    pub fn new(workspace: &'a std::path::Path) -> Self {
        Self { workspace, journal: None }
    }

    /// Record a file change in the session's journal, when there is one.
    pub fn record(&mut self, tool: &str, path: &str, before: Option<Vec<u8>>, after: &[u8]) {
        if let Some(journal) = self.journal.as_deref_mut() {
            journal.record(tool, path, before, after);
        }
    }
}

/// The trait every tool implements.
///
/// `Send + Sync` so one registry can be shared by the CLI, a GUI's command threads, and the
/// agent loop without each use site needing its own bound — the same reason the entity-driven
/// predecessor carried it.
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;

    /// Execute. `arguments` has already been through the re-hydration gate: any ref the tool
    /// was entitled to is now a real value, and any it was not entitled to never arrives —
    /// the call is refused before reaching here.
    fn call(&self, arguments: &Value, cx: &mut ToolCx) -> ToolResult;
}

/// The set of tools available for a run. Ordered so the schema handed to a model is stable
/// between turns, which keeps prompt caching effective and diffs readable.
#[derive(Default)]
pub struct Registry {
    tools: BTreeMap<String, Box<dyn Tool>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: Box<dyn Tool>) -> &mut Self {
        self.tools.insert(tool.spec().name, tool);
        self
    }

    pub fn with(mut self, tool: Box<dyn Tool>) -> Self {
        self.register(tool);
        self
    }

    pub fn get(&self, name: &str) -> Option<&dyn Tool> {
        self.tools.get(name).map(|t| t.as_ref())
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        self.tools.values().map(|t| t.spec()).collect()
    }

    pub fn names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Echo;
    impl Tool for Echo {
        fn spec(&self) -> ToolSpec {
            ToolSpec::reader(
                "echo",
                "Repeat the text back.",
                json!({"type": "object", "properties": {"text": {"type": "string"}}}),
            )
        }
        fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
            let text = arguments.get("text").and_then(Value::as_str).unwrap_or("");
            ToolResult::ok(text, Provenance::ToolOutput { tool: "echo".into() })
        }
    }

    #[test]
    fn a_registry_returns_its_tools_in_a_stable_order() {
        let registry = Registry::new().with(Box::new(Echo));
        assert_eq!(registry.names(), vec!["echo".to_string()]);
        assert_eq!(registry.specs().len(), 1);
    }

    #[test]
    fn a_reader_tool_declares_that_it_resolves_nothing() {
        let spec = Echo.spec();
        assert!(spec.may_resolve.is_empty());
        assert_eq!(spec.risk, Risk::Safe);
        assert!(!spec.requires_confirmation);
    }

    #[test]
    fn a_tools_result_carries_its_own_provenance() {
        let registry = Registry::new().with(Box::new(Echo));
        let mut cx = ToolCx::new(std::path::Path::new("."));
        let result = registry
            .get("echo")
            .unwrap()
            .call(&json!({"text": "hello"}), &mut cx);
        assert_eq!(result.content, "hello");
        assert!(!result.provenance.is_authoritative(), "tool output never carries authority");
    }
}
