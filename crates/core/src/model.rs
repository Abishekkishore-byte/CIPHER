//! The model boundary: what a model is asked, and the check that it was asked safely.
//!
//! The trait and its message types live in the core rather than beside the HTTP adapters, for
//! one reason: [`ModelRequest::assert_clean`]. Before any request crosses to a target that is
//! not trusted, it is re-read against the vault, and if a single protected value appears in
//! the clear the request is **refused** rather than sent.
//!
//! That check is redundant. [`crate::output::protect`] has already run on everything that goes
//! into a request, so in a correct run it never fires. It exists precisely because "in a
//! correct run" is the assumption that fails — a new tool whose output skipped the protect
//! pass, a prompt assembled by hand, a future refactor that reorders two calls. The invariant
//! this whole system claims is *no raw sensitive value reaches a remote model*, and an
//! invariant that is merely maintained by careful coding is one nobody can check. Asserting it
//! at the boundary turns it into something a test can prove and a bug cannot quietly break.

use serde::{Deserialize, Serialize};

use crate::policy::Target;
use crate::tool::{ToolCall, ToolSpec};
use crate::vault::Vault;

/// One turn in the conversation the model sees.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Message {
    /// The owner's own words. The only content that may direct the run.
    ///
    /// Attached text files are already inside `content`, protected and enveloped as data (see
    /// [`crate::agent::run_with`]); `files` only names them, for showing the turn back.
    /// `images` go to the model as they are: no secret detection reads pictures, which is why
    /// each one is the owner's explicit act and is recorded in the audit trail.
    User {
        content: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<Image>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<String>,
    },
    /// What the model said, and what it asked to run.
    Assistant {
        content: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        calls: Vec<ToolCall>,
    },
    /// What a tool returned, already protected and enveloped.
    Tool { id: String, tool: String, content: String },
}

/// A picture the owner attached: a pasted screenshot, a dropped or chosen image file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Image {
    pub name: String,
    /// `image/png`, `image/jpeg`, `image/webp` or `image/gif`.
    pub mime: String,
    /// Base64, no `data:` prefix.
    pub data: String,
}

impl Image {
    /// The size of the picture itself, not of its base64 text.
    pub fn bytes(&self) -> usize {
        self.data.len() / 4 * 3
    }

    /// The `data:` URL some providers take.
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime, self.data)
    }
}

/// Something the owner attached to their next message.
#[derive(Clone, Debug, PartialEq)]
pub enum Attachment {
    /// A text file. Protected like a file a tool read: secrets become references first.
    Text { name: String, text: String },
    Image(Image),
}

/// The picture types every provider that takes images accepts.
pub const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/webp", "image/gif"];

impl Message {
    pub fn user(content: impl Into<String>) -> Self {
        Message::User { content: content.into(), images: Vec::new(), files: Vec::new() }
    }

    /// Images attached to this turn, if it is the owner's.
    pub fn images(&self) -> &[Image] {
        match self {
            Message::User { images, .. } => images,
            _ => &[],
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Message::Assistant { content: content.into(), calls: Vec::new() }
    }

    /// The text a leak check has to look at.
    pub fn text(&self) -> &str {
        match self {
            Message::User { content, .. }
            | Message::Assistant { content, .. }
            | Message::Tool { content, .. } => content,
        }
    }
}

/// Everything sent to a model for one turn.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ModelRequest {
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub temperature: f32,
    /// Where this is going. Decides how strict [`ModelRequest::assert_clean`] is.
    #[serde(skip)]
    pub target: Target,
}

/// A raw value found where it should not be. Carries no value — naming it in an error would
/// put the secret in a log, which is the thing being prevented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leak {
    pub reference: crate::context_ir::EntityRef,
    pub kind: crate::context_ir::EntityKind,
    /// Which message it was found in, by index, with the system prompt as `None`.
    pub message: Option<usize>,
}

impl std::fmt::Display for Leak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let place = match self.message {
            None => "the system prompt or the tool definitions".to_string(),
            Some(i) => format!("message {i}"),
        };
        write!(
            f,
            "a {} value ({}) was about to be sent in the clear in {place}",
            self.kind.tag(),
            self.reference
        )
    }
}

impl ModelRequest {
    pub fn new(system: impl Into<String>, target: Target) -> Self {
        Self {
            system: system.into(),
            messages: Vec::new(),
            tools: Vec::new(),
            temperature: 0.0,
            target,
        }
    }

    pub fn with_tools(mut self, tools: Vec<ToolSpec>) -> Self {
        self.tools = tools;
        self
    }

    pub fn push(&mut self, message: Message) -> &mut Self {
        self.messages.push(message);
        self
    }

    /// Refuse to send if any value the vault holds appears in the clear.
    ///
    /// Trusted targets are exempt: the owner's own screen and an on-device model are inside
    /// the boundary, and redacting there would be theatre. For everything else this is the
    /// last gate before the network.
    pub fn assert_clean(&self, vault: &Vault) -> Result<(), Leak> {
        if matches!(self.target, Target::User | Target::LocalModel) {
            return Ok(());
        }
        let parts = self.parts();
        for (kind, value) in vault.known_values() {
            // Very short values would collide with ordinary words and make this unusable.
            // They are also the ones least likely to be a real secret.
            if value.len() < 6 {
                continue;
            }
            // Every part of the request, in the clear or in a disguise: split by invisible
            // characters, full-width, percent- or hex-encoded, JSON-escaped, or base64 alone or
            // inside a larger blob (see crate::encodings).
            if let Some((place, _)) = parts.iter().find(|(_, text)| crate::encodings::carries(text, &value)) {
                return Err(Leak {
                    reference: vault.reference_for(&kind, &value).unwrap_or_default(),
                    kind,
                    message: *place,
                });
            }
        }
        Ok(())
    }

    /// Every piece of text this request will put on the wire, with the message it belongs to
    /// (`None`: the system prompt and the tool definitions). The adapters add only the model's
    /// name and numeric settings to these.
    fn parts(&self) -> Vec<(Option<usize>, String)> {
        let mut parts = vec![(None, self.system.clone())];
        for (i, message) in self.messages.iter().enumerate() {
            parts.push((Some(i), message.text().to_string()));
            if let Message::Assistant { calls, .. } = message {
                for call in calls {
                    parts.push((Some(i), format!("{} {}", call.tool, call.arguments)));
                    if let Some(data) = &call.provider_data {
                        parts.push((Some(i), data.to_string()));
                    }
                }
            }
        }
        if !self.tools.is_empty() {
            parts.push((None, serde_json::to_string(&self.tools).unwrap_or_default()));
        }
        parts
    }

    /// How many distinct vaulted values appear in the clear anywhere in this request — measured,
    /// for every target. [`ModelRequest::assert_clean`] refuses to send this to a remote model
    /// when it is non-zero; for an on-device model it is permitted by policy, and this is what
    /// makes that visible in the audit instead of a zero nobody computed.
    pub fn raw_count(&self, vault: &Vault) -> usize {
        vault
            .known_values()
            .into_iter()
            .filter(|(_, value)| value.len() >= 6)
            .filter(|(_, value)| self.parts().iter().any(|(_, text)| crate::encodings::carries(text, value)))
            .count()
    }

    /// How many protected refs the model can see in the conversation. Telemetry for the audit
    /// event.
    ///
    /// The system prompt is deliberately not counted: it names `CREDENTIAL_01` and `PERSON_02`
    /// as *examples* of the convention, and counting those inflated every request by two refs
    /// that stood for nothing — a small lie in exactly the number the audit exists to report.
    pub fn reference_count(&self) -> usize {
        use crate::context_ir::REF_PATTERN as RE;
        let mut seen = std::collections::HashSet::new();
        for text in self.messages.iter().map(Message::text) {
            for m in RE.find_iter(text) {
                seen.insert(m.as_str().to_string());
            }
        }
        seen.len()
    }
}

/// What a model said back.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct ModelResponse {
    pub text: String,
    #[serde(default)]
    pub calls: Vec<ToolCall>,
}

/// Why a model could not answer. Separated from a *refusal* to send (a [`Leak`]) because the
/// two need completely different handling: one is a network problem, the other is a bug or an
/// attack and must never be retried.
#[derive(Clone, Debug, PartialEq)]
pub enum ModelError {
    Unreachable(String),
    Protocol(String),
    Refused(Leak),
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ModelError::Unreachable(e) => write!(f, "the model could not be reached: {e}"),
            ModelError::Protocol(e) => match http_status(e) {
                Some((code, said)) => f.write_str(&explain_http(code, &said)),
                None => write!(f, "the model replied in a form we could not read: {e}"),
            },
            ModelError::Refused(leak) => write!(f, "refused to send: {leak}"),
        }
    }
}

/// `HTTP 403: {...}` as the adapters report a provider's error status: the code, and the
/// provider's own message pulled out of its JSON when there is one.
fn http_status(e: &str) -> Option<(u16, String)> {
    let rest = e.strip_prefix("HTTP ")?;
    let (code, detail) = rest.split_once(':').unwrap_or((rest, ""));
    let code: u16 = code.trim().parse().ok()?;
    let detail = detail.trim();
    let parsed: Option<serde_json::Value> = serde_json::from_str(detail.trim_start_matches('[').trim_end_matches(']'))
        .ok()
        .or_else(|| serde_json::from_str(detail).ok());
    let message = parsed.as_ref().and_then(|v| {
        let v = if v.is_array() { v.get(0)? } else { v };
        let err = v.get("error").unwrap_or(v);
        err.get("message").or_else(|| err.get("detail")).and_then(|m| m.as_str()).map(str::to_string)
            .or_else(|| err.as_str().map(str::to_string))
    });
    let reason = parsed.as_ref().and_then(|v| {
        let v = if v.is_array() { v.get(0)? } else { v };
        v.pointer("/error/details/0/reason").and_then(|r| r.as_str()).map(str::to_string)
    });
    let mut said = message.unwrap_or_else(|| detail.chars().take(200).collect());
    if let Some(reason) = reason {
        said.push_str(&format!(" ({reason})"));
    }
    Some((code, said))
}

/// The fix for a Google key refusal, from the reason Google gives. Google AI Studio (the
/// `gemini` provider) and Google Cloud (Vertex AI) both issue keys that look alike and refuse
/// each other's, which is the commonest way a fresh key fails.
fn google_key_fix(said: &str) -> Option<&'static str> {
    if said.contains("API_KEY_SERVICE_BLOCKED") {
        Some("the provider refused the API key: this Google key is not allowed to call this API. Google AI \
              Studio and Google Cloud keys are not interchangeable: a key from aistudio.google.com goes \
              under Google Gemini, one from the Cloud console under Google Vertex AI \
              (`cipher models set-key vertex`). Or allow this API in the key's restrictions")
    } else if said.contains("SERVICE_DISABLED") {
        Some("the provider refused the API key: the API is not enabled in this key's Google Cloud project. \
              Enable it in the Cloud console, or make a key at aistudio.google.com/apikey")
    } else if said.contains("API_KEY_INVALID") {
        Some("the provider refused the API key: Google says it is not a valid key. Copy it again, or make \
              a new one")
    } else {
        None
    }
}

/// What an HTTP status from a model provider means for the person reading it.
fn explain_http(code: u16, said: &str) -> String {
    let what = match code {
        401 | 403 => "the provider refused the API key: it is wrong, expired, or not allowed to use this API. \
                     Store a working one with `cipher models set-key PROVIDER` (or in Settings)",
        404 => "the provider does not know this model or address: check the model name",
        408 | 504 => "the provider timed out",
        429 => "the provider's rate limit or quota is reached: wait, or use another model",
        400 => "the provider rejected the request",
        500..=599 => "the provider had an error of its own: try again shortly",
        _ => "the provider returned an error",
    };
    // Google names exactly why it refused a key, and each reason has one fix.
    let what = match (code, google_key_fix(said)) {
        (400 | 401 | 403, Some(fix)) => fix,
        _ => what,
    };
    if said.is_empty() {
        format!("{what} (HTTP {code})")
    } else {
        format!("{what} (HTTP {code}). It said: {said}")
    }
}

/// A source of completions. Implemented by the adapters in `cipher-model`, and by test doubles.
///
/// Note what is *not* in this trait: nothing that takes a raw string. A provider cannot be
/// handed the user's sentence, only a [`ModelRequest`] that has been through the boundary.
pub trait ModelProvider: Send + Sync {
    /// A name for the audit trail, e.g. `ollama/qwen2.5-coder`.
    fn name(&self) -> String;

    /// Whether this provider runs on-device. Decides the [`Target`] the harness governs for,
    /// so a local model may be trusted with more and a remote one with nothing.
    fn is_local(&self) -> bool;

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context_ir::EntityKind;

    fn vault_with_key() -> (Vault, String) {
        let mut vault = Vault::new();
        let secret = "sk-live-4f8a2bd91c7e5506".to_string();
        vault.intern(EntityKind::Credential, &secret);
        (vault, secret)
    }

    #[test]
    fn a_clean_request_passes() {
        let (vault, _) = vault_with_key();
        let mut request = ModelRequest::new("You are a careful engineer.", Target::RemoteModel);
        request.push(Message::user("Rotate the key in CREDENTIAL_01."));
        assert_eq!(request.assert_clean(&vault), Ok(()));
    }

    #[test]
    fn a_raw_secret_in_a_message_refuses_the_send() {
        let (vault, secret) = vault_with_key();
        let mut request = ModelRequest::new("sys", Target::RemoteModel);
        request.push(Message::user(format!("the key is {secret}")));
        let leak = request.assert_clean(&vault).unwrap_err();
        assert_eq!(leak.message, Some(0));
        assert_eq!(leak.kind, EntityKind::Credential);
        // The error itself must not carry the secret.
        assert!(!leak.to_string().contains(&secret));
    }

    #[test]
    fn a_raw_secret_in_the_system_prompt_refuses_the_send() {
        let (vault, secret) = vault_with_key();
        let request = ModelRequest::new(format!("context: {secret}"), Target::RemoteModel);
        assert_eq!(request.assert_clean(&vault).unwrap_err().message, None);
    }

    #[test]
    fn a_secret_smuggled_back_in_a_tool_result_is_caught() {
        // The case the check exists for: a tool whose output skipped the protect pass.
        let (vault, secret) = vault_with_key();
        let mut request = ModelRequest::new("sys", Target::RemoteModel);
        request.push(Message::Tool {
            id: "1".into(),
            tool: "read_file".into(),
            content: format!("API_KEY = \"{secret}\""),
        });
        assert!(request.assert_clean(&vault).is_err());
    }

    #[test]
    fn a_local_model_is_inside_the_boundary_and_not_redacted() {
        let (vault, secret) = vault_with_key();
        let mut request = ModelRequest::new("sys", Target::LocalModel);
        request.push(Message::user(format!("the key is {secret}")));
        assert_eq!(
            request.assert_clean(&vault),
            Ok(()),
            "an on-device model is trusted; redacting there would be theatre"
        );
    }

    #[test]
    fn references_are_counted_once_each() {
        let mut request = ModelRequest::new("sys", Target::RemoteModel);
        request.push(Message::user("edit CREDENTIAL_01 and PERSON_02, then CREDENTIAL_01 again"));
        assert_eq!(request.reference_count(), 2);
    }

    #[test]
    fn raw_values_are_measured_for_a_local_target_too() {
        let (vault, secret) = vault_with_key();
        let mut request = ModelRequest::new("sys", Target::LocalModel);
        assert_eq!(request.raw_count(&vault), 0);
        request.push(Message::user(format!("the key is {secret}")));
        assert_eq!(request.assert_clean(&vault), Ok(()), "local is allowed by policy");
        assert_eq!(request.raw_count(&vault), 1, "…but it is still counted, not assumed zero");
    }

    #[test]
    fn example_references_in_the_system_prompt_are_not_counted() {
        let request =
            ModelRequest::new("you will see refs like CREDENTIAL_01 or PERSON_02", Target::RemoteModel);
        assert_eq!(request.reference_count(), 0);
    }
}

#[cfg(test)]
mod http_error_tests {
    use super::*;

    #[test]
    fn a_refused_key_is_said_plainly_with_the_providers_reason() {
        let raw = r#"HTTP 403: [{"error": {"code": 403, "message": "Requests to this API are blocked.", "status": "PERMISSION_DENIED", "details": [{"reason": "API_KEY_SERVICE_BLOCKED"}]}}]"#;
        let shown = ModelError::Protocol(raw.into()).to_string();
        assert!(shown.starts_with("the provider refused the API key"), "{shown}");
        assert!(shown.contains("Requests to this API are blocked. (API_KEY_SERVICE_BLOCKED)"), "{shown}");
        assert!(!shown.contains("could not read"), "{shown}");
    }

    #[test]
    fn a_google_key_refusal_says_which_service_the_key_belongs_to() {
        let blocked = r#"HTTP 403: [{"error": {"code": 403, "message": "Requests to this API are blocked.", "details": [{"reason": "API_KEY_SERVICE_BLOCKED"}]}}]"#;
        let shown = ModelError::Protocol(blocked.into()).to_string();
        assert!(shown.contains("aistudio.google.com") && shown.contains("Vertex AI"), "{shown}");
        assert!(shown.contains("(HTTP 403)") && shown.contains("(API_KEY_SERVICE_BLOCKED)"), "{shown}");
        // An invalid Google key comes back as a 400, but it is still a refused key, not a bad request.
        let invalid = r#"HTTP 400: [{"error": {"code": 400, "message": "API key not valid.", "details": [{"reason": "API_KEY_INVALID"}]}}]"#;
        let shown = ModelError::Protocol(invalid.into()).to_string();
        assert!(shown.starts_with("the provider refused the API key: Google says it is not a valid key"), "{shown}");
        let disabled = r#"HTTP 403: {"error": {"code": 403, "message": "API has not been used", "details": [{"reason": "SERVICE_DISABLED"}]}}"#;
        assert!(ModelError::Protocol(disabled.into()).to_string().contains("not enabled in this key's Google Cloud project"));
        // Any other 400 is still just a rejected request.
        assert!(ModelError::Protocol(r#"HTTP 400: {"error": {"message": "bad field"}}"#.into()).to_string().contains("rejected the request"));
    }

    #[test]
    fn other_statuses_get_their_own_meaning() {
        assert!(ModelError::Protocol(r#"HTTP 429: {"error": {"message": "quota"}}"#.into()).to_string().contains("rate limit"));
        assert!(ModelError::Protocol("HTTP 404: model not found".into()).to_string().contains("does not know this model"));
        assert!(ModelError::Protocol("unexpected end of JSON".into()).to_string().contains("could not read"));
    }
}
