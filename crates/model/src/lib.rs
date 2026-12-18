//! # cipher-model
//!
//! Adapters for the providers CIPHER can drive. The trait they implement
//! ([`cipher_core::model::ModelProvider`]) lives in the core, not here, and that placement is
//! the architectural claim: **the model is the replaceable part.** A provider receives a
//! [`ModelRequest`](cipher_core::model::ModelRequest) that has already been through the
//! boundary and cannot reach the vault, the capability store or the tools. Swapping Ollama for
//! Anthropic changes which weights answer; it changes nothing about what they are allowed to
//! see.
//!
//! Three wire formats, because there are three and pretending otherwise leaks into the design:
//! Ollama nests tool arguments as an object, OpenAI sends them as a JSON *string*, and
//! Anthropic models a turn as a list of content blocks with tool results coming back as user
//! messages. Each adapter owns its own translation.

pub mod anthropic;
pub mod demo;
pub mod keys;
pub mod ollama;
pub mod openai;
pub mod presets;
pub mod prompted;
pub mod vertex;

use cipher_core::model::ModelProvider;

pub use anthropic::Anthropic;
pub use demo::Demo;
pub use ollama::Ollama;
pub use openai::OpenAiCompatible;
pub use vertex::Vertex;
pub use presets::{Group, Preset, PRESETS};

/// Where Ollama is listening. Honours `OLLAMA_HOST`, the variable Ollama itself reads, so a
/// model served from another machine on the network works the same way it does for the
/// `ollama` command. Accepts `host:port` or a full URL.
pub fn ollama_host() -> String {
    normalize_ollama_host(std::env::var("OLLAMA_HOST").ok().as_deref())
}

/// The pure part of [`ollama_host`], so it can be tested without touching the environment.
///
/// `OLLAMA_HOST` is often set to `0.0.0.0:11434` — a *bind* address, telling the server to
/// listen on every interface. As a destination that means "this machine", which is how the
/// `ollama` client reads it too; connecting to `0.0.0.0` literally fails on Windows. So the
/// unspecified addresses are mapped to loopback here.
pub fn normalize_ollama_host(raw: Option<&str>) -> String {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return "http://localhost:11434".into();
    };
    let raw = raw.trim_end_matches('/');
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => (scheme, rest),
        None => ("http", raw),
    };
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').unwrap_or((v6, ""));
        (format!("[{h}]"), tail.strip_prefix(':').map(str::to_string))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), Some(p.to_string())),
            _ => (rest.to_string(), None),
        }
    };
    let host = match host.as_str() {
        "0.0.0.0" | "[::]" | "" => "127.0.0.1".to_string(),
        _ => host,
    };
    let port = port.unwrap_or_else(|| "11434".into());
    format!("{scheme}://{host}:{port}")
}

/// Which provider to use, as the CLI and config name them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// On-device. The default, and the only one that needs no account.
    Ollama { host: String, model: String },
    /// Anything speaking the OpenAI chat-completions format: OpenAI itself, the free-tier
    /// clouds, local servers (LM Studio, llama.cpp, vLLM) and custom endpoints.
    OpenAi {
        /// The preset id, which is also the name its key is stored under.
        provider: String,
        base: String,
        model: String,
        /// `None`: no key is needed (a local server).
        key_env: Option<String>,
        /// Treated as this device: a local preset whose base URL is loopback.
        on_device: bool,
    },
    Anthropic { model: String, key_env: String },
    /// Gemini on Google Cloud Vertex AI, with an API key.
    Vertex { base: String, model: String, key_env: String },
    /// The scripted stand-in in [`demo`]: no model, no network, no key. For trying and testing
    /// the harness; never mistaken for AI (every reply says what it is).
    Demo,
}

/// A base URL the owner typed. Plain `http` is accepted only on loopback: a key sent over it
/// to anywhere else travels in the clear.
pub fn check_base_url(raw: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/').to_string();
    if url.starts_with("https://") || (url.starts_with("http://") && ollama::is_loopback(&url)) {
        if url.len() > "https://".len() {
            return Ok(url);
        }
    }
    Err(format!(
        "'{raw}' is not a usable base URL: give https://host/path, or http:// only for this \
         machine (127.0.0.1 or localhost)"
    ))
}

impl Choice {
    /// Local-first: with nothing configured, CIPHER talks to a model on this machine.
    pub fn default_local() -> Self {
        Choice::Ollama {
            host: ollama_host(),
            model: "qwen2.5-coder:7b".into(),
        }
    }

    /// Parse the `--model` shorthand: a provider id, optionally with a model after the first
    /// colon — `ollama`, `ollama:llama3.1`, `groq:llama-3.3-70b-versatile`,
    /// `openrouter:meta-llama/llama-3.3-70b-instruct:free` (later colons belong to the model).
    pub fn parse(spec: &str) -> Result<Self, String> {
        Self::parse_with_base(spec, None)
    }

    /// [`Choice::parse`], with a base URL overriding the preset's — required for `custom`, and
    /// how a local server on another port is reached.
    pub fn parse_with_base(spec: &str, base: Option<&str>) -> Result<Self, String> {
        let (kind, rest) = spec.split_once(':').unwrap_or((spec, ""));
        let Some(p) = presets::preset(presets::canonical(kind)) else {
            let known: Vec<&str> = presets::PRESETS.iter().map(|p| p.id).collect();
            return Err(format!(
                "unknown model '{kind}'. Try one of: {} (optionally with a model name, e.g. \
                 ollama:llama3.1)",
                known.join(", ")
            ));
        };
        let model = if rest.is_empty() { p.default_model.to_string() } else { rest.to_string() };
        let model = presets::replacement_model(p.id, &model).unwrap_or(&model).to_string();
        let base = base.map(check_base_url).transpose()?;
        match p.wire {
            presets::Wire::Demo => Ok(Choice::Demo),
            presets::Wire::Ollama => Ok(Choice::Ollama {
                host: base.unwrap_or_else(ollama_host),
                model,
            }),
            presets::Wire::Vertex => Ok(Choice::Vertex {
                base: base.unwrap_or_else(|| p.base.to_string()),
                model,
                key_env: p.key_env.unwrap_or_default().into(),
            }),
            presets::Wire::Anthropic => {
                if base.is_some() {
                    return Err("--base-url is for OpenAI-compatible providers".into());
                }
                Ok(Choice::Anthropic { model, key_env: p.key_env.unwrap_or_default().into() })
            }
            presets::Wire::OpenAi => {
                let base = match (base, p.base) {
                    (Some(b), _) => b,
                    (None, b) if !b.is_empty() => b.to_string(),
                    (None, _) => {
                        return Err(format!(
                            "{} needs a base URL: --base-url https://your-endpoint/v1",
                            p.label
                        ))
                    }
                };
                if model.is_empty() {
                    return Err(format!("{} needs a model name: --model {}:<model>", p.label, p.id));
                }
                let on_device = p.on_device && ollama::is_loopback(&base);
                Ok(Choice::OpenAi {
                    provider: p.id.into(),
                    base,
                    model,
                    key_env: p.key_env.map(String::from),
                    on_device,
                })
            }
        }
    }

    /// The preset this choice came from.
    pub fn provider_id(&self) -> &str {
        match self {
            Choice::Ollama { .. } => "ollama",
            Choice::OpenAi { provider, .. } => provider,
            Choice::Anthropic { .. } => "anthropic",
            Choice::Vertex { .. } => "vertex",
            Choice::Demo => "demo",
        }
    }

    /// The model name within the provider.
    pub fn model_name(&self) -> &str {
        match self {
            Choice::Ollama { model, .. }
            | Choice::OpenAi { model, .. }
            | Choice::Anthropic { model, .. }
            | Choice::Vertex { model, .. } => model,
            Choice::Demo => "demo",
        }
    }

    /// The spec that [`Choice::parse_with_base`] turns back into this choice.
    pub fn spec(&self) -> String {
        match self {
            Choice::Demo => "demo".into(),
            other => format!("{}:{}", other.provider_id(), other.model_name()),
        }
    }

    /// Whether a key is needed and, if so, where it would come from — never the key itself.
    pub fn key_status(&self) -> KeyStatus {
        let (provider, env) = match self {
            Choice::OpenAi { provider, key_env: Some(env), .. } => (provider.as_str(), env.as_str()),
            Choice::Anthropic { key_env, .. } => ("anthropic", key_env.as_str()),
            Choice::Vertex { key_env, .. } => ("vertex", key_env.as_str()),
            _ => return KeyStatus::NotNeeded,
        };
        match keys::status(provider, Some(env)) {
            Some(source) => KeyStatus::Present(source),
            None => KeyStatus::Missing { provider: provider.to_string(), env: env.to_string() },
        }
    }

    /// Build the provider, reporting a missing key as a plain instruction rather than a panic.
    pub fn build(&self) -> Result<Box<dyn ModelProvider>, String> {
        self.build_with_key(None)
    }

    /// Build with a one-shot key override. The override exists for the profile connection check:
    /// it is held only by this call and is never written to preferences or sent over IPC again.
    pub fn build_with_key(&self, override_key: Option<&str>) -> Result<Box<dyn ModelProvider>, String> {
        let key_for = |provider: &str, env: &str| {
            override_key.map(str::to_string).or_else(|| keys::get(provider, Some(env)).map(|(key, _)| key)).ok_or_else(|| {
                let label = presets::preset(provider).map(|p| p.label).unwrap_or(provider);
                format!(
                    "no API key for {label}: add one in the app (Settings → API keys), run \
                     `cipher models set-key {provider}`, or set {env}"
                )
            })
        };
        match self {
            Choice::Ollama { host, model } => Ok(Box::new(prompted::Fallback::new(Box::new(
                Ollama::new(host.clone(), model.clone()),
            )))),
            Choice::OpenAi { provider, base, model, key_env, on_device } => {
                let key = match key_env {
                    Some(env) => key_for(provider, env)?,
                    None => String::new(),
                };
                // Many free and small models cannot take native tools; the fallback switches
                // such a session to prompted tool calls the first time the provider says so.
                Ok(Box::new(prompted::Fallback::new(Box::new(
                    OpenAiCompatible::new(base.clone(), model.clone(), key)
                        .provider(provider)
                        .local(*on_device),
                ))))
            }
            Choice::Anthropic { model, key_env } => {
                let key = key_for("anthropic", key_env)?;
                Ok(Box::new(Anthropic::new(model.clone(), key)))
            }
            Choice::Vertex { base, model, key_env } => {
                let key = key_for("vertex", key_env)?;
                Ok(Box::new(Vertex::new(base.clone(), model.clone(), key)))
            }
            Choice::Demo => Ok(Box::new(Demo)),
        }
    }

    /// Whether anything leaves this machine when this provider is used.
    pub fn stays_on_device(&self) -> bool {
        match self {
            Choice::Ollama { host, .. } => ollama::is_loopback(host),
            Choice::OpenAi { on_device, .. } => *on_device,
            Choice::Demo => true,
            Choice::Anthropic { .. } | Choice::Vertex { .. } => false,
        }
    }

    pub fn describe(&self) -> String {
        let label = presets::preset(self.provider_id()).map(|p| p.label).unwrap_or("model");
        match self {
            Choice::Demo => "demo — a scripted stand-in, no AI (held to the remote-model rules)".into(),
            Choice::Ollama { model, host } if !ollama::is_loopback(host) => {
                format!("Ollama/{model} at {host} (remote)")
            }
            other if other.stays_on_device() => format!("{label}/{} (on this device)", other.model_name()),
            other => format!("{label}/{} (remote)", other.model_name()),
        }
    }
}

/// The outcome of a real round trip to a model: what [`health_check`] measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// The start of what the model answered.
    pub reply: String,
    pub millis: u128,
}

/// Ask the model one tiny question and wait for the answer: the only honest meaning of
/// "connected". A key that is stored but refused, a server that listens but has no model, a free
/// tier with no capacity left: each fails here, with the provider's own explanation. The request
/// carries nothing from any project — a fixed instruction and a fixed question.
pub fn health_check(choice: &Choice) -> Result<Health, String> {
    health_check_with_key(choice, None)
}

/// Run the fixed connection check with an explicit key, used for adding a named profile before
/// it becomes selectable. No project content is included in the request.
pub fn health_check_with_key(choice: &Choice, key: Option<&str>) -> Result<Health, String> {
    use cipher_core::model::{Message, ModelRequest};
    use cipher_core::policy::Target;
    let provider = choice.build_with_key(key)?;
    let target = if choice.stays_on_device() { Target::LocalModel } else { Target::RemoteModel };
    let mut request = ModelRequest::new("You are answering a connection check. Answer in one word.", target);
    request.messages.push(Message::user("Reply with the single word: OK"));
    let started = std::time::Instant::now();
    let response = provider.complete(&request).map_err(|e| e.to_string())?;
    let reply: String = response.text.trim().chars().take(80).collect();
    if reply.is_empty() && response.calls.is_empty() {
        return Err("the model answered with nothing; try another model".into());
    }
    Ok(Health { reply, millis: started.elapsed().as_millis() })
}

/// Where Anthropic lists the models a key may use.
const ANTHROPIC_MODELS: &str = "https://api.anthropic.com/v1/models";

/// Names that are models, but not ones to chat with: embeddings, speech, images, moderation.
const NOT_CHAT: &[&str] = &[
    "embed", "tts", "whisper", "dall-e", "moderation", "imagen", "veo-", "aqa", "transcribe", "-audio", "realtime",
    "image-generation",
];

/// The models this provider offers to this key, asked of the provider itself: what Ollama has
/// installed, an OpenAI-compatible `/models`, Anthropic's `/v1/models`. Chat models only, as far
/// as a name can tell, sorted. Typing a model name from memory is the commonest way to pick one
/// that was renamed or retired; this is the list that is true today.
///
/// The request carries the key, the way a completion does, and nothing else — no project
/// content — and it is never redirected anywhere.
pub fn list_models(choice: &Choice) -> Result<Vec<String>, String> {
    let key = |provider: &str, env: &str| {
        keys::get(provider, Some(env)).map(|(key, _)| key).ok_or_else(|| {
            let label = presets::preset(provider).map(|p| p.label).unwrap_or(provider);
            format!("no API key for {label} yet")
        })
    };
    let (url, headers): (String, Vec<(&str, String)>) = match choice {
        Choice::Ollama { host, .. } => (format!("{host}/api/tags"), Vec::new()),
        Choice::OpenAi { provider, base, key_env, .. } => {
            let mut headers = Vec::new();
            if let Some(env) = key_env {
                headers.push(("authorization", format!("Bearer {}", key(provider, env)?)));
            }
            (format!("{base}/models"), headers)
        }
        Choice::Anthropic { key_env, .. } => (
            ANTHROPIC_MODELS.to_string(),
            vec![("x-api-key", key("anthropic", key_env)?), ("anthropic-version", anthropic::VERSION.to_string())],
        ),
        Choice::Vertex { .. } => {
            return Err(format!("Vertex AI does not list its models to an API key: type the model name, e.g. {}", presets::GEMINI_DEFAULT_MODEL))
        }
        Choice::Demo => return Ok(vec!["demo".into()]),
    };
    let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let body = http::get(&url, &headers, 20).map_err(|e| e.to_string())?;
    Ok(model_names(&body))
}

/// The model to use from a provider's listing, so nobody has to know model names: the preset's
/// default when the key can use it, else the first name matching what each provider calls its
/// fast general model, else the default anyway (and the connection check will say if it is gone).
pub fn pick_model(provider: &str, available: &[String]) -> String {
    let default = presets::preset(provider).map(|p| p.default_model).unwrap_or_default();
    if available.iter().any(|m| m == default) || available.is_empty() {
        return default.to_string();
    }
    let usable = |m: &&String| !["preview", "image", "live", "tts", "computer-use", "research", "exp"].iter().any(|w| m.contains(w));
    const PREFER: &[&str] = &["flash-lite", "flash", "mini", "haiku", "sonnet", "versatile", "small", "chat", "instruct"];
    for word in PREFER {
        if let Some(m) = available.iter().filter(usable).filter(|m| m.contains(word)).max() {
            return m.clone();
        }
    }
    available.iter().find(|m| usable(m)).cloned().unwrap_or_else(|| default.to_string())
}

/// Models on the same key that are more capable than the one picked, best first, so a paid key is
/// not left on the fast default without anyone saying so. Names only; no plan is guessed.
pub fn upgrades(picked: &str, available: &[String]) -> Vec<String> {
    let usable = |m: &&String| !["preview", "image", "live", "tts", "computer-use", "research", "exp", "embedding", "imagen", "veo", "aqa"].iter().any(|w| m.contains(w));
    // Whole words only: "gemini" contains "mini".
    let rank = |m: &str| {
        let has = |w: &str| m.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| part == w);
        if has("pro") || has("opus") { 0 } else if has("lite") || has("mini") || has("small") || has("haiku") { 3 } else if has("flash") || has("sonnet") { 1 } else { 2 }
    };
    let floor = rank(picked);
    let mut better: Vec<&String> = available.iter().filter(usable).filter(|m| m.as_str() != picked && rank(m) < floor).collect();
    better.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| b.cmp(a)));
    better.into_iter().take(4).cloned().collect()
}

/// The stronger models to offer after a key connects. Where the provider lists what the key can use
/// that is the list; where it does not (Vertex AI with an API key), the likely names are each
/// asked one fixed question, and only those that answer are offered: never a guess.
fn offered_upgrades(provider: &str, picked: &str, available: &[String]) -> Vec<String> {
    if !available.is_empty() {
        return upgrades(picked, available);
    }
    let mut out = Vec::new();
    if let Some(stem) = picked.strip_suffix("-flash-lite") {
        for name in [format!("{stem}-pro"), format!("{stem}-flash")] {
            if let Ok(choice) = Choice::parse(&format!("{provider}:{name}")) {
                if crate::health_check(&choice).is_ok() {
                    out.push(name);
                }
            }
        }
    }
    out
}

/// Paste any key, and the rest happens: recognise the provider from the key's shape, store it,
/// ask the provider which models the key may use, pick one, and prove it answers (following a
/// retired model's named successor). Only the providers the shape names are tried — a key is
/// never sent to a provider that did not issue it — and a failed try puts back the key stored
/// before. A key of no known shape returns `{ask: [...]}` so the owner can say which provider.
/// Shared by the desktop app and the console, so both connect a key the same way.
pub fn connect_any_key(key: &str, provider: Option<&str>) -> Result<serde_json::Value, String> {
    let provider = provider.map(str::to_string);
        let key = keys::validate(key)?.to_string();
        // With the store shut out, what was stored before cannot be read back, so a failed try
        // could not be undone: refuse to store anything at all.
        let shut_out = std::env::var_os("CIPHER_NO_CREDENTIAL_STORE").is_some();
        let order: Vec<&'static str> = match provider.as_deref().and_then(crate::presets::preset) {
            Some(p) => vec![p.id],
            None => match keys::candidates(&key) {
                Some(c) => c,
                None => {
                    let ask: Vec<serde_json::Value> = crate::presets::PRESETS
                        .iter()
                        .filter(|p| p.key_env.is_some() && p.id != "custom")
                        .map(|p| serde_json::json!({"provider": p.id, "label": p.label}))
                        .collect();
                    return Ok(serde_json::json!({"ask": ask}));
                }
            },
        };
        if shut_out {
            return Err("the credential store is shut out (CIPHER_NO_CREDENTIAL_STORE), so no key can be stored".into());
        }
        let mut failures = Vec::new();
        for id in order {
            let p = crate::presets::preset(id).ok_or("unknown provider")?;
            if let Some(env) = p.key_env.filter(|env| std::env::var(env).is_ok_and(|v| !v.trim().is_empty())) {
                failures.push(format!("{}: {env} is set and takes precedence over a pasted key; unset it first", p.label));
                continue;
            }
            let before = keys::get(p.id, None).map(|(k, _)| zeroize::Zeroizing::new(k));
            keys::set(p.id, &key)?;
            let tried = (|| {
                let available = crate::list_models(&Choice::parse(p.id)?).unwrap_or_default();
                let mut model = crate::pick_model(p.id, &available);
                let mut choice = Choice::parse(&format!("{}:{model}", p.id))?;
                let health = match crate::health_check(&choice) {
                    Ok(h) => h,
                    // A retired model whose successor the provider names: take the successor.
                    Err(e) => match crate::successor(&e) {
                        Some(next) => {
                            model = next;
                            choice = Choice::parse(&format!("{}:{model}", p.id))?;
                            crate::health_check(&choice)?
                        }
                        None => return Err(e),
                    },
                };
                Ok::<_, String>(serde_json::json!({"provider": p.id, "label": p.label, "model": model, "spec": choice.spec(),
                    "millis": health.millis as u64, "upgrades": offered_upgrades(p.id, &model, &available), "models": available}))
            })();
            match tried {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let _ = match &before {
                        Some(old) => keys::set(p.id, old),
                        None => keys::remove(p.id).map(|_| ()),
                    };
                    failures.push(format!("{}: {e}", p.label));
                }
            }
        }
        Err(failures.join("\n"))
    }

/// JSON as small models actually write it: wrapped in a code fence, with single quotes, trailing
/// commas, or Python's `True`/`False`/`None`. Strict JSON first; then one careful repair pass that
/// only rewrites outside of strings. `None` if even that does not parse — the call is then kept
/// as unparsed, and the model is told.
pub fn lenient_json(raw: &str) -> Option<serde_json::Value> {
    if let Ok(v) = serde_json::from_str(raw) {
        return Some(v);
    }
    let mut text = raw.trim();
    if let Some(rest) = text.strip_prefix("```") {
        text = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic()).trim();
        text = text.strip_suffix("```").unwrap_or(text).trim();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            // A string: copied as is, its quotes made double, inner double quotes escaped.
            let quote = c;
            out.push('"');
            i += 1;
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    if chars[i + 1] == '\'' { out.push('\''); } else { out.push('\\'); out.push(chars[i + 1]); }
                    i += 2;
                    continue;
                }
                if chars[i] == '"' && quote == '\'' { out.push_str("\\\""); } else { out.push(chars[i]); }
                i += 1;
            }
            out.push('"');
            i += 1;
            continue;
        }
        if c == ',' {
            // A trailing comma before a closing bracket is dropped.
            let next = chars[i + 1..].iter().find(|c| !c.is_whitespace());
            if matches!(next, Some('}') | Some(']')) { i += 1; continue; }
        }
        let rest: String = chars[i..chars.len().min(i + 5)].iter().collect();
        let word_start = i == 0 || !chars[i - 1].is_alphanumeric();
        let mut replaced = false;
        for (py, js) in [("True", "true"), ("False", "false"), ("None", "null")] {
            let end = i + py.len();
            if word_start && rest.starts_with(py) && chars.get(end).map_or(true, |c| !c.is_alphanumeric()) {
                out.push_str(js);
                i = end;
                replaced = true;
                break;
            }
        }
        if !replaced {
            out.push(c);
            i += 1;
        }
    }
    serde_json::from_str(&out).ok()
}

/// The model a provider names as the successor of a retired one, from its error ("…is no longer
/// available… use models/gemini-3.5-flash-lite"). `None` when the error names none.
pub fn successor(error: &str) -> Option<String> {
    let lower = error.to_ascii_lowercase();
    if !(lower.contains("no longer") || lower.contains("deprecated") || lower.contains("retired") || lower.contains("not found")) {
        return None;
    }
    let at = lower.find("use models/").map(|i| i + "use models/".len())?;
    let name: String = error[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')).collect();
    let name = name.trim_end_matches('.').to_string();
    (!name.is_empty()).then_some(name)
}

/// The model names in a listing: `data[].id` (OpenAI, Anthropic, most others) or
/// `models[].name` (Ollama). Google's ids come as `models/gemini-…`; the prefix is dropped,
/// because the chat endpoint takes the bare name.
fn model_names(body: &serde_json::Value) -> Vec<String> {
    let items = body.get("data").or_else(|| body.get("models")).and_then(|v| v.as_array());
    let mut names: Vec<String> = items
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("id").or_else(|| m.get("name")).and_then(|v| v.as_str()))
        .map(|id| id.strip_prefix("models/").unwrap_or(id).to_string())
        .filter(|id| !id.is_empty() && !NOT_CHAT.iter().any(|w| id.to_ascii_lowercase().contains(w)))
        .collect();
    names.sort();
    names.dedup();
    names.truncate(1000);
    names
}

/// Whether a provider has the key it needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    NotNeeded,
    Present(keys::Source),
    Missing { provider: String, env: String },
}

/// Shared HTTP plumbing. Kept in one place so a timeout or a header is not configured three
/// slightly different ways.
pub(crate) mod http {
    use cipher_core::model::ModelError;
    use serde_json::Value;

    /// How many times a request is sent when the provider says "not now" (429) or has a passing
    /// failure of its own (502, 503, 504). Free tiers rate-limit often; giving up on the first
    /// 429 would make them look broken.
    pub const ATTEMPTS: u32 = 3;
    /// The longest a provider's `Retry-After` is honoured, in seconds. Longer than this and the
    /// owner hears about it instead of watching a frozen run.
    pub const MAX_WAIT_SECS: u64 = 20;

    /// The wait before retry `attempt` (1-based): the provider's `Retry-After` when it gave one,
    /// else exponential backoff (1 s, 2 s, 4 s), capped.
    pub fn backoff(attempt: u32, retry_after: Option<u64>) -> std::time::Duration {
        let secs = retry_after.unwrap_or(1u64 << (attempt - 1).min(5)).min(MAX_WAIT_SECS);
        std::time::Duration::from_secs(secs)
    }

    fn retryable(code: u16) -> bool {
        matches!(code, 429 | 502 | 503 | 504)
    }

    pub fn post(
        url: &str,
        headers: &[(&str, &str)],
        body: &Value,
        timeout_secs: u64,
    ) -> Result<Value, ModelError> {
        post_with(url, headers, body, timeout_secs, std::thread::sleep)
    }

    /// A GET, under the same rules as [`post`]: no redirects (a key must not follow one), the
    /// provider's own explanation kept on an error status. Not retried: a listing is asked for
    /// by a person who is looking, and will ask again.
    pub fn get(url: &str, headers: &[(&str, &str)], timeout_secs: u64) -> Result<Value, ModelError> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .build();
        let mut request = agent.get(url);
        for (name, value) in headers {
            request = request.set(name, value);
        }
        match request.call() {
            Ok(response) if response.status() >= 300 => {
                Err(ModelError::Protocol(format!("HTTP {}: the provider redirected the request; it was not followed", response.status())))
            }
            Ok(response) => response.into_json::<Value>().map_err(|e| ModelError::Protocol(e.to_string())),
            Err(ureq::Error::Status(code, response)) => {
                let detail = response.into_string().unwrap_or_default().chars().take(4000).collect::<String>();
                Err(ModelError::Protocol(format!("HTTP {code}: {detail}")))
            }
            Err(e) => Err(ModelError::Unreachable(e.to_string())),
        }
    }

    /// [`post`] with the sleep injectable, so the retry policy is testable without waiting.
    pub fn post_with(
        url: &str,
        headers: &[(&str, &str)],
        body: &Value,
        timeout_secs: u64,
        sleep: impl Fn(std::time::Duration),
    ) -> Result<Value, ModelError> {
        // No redirects: an API call has no reason to be sent elsewhere, and a key in a header
        // ureq does not know is secret (Anthropic's `x-api-key`) would follow it.
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .build();
        let mut attempt = 1;
        loop {
            let mut request = agent.post(url).set("content-type", "application/json");
            for (name, value) in headers {
                request = request.set(name, value);
            }
            match request.send_json(body) {
                Ok(response) => {
                    return response.into_json::<Value>().map_err(|e| ModelError::Protocol(e.to_string()))
                }
                Err(ureq::Error::Status(code, response)) if retryable(code) && attempt < ATTEMPTS => {
                    let wait = response.header("retry-after").and_then(|v| v.trim().parse::<u64>().ok());
                    // A provider that asks for a long wait is told no: report it now.
                    if wait.is_some_and(|w| w > MAX_WAIT_SECS) {
                        let detail = response.into_string().unwrap_or_default().chars().take(4000).collect::<String>();
                        return Err(ModelError::Protocol(format!("HTTP {code}: {detail}")));
                    }
                    sleep(backoff(attempt, wait));
                    attempt += 1;
                }
                // A 4xx/5xx carries the provider's own explanation, which is usually the actual
                // problem (bad key, unknown model, context too long). Surfacing the status alone
                // would throw away the only useful part.
                Err(ureq::Error::Status(code, response)) => {
                    let detail = response.into_string().unwrap_or_default();
                    let detail = detail.chars().take(4000).collect::<String>();
                    return Err(ModelError::Protocol(format!("HTTP {code}: {detail}")));
                }
                Err(e) => return Err(ModelError::Unreachable(e.to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_as_small_models_write_it_is_repaired() {
        let v = lenient_json("```json\n{'path': 'a.py', 'recursive': True, 'limit': None,}\n```").unwrap();
        assert_eq!(v, serde_json::json!({"path": "a.py", "recursive": true, "limit": null}));
        // Words inside strings are left alone, and so are double quotes inside single ones.
        let v = lenient_json("{'content': 'say \"True\" or None', 'n': [1, 2,]}").unwrap();
        assert_eq!(v["content"], "say \"True\" or None");
        assert_eq!(v["n"], serde_json::json!([1, 2]));
        assert!(lenient_json("{path: broken").is_none());
    }

    #[test]
    fn a_retired_models_named_successor_is_found() {
        let said = "the provider does not know this model (HTTP 404). It said: This model models/gemini-2.5-flash is no longer available to new users. Please update your code to use models/gemini-3.5-flash-lite for the latest features.";
        assert_eq!(successor(said).as_deref(), Some("gemini-3.5-flash-lite"));
        assert_eq!(successor("HTTP 401: invalid key"), None);
    }

    #[test]
    fn stronger_models_are_offered_best_first_and_never_the_one_picked() {
        let have = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let all = have(&["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3.5-pro", "gemini-3.1-pro", "gemini-3.5-pro-preview", "gemini-3-pro-image", "text-embedding-004"]);
        assert_eq!(upgrades("gemini-3.5-flash-lite", &all), ["gemini-3.5-pro", "gemini-3.1-pro", "gemini-3.5-flash"]);
        assert!(upgrades("gemini-3.5-pro", &all).is_empty());
        assert!(upgrades("gemini-3.5-flash-lite", &have(&["gemini-3.5-flash-lite"])).is_empty());
    }

    #[test]
    fn a_model_is_picked_from_what_the_key_can_use() {
        let have = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pick_model("gemini", &have(&["gemini-2.5-pro", "gemini-3.5-flash-lite"])), "gemini-3.5-flash-lite");
        // The default is gone: the newest fast general model, never a preview or an image model.
        assert_eq!(
            pick_model("gemini", &have(&["gemini-3.1-flash-lite", "gemini-3.6-flash-lite", "gemini-3.7-flash-lite-preview", "gemini-3-pro-image"])),
            "gemini-3.6-flash-lite"
        );
        assert_eq!(pick_model("groq", &have(&["whisper-large", "llama-3.3-70b-versatile", "llama-3.1-8b-instant"])), "llama-3.3-70b-versatile");
        assert_eq!(pick_model("openai", &[]), presets::preset("openai").unwrap().default_model);
    }

    #[test]
    fn the_default_is_a_model_on_this_device() {
        assert!(matches!(Choice::default_local(), Choice::Ollama { .. }));
        let local = Choice::Ollama { host: normalize_ollama_host(None), model: "m".into() };
        assert!(local.describe().contains("on this device"));
        let lan = Choice::Ollama { host: "http://10.0.0.5:11434".into(), model: "m".into() };
        assert!(lan.describe().contains("remote"), "{}", lan.describe());
    }

    #[test]
    fn a_bare_provider_name_picks_a_sensible_model() {
        match Choice::parse("ollama").unwrap() {
            Choice::Ollama { model, .. } => assert_eq!(model, "qwen2.5-coder:7b"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ollama_host_is_read_the_way_ollama_itself_reads_it() {
        let cases = [
            (None, "http://localhost:11434"),
            (Some(""), "http://localhost:11434"),
            (Some("0.0.0.0:11434"), "http://127.0.0.1:11434"),
            (Some("0.0.0.0"), "http://127.0.0.1:11434"),
            (Some("[::]:11434"), "http://127.0.0.1:11434"),
            (Some("192.168.1.20"), "http://192.168.1.20:11434"),
            (Some("pi.tailnet.ts.net:8080"), "http://pi.tailnet.ts.net:8080"),
            (Some("https://ollama.example.com/"), "https://ollama.example.com:11434"),
            (Some("http://[::1]:9000"), "http://[::1]:9000"),
        ];
        for (raw, want) in cases {
            assert_eq!(normalize_ollama_host(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn a_bind_all_ollama_host_still_counts_as_this_device() {
        assert!(ollama::is_loopback(&normalize_ollama_host(Some("0.0.0.0:11434"))));
    }

    #[test]
    fn a_model_name_after_the_colon_is_used() {
        match Choice::parse("openai:gpt-4o-mini").unwrap() {
            Choice::OpenAi { model, .. } => assert_eq!(model, "gpt-4o-mini"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn retired_gemini_flash_selections_are_upgraded_without_changing_custom_models() {
        for provider in ["gemini", "google", "vertex"] {
            let choice = Choice::parse(&format!("{provider}:gemini-2.5-flash")).unwrap();
            assert_eq!(choice.model_name(), presets::GEMINI_DEFAULT_MODEL, "{provider}");
        }

        let custom = Choice::parse_with_base("custom:gemini-2.5-flash", Some("https://example.com/v1")).unwrap();
        assert_eq!(custom.model_name(), "gemini-2.5-flash");
    }

    #[test]
    fn deepseek_is_an_openai_compatible_endpoint_not_a_separate_protocol() {
        match Choice::parse("deepseek").unwrap() {
            Choice::OpenAi { base, key_env, .. } => {
                assert!(base.contains("deepseek"));
                assert_eq!(key_env.as_deref(), Some("DEEPSEEK_API_KEY"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unknown_provider_lists_the_ones_that_exist() {
        let err = Choice::parse("gpt5").unwrap_err();
        assert!(err.contains("ollama"), "{err}");
    }

    #[test]
    fn a_missing_api_key_is_an_instruction_not_a_panic() {
        keys::use_mock_store();
        let choice = Choice::OpenAi {
            provider: "cipher-test-provider".into(),
            base: "https://x".into(),
            model: "m".into(),
            key_env: Some("CIPHER_TEST_KEY_THAT_IS_NOT_SET".into()),
            on_device: false,
        };
        // `unwrap_err` would need Debug on Box<dyn ModelProvider>, which a trait object does
        // not carry — match instead of forcing a Debug bound onto the whole trait.
        let err = match choice.build() {
            Err(e) => e,
            Ok(_) => panic!("built a provider with no key present"),
        };
        assert!(err.contains("no API key") && err.contains("CIPHER_TEST_KEY_THAT_IS_NOT_SET"), "{err}");
    }

    #[test]
    fn only_ollama_is_treated_as_local() {
        let local = Choice::Ollama { host: "http://localhost:11434".into(), model: "m".into() };
        assert!(local.build().unwrap().is_local());
        let lan = Choice::Ollama { host: "http://192.168.1.20:11434".into(), model: "m".into() };
        assert!(!lan.build().unwrap().is_local(), "an Ollama on the LAN is not this device");
    }

    #[test]
    fn a_local_openai_compatible_server_counts_as_this_device_and_needs_no_key() {
        let c = Choice::parse("lmstudio:qwen2.5-7b-instruct").unwrap();
        assert!(c.stays_on_device(), "{c:?}");
        assert_eq!(c.key_status(), KeyStatus::NotNeeded);
        let provider = c.build().unwrap();
        assert!(provider.is_local());
        assert!(c.describe().contains("on this device"), "{}", c.describe());
    }

    #[test]
    fn a_local_preset_pointed_off_this_machine_is_remote() {
        let c = Choice::parse_with_base("llamacpp:m", Some("https://gpu-box.example.com/v1")).unwrap();
        assert!(!c.stays_on_device());
        assert!(!c.build().unwrap().is_local());
    }

    #[test]
    fn a_custom_endpoint_is_remote_even_on_loopback() {
        // A loopback address can be a proxy to someone else's servers.
        let c = Choice::parse_with_base("custom:my-model", Some("http://127.0.0.1:4000/v1")).unwrap();
        assert!(!c.stays_on_device());
        assert!(Choice::parse("custom:my-model").unwrap_err().contains("base URL"));
    }

    #[test]
    fn later_colons_belong_to_the_model_name() {
        let c = Choice::parse("openrouter:meta-llama/llama-3.3-70b-instruct:free").unwrap();
        assert_eq!(c.model_name(), "meta-llama/llama-3.3-70b-instruct:free");
        assert_eq!(Choice::parse(&c.spec()).unwrap(), c);
    }

    #[test]
    fn free_tier_presets_are_openai_compatible_and_need_a_key() {
        for id in ["openrouter", "groq", "gemini", "mistral", "cerebras"] {
            match Choice::parse(id).unwrap() {
                Choice::OpenAi { key_env: Some(_), on_device: false, base, .. } => {
                    assert!(base.starts_with("https://"), "{id}");
                }
                other => panic!("{id}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_base_url_must_not_send_a_key_in_the_clear() {
        assert!(check_base_url("http://api.example.com/v1").is_err());
        assert!(check_base_url("ftp://x").is_err());
        assert_eq!(check_base_url("https://api.example.com/v1/").unwrap(), "https://api.example.com/v1");
        assert!(check_base_url("http://localhost:1234/v1").is_ok());
    }

    #[test]
    fn old_names_still_parse() {
        assert!(matches!(Choice::parse("local").unwrap(), Choice::Ollama { .. }));
        assert!(matches!(Choice::parse("claude").unwrap(), Choice::Anthropic { .. }));
    }
}
