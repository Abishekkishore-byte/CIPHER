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
pub mod ollama;
pub mod openai;

use cipher_core::model::ModelProvider;

pub use anthropic::Anthropic;
pub use demo::Demo;
pub use ollama::Ollama;
pub use openai::OpenAiCompatible;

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
    OpenAi { base: String, model: String, key_env: String },
    Anthropic { model: String, key_env: String },
    /// The scripted stand-in in [`demo`]: no model, no network, no key. For trying and testing
    /// the harness; never mistaken for AI (every reply says what it is).
    Demo,
}

impl Choice {
    /// Local-first: with nothing configured, CIPHER talks to a model on this machine.
    pub fn default_local() -> Self {
        Choice::Ollama {
            host: ollama_host(),
            model: "qwen2.5-coder:7b".into(),
        }
    }

    /// Parse the `--model` shorthand: `ollama`, `ollama:llama3.1`, `openai:gpt-4o`,
    /// `deepseek:deepseek-chat`, `anthropic:claude-sonnet-4-5`.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (kind, rest) = spec.split_once(':').unwrap_or((spec, ""));
        let named = |fallback: &str| {
            if rest.is_empty() { fallback.to_string() } else { rest.to_string() }
        };
        match kind {
            "ollama" | "local" => Ok(Choice::Ollama {
                host: ollama_host(),
                model: named("qwen2.5-coder:7b"),
            }),
            "openai" => Ok(Choice::OpenAi {
                base: "https://api.openai.com/v1".into(),
                model: named("gpt-4o"),
                key_env: "OPENAI_API_KEY".into(),
            }),
            "deepseek" => Ok(Choice::OpenAi {
                base: "https://api.deepseek.com/v1".into(),
                model: named("deepseek-chat"),
                key_env: "DEEPSEEK_API_KEY".into(),
            }),
            "anthropic" | "claude" => Ok(Choice::Anthropic {
                model: named("claude-sonnet-4-5"),
                key_env: "ANTHROPIC_API_KEY".into(),
            }),
            "demo" => Ok(Choice::Demo),
            other => Err(format!(
                "unknown model '{other}'. Try: ollama, openai, deepseek, anthropic, demo \
                 (optionally with a model name, e.g. ollama:llama3.1)"
            )),
        }
    }

    /// Build the provider, reporting a missing key as a plain instruction rather than a panic.
    pub fn build(&self) -> Result<Box<dyn ModelProvider>, String> {
        match self {
            Choice::Ollama { host, model } => {
                Ok(Box::new(Ollama::new(host.clone(), model.clone())))
            }
            Choice::OpenAi { base, model, key_env } => {
                let key = std::env::var(key_env)
                    .map_err(|_| format!("{key_env} is not set in the environment"))?;
                Ok(Box::new(OpenAiCompatible::new(base.clone(), model.clone(), key)))
            }
            Choice::Anthropic { model, key_env } => {
                let key = std::env::var(key_env)
                    .map_err(|_| format!("{key_env} is not set in the environment"))?;
                Ok(Box::new(Anthropic::new(model.clone(), key)))
            }
            Choice::Demo => Ok(Box::new(Demo)),
        }
    }

    /// Whether anything leaves this machine when this provider is used.
    pub fn stays_on_device(&self) -> bool {
        match self {
            Choice::Ollama { host, .. } => ollama::is_loopback(host),
            Choice::Demo => true,
            Choice::OpenAi { .. } | Choice::Anthropic { .. } => false,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Choice::Ollama { model, host } if ollama::is_loopback(host) => {
                format!("ollama/{model} (on this device)")
            }
            Choice::Ollama { model, host } => format!("ollama/{model} at {host} (remote)"),
            Choice::OpenAi { model, .. } => format!("openai-compatible/{model} (remote)"),
            Choice::Anthropic { model, .. } => format!("anthropic/{model} (remote)"),
            Choice::Demo => "demo — a scripted stand-in, no AI (held to the remote-model rules)".into(),
        }
    }
}

/// Shared HTTP plumbing. Kept in one place so a timeout or a header is not configured three
/// slightly different ways.
pub(crate) mod http {
    use cipher_core::model::ModelError;
    use serde_json::Value;

    pub fn post(
        url: &str,
        headers: &[(&str, &str)],
        body: &Value,
        timeout_secs: u64,
    ) -> Result<Value, ModelError> {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .build();
        let mut request = agent.post(url).set("content-type", "application/json");
        for (name, value) in headers {
            request = request.set(name, value);
        }
        match request.send_json(body) {
            Ok(response) => response
                .into_json::<Value>()
                .map_err(|e| ModelError::Protocol(e.to_string())),
            // A 4xx/5xx carries the provider's own explanation, which is usually the actual
            // problem (bad key, unknown model, context too long). Surfacing the status alone
            // would throw away the only useful part.
            Err(ureq::Error::Status(code, response)) => {
                let detail = response.into_string().unwrap_or_default();
                let detail = detail.chars().take(400).collect::<String>();
                Err(ModelError::Protocol(format!("HTTP {code}: {detail}")))
            }
            Err(e) => Err(ModelError::Unreachable(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn deepseek_is_an_openai_compatible_endpoint_not_a_separate_protocol() {
        match Choice::parse("deepseek").unwrap() {
            Choice::OpenAi { base, key_env, .. } => {
                assert!(base.contains("deepseek"));
                assert_eq!(key_env, "DEEPSEEK_API_KEY");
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
        let choice = Choice::OpenAi {
            base: "https://x".into(),
            model: "m".into(),
            key_env: "CIPHER_TEST_KEY_THAT_IS_NOT_SET".into(),
        };
        // `unwrap_err` would need Debug on Box<dyn ModelProvider>, which a trait object does
        // not carry — match instead of forcing a Debug bound onto the whole trait.
        let err = match choice.build() {
            Err(e) => e,
            Ok(_) => panic!("built a provider with no key present"),
        };
        assert!(err.contains("is not set"), "{err}");
    }

    #[test]
    fn only_ollama_is_treated_as_local() {
        let local = Choice::Ollama { host: "http://localhost:11434".into(), model: "m".into() };
        assert!(local.build().unwrap().is_local());
        let lan = Choice::Ollama { host: "http://192.168.1.20:11434".into(), model: "m".into() };
        assert!(!lan.build().unwrap().is_local(), "an Ollama on the LAN is not this device");
    }
}
