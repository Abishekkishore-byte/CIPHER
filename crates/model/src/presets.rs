//! The providers CIPHER knows by name.
//!
//! Most of them speak the OpenAI chat-completions format, so a "provider" here is mostly a
//! base URL, the environment variable its key is read from, and a model to start with. Adding
//! one is a line in [`PRESETS`], not a new adapter.
//!
//! Default model names are a starting point, not a promise: providers rename and retire models
//! often, and every model can be named explicitly (`groq:<model>`). A provider's free tier is
//! described as the provider describes it today; its limits and its terms are its own.
//!
//! **What "on this device" means.** A preset is treated as local only if it says so *and* its
//! base URL is loopback. A custom endpoint is always held to the remote-model rules, because a
//! loopback address can be a proxy to someone else's servers and CIPHER cannot tell.

use serde::Serialize;

/// The current default shared by Google's Gemini API and Vertex AI.
pub const GEMINI_DEFAULT_MODEL: &str = "gemini-3.5-flash-lite";

const RETIRED_GEMINI_FLASH: &str = "gemini-2.5-flash";

/// How a provider is reached and paid for, as the app groups them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Runs on this machine. Nothing leaves it.
    Local,
    /// A cloud provider with a free tier. Free tiers commonly log or train on prompts, which is
    /// exactly the case CIPHER is for: such a provider only ever sees references.
    FreeTier,
    /// A paid cloud provider.
    Paid,
    /// Not a model at all: the scripted stand-in.
    Demo,
}

/// The wire format a provider speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Wire {
    Ollama,
    OpenAi,
    Anthropic,
    /// Google Vertex AI's native `generateContent` format.
    Vertex,
    Demo,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Preset {
    /// As `--model` takes it, and the name its key is stored under.
    pub id: &'static str,
    pub label: &'static str,
    pub group: Group,
    pub wire: Wire,
    /// The API root. Empty for Ollama (which has its own host rules) and the demo.
    pub base: &'static str,
    /// Where the key is read from first. `None`: this provider needs no key.
    pub key_env: Option<&'static str>,
    pub default_model: &'static str,
    /// Whether this provider runs on this machine (still subject to a loopback check).
    pub on_device: bool,
    /// One line for the app: what it is and what to know.
    pub note: &'static str,
    /// Where to get a key, or the software, for this provider.
    pub get: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "demo", label: "Demo — scripted, no AI", group: Group::Demo, wire: Wire::Demo, base: "",
        key_env: None, default_model: "demo", on_device: true,
        note: "A scripted stand-in for trying CIPHER. Not AI.", get: "",
    },
    // ---- on this machine ----
    Preset {
        id: "ollama", label: "Ollama", group: Group::Local, wire: Wire::Ollama, base: "",
        key_env: None, default_model: "qwen2.5-coder:7b", on_device: true,
        note: "Run open models on this computer.", get: "https://ollama.com/download",
    },
    Preset {
        id: "lmstudio", label: "LM Studio", group: Group::Local, wire: Wire::OpenAi,
        base: "http://127.0.0.1:1234/v1", key_env: None, default_model: "local-model", on_device: true,
        note: "Start its local server, then name the model you loaded.", get: "https://lmstudio.ai",
    },
    Preset {
        id: "llamacpp", label: "llama.cpp server", group: Group::Local, wire: Wire::OpenAi,
        base: "http://127.0.0.1:8080/v1", key_env: None, default_model: "local-model", on_device: true,
        note: "llama-server on its default port.", get: "https://github.com/ggml-org/llama.cpp",
    },
    Preset {
        id: "vllm", label: "vLLM", group: Group::Local, wire: Wire::OpenAi,
        base: "http://127.0.0.1:8000/v1", key_env: None, default_model: "local-model", on_device: true,
        note: "A vLLM server on this machine.", get: "https://docs.vllm.ai",
    },
    // ---- cloud, with a free tier ----
    Preset {
        id: "openrouter", label: "OpenRouter", group: Group::FreeTier, wire: Wire::OpenAi,
        base: "https://openrouter.ai/api/v1", key_env: Some("OPENROUTER_API_KEY"),
        // `openrouter/free` is OpenRouter's free router: it picks an available free model that
        // supports what the request needs (tool calling included), and never a paid one.
        default_model: "openrouter/free", on_device: false,
        note: "Free models behind one key: openrouter/free picks one that can use tools. Free capacity changes.",
        get: "https://openrouter.ai/keys",
    },
    Preset {
        id: "groq", label: "Groq", group: Group::FreeTier, wire: Wire::OpenAi,
        base: "https://api.groq.com/openai/v1", key_env: Some("GROQ_API_KEY"),
        default_model: "llama-3.3-70b-versatile", on_device: false,
        note: "Fast open models, with a free tier.", get: "https://console.groq.com/keys",
    },
    Preset {
        id: "gemini", label: "Google Gemini", group: Group::FreeTier, wire: Wire::OpenAi,
        base: "https://generativelanguage.googleapis.com/v1beta/openai", key_env: Some("GEMINI_API_KEY"),
        default_model: GEMINI_DEFAULT_MODEL, on_device: false,
        note: "Gemini through its OpenAI-compatible endpoint, with a free tier.", get: "https://aistudio.google.com/apikey",
    },
    Preset {
        id: "mistral", label: "Mistral", group: Group::FreeTier, wire: Wire::OpenAi,
        base: "https://api.mistral.ai/v1", key_env: Some("MISTRAL_API_KEY"),
        default_model: "mistral-small-latest", on_device: false,
        note: "Mistral's models, with a free experiment tier.", get: "https://console.mistral.ai/api-keys",
    },
    Preset {
        id: "cerebras", label: "Cerebras", group: Group::FreeTier, wire: Wire::OpenAi,
        base: "https://api.cerebras.ai/v1", key_env: Some("CEREBRAS_API_KEY"),
        default_model: "llama-3.3-70b", on_device: false,
        note: "Fast open models, with a free tier.", get: "https://cloud.cerebras.ai",
    },
    // ---- paid cloud ----
    Preset {
        id: "openai", label: "OpenAI", group: Group::Paid, wire: Wire::OpenAi,
        base: "https://api.openai.com/v1", key_env: Some("OPENAI_API_KEY"), default_model: "gpt-4o",
        on_device: false, note: "OpenAI's API.", get: "https://platform.openai.com/api-keys",
    },
    Preset {
        id: "anthropic", label: "Anthropic", group: Group::Paid, wire: Wire::Anthropic, base: "",
        key_env: Some("ANTHROPIC_API_KEY"), default_model: "claude-sonnet-4-5", on_device: false,
        note: "Claude models.", get: "https://console.anthropic.com/settings/keys",
    },
    Preset {
        id: "vertex", label: "Google Vertex AI", group: Group::Paid, wire: Wire::Vertex,
        base: crate::vertex::DEFAULT_BASE, key_env: Some("VERTEX_API_KEY"),
        default_model: GEMINI_DEFAULT_MODEL, on_device: false,
        note: "Gemini on Google Cloud, with a Vertex AI API key. Not the same service as Google AI Studio: each refuses the other's keys.",
        get: "https://console.cloud.google.com/vertex-ai",
    },
    Preset {
        id: "deepseek", label: "DeepSeek", group: Group::Paid, wire: Wire::OpenAi,
        base: "https://api.deepseek.com/v1", key_env: Some("DEEPSEEK_API_KEY"), default_model: "deepseek-chat",
        on_device: false, note: "DeepSeek's API.", get: "https://platform.deepseek.com/api_keys",
    },
    Preset {
        id: "together", label: "Together AI", group: Group::Paid, wire: Wire::OpenAi,
        base: "https://api.together.xyz/v1", key_env: Some("TOGETHER_API_KEY"),
        default_model: "meta-llama/Llama-3.3-70B-Instruct-Turbo", on_device: false,
        note: "Open models in the cloud.", get: "https://api.together.ai/settings/api-keys",
    },
    // ---- anything else ----
    Preset {
        id: "custom", label: "Custom endpoint", group: Group::Paid, wire: Wire::OpenAi, base: "",
        key_env: Some("CIPHER_CUSTOM_API_KEY"), default_model: "", on_device: false,
        note: "Any OpenAI-compatible API. Always held to the remote-model rules.", get: "",
    },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// Names that older versions and habit use for a preset.
pub fn canonical(id: &str) -> &str {
    match id {
        "local" => "ollama",
        "claude" => "anthropic",
        "lm-studio" => "lmstudio",
        "llama.cpp" | "llama-cpp" => "llamacpp",
        "google" => "gemini",
        other => other,
    }
}

/// Upgrade the retired Google Flash model when it appears in an existing selection.
/// This deliberately applies only to Google Gemini and Vertex presets; custom OpenAI-compatible
/// endpoints are allowed to expose their own model with the same name.
pub fn replacement_model(provider: &str, model: &str) -> Option<&'static str> {
    if matches!(canonical(provider), "gemini" | "vertex") && model == RETIRED_GEMINI_FLASH {
        Some(GEMINI_DEFAULT_MODEL)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_usable_as_a_flag_value() {
        for (i, p) in PRESETS.iter().enumerate() {
            assert!(p.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "{}", p.id);
            assert!(PRESETS[i + 1..].iter().all(|q| q.id != p.id), "duplicate {}", p.id);
        }
    }

    #[test]
    fn local_presets_are_on_loopback_and_cloud_presets_are_not_local() {
        for p in PRESETS {
            match p.group {
                Group::Local => assert!(p.on_device && p.key_env.is_none(), "{}", p.id),
                Group::FreeTier | Group::Paid => {
                    assert!(!p.on_device, "{}", p.id);
                    assert!(p.key_env.is_some(), "{} needs a key", p.id);
                    assert!(p.base.is_empty() || p.base.starts_with("https://"), "{} must use https", p.id);
                }
                Group::Demo => {}
            }
            if p.wire == Wire::OpenAi && p.on_device {
                assert!(crate::ollama::is_loopback(p.base), "{}", p.id);
            }
        }
    }

    #[test]
    fn google_presets_use_the_current_flash_lite_model() {
        let gemini = preset("gemini").unwrap();
        assert_eq!(gemini.wire, Wire::OpenAi);
        assert_eq!(gemini.base, "https://generativelanguage.googleapis.com/v1beta/openai");
        assert_eq!(gemini.key_env, Some("GEMINI_API_KEY"));
        assert_eq!(gemini.default_model, GEMINI_DEFAULT_MODEL);

        let vertex = preset("vertex").unwrap();
        assert_eq!(vertex.wire, Wire::Vertex);
        assert_eq!(vertex.default_model, GEMINI_DEFAULT_MODEL);
    }

    #[test]
    fn retired_model_replacement_is_limited_to_google_providers() {
        assert_eq!(replacement_model("gemini", RETIRED_GEMINI_FLASH), Some(GEMINI_DEFAULT_MODEL));
        assert_eq!(replacement_model("google", RETIRED_GEMINI_FLASH), Some(GEMINI_DEFAULT_MODEL));
        assert_eq!(replacement_model("vertex", RETIRED_GEMINI_FLASH), Some(GEMINI_DEFAULT_MODEL));
        assert_eq!(replacement_model("custom", RETIRED_GEMINI_FLASH), None);
    }
}
