//! API keys, kept where the operating system keeps secrets.
//!
//! A key is looked up in the provider's environment variable first, so scripts and CI keep
//! working, then in the credential store (Windows Credential Manager), which is where the app
//! puts a key the owner pastes in. CIPHER never writes a key to a file, never passes one on a
//! command line, and never shows one back: [`status`] says *whether* a key is there and *where
//! from*, not what it is.

use keyring::Entry;

/// The service name every stored key is filed under.
const SERVICE: &str = "CIPHER";

/// Longer than any real API key; a paste this long is a mistake, not a key.
const MAX_LEN: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Environment,
    CredentialStore,
}

fn entry(provider: &str) -> Result<Entry, String> {
    Entry::new(SERVICE, provider).map_err(|e| format!("the credential store is unavailable: {e}"))
}

/// The account name used for a named profile. Profile names are metadata; the value itself
/// remains in the operating system credential store under this account.
pub fn profile_account(provider: &str, profile_id: &str) -> String {
    format!("profile:{provider}:{profile_id}")
}

/// Read a named profile directly from the credential store. This intentionally never consults an
/// environment variable: an environment key is the provider-wide override, while profiles are
/// explicitly selected by the owner in the desktop app.
pub fn get_profile(provider: &str, profile_id: &str) -> Option<String> {
    if std::env::var_os("CIPHER_NO_CREDENTIAL_STORE").is_some() {
        return None;
    }
    let stored = entry(&profile_account(provider, profile_id)).ok()?.get_password().ok()?;
    let stored = stored.trim().to_string();
    (!stored.is_empty()).then_some(stored)
}

pub fn profile_status(provider: &str, profile_id: &str) -> Option<Source> {
    get_profile(provider, profile_id).map(|_| Source::CredentialStore)
}

pub fn set_profile(provider: &str, profile_id: &str, key: &str) -> Result<(), String> {
    let key = validate(key)?;
    if !valid_profile_id(profile_id) {
        return Err("profile id must contain only lowercase letters, numbers, and hyphens".into());
    }
    entry(&profile_account(provider, profile_id))?.set_password(key).map_err(|e| format!("could not store the profile key: {e}"))
}

pub fn remove_profile(provider: &str, profile_id: &str) -> Result<bool, String> {
    if !valid_profile_id(profile_id) {
        return Err("profile id must contain only lowercase letters, numbers, and hyphens".into());
    }
    match entry(&profile_account(provider, profile_id))?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(format!("could not remove the profile key: {e}")),
    }
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 48 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The key for `provider`, from `env` if it is set, otherwise from the credential store.
pub fn get(provider: &str, env: Option<&str>) -> Option<(String, Source)> {
    if let Some(var) = env {
        if let Ok(value) = std::env::var(var) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some((value, Source::Environment));
            }
        }
    }
    // The desktop engine may select a named profile for this child process. The selector is an
    // id only; the secret still comes from Credential Manager and never from the environment.
    let selector = format!("CIPHER_KEY_PROFILE_{}", provider.to_ascii_uppercase());
    if let Ok(profile_id) = std::env::var(selector) {
        if let Some(value) = get_profile(provider, profile_id.trim()) {
            return Some((value, Source::CredentialStore));
        }
    }
    // Tests and scripted runs can shut the credential store out, so a key the owner stored for
    // themselves never changes what a test observes. It only ever removes a source of keys.
    if std::env::var_os("CIPHER_NO_CREDENTIAL_STORE").is_some() {
        return None;
    }
    let stored = entry(provider).ok()?.get_password().ok()?;
    let stored = stored.trim().to_string();
    (!stored.is_empty()).then_some((stored, Source::CredentialStore))
}

/// Where the key for `provider` would come from, without reading it out.
pub fn status(provider: &str, env: Option<&str>) -> Option<Source> {
    get(provider, env).map(|(_, source)| source)
}

/// Check a pasted key before storing it. Whitespace around it is forgiven; inside it is not.
pub fn validate(key: &str) -> Result<&str, String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("the key is empty".into());
    }
    if key.len() > MAX_LEN {
        return Err("that is too long to be an API key".into());
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("an API key has no spaces or line breaks in it".into());
    }
    Ok(key)
}

/// The providers a key's shape says it belongs to, when the shape is distinctive: many
/// providers stamp their keys with a prefix. `None` when the shape says nothing — plenty of keys
/// are plain random strings — which is never a reason to refuse one.
pub fn family(key: &str) -> Option<&'static [&'static str]> {
    const SHAPES: &[(&str, &[&str])] = &[
        ("sk-ant-", &["anthropic"]),
        ("sk-or-", &["openrouter"]),
        ("sk-proj-", &["openai"]),
        ("sk-svcacct-", &["openai"]),
        ("sk-admin-", &["openai"]),
        ("gsk_", &["groq"]),
        ("csk-", &["cerebras"]),
        // Google AI Studio and Google Cloud keys look alike; both are Google's.
        ("AIza", &["gemini", "vertex"]),
    ];
    let key = key.trim();
    SHAPES.iter().find(|(prefix, _)| key.starts_with(prefix)).map(|(_, family)| *family)
}

/// The provider a pasted key looks like it belongs to, when that is not `provider`: a hint to
/// show before saving, never a refusal. A custom endpoint is left alone, because a proxy in
/// front of another provider legitimately takes that provider's keys.
pub fn belongs_elsewhere(provider: &str, key: &str) -> Option<&'static str> {
    if provider == "custom" {
        return None;
    }
    let family = family(key)?;
    (!family.contains(&provider)).then(|| family[0])
}

/// Where a pasted key could belong, in the order to try: the providers its shape names, or, for a
/// shape several providers share, those few. `None`: the shape says nothing, and the owner is
/// asked — a key is never sent to a provider that did not issue it just to find out.
pub fn candidates(key: &str) -> Option<Vec<&'static str>> {
    if let Some(family) = family(key) {
        return Some(family.to_vec());
    }
    let key = key.trim();
    // A bare `sk-` is OpenAI's older shape and DeepSeek's current one.
    if key.starts_with("sk-") {
        return Some(vec!["openai", "deepseek"]);
    }
    None
}

/// Store `key` for `provider` in the credential store, replacing any earlier one.
pub fn set(provider: &str, key: &str) -> Result<(), String> {
    let key = validate(key)?;
    entry(provider)?.set_password(key).map_err(|e| format!("could not store the key: {e}"))
}

/// Store any other secret (a token or setting an MCP server needs) under `account`. Looser
/// than [`set`]: a value may contain spaces, as a path or a connection string can, but not
/// line breaks.
pub fn store(account: &str, value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{account}: the value is empty"));
    }
    if value.len() > MAX_LEN || value.chars().any(|c| c.is_control()) {
        return Err(format!("{account}: not a value that can be stored"));
    }
    entry(account)?.set_password(value).map_err(|e| format!("could not store {account}: {e}"))
}

/// Remove the stored key for `provider`. `Ok(false)` if there was none.
pub fn remove(provider: &str) -> Result<bool, String> {
    match entry(provider)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(format!("could not remove the key: {e}")),
    }
}

#[cfg(test)]
pub(crate) fn use_mock_store() {
    // The mock keeps credentials in memory for the life of the process: the tests never touch
    // the real credential store of whoever runs them.
    keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pasted_key_is_matched_to_the_providers_that_could_have_issued_it() {
        assert_eq!(super::candidates("AIzaSyX").unwrap(), ["gemini", "vertex"]);
        assert_eq!(super::candidates("gsk_x").unwrap(), ["groq"]);
        assert_eq!(super::candidates("sk-0123").unwrap(), ["openai", "deepseek"]);
        assert_eq!(super::candidates("sk-proj-x").unwrap(), ["openai"]);
        assert!(super::candidates("Xk3pQ9wZr7Lm2Vb8").is_none());
    }

    #[test]
    fn a_key_under_the_wrong_provider_is_noticed() {
        assert_eq!(super::belongs_elsewhere("openai", "sk-ant-api03-abc"), Some("anthropic"));
        assert_eq!(super::belongs_elsewhere("groq", "sk-or-v1-abc"), Some("openrouter"));
        assert_eq!(super::belongs_elsewhere("openai", "AIzaSyAbc"), Some("gemini"));
        assert_eq!(super::belongs_elsewhere("anthropic", " gsk_abc "), Some("groq"));
    }

    #[test]
    fn a_key_in_its_own_family_or_of_no_known_shape_is_left_alone() {
        // Either Google service may hold a Google-shaped key.
        assert_eq!(super::belongs_elsewhere("gemini", "AIzaSyAbc"), None);
        assert_eq!(super::belongs_elsewhere("vertex", "AIzaSyAbc"), None);
        assert_eq!(super::belongs_elsewhere("anthropic", "sk-ant-api03-abc"), None);
        // A bare `sk-` is used by several providers; a plain random string says nothing.
        assert_eq!(super::belongs_elsewhere("deepseek", "sk-0123456789abcdef"), None);
        assert_eq!(super::belongs_elsewhere("mistral", "Xk3pQ9wZr7Lm2Vb8"), None);
        // A custom endpoint may be a proxy that takes another provider's keys.
        assert_eq!(super::belongs_elsewhere("custom", "sk-or-v1-abc"), None);
    }

    use super::*;

    #[test]
    fn a_pasted_key_is_trimmed_and_checked() {
        assert_eq!(validate("  sk-abc123\n").unwrap(), "sk-abc123");
        assert!(validate("   ").is_err());
        assert!(validate("two words").is_err());
        assert!(validate(&"x".repeat(MAX_LEN + 1)).is_err());
    }

    #[test]
    fn the_environment_wins_over_the_store() {
        use_mock_store();
        // The mock store gives each Entry its own memory, so a stored key is not visible to a
        // fresh lookup; what is tested here is the order and the trimming of the environment.
        std::env::set_var("CIPHER_TEST_KEYS_ENV_ONE", "  from-env  ");
        let (key, source) = get("cipher-test-one", Some("CIPHER_TEST_KEYS_ENV_ONE")).unwrap();
        assert_eq!((key.as_str(), source), ("from-env", Source::Environment));
        std::env::remove_var("CIPHER_TEST_KEYS_ENV_ONE");
        assert!(get("cipher-test-one", Some("CIPHER_TEST_KEYS_ENV_ONE")).is_none());
    }

    #[test]
    fn a_server_setting_may_contain_spaces_but_not_line_breaks() {
        use_mock_store();
        assert!(store("cipher-test-store", "C:\\My Files\\app.db").is_ok());
        assert!(store("cipher-test-store", "two\nlines").is_err());
        assert!(store("cipher-test-store", "  ").is_err());
    }

    #[test]
    fn removing_a_key_that_was_never_stored_is_not_an_error() {
        use_mock_store();
        assert_eq!(remove("cipher-test-never-stored").unwrap(), false);
    }

    #[test]
    fn named_profiles_are_separate_from_the_default_key_and_can_be_removed() {
        use_mock_store();
        set_profile("gemini", "work", "AIza-profile-key").unwrap();
        // keyring's mock is EntryOnly: a fresh Entry cannot see a password set on the previous
        // Entry. The production Windows backend persists by service/account, so here we verify
        // the write path and the stable account naming without pretending the mock persists.
        assert_eq!(profile_account("gemini", "work"), "profile:gemini:work");
        assert!(get_profile("gemini", "work").is_none());
        assert_eq!(profile_status("gemini", "work"), None);
        assert_eq!(remove_profile("gemini", "work").unwrap(), false);
        assert_eq!(remove_profile("gemini", "work").unwrap(), false);
    }

    #[test]
    fn profile_ids_are_constrained_before_touching_the_store() {
        use_mock_store();
        assert!(set_profile("gemini", "Work Account", "AIza-key").is_err());
        assert!(remove_profile("gemini", "../work").is_err());
    }
}
