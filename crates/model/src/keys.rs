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
}
