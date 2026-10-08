//! A vault key protected by a passphrase.
//!
//! The data key — the 32 random bytes every session is sealed under — is never changed by
//! adding, changing or removing a passphrase. What changes is the file that holds it: in
//! protected form it is the data key encrypted (XChaCha20-Poly1305) under a key-encryption
//! key derived from the passphrase with Argon2id. So existing sessions keep opening after
//! `cipher key protect`, and changing the passphrase rewrites one small file, not every
//! session.
//!
//! The Argon2 parameters and salt are stored in the file and bound into the associated data,
//! so they cannot be edited down to make a guessing attack cheaper without the unwrap
//! failing.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{hex, unhex, Error};

pub const FORMAT: &str = "cipher-wrapped-key-1";

/// Argon2id cost. The default is 64 MiB, 3 passes, one lane: above OWASP's current minimum
/// (19 MiB, 2 passes) and around a second on an ordinary laptop in a release build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

pub const DEFAULT_COST: Cost = Cost { m_kib: 64 * 1024, t: 3, p: 1 };

#[derive(Serialize, Deserialize)]
struct Wrapped {
    format: String,
    kdf: String,
    cost: Cost,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn aad(cost: &Cost, salt: &str) -> Vec<u8> {
    format!("{FORMAT}|argon2id|{}|{}|{}|{salt}", cost.m_kib, cost.t, cost.p).into_bytes()
}

fn kek(passphrase: &str, salt: &[u8], cost: Cost) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(cost.m_kib, cost.t, cost.p, Some(32))
        .map_err(|e| Error::Format(format!("bad key-derivation parameters: {e}")))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| Error::Format(format!("key derivation failed: {e}")))?;
    Ok(out)
}

/// Whether the bytes of a key file are the protected form.
///
/// The length decides first. A plain key is exactly 32 random bytes, and one in every 256 of
/// those starts with `{`; judging by the first byte alone called such a key protected, so it
/// demanded a passphrase nobody had ever set and its sessions could not be opened. The wrapped
/// form is a JSON object, never 32 bytes long.
pub fn is_wrapped(bytes: &[u8]) -> bool {
    bytes.len() != 32 && bytes.first() == Some(&b'{')
}

/// Encrypt the data key under `passphrase`. A fresh salt and nonce every time.
pub fn wrap(data_key: &[u8; 32], passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    if passphrase.chars().count() < 8 {
        return Err(Error::Format("a vault passphrase needs at least 8 characters".into()));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut salt).map_err(crate::io)?;
    getrandom::getrandom(&mut nonce).map_err(crate::io)?;
    let salt_hex = hex(&salt);
    let key = kek(passphrase, &salt, cost)?;
    let ciphertext = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: data_key, aad: &aad(&cost, &salt_hex) })
        .map_err(|_| Error::Io("key encryption failed".into()))?;
    let wrapped = Wrapped {
        format: FORMAT.into(),
        kdf: "argon2id".into(),
        cost,
        salt: salt_hex,
        nonce: hex(&nonce),
        ciphertext: hex(&ciphertext),
    };
    serde_json::to_vec_pretty(&wrapped).map_err(crate::io)
}

/// Recover the data key. A wrong passphrase and a tampered file are the same answer.
pub fn unwrap(bytes: &[u8], passphrase: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let wrapped: Wrapped =
        serde_json::from_slice(bytes).map_err(|e| Error::Format(format!("key file: {e}")))?;
    if wrapped.format != FORMAT || wrapped.kdf != "argon2id" {
        return Err(Error::Format(format!("unknown key file format '{}'", wrapped.format)));
    }
    let salt = unhex(&wrapped.salt)?;
    let nonce = unhex(&wrapped.nonce)?;
    if nonce.len() != 24 {
        return Err(Error::WrongPassphrase);
    }
    let key = kek(passphrase, &salt, wrapped.cost)?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("32-byte key")
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload { msg: &unhex(&wrapped.ciphertext)?, aad: &aad(&wrapped.cost, &wrapped.salt) },
            )
            .map_err(|_| Error::WrongPassphrase)?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    if plain.len() != 32 {
        return Err(Error::WrongPassphrase);
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

#[cfg(test)]
pub(crate) const TEST_COST: Cost = Cost { m_kib: 64, t: 1, p: 1 };

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_key_that_happens_to_start_with_a_brace_is_still_plain() {
        let mut key = [7u8; 32];
        key[0] = b'{';
        assert!(!is_wrapped(&key));
        let wrapped = wrap(&[7u8; 32], "correct horse battery", TEST_COST).unwrap();
        assert!(is_wrapped(&wrapped));
    }

    #[test]
    fn a_wrapped_key_unwraps_to_the_same_bytes() {
        let dek = [42u8; 32];
        let file = wrap(&dek, "correct horse battery", TEST_COST).unwrap();
        assert!(is_wrapped(&file));
        assert_eq!(*unwrap(&file, "correct horse battery").unwrap(), dek);
    }

    #[test]
    fn the_wrong_passphrase_is_refused() {
        let file = wrap(&[1u8; 32], "correct horse battery", TEST_COST).unwrap();
        assert_eq!(unwrap(&file, "correct horse batterY").err(), Some(Error::WrongPassphrase));
    }

    #[test]
    fn lowering_the_cost_in_the_file_breaks_the_unwrap() {
        let file = wrap(&[1u8; 32], "correct horse battery", Cost { m_kib: 128, t: 2, p: 1 }).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&file).unwrap();
        v["cost"]["t"] = 1.into();
        let edited = serde_json::to_vec(&v).unwrap();
        assert_eq!(unwrap(&edited, "correct horse battery").err(), Some(Error::WrongPassphrase));
    }

    #[test]
    fn the_data_key_is_not_in_the_file() {
        let dek = [0x5au8; 32];
        let file = wrap(&dek, "correct horse battery", TEST_COST).unwrap();
        assert!(!file.windows(32).any(|w| w == dek), "the raw data key is in the file");
        assert!(!String::from_utf8_lossy(&file).contains(&hex(&dek)), "the data key is in the file as hex");
    }

    #[test]
    fn a_short_passphrase_is_refused_up_front() {
        assert!(wrap(&[1u8; 32], "short", TEST_COST).is_err());
    }

    #[test]
    fn each_wrap_uses_a_fresh_salt() {
        let a: serde_json::Value = serde_json::from_slice(&wrap(&[1u8; 32], "correct horse battery", TEST_COST).unwrap()).unwrap();
        let b: serde_json::Value = serde_json::from_slice(&wrap(&[1u8; 32], "correct horse battery", TEST_COST).unwrap()).unwrap();
        assert_ne!(a["salt"], b["salt"]);
    }
}
