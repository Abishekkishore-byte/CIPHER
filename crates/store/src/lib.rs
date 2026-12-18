//! # cipher-store — sessions sealed at rest
//!
//! A session is the conversation plus the vault: the refs the model saw and the real values
//! behind them. Resuming one means writing both to disk, and the vault half is exactly the
//! material the whole harness exists to keep out of places it should not be.
//!
//! So a session file is a small plaintext header (enough to list and expire sessions) and one
//! XChaCha20-Poly1305 ciphertext holding everything else — messages *and* vault. What that
//! buys, precisely:
//!
//! * **The project directory can be copied, synced, committed or backed up** and the session
//!   files in it are useless without the key, which lives outside the project in the owner's
//!   profile (`~/.cipher/vault.key`, or `$CIPHER_HOME/vault.key`).
//! * **Tampering is detected, not tolerated.** The header is the AEAD's associated data, so
//!   editing `updated` to dodge expiry, or moving a ciphertext into another session's file,
//!   makes decryption fail rather than succeed with altered metadata.
//! * **A fresh random nonce per save.** XChaCha20's 192-bit nonce makes random nonces safe
//!   for as many saves as anyone will ever make.
//!
//! And what it does not: anyone who can run code as the owner can read the key file and
//! decrypt. This protects the data from the places a project folder travels, not from the
//! machine's own user. A passphrase-derived key would close that gap and is not built.
//!
//! **Capabilities are deliberately not saved.** They are short-lived by design; restoring them
//! would extend authority across a restart nobody reviewed. After a resume, writing back a
//! ref from history needs the file re-read first — which re-grants it through the ordinary
//! path, and leaves an ordinary audit trail.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub mod keyfile;
pub mod trail;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use cipher_core::agent::SessionInfo;
use cipher_core::model::Message;
use cipher_core::vault::{Entry, Vault};
use cipher_core::EntityRef;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Bumped whenever the sealed format changes, and bound into the associated data so an old
/// reader cannot misinterpret a new file.
pub const FORMAT: u32 = 1;

/// Seconds since the Unix epoch.
fn now() -> u64 {
    cipher_core::capability::now()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Missing file, unreadable directory, a failed write.
    Io(String),
    /// The id contains something other than `[A-Za-z0-9_-]`.
    BadId,
    /// Older than the retention window. Refused, not opened.
    Expired { days: u64 },
    /// Wrong key, a modified header, a modified or transplanted ciphertext. Deliberately one
    /// variant: telling an attacker *which* check failed helps nobody else.
    Unsealed,
    Format(String),
    /// The key file is passphrase-protected and no passphrase was available.
    NeedsPassphrase,
    /// The passphrase did not unlock the key file (or the file was altered).
    WrongPassphrase,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::BadId => f.write_str("session ids contain only letters, digits, '_' and '-'"),
            Error::Expired { days } => write!(
                f,
                "that session was last used {days} day(s) ago, past the retention window; \
                 it will not be reopened (`cipher sessions prune` removes it)"
            ),
            Error::Unsealed => f.write_str(
                "that session could not be decrypted: the key is different, or the file was \
                 modified. It has not been opened.",
            ),
            Error::Format(e) => write!(f, "unreadable session file: {e}"),
            Error::NeedsPassphrase => f.write_str(
                "the vault key is passphrase-protected; enter it when asked, or set \
                 CIPHER_PASSPHRASE for an unattended run",
            ),
            Error::WrongPassphrase => f.write_str("that passphrase does not unlock the vault key"),
        }
    }
}

pub(crate) fn io(e: impl std::fmt::Display) -> Error {
    Error::Io(e.to_string())
}

/// The 256-bit key. Wiped when dropped.
pub struct Key([u8; 32]);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Key {
    /// Where the key lives: `$CIPHER_HOME`, else `~/.cipher`. Never inside a project.
    pub fn default_dir() -> Option<PathBuf> {
        if let Ok(home) = std::env::var("CIPHER_HOME") {
            if !home.trim().is_empty() {
                return Some(PathBuf::from(home));
            }
        }
        std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .ok()
            .map(|h| PathBuf::from(h).join(".cipher"))
    }

    /// Read the key in `dir`, creating one on first use, with the passphrase (if the key is
    /// protected) taken from `CIPHER_PASSPHRASE`.
    pub fn load_or_create(dir: &Path) -> Result<Self, Error> {
        Key::load_or_create_with(dir, &env_passphrase)
    }

    /// Read the key in `dir`, asking `passphrase` only if the file is protected. Creation uses
    /// `create_new`, so two processes racing to create it cannot end up holding different keys.
    /// A newly created key is unprotected; `protect` wraps it.
    pub fn load_or_create_with(
        dir: &Path,
        passphrase: &dyn Fn() -> Option<Zeroizing<String>>,
    ) -> Result<Self, Error> {
        let path = dir.join("vault.key");
        if let Ok(bytes) = fs::read(&path) {
            let bytes = Zeroizing::new(bytes);
            if keyfile::is_wrapped(&bytes) {
                let pass = passphrase().ok_or(Error::NeedsPassphrase)?;
                let key = keyfile::unwrap(&bytes, &pass)?;
                return Ok(Key(*key));
            }
            let key: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::Format(format!("{} is not a 32-byte key", path.display())))?;
            return Ok(Key(key));
        }
        fs::create_dir_all(dir).map_err(io)?;
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).map_err(io)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(&key).map_err(io)?;
                file.sync_all().map_err(io)?;
                Ok(Key(key))
            }
            // Someone else created it between our read and our create: use theirs.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                key.zeroize();
                Key::load_or_create(dir)
            }
            Err(e) => Err(io(e)),
        }
    }

    /// Whether the key in `dir` is missing, unprotected or passphrase-protected — read from
    /// the file's shape alone, without asking for anything.
    pub fn state(dir: &Path) -> KeyState {
        match fs::read(dir.join("vault.key")) {
            Err(_) => KeyState::Missing,
            Ok(bytes) if keyfile::is_wrapped(&bytes) => KeyState::Protected,
            Ok(_) => KeyState::Plain,
        }
    }

    /// Protect the key with `new` (or change the passphrase, given the `current` one). The data
    /// key itself is unchanged, so every existing session still opens.
    pub fn protect(dir: &Path, current: Option<&str>, new: &str) -> Result<(), Error> {
        Key::protect_with_cost(dir, current, new, keyfile::DEFAULT_COST)
    }

    pub(crate) fn protect_with_cost(
        dir: &Path,
        current: Option<&str>,
        new: &str,
        cost: keyfile::Cost,
    ) -> Result<(), Error> {
        let pass = current.map(|p| Zeroizing::new(p.to_string()));
        let key = Key::load_or_create_with(dir, &|| pass.clone())?;
        let wrapped = keyfile::wrap(&key.0, new, cost)?;
        write_atomic(&dir.join("vault.key"), &wrapped)
    }

    /// Remove the passphrase: the key file goes back to holding the data key directly.
    pub fn unprotect(dir: &Path, current: &str) -> Result<(), Error> {
        let pass = Zeroizing::new(current.to_string());
        let key = Key::load_or_create_with(dir, &|| Some(pass.clone()))?;
        write_atomic(&dir.join("vault.key"), &key.0)
    }

    #[cfg(test)]
    fn from_bytes(bytes: [u8; 32]) -> Self {
        Key(bytes)
    }
}

/// The shape of the key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Missing,
    Plain,
    Protected,
}

/// `CIPHER_PASSPHRASE`, if set — for unattended runs. Read once per call and wiped after.
pub fn env_passphrase() -> Option<Zeroizing<String>> {
    std::env::var("CIPHER_PASSPHRASE").ok().filter(|s| !s.is_empty()).map(Zeroizing::new)
}

/// Replace a file without ever leaving it half-written. Losing the key file mid-write would
/// lose every session sealed under it, so it is never written in place.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("key.tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(io)?;
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
    }
    fs::rename(&tmp, path).map_err(io)
}

/// What is readable without the key: enough to list and expire sessions, nothing about their
/// contents beyond a count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    pub id: String,
    pub created: u64,
    pub updated: u64,
    pub messages: usize,
    /// The model the session was run with, e.g. `ollama/qwen2.5-coder:7b`.
    pub model: String,
}

/// The on-disk shape.
#[derive(Serialize, Deserialize)]
struct Sealed {
    header: Header,
    nonce: String,
    ciphertext: String,
}

/// The encrypted part.
#[derive(Serialize, Deserialize)]
struct Contents {
    messages: Vec<Message>,
    vault: Vec<Entry>,
    /// Values whose rights were revoked. Saved so a revocation is not undone by a resume;
    /// absent in files written before revocation existed, which simply had none.
    #[serde(default)]
    revoked: Vec<EntityRef>,
    /// Rights passports, spent acts included, so a resume cannot reset them. Absent in older
    /// files, which then restore with none.
    #[serde(default)]
    passports: Vec<cipher_core::rights::Passport>,
    /// File changes the session's tools made, with the contents needed to undo them. Sealed
    /// like everything else here; absent in older files.
    #[serde(default)]
    checkpoints: cipher_core::checkpoint::Journal,
    /// Kind, name and filing for History. Absent in older files: a lab session, unnamed.
    #[serde(default)]
    info: SessionInfo,
}

/// One row of History: everything needed to list, filter and search a session without
/// unsealing it. Kept in `index.sealed`, encrypted with the same key as the sessions, because
/// titles and the searchable text are conversation (as the model saw it: references, never
/// values). The session files stay the truth; the index is rebuilt from them when stale.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub created: u64,
    pub updated: u64,
    pub messages: usize,
    pub model: String,
    pub info: SessionInfo,
    /// The first thing the owner asked.
    pub first: String,
    /// The owner's messages and the replies, for search. Capped at [`SEARCH_TEXT`] bytes.
    pub text: String,
}

/// How much of a session's text the index keeps for search.
pub const SEARCH_TEXT: usize = 16 * 1024;
const INDEX_FILE: &str = "index.sealed";
const INDEX_AAD: &[u8] = b"cipher-history-index-v1";

#[derive(Serialize, Deserialize)]
struct SealedIndex {
    nonce: String,
    ciphertext: String,
}

fn history_entry(header: &Header, messages: &[Message], info: &SessionInfo) -> HistoryEntry {
    let mut first = String::new();
    let mut text = String::new();
    for m in messages {
        let piece = match m {
            Message::User { content, .. } => {
                let words = cipher_core::agent::owner_words(content);
                if first.is_empty() {
                    first = words.chars().take(200).collect();
                }
                words
            }
            Message::Assistant { content, .. } => content.as_str(),
            Message::Tool { .. } => continue,
        };
        if text.len() < SEARCH_TEXT {
            let room = SEARCH_TEXT - text.len();
            let cut = piece.char_indices().map(|(i, _)| i).take_while(|&i| i <= room).last().unwrap_or(0);
            text.push_str(if piece.len() <= room { piece } else { &piece[..cut] });
            text.push('\n');
        }
    }
    HistoryEntry {
        id: header.id.clone(),
        created: header.created,
        updated: header.updated,
        messages: header.messages,
        model: header.model.clone(),
        info: info.clone(),
        first,
        text,
    }
}

/// A session read back from disk.
pub struct Loaded {
    pub header: Header,
    pub messages: Vec<Message>,
    pub vault: Vault,
    /// Feed to [`cipher_core::PassportStore::restore_revoked`].
    pub revoked: Vec<EntityRef>,
    /// Feed to [`cipher_core::PassportStore::restore`].
    pub passports: Vec<cipher_core::rights::Passport>,
    /// The session's file-change journal, for undo after a resume.
    pub checkpoints: cipher_core::checkpoint::Journal,
    pub info: SessionInfo,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() % 2 != 0 {
        return Err(Error::Format("odd-length hex".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::Format("bad hex".into())))
        .collect()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The associated data: the full header, serialized. Any change to it breaks decryption.
fn aad(header: &Header) -> Vec<u8> {
    serde_json::to_vec(header).expect("a header always serializes")
}

/// A project's sessions: `.cipher/sessions/*.session`.
pub struct Store {
    dir: PathBuf,
    /// `None` for a store opened only to list, remove or prune: none of those decrypt
    /// anything, so none of them should make the owner unlock the key.
    key: Option<Key>,
    retain_days: u64,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>, key: Key, retain_days: u64) -> Self {
        Self { dir: dir.into(), key: Some(key), retain_days: retain_days.max(1) }
    }

    /// A store that can list, remove and prune sessions but not open or save them.
    pub fn keyless(dir: impl Into<PathBuf>, retain_days: u64) -> Self {
        Self { dir: dir.into(), key: None, retain_days: retain_days.max(1) }
    }

    fn path(&self, id: &str) -> Result<PathBuf, Error> {
        if valid_id(id) {
            Ok(self.dir.join(format!("{id}.session")))
        } else {
            Err(Error::BadId)
        }
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, Error> {
        let key = self.key.as_ref().ok_or(Error::NeedsPassphrase)?;
        Ok(XChaCha20Poly1305::new_from_slice(&key.0).expect("a 32-byte key"))
    }

    /// Seal and write a live session, revocations included. This is what the CLI and the API
    /// call; [`Store::save`] is the same without revocations.
    pub fn save_session(
        &self,
        id: &str,
        model: &str,
        session: &cipher_core::agent::Session,
    ) -> Result<Header, Error> {
        self.save_with(
            id,
            model,
            &session.messages,
            &session.vault,
            session.passports.revoked_references(),
            session.passports.export(),
            session.checkpoints.clone(),
            session.info.clone(),
            false,
        )
    }

    /// Seal and write a session that has no revocations. `created` is kept from an existing
    /// file of the same id, so a resumed session keeps its age.
    pub fn save(
        &self,
        id: &str,
        model: &str,
        messages: &[Message],
        vault: &Vault,
    ) -> Result<Header, Error> {
        self.save_with(id, model, messages, vault, Vec::new(), Vec::new(), Default::default(), SessionInfo::default(), false)
    }

    #[allow(clippy::too_many_arguments)]
    fn save_with(
        &self,
        id: &str,
        model: &str,
        messages: &[Message],
        vault: &Vault,
        revoked: Vec<EntityRef>,
        passports: Vec<cipher_core::rights::Passport>,
        checkpoints: cipher_core::checkpoint::Journal,
        info: SessionInfo,
        keep_updated: bool,
    ) -> Result<Header, Error> {
        let path = self.path(id)?;
        fs::create_dir_all(&self.dir).map_err(io)?;
        let previous = self.header(id).ok();
        let created = previous.as_ref().map(|h| h.created).unwrap_or_else(now);
        // Renaming or pinning is not activity: History keeps its place.
        let updated = previous.as_ref().filter(|_| keep_updated).map(|h| h.updated).unwrap_or_else(now);
        let header = Header {
            format: FORMAT,
            id: id.to_string(),
            created,
            updated,
            messages: messages.len(),
            model: model.to_string(),
        };
        let entry = history_entry(&header, messages, &info);

        let contents = Contents { messages: messages.to_vec(), vault: vault.export(), revoked, passports, checkpoints, info };
        let plaintext = Zeroizing::new(serde_json::to_vec(&contents).map_err(io)?);
        drop(contents);

        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(io)?;
        let ciphertext = self
            .cipher()?
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &aad(&header) })
            .map_err(|_| Error::Io("encryption failed".into()))?;

        let sealed = Sealed { header: header.clone(), nonce: hex(&nonce), ciphertext: hex(&ciphertext) };
        let bytes = serde_json::to_vec_pretty(&sealed).map_err(io)?;

        // Write beside the target, then rename over it: a crash mid-write leaves the previous
        // version intact instead of half a file.
        let tmp = path.with_extension("session.tmp");
        {
            let mut file = fs::File::create(&tmp).map_err(io)?;
            file.write_all(&bytes).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        fs::rename(&tmp, &path).map_err(io)?;
        // The index follows; if it cannot be written, History rebuilds it from the files.
        let mut index = self.read_index();
        index.retain(|e| e.id != id);
        index.push(entry);
        let _ = self.write_index(&index);
        Ok(header)
    }

    /// Seal a small named file (memories, say) beside the sessions, with the same key. The
    /// name is bound into the encryption, so one file cannot be swapped for another.
    pub fn seal_file(&self, name: &str, plaintext: &[u8]) -> Result<(), Error> {
        if !name.chars().all(|c| c.is_ascii_lowercase() || c == '-' || c == '.') || name.is_empty() {
            return Err(Error::BadId);
        }
        fs::create_dir_all(&self.dir).map_err(io)?;
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(io)?;
        let aad = format!("cipher-file-v1:{name}");
        let ciphertext = self
            .cipher()?
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
            .map_err(|_| Error::Io("encryption failed".into()))?;
        let bytes = serde_json::to_vec(&SealedIndex { nonce: hex(&nonce), ciphertext: hex(&ciphertext) }).map_err(io)?;
        let path = self.dir.join(format!("{name}.sealed"));
        let tmp = path.with_extension("sealed.tmp");
        fs::write(&tmp, bytes).map_err(io)?;
        fs::rename(&tmp, &path).map_err(io)
    }

    /// Open a file sealed with [`Store::seal_file`]; `None` if there is none yet.
    pub fn open_file(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let path = self.dir.join(format!("{name}.sealed"));
        let Ok(bytes) = fs::read(&path) else { return Ok(None) };
        let sealed: SealedIndex = serde_json::from_slice(&bytes).map_err(|e| Error::Format(e.to_string()))?;
        let nonce = unhex(&sealed.nonce)?;
        if nonce.len() != 24 {
            return Err(Error::Unsealed);
        }
        let aad = format!("cipher-file-v1:{name}");
        let plain = self
            .cipher()?
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &unhex(&sealed.ciphertext)?, aad: aad.as_bytes() })
            .map_err(|_| Error::Unsealed)?;
        Ok(Some(Zeroizing::new(plain)))
    }

    fn read_index(&self) -> Vec<HistoryEntry> {
        let read = || -> Result<Vec<HistoryEntry>, Error> {
            let bytes = fs::read(self.dir.join(INDEX_FILE)).map_err(io)?;
            let sealed: SealedIndex = serde_json::from_slice(&bytes).map_err(|e| Error::Format(e.to_string()))?;
            let nonce = unhex(&sealed.nonce)?;
            if nonce.len() != 24 {
                return Err(Error::Unsealed);
            }
            let plaintext = Zeroizing::new(
                self.cipher()?
                    .decrypt(XNonce::from_slice(&nonce), Payload { msg: &unhex(&sealed.ciphertext)?, aad: INDEX_AAD })
                    .map_err(|_| Error::Unsealed)?,
            );
            serde_json::from_slice(&plaintext).map_err(|e| Error::Format(e.to_string()))
        };
        read().unwrap_or_default()
    }

    fn write_index(&self, entries: &[HistoryEntry]) -> Result<(), Error> {
        let plaintext = Zeroizing::new(serde_json::to_vec(entries).map_err(io)?);
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(io)?;
        let ciphertext = self
            .cipher()?
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: INDEX_AAD })
            .map_err(|_| Error::Io("encryption failed".into()))?;
        let bytes = serde_json::to_vec(&SealedIndex { nonce: hex(&nonce), ciphertext: hex(&ciphertext) }).map_err(io)?;
        let path = self.dir.join(INDEX_FILE);
        let tmp = path.with_extension("sealed.tmp");
        fs::write(&tmp, bytes).map_err(io)?;
        fs::rename(&tmp, &path).map_err(io)
    }

    /// Every session that can still be opened, newest first, from the index. A session the
    /// index does not know — or knows in an older state — is unsealed once and the index
    /// brought up to date, so a lost or stale index costs time, never history.
    pub fn history(&self) -> Vec<HistoryEntry> {
        let index: std::collections::HashMap<String, HistoryEntry> =
            self.read_index().into_iter().map(|e| (e.id.clone(), e)).collect();
        let mut changed = false;
        let mut out: Vec<HistoryEntry> = self
            .list()
            .into_iter()
            .filter(|h| !self.is_expired(h))
            .filter_map(|h| match index.get(&h.id) {
                Some(e) if e.updated == h.updated && e.messages == h.messages => Some(e.clone()),
                _ => {
                    changed = true;
                    self.load(&h.id).ok().map(|l| history_entry(&l.header, &l.messages, &l.info))
                }
            })
            .collect();
        if changed || out.len() != index.len() {
            let _ = self.write_index(&out);
        }
        out.sort_by(|a, b| b.updated.cmp(&a.updated).then(a.id.cmp(&b.id)));
        out
    }

    /// Change how a saved session is filed (name, pin, archive) without touching its contents
    /// or its place in History.
    pub fn set_info(&self, id: &str, change: impl FnOnce(&mut SessionInfo)) -> Result<SessionInfo, Error> {
        let mut loaded = self.load(id)?;
        change(&mut loaded.info);
        let info = loaded.info.clone();
        self.save_with(
            id,
            &loaded.header.model,
            &loaded.messages,
            &loaded.vault,
            loaded.revoked,
            loaded.passports,
            loaded.checkpoints,
            loaded.info,
            true,
        )?;
        Ok(info)
    }

    fn read(&self, id: &str) -> Result<Sealed, Error> {
        let bytes = fs::read(self.path(id)?).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::Io(format!("no saved session '{id}'"))
            } else {
                io(e)
            }
        })?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Format(e.to_string()))
    }

    /// The plaintext header only — no key needed, nothing decrypted.
    pub fn header(&self, id: &str) -> Result<Header, Error> {
        Ok(self.read(id)?.header)
    }

    /// Decrypt a session, refusing one past the retention window.
    pub fn load(&self, id: &str) -> Result<Loaded, Error> {
        let sealed = self.read(id)?;
        if sealed.header.id != id || sealed.header.format != FORMAT {
            return Err(Error::Unsealed);
        }
        let age_days = now().saturating_sub(sealed.header.updated) / 86_400;
        if age_days >= self.retain_days {
            return Err(Error::Expired { days: age_days });
        }
        let nonce = unhex(&sealed.nonce)?;
        if nonce.len() != 24 {
            return Err(Error::Unsealed);
        }
        let ciphertext = unhex(&sealed.ciphertext)?;
        let plaintext = Zeroizing::new(
            self.cipher()?
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload { msg: &ciphertext, aad: &aad(&sealed.header) },
                )
                .map_err(|_| Error::Unsealed)?,
        );
        let contents: Contents =
            serde_json::from_slice(&plaintext).map_err(|e| Error::Format(e.to_string()))?;
        Ok(Loaded {
            header: sealed.header,
            vault: Vault::import(&contents.vault),
            messages: contents.messages,
            revoked: contents.revoked,
            passports: contents.passports,
            checkpoints: contents.checkpoints,
            info: contents.info,
        })
    }

    /// Every session's header, oldest first. Unreadable files are skipped, not fatal.
    pub fn list(&self) -> Vec<Header> {
        let mut headers: Vec<Header> = fs::read_dir(&self.dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let id = name.strip_suffix(".session")?.to_string();
                        self.header(&id).ok()
                    })
                    .collect()
            })
            .unwrap_or_default();
        headers.sort_by(|a, b| a.updated.cmp(&b.updated).then(a.id.cmp(&b.id)));
        headers
    }

    pub fn latest(&self) -> Option<Header> {
        self.list().pop()
    }

    pub fn is_expired(&self, header: &Header) -> bool {
        now().saturating_sub(header.updated) / 86_400 >= self.retain_days
    }

    /// Delete a session, overwriting it first.
    ///
    /// Best-effort, and documented as such: on an SSD, a copy-on-write filesystem or a synced
    /// folder, the old blocks may survive the overwrite. What is guaranteed is that the file
    /// is gone and what remains on disk was ciphertext to begin with.
    pub fn remove(&self, id: &str) -> Result<(), Error> {
        let path = self.path(id)?;
        let len = fs::metadata(&path).map_err(io)?.len() as usize;
        {
            let mut file = fs::OpenOptions::new().write(true).open(&path).map_err(io)?;
            file.write_all(&vec![0u8; len]).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        fs::remove_file(&path).map_err(io)?;
        // A keyless store cannot rewrite the index; History drops ids with no file anyway.
        if self.key.is_some() {
            let mut index = self.read_index();
            if index.iter().any(|e| e.id == id) {
                index.retain(|e| e.id != id);
                let _ = self.write_index(&index);
            }
        }
        Ok(())
    }

    /// Remove every session past the retention window. Returns the ids removed.
    pub fn prune(&self) -> Vec<String> {
        self.list()
            .into_iter()
            .filter(|h| self.is_expired(h))
            .filter_map(|h| self.remove(&h.id).ok().map(|_| h.id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::context_ir::EntityKind;

    const SECRET: &str = "sk-live-4f8a2bd91c7e5506";

    #[test]
    fn history_lists_sessions_with_their_filing_and_never_writes_conversation_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("a", "gemini:x", &messages, &vault).unwrap();
        let mut chat = cipher_core::agent::Session::new();
        chat.info.kind = "chat".into();
        chat.messages.push(Message::user("plan the quarterly launch"));
        chat.messages.push(Message::assistant("Here is a plan: CREDENTIAL_01 stays out of it."));
        s.save_session("b", "gemini:x", &chat).unwrap();

        let h = s.history();
        assert_eq!(h.iter().map(|e| e.id.as_str()).collect::<Vec<_>>().len(), 2);
        let b = h.iter().find(|e| e.id == "b").unwrap();
        assert_eq!(b.info.kind, "chat");
        assert_eq!(b.first, "plan the quarterly launch");
        assert!(b.text.contains("Here is a plan"), "replies are searchable");
        // Nothing of the conversation is readable on disk, index included.
        for entry in fs::read_dir(dir.path().join("sessions")).unwrap() {
            let raw = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!raw.contains("quarterly") && !raw.contains("timeout") && !raw.contains(SECRET), "conversation text in the clear");
        }
    }

    #[test]
    fn a_lost_or_stale_index_is_rebuilt_from_the_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("a", "m", &messages, &vault).unwrap();
        s.save("b", "m", &messages, &vault).unwrap();
        fs::remove_file(dir.path().join("sessions").join(INDEX_FILE)).unwrap();
        assert_eq!(s.history().len(), 2, "a lost index costs time, never history");
        // Garbage in place of the index: same.
        fs::write(dir.path().join("sessions").join(INDEX_FILE), b"not an index").unwrap();
        assert_eq!(s.history().len(), 2);
        // A file written before History existed (no info) reads as an unnamed lab session.
        assert_eq!(s.history()[0].info.kind, "");
        assert_eq!(s.history()[0].info.title, None);
    }

    #[test]
    fn renaming_and_pinning_keep_the_contents_and_the_place_in_history() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("a", "m", &messages, &vault).unwrap();
        let before = s.header("a").unwrap().updated;
        std::thread::sleep(std::time::Duration::from_millis(1100));
        s.set_info("a", |i| { i.title = Some("Timeout fix".into()); i.pinned = true; }).unwrap();
        let loaded = s.load("a").unwrap();
        assert_eq!(loaded.info.title.as_deref(), Some("Timeout fix"));
        assert!(loaded.info.pinned);
        assert_eq!(loaded.messages, messages, "the conversation is untouched");
        assert_eq!(loaded.vault.export().len(), vault.export().len(), "the vault is untouched");
        assert_eq!(cipher_core::output::rehydrate("CREDENTIAL_01", &loaded.vault), SECRET);
        assert_eq!(s.header("a").unwrap().updated, before, "filing is not activity");
        assert_eq!(s.history()[0].info.title.as_deref(), Some("Timeout fix"));
    }

    #[test]
    fn a_deleted_session_leaves_history() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("a", "m", &messages, &vault).unwrap();
        s.save("b", "m", &messages, &vault).unwrap();
        s.remove("a").unwrap();
        assert_eq!(s.history().iter().map(|e| e.id.clone()).collect::<Vec<_>>(), vec!["b".to_string()]);
    }

    fn store(dir: &Path, key: [u8; 32]) -> Store {
        Store::new(dir.join("sessions"), Key::from_bytes(key), 7)
    }

    fn session() -> (Vec<Message>, Vault) {
        let mut vault = Vault::new();
        vault.intern(EntityKind::Credential, SECRET);
        let messages = vec![
            Message::user("fix the timeout in config.py"),
            Message::Tool {
                id: "1".into(),
                tool: "read_file".into(),
                content: "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 3\n".into(),
            },
        ];
        (messages, vault)
    }

    #[test]
    fn a_session_round_trips_with_its_vault_intact() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("20260922-101500", "ollama/m", &messages, &vault).unwrap();

        let loaded = s.load("20260922-101500").unwrap();
        assert_eq!(loaded.messages, messages);
        let key = cipher_core::EntityRef("CREDENTIAL_01".into());
        assert_eq!(loaded.vault.resolve(&key).unwrap().value, SECRET);
        assert_eq!(loaded.header.messages, 2);
    }

    #[test]
    fn nothing_secret_is_readable_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("s1", "ollama/m", &messages, &vault).unwrap();
        let raw = fs::read_to_string(dir.path().join("sessions/s1.session")).unwrap();
        assert!(!raw.contains(SECRET), "the vault value is on disk in the clear");
        assert!(!raw.contains("TIMEOUT"), "the conversation is on disk in the clear");
        assert!(!raw.contains("config.py"));
    }

    #[test]
    fn the_wrong_key_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (messages, vault) = session();
        store(dir.path(), [7; 32]).save("s1", "m", &messages, &vault).unwrap();
        assert_eq!(store(dir.path(), [8; 32]).load("s1").err(), Some(Error::Unsealed));
    }

    #[test]
    fn a_modified_ciphertext_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("s1", "m", &messages, &vault).unwrap();
        let path = dir.path().join("sessions/s1.session");
        let mut sealed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let ct = sealed["ciphertext"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if &ct[..1] == "0" { "1" } else { "0" }, &ct[1..]);
        sealed["ciphertext"] = flipped.into();
        fs::write(&path, serde_json::to_vec(&sealed).unwrap()).unwrap();
        assert_eq!(s.load("s1").err(), Some(Error::Unsealed));
    }

    #[test]
    fn editing_the_header_to_dodge_expiry_breaks_decryption() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("s1", "m", &messages, &vault).unwrap();
        let path = dir.path().join("sessions/s1.session");
        let mut sealed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        sealed["header"]["updated"] = (now() + 1).into();
        fs::write(&path, serde_json::to_vec(&sealed).unwrap()).unwrap();
        assert_eq!(s.load("s1").err(), Some(Error::Unsealed));
    }

    #[test]
    fn a_ciphertext_moved_into_another_sessions_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("a", "m", &messages, &vault).unwrap();
        s.save("b", "m", &[Message::user("other")], &Vault::new()).unwrap();
        let a: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("sessions/a.session")).unwrap()).unwrap();
        let path_b = dir.path().join("sessions/b.session");
        let mut b: serde_json::Value = serde_json::from_slice(&fs::read(&path_b).unwrap()).unwrap();
        b["nonce"] = a["nonce"].clone();
        b["ciphertext"] = a["ciphertext"].clone();
        fs::write(&path_b, serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(s.load("b").err(), Some(Error::Unsealed));
    }

    #[test]
    fn a_session_past_retention_is_refused_and_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("old", "m", &messages, &vault).unwrap();
        // Rewrite it genuinely old: re-seal with a back-dated header, as a real old save would be.
        let path = dir.path().join("sessions/old.session");
        let mut sealed: Sealed = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        sealed.header.updated = now() - 30 * 86_400;
        sealed.header.created = sealed.header.updated;
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).unwrap();
        let plaintext = serde_json::to_vec(&Contents { messages, vault: vault.export(), revoked: Vec::new(), passports: Vec::new(), checkpoints: Default::default(), info: Default::default() }).unwrap();
        let ct = s
            .cipher()
            .unwrap()
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &aad(&sealed.header) })
            .unwrap();
        sealed.nonce = hex(&nonce);
        sealed.ciphertext = hex(&ct);
        fs::write(&path, serde_json::to_vec(&sealed).unwrap()).unwrap();

        assert!(matches!(s.load("old"), Err(Error::Expired { .. })));
        assert_eq!(s.prune(), vec!["old".to_string()]);
        assert!(!path.exists());
    }

    #[test]
    fn ids_cannot_reach_outside_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        for bad in ["../x", "a/b", "..", "", "with space", "c:\\x"] {
            assert_eq!(s.load(bad).err(), Some(Error::BadId), "{bad:?}");
            assert_eq!(s.remove(bad).err(), Some(Error::BadId), "{bad:?}");
        }
    }

    #[test]
    fn a_resumed_session_keeps_its_creation_time() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        let first = s.save("s1", "m", &messages, &vault).unwrap();
        let second = s.save("s1", "m", &messages, &vault).unwrap();
        assert_eq!(first.created, second.created);
    }

    #[test]
    fn removal_leaves_no_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path(), [7; 32]);
        let (messages, vault) = session();
        s.save("s1", "m", &messages, &vault).unwrap();
        s.remove("s1").unwrap();
        assert!(!dir.path().join("sessions/s1.session").exists());
        assert!(s.list().is_empty());
    }

    #[test]
    fn a_key_is_created_once_and_then_reused() {
        let dir = tempfile::tempdir().unwrap();
        let a = Key::load_or_create(dir.path()).unwrap();
        let b = Key::load_or_create(dir.path()).unwrap();
        assert_eq!(a.0, b.0);
        assert_eq!(fs::read(dir.path().join("vault.key")).unwrap().len(), 32);
        assert_ne!(a.0, [0u8; 32]);
    }

    fn protect(dir: &Path, current: Option<&str>, new: &str) {
        Key::protect_with_cost(dir, current, new, keyfile::TEST_COST).unwrap();
    }

    fn open_with(dir: &Path, pass: Option<&str>) -> Result<Key, Error> {
        let pass = pass.map(|p| Zeroizing::new(p.to_string()));
        Key::load_or_create_with(dir, &|| pass.clone())
    }

    #[test]
    fn protecting_the_key_keeps_every_existing_session_readable() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let (messages, vault) = session();
        let before = Store::new(project.path().join("s"), Key::load_or_create(home.path()).unwrap(), 7);
        before.save("s1", "m", &messages, &vault).unwrap();
        assert_eq!(Key::state(home.path()), KeyState::Plain);

        protect(home.path(), None, "correct horse battery");
        assert_eq!(Key::state(home.path()), KeyState::Protected);

        let after = Store::new(project.path().join("s"), open_with(home.path(), Some("correct horse battery")).unwrap(), 7);
        assert_eq!(after.load("s1").unwrap().messages, messages);
    }

    #[test]
    fn a_protected_key_needs_its_passphrase() {
        let home = tempfile::tempdir().unwrap();
        Key::load_or_create(home.path()).unwrap();
        protect(home.path(), None, "correct horse battery");
        assert_eq!(open_with(home.path(), None).err(), Some(Error::NeedsPassphrase));
        assert_eq!(open_with(home.path(), Some("wrong passphrase!")).err(), Some(Error::WrongPassphrase));
    }

    #[test]
    fn changing_the_passphrase_keeps_the_same_data_key() {
        let home = tempfile::tempdir().unwrap();
        let original = Key::load_or_create(home.path()).unwrap().0;
        protect(home.path(), None, "first passphrase");
        protect(home.path(), Some("first passphrase"), "second passphrase");
        assert_eq!(open_with(home.path(), Some("first passphrase")).err(), Some(Error::WrongPassphrase));
        assert_eq!(open_with(home.path(), Some("second passphrase")).unwrap().0, original);
    }

    #[test]
    fn changing_the_passphrase_requires_the_current_one() {
        let home = tempfile::tempdir().unwrap();
        Key::load_or_create(home.path()).unwrap();
        protect(home.path(), None, "first passphrase");
        assert!(Key::protect_with_cost(home.path(), Some("not it at all"), "x-new-passphrase", keyfile::TEST_COST).is_err());
        assert!(open_with(home.path(), Some("first passphrase")).is_ok(), "a failed change must not lose the key");
    }

    #[test]
    fn removing_the_passphrase_restores_the_plain_key() {
        let home = tempfile::tempdir().unwrap();
        let original = Key::load_or_create(home.path()).unwrap().0;
        protect(home.path(), None, "correct horse battery");
        Key::unprotect(home.path(), "correct horse battery").unwrap();
        assert_eq!(Key::state(home.path()), KeyState::Plain);
        assert_eq!(Key::load_or_create(home.path()).unwrap().0, original);
    }

    #[test]
    fn a_keyless_store_lists_and_removes_but_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let (messages, vault) = session();
        store(dir.path(), [7; 32]).save("s1", "m", &messages, &vault).unwrap();
        let keyless = Store::keyless(dir.path().join("sessions"), 7);
        assert_eq!(keyless.list().len(), 1);
        assert_eq!(keyless.load("s1").err(), Some(Error::NeedsPassphrase));
        assert_eq!(keyless.save("s2", "m", &messages, &vault).err(), Some(Error::NeedsPassphrase));
        keyless.remove("s1").unwrap();
        assert!(keyless.list().is_empty());
    }

    #[test]
    fn listing_needs_no_key_and_reveals_only_the_header() {
        let dir = tempfile::tempdir().unwrap();
        let (messages, vault) = session();
        store(dir.path(), [7; 32]).save("s1", "ollama/m", &messages, &vault).unwrap();
        let listed = store(dir.path(), [9; 32]).list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].model, "ollama/m");
    }
}
