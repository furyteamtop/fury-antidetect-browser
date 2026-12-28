// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The vault — one key on this machine, and what it seals.
//!
//! # What it protects and what it cannot
//!
//! The local database holds proxy passwords and rotation links, and a rotation
//! link usually embeds an API key. Those were stored as typed. The file is mode
//! 0600 under a 0700 directory, which stops other users but not backup
//! software, sync clients, crash reporters or anything else running as this
//! user that copies a directory wholesale.
//!
//! So the secret columns are sealed with a key that lives in the OS keychain
//! rather than beside them. What that buys is real but bounded, and worth
//! stating plainly: a copied `fury.db` is now useless on its own. It is not a
//! defence against a process running as this user, which can ask the keychain
//! for the key exactly as the agent does.
//!
//! # Why this shape
//!
//! One machine key sealing individual values, rather than an encrypted
//! database. It is the same construction the bundle format needs
//! (docs/06-profile-sync.md): a key that never leaves the client, sealing
//! payloads a server only ever stores. Building it here first means the sync
//! layer inherits something already in use rather than something written the
//! week it is needed.
//!
//! Values carry a version prefix, so a database written before the vault
//! existed still reads — and is sealed the next time it is saved. A migration
//! that must run before the app starts is a migration that fails on somebody's
//! laptop at the worst moment.

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const SERVICE: &str = "dev.fury.agent";
const ACCOUNT: &str = "vault-key";
const PREFIX: &str = "fury:v1:";
const NONCE_LEN: usize = 24;

/// How long a refusal is believed on Windows, where asking again shows no
/// dialog. Elsewhere it is believed until somebody presses "ask again".
const ASK_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(15);

type KeyBytes = [u8; 32];

/// The machine key, created on first use.
///
/// Read once and cached for the process: a keychain read is a round trip to a
/// daemon, and the profile list seals and opens a handful of values every time
/// it refreshes.
///
/// The read is deliberately *lazy*. macOS ties keychain permission to the
/// signature of the binary asking, so a rebuilt agent — a development build, or
/// any user the day after an update — gets a modal dialog, and the read blocks
/// inside the Security framework until somebody clicks it. Doing that at
/// startup meant the agent hung before it had logged a single line and before
/// the socket existed: from the application, an agent that simply never came
/// up. Loading on first use costs nothing when the answer is cached and keeps
/// the failure where it can be explained.
///
/// A failed read is remembered too, so a refused keychain does not put its
/// dialog up again at every list refresh -- but only until `retry`. It used to
/// be remembered for the life of the process: one dismissed dialog after an
/// update and every sealed proxy password read back as empty until Fury was
/// restarted, with nothing on screen to say so (tester, 15.10.2026).
///
/// On Windows the key is kept twice, the second time in the data directory
/// under the user's own DPAPI protection. Credential Manager refuses an agent
/// started outside a desktop logon, and an entry removed from it used to be
/// replaced by a new key in silence, which left every saved password unreadable
/// from the next start on. A user with 402 proxies met one of the two on
/// 23.12.2026.
///
/// On Linux it is kept twice too, for a server with no secret service at all.
/// Nothing there can seal the copy, so it is a 0600 file, and it lives outside
/// the data directory: a copied `fury.db`, or a copied Fury directory, still
/// opens nothing. Whoever copies the whole home directory gets both. Before
/// this the passwords were stored as typed (measured 28.12.2026).
pub struct Vault {
    key: std::sync::Mutex<Key>,
}

enum Key {
    Unread,
    /// The first one seals; all of them open.
    Have(Vec<KeyBytes>),
    Failed(std::time::Instant),
}

impl Vault {
    pub fn open() -> Self {
        Self { key: std::sync::Mutex::new(Key::Unread) }
    }

    /// The key, read from the keychain the first time anything needs it.
    /// Held across the read, as the OnceLock before it was: two callers must
    /// not put up two dialogs.
    fn keys(&self) -> Option<Vec<KeyBytes>> {
        let mut k = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let ask = match &*k {
            Key::Unread => true,
            Key::Failed(at) => cfg!(windows) && at.elapsed() >= ASK_AGAIN_AFTER,
            Key::Have(_) => false,
        };
        if ask {
            *k = match load_or_create() {
                Some(keys) => Key::Have(keys),
                None => Key::Failed(std::time::Instant::now()),
            };
        }
        match &*k {
            Key::Have(keys) => Some(keys.clone()),
            _ => None,
        }
    }

    /// Ask the keychain again after a failed read; the operator's "try again"
    /// once they have seen why their passwords are blank.
    pub fn retry(&self) -> bool {
        {
            let mut k = self.key.lock().unwrap_or_else(|e| e.into_inner());
            if let Key::Failed(_) = *k {
                *k = Key::Unread;
            }
        }
        self.available()
    }

    /// Read the key now, off the caller's thread.
    ///
    /// Called once at startup so the usual case — a granted keychain, a few
    /// milliseconds — is over before the first profile is listed, and the
    /// unusual one puts its dialog on screen next to a running application
    /// rather than in place of one.
    pub fn prime(self: &std::sync::Arc<Self>) {
        let vault = std::sync::Arc::clone(self);
        std::thread::spawn(move || {
            let _ = vault.keys();
        });
    }

    /// Seal a value for storage. Returns it unchanged when there is no key —
    /// an unavailable keychain must not stop someone using the application,
    /// and refusing to save a proxy would do exactly that.
    pub fn seal(&self, plain: &str) -> String {
        let Some(key) = self.keys().and_then(|k| k.first().copied()) else {
            return plain.to_string();
        };
        let nonce: [u8; NONCE_LEN] = rand::random();
        let cipher = XChaCha20Poly1305::new((&key).into());
        match cipher.encrypt(XNonce::from_slice(&nonce), plain.as_bytes()) {
            Ok(sealed) => {
                let mut blob = nonce.to_vec();
                blob.extend_from_slice(&sealed);
                format!("{PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(blob))
            }
            Err(_) => plain.to_string(),
        }
    }

    /// Open a stored value.
    ///
    /// A value without the prefix was written before the vault existed and is
    /// returned as it is. That is what makes this migration-free: nothing has
    /// to be rewritten before the app will start.
    pub fn open_value(&self, stored: &str) -> String {
        // An empty string rather than the ciphertext: a password that fails
        // to open must not be handed to a proxy as if it were the password.
        self.try_open(stored).unwrap_or_default()
    }

    /// Whether a stored value reads back as what was sealed. False for one
    /// sealed under a key this machine cannot get at right now -- which a save
    /// must then leave alone rather than overwrite with the blank it showed.
    pub fn opens(&self, stored: &str) -> bool {
        self.try_open(stored).is_some()
    }

    fn try_open(&self, stored: &str) -> Option<String> {
        let Some(rest) = stored.strip_prefix(PREFIX) else {
            return Some(stored.to_string());
        };
        let keys = self.keys()?;
        let blob = base64::engine::general_purpose::STANDARD.decode(rest).ok()?;
        if blob.len() <= NONCE_LEN {
            return None;
        }
        keys.iter()
            .find_map(|key| {
                XChaCha20Poly1305::new(key.into())
                    .decrypt(XNonce::from_slice(&blob[..NONCE_LEN]), &blob[NONCE_LEN..])
                    .ok()
            })
            .and_then(|v| String::from_utf8(v).ok())
    }

    pub fn available(&self) -> bool {
        self.keys().is_some()
    }

    /// A vault with a known key, so tests never touch the real keychain — and
    /// never leave an entry behind on the machine that ran them.
    #[cfg(test)]
    pub fn for_tests(key: [u8; 32]) -> Self {
        Self { key: std::sync::Mutex::new(Key::Have(vec![key])) }
    }

    #[cfg(test)]
    pub fn for_tests_without_key() -> Self {
        Self { key: std::sync::Mutex::new(Key::Failed(std::time::Instant::now())) }
    }
}

fn load_or_create() -> Option<Vec<KeyBytes>> {
    // Never the real keychain from a test build. Tests that build a whole
    // Agent (`Agent::new`, the ipc tests) reach the vault through `open`, not
    // `for_tests`, and every rebuild of the test binary is a new program to
    // macOS, so "Always Allow" did not stick: a full `cargo test` asked for
    // the login keychain password again and again (03.12.2026). A fixed key in
    // memory seals and opens the same way and leaves nothing on the machine.
    if cfg!(test) {
        return Some(vec![[0x5au8; 32]]);
    }
    let copy = Copy::here();
    let saved = copy.read();
    settle(from_keychain(), saved, |k| copy.write(k), to_keychain)
}

/// What the credential store said.
enum Stored {
    Key(KeyBytes),
    Nothing,
    Refused,
    /// No store to ask, or none that answers: Linux without a secret service.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Absent,
}

/// Which keys to use, and what has to be written so the next start finds them.
///
/// A key is only ever made when neither place has one. One that is in the copy
/// but not in the store goes back to the store.
fn settle(
    stored: Stored,
    saved: Vec<KeyBytes>,
    write_copy: impl Fn(&[KeyBytes]) -> bool,
    write_store: impl Fn(&KeyBytes) -> bool,
) -> Option<Vec<KeyBytes>> {
    match stored {
        Stored::Key(key) => {
            let mut keys = vec![key];
            keys.extend(saved.iter().copied().filter(|k| *k != key));
            if keys != saved {
                write_copy(&keys);
            }
            Some(keys)
        }
        Stored::Refused if saved.is_empty() => None,
        Stored::Refused => {
            tracing::warn!("the credential store refused; using this user's own copy of the vault key");
            Some(saved)
        }
        Stored::Absent if !saved.is_empty() => Some(saved),
        // A locked desktop keyring looks the same. The key it holds joins this
        // one when it answers (Stored::Key above), so nothing is lost by it.
        Stored::Absent => {
            let key: KeyBytes = rand::random();
            tracing::info!("no credential store on this machine; keeping the vault key in a file of this user's");
            write_copy(&[key]).then(|| vec![key])
        }
        Stored::Nothing if !saved.is_empty() => {
            tracing::warn!("the vault key was gone from the credential store; put back from the copy");
            write_store(&saved[0]);
            Some(saved)
        }
        Stored::Nothing => {
            let key: KeyBytes = rand::random();
            // Logged because it is also what a removed credential looks like:
            // passwords saved before this line do not open after it.
            tracing::info!("no vault key on this machine; making one");
            // Kept somewhere, or not used: a key nobody stored seals passwords
            // that nothing can open after a restart.
            let copied = write_copy(&[key]);
            (write_store(&key) || copied).then(|| vec![key])
        }
    }
}

/// The second copy: in the data directory on Windows, outside it on Linux.
/// On macOS it holds nothing.
struct Copy {
    #[cfg(any(windows, target_os = "linux"))]
    path: std::path::PathBuf,
}

#[cfg(windows)]
impl Copy {
    fn here() -> Self {
        Self { path: crate::paths::data_dir().join("vault-keys.bin") }
    }

    fn read(&self) -> Vec<KeyBytes> {
        let sealed = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %e, "could not read the copy of the vault key");
                }
                return Vec::new();
            }
        };
        match fury_platform::user_seal::open(&sealed) {
            Ok(plain) => plain.chunks_exact(32).filter_map(|c| c.try_into().ok()).collect(),
            Err(e) => {
                tracing::warn!(error = %e, "the copy of the vault key does not open for this user");
                // Set aside rather than written over: it opens again if the
                // Windows password that protects it comes back.
                let aside = self.path.with_extension("unreadable");
                if !aside.exists() {
                    let _ = std::fs::rename(&self.path, aside);
                }
                Vec::new()
            }
        }
    }

    fn write(&self, keys: &[KeyBytes]) -> bool {
        let done = fury_platform::user_seal::seal(&keys.concat()).and_then(|sealed| {
            let part = self.path.with_extension("part");
            std::fs::write(&part, sealed)?;
            fury_platform::perms::owner_only_file(&part)?;
            std::fs::rename(&part, &self.path)
        });
        if let Err(e) = &done {
            tracing::warn!(error = %e, "could not keep a copy of the vault key");
        }
        done.is_ok()
    }
}

#[cfg(target_os = "linux")]
impl Copy {
    fn here() -> Self {
        // One per data directory, as the socket is: two installations of one
        // user must not overwrite each other's key.
        let tag = fury_platform::dirs::short_tag(&crate::paths::data_dir());
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/state")))
            .unwrap_or_else(crate::paths::data_dir);
        Self { path: state.join("fury").join(format!("vault-keys-{tag}")) }
    }

    fn read(&self) -> Vec<KeyBytes> {
        match std::fs::read(&self.path) {
            Ok(b) => b.chunks_exact(32).filter_map(|c| c.try_into().ok()).collect(),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %e, path = %self.path.display(), "could not read the vault key file");
                }
                Vec::new()
            }
        }
    }

    fn write(&self, keys: &[KeyBytes]) -> bool {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let part = self.path.with_extension("part");
        let done = (|| {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
                fury_platform::perms::owner_only_dir(dir)?;
            }
            let _ = std::fs::remove_file(&part);
            // 0600 from the first byte rather than chmod after the write.
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?;
            f.write_all(&keys.concat())?;
            f.sync_all()?;
            std::fs::rename(&part, &self.path)
        })();
        if let Err(e) = &done {
            tracing::warn!(error = %e, path = %self.path.display(), "could not write the vault key file");
        }
        done.is_ok()
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
impl Copy {
    fn here() -> Self {
        Self {}
    }
    fn read(&self) -> Vec<KeyBytes> {
        Vec::new()
    }
    fn write(&self, _: &[KeyBytes]) -> bool {
        false
    }
}

fn to_keychain(key: &KeyBytes) -> bool {
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);
    // Refusing to run would be worse. Losing the ability to seal is a
    // downgrade; losing the application is a failure.
    keyring::Entry::new(SERVICE, ACCOUNT)
        .and_then(|e| e.set_password(&encoded))
        .inspect_err(|e| tracing::warn!(error = %e, "could not store the vault key"))
        .is_ok()
}

fn from_keychain() -> Stored {
    // Logged before the call, not after: on a signature the keychain does not
    // recognise this blocks until a dialog is answered, and the log is the only
    // place that says why.
    tracing::info!("reading the vault key — the OS may ask for permission");

    match keyring::Entry::new(SERVICE, ACCOUNT).and_then(|e| e.get_password()) {
        Ok(text) => match base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()
            .and_then(|v| v.try_into().ok())
        {
            Some(key) => Stored::Key(key),
            None => {
                tracing::warn!("what the credential store holds is not a vault key");
                Stored::Refused
            }
        },
        Err(keyring::Error::NoEntry) => Stored::Nothing,
        Err(e) => {
            #[cfg(target_os = "linux")]
            {
                tracing::info!(error = %e, "no secret service answered; the vault key file is used instead");
                Stored::Absent
            }
            #[cfg(not(target_os = "linux"))]
            {
                tracing::warn!(error = %e, "could not read the vault key");
                Stored::Refused
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vault with a known key, so the tests do not touch the real keychain.
    fn fixed() -> Vault {
        Vault::for_tests([7u8; 32])
    }

    #[test]
    fn a_sealed_value_does_not_contain_the_secret() {
        let v = fixed();
        let sealed = v.seal("s3cr3t-proxy-password");
        assert!(sealed.starts_with(PREFIX));
        assert!(!sealed.contains("s3cr3t"), "the plaintext survived: {sealed}");
        assert_eq!(v.open_value(&sealed), "s3cr3t-proxy-password");
    }

    #[test]
    fn sealing_twice_gives_different_bytes() {
        // A per-value nonce. Without it, two profiles sharing a password would
        // be visibly the same row in a stolen database.
        let v = fixed();
        assert_ne!(v.seal("same"), v.seal("same"));
    }

    #[test]
    fn a_value_written_before_the_vault_still_reads() {
        // No migration step: an old database opens, and its values are sealed
        // the next time they are saved.
        let v = fixed();
        assert_eq!(v.open_value("plain-old-password"), "plain-old-password");
    }

    #[test]
    fn a_value_from_another_machine_opens_as_empty_not_as_ciphertext() {
        let sealed = fixed().seal("theirs");
        let other = Vault::for_tests([9u8; 32]);
        // Handing a proxy the base64 of somebody else's ciphertext, as if it
        // were a password, would be worse than failing.
        assert_eq!(other.open_value(&sealed), "");
    }

    #[test]
    fn without_a_keychain_values_pass_through_rather_than_breaking() {
        let none = Vault::for_tests_without_key();
        assert_eq!(none.seal("as typed"), "as typed");
        assert_eq!(none.open_value("as typed"), "as typed");
        assert!(!none.available());
    }

    const A: KeyBytes = [1; 32];
    const B: KeyBytes = [2; 32];

    /// `settle` with what it wrote: the keys, the copy, the store.
    #[allow(clippy::type_complexity)]
    fn settled(stored: Stored, saved: &[KeyBytes], disk: bool, store: bool) -> (Option<Vec<KeyBytes>>, Option<Vec<KeyBytes>>, Option<KeyBytes>) {
        let (copy, kept) = (std::cell::RefCell::new(None), std::cell::Cell::new(None));
        let keys = settle(
            stored,
            saved.to_vec(),
            |k| {
                *copy.borrow_mut() = Some(k.to_vec());
                disk
            },
            |k| {
                kept.set(Some(*k));
                store
            },
        );
        (keys, copy.into_inner(), kept.get())
    }

    #[test]
    fn a_key_lost_by_the_credential_store_comes_back_from_the_copy() {
        // The first start of this version copies the key it finds.
        assert_eq!(settled(Stored::Key(A), &[], true, true), (Some(vec![A]), Some(vec![A]), None));
        // And writes nothing on every start after it.
        assert_eq!(settled(Stored::Key(A), &[A], true, true), (Some(vec![A]), None, None));
        // Refused, as over SSH or from the scheduler.
        assert_eq!(settled(Stored::Refused, &[A], true, true), (Some(vec![A]), None, None));
        // Removed: the same key goes back, never a new one.
        assert_eq!(settled(Stored::Nothing, &[A], true, true), (Some(vec![A]), None, Some(A)));
        // Replaced: new values under the new key, old ones still open.
        assert_eq!(settled(Stored::Key(B), &[A], true, true), (Some(vec![B, A]), Some(vec![B, A]), None));
    }

    #[test]
    fn a_key_is_used_only_once_it_is_kept_somewhere() {
        let (keys, copy, kept) = settled(Stored::Nothing, &[], true, false);
        assert_eq!(keys, copy, "the copy alone is enough");
        assert_eq!(keys.unwrap()[0], kept.unwrap());
        assert_eq!(settled(Stored::Nothing, &[], false, false).0, None);
        assert_eq!(settled(Stored::Refused, &[], true, true), (None, None, None), "a refusal is not an absence");
    }

    #[test]
    fn a_server_with_no_credential_store_keeps_its_key_in_the_copy() {
        let (keys, copy, kept) = settled(Stored::Absent, &[], true, false);
        assert!(keys.is_some() && keys == copy && kept.is_none());
        assert_eq!(settled(Stored::Absent, &[A], true, false), (Some(vec![A]), None, None));
        assert_eq!(settled(Stored::Absent, &[], false, false).0, None, "a key nobody kept is not used");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_key_file_is_this_users_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fury-vault-{:08x}", rand::random::<u32>()));
        let copy = Copy { path: dir.join("fury").join("vault-keys-test") };
        assert!(copy.read().is_empty());
        assert!(copy.write(&[A, B]) && copy.write(&[B, A]));
        assert_eq!(copy.read(), vec![B, A]);
        assert_eq!(std::fs::metadata(&copy.path).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_older_key_still_opens_what_it_sealed() {
        let sealed = Vault::for_tests(A).seal("old");
        let both = Vault { key: std::sync::Mutex::new(Key::Have(vec![B, A])) };
        assert_eq!(both.open_value(&sealed), "old");
        assert!(!Vault::for_tests(A).opens(&both.seal("new")), "and the first key seals");
    }
}
