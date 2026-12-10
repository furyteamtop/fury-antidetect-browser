// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Moving a project between machines.
//!
//! # Why this is encrypted and not a zip
//!
//! The file carries the thing the whole product exists to protect: cookie jars
//! for live accounts, and the passwords of the proxies they go out through.
//! A plain archive of that is worse than useless — it is the asset, in the
//! clear, in a Downloads folder, on a USB stick, in a chat message. So the
//! export takes a passphrase and the file is unreadable without it.
//!
//! Argon2id derives the key, because what a human types is low-entropy and a
//! fast hash would make the passphrase the weak point. XChaCha20-Poly1305 seals
//! it, because a 24-byte nonce can be random without anyone having to keep a
//! counter — and because it authenticates: a file someone has edited fails to
//! open rather than importing something else.
//!
//! # What it is not
//!
//! Not a substitute for a server. What comes out is a *copy*: whoever receives
//! it has those profiles forever, and nothing you do afterwards reaches them.
//! Sharing that can be withdrawn is what the team server is for (docs/13).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};

use crate::store::{Profile, Proxy, Store};

/// Magic and version. Read before anything else, so a file from a later
/// version says so instead of failing as "wrong passphrase" — which is the
/// error people spend an hour on.
const MAGIC: &[u8; 8] = b"FURY-EX2";
/// The first format. Same layout, weaker key derivation — see `derive_key`.
/// Still read, never written: a file someone exported last month has to open.
const MAGIC_V1: &[u8; 8] = b"FURY-EX1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

#[derive(Serialize, Deserialize)]
pub struct Manifest {
    pub project_name: String,
    pub exported_at: String,
    pub profiles: Vec<Profile>,
    /// Only the proxies these profiles actually use.
    pub proxies: Vec<Proxy>,
    /// Whether browser data rode along, so the import can say what it restored.
    pub with_data: bool,
    /// Old profile id to the hex key its cookies were moved onto for the trip
    /// (#67). Left as they were, the rows are under the exporting machine's
    /// key -- DPAPI, the keychain -- and the importing browser deletes what it
    /// cannot read. Inside the sealed archive, so as safe as the cookies are.
    /// Absent in files from before this: those import as they always did.
    #[serde(default)]
    pub cookie_keys: std::collections::HashMap<String, String>,
}

/// What it takes to start the browser for one profile: the core, and the
/// config and UI locale it accepts. Needed only when a profile's cookies have
/// to be moved off this machine's key.
pub type CoreFor<'a> =
    dyn Fn(&Profile) -> anyhow::Result<(PathBuf, serde_json::Value, String)> + Send + Sync + 'a;

/// Write a project to `dest`.
pub async fn export_project(
    store: &Store,
    project_id: &str,
    dest: &Path,
    passphrase: &str,
    with_data: bool,
    profile_dir: impl Fn(&str) -> PathBuf,
    core_for: &CoreFor<'_>,
) -> anyhow::Result<u64> {
    if passphrase.chars().count() < 8 {
        anyhow::bail!("the passphrase must be at least 8 characters — this file holds live accounts");
    }

    let project = store
        .projects()
        .await?
        .into_iter()
        .find(|p| p.id == project_id)
        .ok_or_else(|| anyhow::anyhow!("no such project"))?;

    let profiles = store.profiles(Some(project_id)).await?;
    let used: Vec<Proxy> = {
        let ids: Vec<String> = profiles
            .iter()
            .filter_map(|p| p.proxy.as_ref().map(|x| x.id.clone()))
            .collect();
        // Fetched whole rather than taken from the join, which drops the
        // rotation link and the checker on purpose.
        store
            .proxies()
            .await?
            .into_iter()
            .filter(|x| ids.contains(&x.id))
            .collect()
    };

    // The cookies first, as for a team upload (rekey.rs): each jar goes out
    // under a key that travels with it, never under this machine's. The
    // profile on disk is not touched; the moved jar is packed in its place.
    // Refused rather than sent anyway: an export that arrives logged out has
    // already lost the accounts on the other side.
    let mut cookie_keys = std::collections::HashMap::new();
    let mut moved: Vec<(String, Option<crate::rekey::Rekeyed>, Vec<crate::bundle::Swap>)> = Vec::new();
    if with_data {
        for profile in &profiles {
            let dir = profile_dir(&profile.id);
            let Some(jar) = crate::rekey::jar(&dir) else { continue };
            let own = store.local_cookie_key(&profile.id).await?;
            let key = own.unwrap_or_else(rand::random);
            let rekeyed = if crate::rekey::census(&dir.join(&jar)).await?.machine_bound > 0 {
                let (binary, config, ui_locale) = core_for(profile)?;
                let core = crate::rekey::Core { binary: &binary, config: &config, ui_locale: &ui_locale };
                Box::pin(crate::rekey::rekey(&dir, &core, key)).await.map_err(|e| {
                    anyhow::anyhow!(
                        "the project was not exported: the cookies of \"{}\" could not be moved \
                         off this machine's key ({e:#}). Nothing was changed here",
                        profile.name
                    )
                })?
            } else {
                None
            };
            let swaps = match &rekeyed {
                Some(r) => r.swaps(&dir),
                // Nothing to move: the jar is already under `key`, or holds no
                // encrypted row. The marker still goes, so the other side's
                // launch guard knows which key the jar expects.
                None => Vec::new(),
            };
            cookie_keys.insert(profile.id.clone(), crate::bundle::hex(&key));
            moved.push((profile.id.clone(), rekeyed, swaps));
        }
    }

    let manifest = Manifest {
        project_name: project.name,
        exported_at: now(),
        profiles: profiles.clone(),
        proxies: used,
        with_data,
        cookie_keys,
    };

    // tar in memory, then gzip, then seal. Small enough to hold: without
    // browser data a project is kilobytes, and with it the alternative is
    // streaming encryption, which buys nothing until profiles are gigabytes.
    let mut archive = tar::Builder::new(Vec::new());
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    append_bytes(&mut archive, "manifest.json", &manifest_bytes)?;

    if with_data {
        for profile in &profiles {
            let dir = profile_dir(&profile.id);
            if !dir.exists() {
                continue;
            }
            let prefix = PathBuf::from("data").join(&profile.id);
            let swaps = moved
                .iter()
                .find(|(id, _, _)| *id == profile.id)
                .map(|(_, _, s)| s.as_slice())
                .unwrap_or(&[]);
            append_tree(&mut archive, &dir, &dir, &prefix, swaps)?;
            for swap in swaps {
                if let Some(from) = &swap.from {
                    let mut file = std::fs::File::open(from)?;
                    archive.append_file(prefix.join(&swap.path), &mut file)?;
                }
            }
            if let Some(hex) = manifest.cookie_keys.get(&profile.id) {
                if !swaps.iter().any(|s| s.path == Path::new(crate::rekey::KEY_MARKER)) {
                    let key = crate::bundle::unhex(hex).expect("written above");
                    append_bytes(
                        &mut archive,
                        &prefix.join(crate::rekey::KEY_MARKER).to_string_lossy(),
                        fury_shared::keys::key_fingerprint(&key).as_bytes(),
                    )?;
                }
            }
        }
    }
    drop(moved);
    let tar_bytes = archive.into_inner()?;

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes)?;
    let compressed = gz.finish()?;

    let salt: [u8; SALT_LEN] = rand::random();
    let nonce_bytes: [u8; NONCE_LEN] = rand::random();
    let cipher = XChaCha20Poly1305::new((&derive_key(passphrase, &salt, Version::V2)?).into());
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), compressed.as_ref())
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;

    let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&sealed);

    std::fs::write(dest, &out)?;
    // The file is the accounts. Not readable by anyone else, even for the
    // moment it sits in a Downloads folder — which on Windows is exactly where
    // an inherited ACL is least predictable.
    let _ = fury_platform::perms::owner_only_file(dest);
    Ok(out.len() as u64)
}

/// Read a project back in, into a new project of its own.
///
/// Always a new project rather than a merge: importing twice must not
/// half-overwrite what is already there, and a profile that arrives with the
/// same id as a live one is a different account with a coincidence, not the
/// same account.
pub async fn import_project(
    store: &Store,
    src: &Path,
    passphrase: &str,
    profile_dir: impl Fn(&str) -> PathBuf,
) -> anyhow::Result<(String, usize)> {
    let raw = std::fs::read(src)?;
    let version = match raw.get(..MAGIC.len()) {
        Some(m) if m == MAGIC => Version::V2,
        Some(m) if m == MAGIC_V1 => Version::V1,
        _ => anyhow::bail!("this is not a Fury export file"),
    };
    if raw.len() < MAGIC.len() + SALT_LEN + NONCE_LEN {
        anyhow::bail!("this is not a Fury export file");
    }

    let salt = &raw[MAGIC.len()..MAGIC.len() + SALT_LEN];
    let nonce = &raw[MAGIC.len() + SALT_LEN..MAGIC.len() + SALT_LEN + NONCE_LEN];
    let sealed = &raw[MAGIC.len() + SALT_LEN + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new((&derive_key(passphrase, salt, version)?).into());
    let compressed = cipher
        .decrypt(XNonce::from_slice(nonce), sealed)
        .map_err(|_| anyhow::anyhow!("wrong passphrase, or the file has been altered"))?;

    let mut gz = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut tar_bytes = Vec::new();
    gz.read_to_end(&mut tar_bytes)?;

    let mut archive = tar::Archive::new(tar_bytes.as_slice());
    let mut manifest: Option<Manifest> = None;
    let mut data: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_path_buf();
        if path == Path::new("manifest.json") {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            manifest = Some(serde_json::from_slice(&buf)?);
        } else if let Ok(rest) = path.strip_prefix("data") {
            let mut parts = rest.components();
            let Some(id) = parts.next() else { continue };
            let id = id.as_os_str().to_string_lossy().to_string();
            let inner: PathBuf = parts.as_path().to_path_buf();
            // Refuse anything that would climb out of the profile directory. A
            // crafted archive with ../.. in a path is the classic way to write
            // outside the destination.
            if inner.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                anyhow::bail!("the archive contains a path that escapes its directory");
            }
            if entry.header().entry_type().is_file() {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                data.push((id, inner, buf));
            }
        }
    }

    let manifest = manifest.ok_or_else(|| anyhow::anyhow!("the archive has no manifest"))?;
    // Marked, because an import lands beside the project it came from as often
    // as not — and two identical names in a sidebar is a question the operator
    // has to answer by clicking.
    let taken: Vec<String> = store.projects().await?.into_iter().map(|p| p.name).collect();
    let name = if taken.contains(&manifest.project_name) {
        format!("{} (imported)", manifest.project_name)
    } else {
        manifest.project_name.clone()
    };
    let project_id = store.create_project(&name, "").await?;

    // Proxies first: a profile references one, so it has to exist. Ids are
    // remapped, because the receiving machine may already have a proxy under
    // the same id from an earlier import of the same file.
    let mut proxy_ids = std::collections::HashMap::new();
    for proxy in &manifest.proxies {
        let mut fresh = proxy.clone();
        fresh.id = String::new();
        let new_id = store.upsert_proxy(&fresh).await?;
        proxy_ids.insert(proxy.id.clone(), new_id);
    }

    let mut ids = std::collections::HashMap::new();
    for profile in &manifest.profiles {
        let mut fresh = profile.clone();
        fresh.id = String::new();
        fresh.project_id = Some(project_id.clone());
        fresh.proxy = profile.proxy.as_ref().and_then(|x| {
            proxy_ids.get(&x.id).map(|id| Proxy {
                id: id.clone(),
                ..x.clone()
            })
        });
        // `proxy_id` is what `upsert_profile` writes, ahead of `proxy`, and
        // the manifest carries the source machine's id there. Left as it came,
        // the insert points at a proxy this machine never had and SQLite
        // refuses it (#66). The same test on one store could not see this:
        // the old id still existed there.
        fresh.proxy_id = fresh.proxy.as_ref().map(|x| x.id.clone());
        // The seed rides along deliberately: a profile that comes back with a
        // different fingerprint is a different machine, and the account it
        // holds would notice.
        let new_id = store.upsert_profile(&fresh).await?;
        if let Some(key) = manifest.cookie_keys.get(&profile.id) {
            let key = crate::bundle::unhex(key)
                .ok_or_else(|| anyhow::anyhow!("the archive holds a damaged cookie key"))?;
            store.set_local_cookie_key(&new_id, &key).await?;
        }
        ids.insert(profile.id.clone(), new_id);
    }

    for (old_id, inner, bytes) in data {
        let Some(new_id) = ids.get(&old_id) else { continue };
        let target = profile_dir(new_id).join(&inner);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &bytes)?;
    }

    Ok((project_id, manifest.profiles.len()))
}

/// Turn the passphrase into a key.
///
/// `Argon2::default()` is 19 MiB and two passes — chosen for hashing a login
/// password on a busy server, where the cost is paid on every request. It is
/// the wrong parameter set here and was a real weakness: this file *is* the
/// asset. Cookie jars for live accounts and the passwords of the proxies they
/// go out through, sitting in a Downloads folder or on a USB stick, guarded by
/// whatever phrase a person typed. Against a phrase a human invented, 19 MiB
/// puts a GPU cluster within reach.
///
/// So the current format uses the same parameters as the vault key: 256 MiB and
/// three passes, about a second on the machines this ships to, and out of range
/// for guessing at scale. The cost is paid twice in a lifetime — once writing
/// the file, once reading it.
///
/// V1 files keep opening with the old parameters. Refusing them to fix the
/// derivation would strand exports people already made.
fn derive_key(passphrase: &str, salt: &[u8], version: Version) -> anyhow::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    let argon = match version {
        Version::V1 => Argon2::default(),
        Version::V2 => {
            let params = argon2::Params::new(
                fury_shared::keys::KDF_MEMORY_KIB,
                fury_shared::keys::KDF_PASSES,
                fury_shared::keys::KDF_LANES,
                Some(32),
            )
            .map_err(|e| anyhow::anyhow!("bad Argon2 parameters: {e}"))?;
            Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        }
    };
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("deriving the key failed: {e}"))?;
    Ok(key)
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Version {
    V1,
    V2,
}

/// A profile directory into the archive under `prefix`, everything as it is
/// on disk except what `swaps` names: those are left out here and added from
/// where they were rewritten by the caller. The key marker is always left out,
/// because the caller writes the one for the key the jar now has.
fn append_tree<W: Write>(
    archive: &mut tar::Builder<W>,
    root: &Path,
    dir: &Path,
    prefix: &Path,
    swaps: &[crate::bundle::Swap],
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            append_tree(archive, root, &path, prefix, swaps)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root)?;
            if rel == Path::new(crate::rekey::KEY_MARKER) || swaps.iter().any(|s| s.path == rel) {
                continue;
            }
            let mut file = std::fs::File::open(&path)?;
            archive.append_file(prefix.join(rel), &mut file)?;
        }
    }
    Ok(())
}

fn append_bytes<W: Write>(
    archive: &mut tar::Builder<W>,
    name: &str,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    archive.append_data(&mut header, name, bytes)?;
    Ok(())
}

/// Where a path typed into the export or import field points.
///
/// The field used to be prefilled with a bare `Project.fury`, and a bare name
/// is relative to the agent's working directory: whatever the launcher handed
/// it, a place nobody would look for the file and, launched from Finder, `/`,
/// where writing fails. A person who types a name means "put it somewhere I
/// can find it", so a relative path lands in Downloads, and `~` is home.
/// An absolute path is taken as given.
pub fn user_file_path(raw: &str) -> anyhow::Result<PathBuf> {
    let raw = raw.trim();
    if raw.is_empty() {
        anyhow::bail!("give a file name or the full path of the file");
    }
    resolve_in(raw, home_dir().as_deref())
}

/// The folder a bare file name goes to: Downloads if there is one, else home.
/// What the export field shows before the name, so the person sees the whole
/// path before anything is written.
pub fn default_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    let downloads = home.join("Downloads");
    Some(if downloads.is_dir() { downloads } else { home })
}

fn resolve_in(raw: &str, home: Option<&Path>) -> anyhow::Result<PathBuf> {
    let raw = raw.trim();
    let tilde = raw
        .strip_prefix("~/")
        .or_else(|| raw.strip_prefix("~\\"))
        .or(if raw == "~" { Some("") } else { None });
    if let Some(rest) = tilde {
        let home = home.ok_or_else(|| anyhow::anyhow!("cannot tell where the home folder is"))?;
        return Ok(home.join(rest));
    }
    let given = Path::new(raw);
    if given.is_absolute() {
        return Ok(given.to_path_buf());
    }
    let home = home.ok_or_else(|| anyhow::anyhow!("give the full path of the file"))?;
    let downloads = home.join("Downloads");
    let base = if downloads.is_dir() { downloads } else { home.to_path_buf() };
    Ok(base.join(given))
}

fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directory comes back as a guard, not a path: every test here already
    /// holds it for the whole body, and now holding it is what cleans it up.
    async fn store() -> (Store, crate::tmp::TempDir) {
        let dir = crate::tmp::TempDir::new("x");
        (Store::open_for_tests(&dir.join("t.db")).await.unwrap(), dir)
    }

    /// For exports that must not need the browser: reaching for it fails the test.
    fn no_core(_: &Profile) -> anyhow::Result<(PathBuf, serde_json::Value, String)> {
        anyhow::bail!("no core in tests")
    }

    async fn jar_with(profile_dir: &Path, values: &[&[u8]]) {
        use sqlx::ConnectOptions;
        let path = profile_dir.join("Default/Network/Cookies");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut db = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .connect()
            .await
            .unwrap();
        sqlx::query("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)")
            .execute(&mut db)
            .await
            .unwrap();
        for v in values {
            sqlx::query("INSERT INTO cookies VALUES ('.example.com', 'n', '', ?1)")
                .bind(*v)
                .execute(&mut db)
                .await
                .unwrap();
        }
        use sqlx::Connection;
        db.close().await.unwrap();
    }

    /// #67: a profile whose cookies are under a key of its own takes that key
    /// with it, and the other machine opens it with that key. No browser is
    /// needed, because no row is under this machine's key.
    #[tokio::test]
    async fn a_profiles_own_cookie_key_travels_with_it() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let id = s.upsert_profile(&profile(&project, "a")).await.unwrap();
        let key = [9u8; 32];
        s.set_local_cookie_key(&id, &key).await.unwrap();
        let root = dir.join("src");
        let from = root.clone();
        let src_dir = move |pid: &str| from.join(pid);
        jar_with(&src_dir(&id), &[b"f10\x01\x02"]).await;
        // A stale marker on disk must not travel instead of the real one.
        std::fs::write(src_dir(&id).join(crate::rekey::KEY_MARKER), "stale").unwrap();

        let out = dir.join("x.fury");
        export_project(&s, &project, &out, "correct horse battery", true, src_dir, &no_core)
            .await
            .unwrap();

        let other_dir = crate::tmp::TempDir::new("y");
        let other = Store::open_for_tests(&other_dir.join("t.db")).await.unwrap();
        let to = other_dir.join("profiles");
        let dst = move |pid: &str| to.join(pid);
        let (new_project, _) = import_project(&other, &out, "correct horse battery", dst.clone())
            .await
            .unwrap();
        let new_id = other.profiles(Some(&new_project)).await.unwrap()[0].id.clone();
        assert_eq!(other.local_cookie_key(&new_id).await.unwrap(), Some(key));
        assert_eq!(
            std::fs::read_to_string(dst(&new_id).join(crate::rekey::KEY_MARKER)).unwrap(),
            fury_shared::keys::key_fingerprint(&key)
        );
        assert!(dst(&new_id).join("Default/Network/Cookies").is_file());
    }

    /// Rows under this machine's key have to be moved by the browser. Without
    /// one the export is refused, not written with cookies the other side
    /// would delete.
    #[tokio::test]
    async fn machine_bound_cookies_are_not_exported_as_they_are() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let id = s.upsert_profile(&profile(&project, "a")).await.unwrap();
        let root = dir.join("src");
        let src_dir = move |pid: &str| root.join(pid);
        jar_with(&src_dir(&id), &[b"v10\x01\x02"]).await;
        let out = dir.join("x.fury");
        let err = export_project(&s, &project, &out, "correct horse battery", true, src_dir, &no_core)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no core in tests"), "{err:#}");
        assert!(!out.exists());
        // And without browser data nothing needs moving.
        let none = |_: &str| PathBuf::from("/nonexistent");
        export_project(&s, &project, &out, "correct horse battery", false, none, &no_core)
            .await
            .unwrap();
    }

    fn profile(project: &str, name: &str) -> Profile {
        Profile {
            id: String::new(),
            project_id: Some(project.into()),
            project_name: None,
            allow_no_proxy: false,
            name: name.into(),
            notes: String::new(),
            status: String::new(),
            tags: vec!["de".into()],
            blocklists: Vec::new(),
            inline_lists: Vec::new(),
            persona_id: "win11-rtx4060-1920x1080".into(),
            fp_seed: 0,
            proxy: None,
            proxy_id: None,
            timezone: Some("Europe/Berlin".into()),
            languages: Some(vec!["de-DE".into()]),
            overrides: Default::default(),
            start_urls: vec![],
            last_opened_at: None,
        }
    }

    #[tokio::test]
    async fn a_project_survives_a_round_trip_with_its_fingerprints() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let proxy_id = s
            .upsert_proxy(&Proxy {
                id: String::new(),
                name: "eu".into(),
                kind: "socks5".into(),
                host: "exit.example".into(),
                port: 1080,
                username: Some("bob".into()),
                password: Some("s3cr3t".into()),
                last_country: Some("DE".into()),
                last_ip: None,
                last_timezone: None,
                last_location: None,
                rotate_url: None,
                checker_url: None,
            })
            .await
            .unwrap();

        let mut p = profile(&project, "Shop DE");
        p.proxy = Some(Proxy {
            id: proxy_id,
            name: String::new(),
            kind: String::new(),
            host: String::new(),
            port: 0,
            username: None,
            password: None,
            last_country: None,
            last_ip: None,
            last_timezone: None,
            last_location: None,
            rotate_url: None,
            checker_url: None,
        });
        let id = s.upsert_profile(&p).await.unwrap();
        let seed = s.profile(&id).await.unwrap().unwrap().fp_seed;

        let dirs = dir.to_path_buf();
        let profile_dir = move |pid: &str| dirs.join("profiles").join(pid);
        std::fs::create_dir_all(profile_dir(&id)).unwrap();
        std::fs::write(profile_dir(&id).join("Cookies"), b"warm").unwrap();

        let out = dir.join("export.fury");
        export_project(&s, &project, &out, "correct horse battery", true, profile_dir.clone(), &no_core)
            .await
            .unwrap();

        let (new_project, count) = import_project(&s, &out, "correct horse battery", profile_dir.clone())
            .await
            .unwrap();
        assert_eq!(count, 1);
        // Landing beside the project it came from, so the name has to say so.
        let names: Vec<String> = s.projects().await.unwrap().into_iter().map(|p| p.name).collect();
        assert!(names.iter().any(|n| n.ends_with("(imported)")), "{names:?}");

        let restored = s.profiles(Some(&new_project)).await.unwrap();
        assert_eq!(restored.len(), 1);
        let r = &restored[0];
        assert_eq!(r.name, "Shop DE");
        // The seed is the machine. A profile that comes back with a different
        // one is a different device, and the account would notice.
        assert_eq!(r.fp_seed, seed);
        assert_eq!(r.tags, vec!["de".to_string()]);
        // The proxy came with it, credentials included, under a new id.
        let px = r.proxy.as_ref().expect("proxy did not survive");
        assert_eq!(px.host, "exit.example");
        assert_ne!(px.id, "", "proxy id was not remapped");
        // And the browser data.
        assert_eq!(
            std::fs::read(profile_dir(&r.id).join("Cookies")).unwrap(),
            b"warm"
        );
    }

    /// #66: the other machine has none of the source's proxies. Imported into
    /// the same store, the old proxy id still resolved and hid the bug.
    #[tokio::test]
    async fn a_profile_with_a_proxy_imports_on_a_machine_that_never_had_it() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let proxy_id = s
            .upsert_proxy(&Proxy {
                id: String::new(),
                name: "eu".into(),
                kind: "socks5".into(),
                host: "exit.example".into(),
                port: 1080,
                username: None,
                password: None,
                last_country: None,
                last_ip: None,
                last_timezone: None,
                last_location: None,
                rotate_url: None,
                checker_url: None,
            })
            .await
            .unwrap();
        let mut p = profile(&project, "Shop DE");
        p.proxy_id = Some(proxy_id.clone());
        s.upsert_profile(&p).await.unwrap();

        let nowhere = |_: &str| dir.join("nope");
        let out = dir.join("x.fury");
        export_project(&s, &project, &out, "correct horse battery", false, nowhere, &no_core)
            .await
            .unwrap();

        let other_dir = crate::tmp::TempDir::new("y");
        let other = Store::open_for_tests(&other_dir.join("t.db")).await.unwrap();
        let (new_project, count) = import_project(&other, &out, "correct horse battery", nowhere)
            .await
            .unwrap();
        assert_eq!(count, 1);
        let restored = other.profiles(Some(&new_project)).await.unwrap();
        let px = restored[0].proxy.as_ref().expect("proxy did not survive");
        assert_eq!(px.host, "exit.example");
        assert_ne!(px.id, proxy_id, "the source machine's proxy id came along");
    }

    #[test]
    fn a_file_written_before_the_kdf_was_strengthened_still_opens() {
        // V1 used Argon2::default() — 19 MiB, two passes — over a phrase a
        // person invented, protecting live accounts. V2 uses the vault's
        // parameters. Old files must keep opening, or fixing the derivation
        // strands every export already made.
        let salt = [7u8; SALT_LEN];
        let v1 = derive_key("correct horse battery", &salt, Version::V1).unwrap();
        let v2 = derive_key("correct horse battery", &salt, Version::V2).unwrap();
        assert_ne!(v1, v2, "both versions derive the same key — the change did nothing");
    }

    #[tokio::test]
    async fn the_wrong_passphrase_does_not_open_it() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        s.upsert_profile(&profile(&project, "a")).await.unwrap();
        let out = dir.join("x.fury");
        let nowhere = |_: &str| dir.join("nope");

        export_project(&s, &project, &out, "the right one", false, nowhere, &no_core)
            .await
            .unwrap();
        let err = import_project(&s, &out, "the wrong one", nowhere)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("passphrase"), "{err}");
    }

    #[tokio::test]
    async fn a_tampered_file_fails_to_open_rather_than_importing_something_else() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        s.upsert_profile(&profile(&project, "a")).await.unwrap();
        let out = dir.join("x.fury");
        let nowhere = |_: &str| dir.join("nope");
        export_project(&s, &project, &out, "a good passphrase", false, nowhere, &no_core)
            .await
            .unwrap();

        // Flip a byte in the ciphertext. AEAD is the reason this is detected
        // rather than silently importing corrupted rows.
        let mut raw = std::fs::read(&out).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&out, &raw).unwrap();

        assert!(import_project(&s, &out, "a good passphrase", nowhere).await.is_err());
    }

    #[tokio::test]
    async fn a_short_passphrase_is_refused_before_anything_is_written() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let out = dir.join("short.fury");
        let nowhere = |_: &str| dir.join("nope");
        assert!(export_project(&s, &project, &out, "abc", false, nowhere, &no_core).await.is_err());
        assert!(!out.exists(), "a refused export still wrote a file");
    }

    #[tokio::test]
    async fn a_foreign_file_is_named_as_such() {
        let (s, dir) = store().await;
        let out = dir.join("notours.fury");
        std::fs::write(&out, b"PK\x03\x04 this is a zip").unwrap();
        let err = import_project(&s, &out, "whatever", |_| dir.join("nope"))
            .await
            .unwrap_err();
        // Not "wrong passphrase" — that is the error people spend an hour on.
        assert!(err.to_string().contains("not a Fury export"), "{err}");
    }

    #[test]
    fn a_bare_name_lands_in_downloads_not_the_agents_cwd() {
        let home = crate::tmp::TempDir::new("home");
        // No Downloads folder: home itself.
        assert_eq!(resolve_in("p.fury", Some(&*home)).unwrap(), home.join("p.fury"));
        std::fs::create_dir(home.join("Downloads")).unwrap();
        assert_eq!(
            resolve_in("  p.fury ", Some(&*home)).unwrap(),
            home.join("Downloads").join("p.fury")
        );
        assert_eq!(
            resolve_in("sub/p.fury", Some(&*home)).unwrap(),
            home.join("Downloads").join("sub/p.fury")
        );
    }

    #[test]
    fn tilde_is_home_and_absolute_is_kept() {
        let home = crate::tmp::TempDir::new("home");
        assert_eq!(resolve_in("~/Desktop/p.fury", Some(&*home)).unwrap(), home.join("Desktop/p.fury"));
        assert_eq!(resolve_in("~\\p.fury", Some(&*home)).unwrap(), home.join("p.fury"));
        let abs = home.join("elsewhere.fury");
        let abs_s = abs.display().to_string();
        assert_eq!(resolve_in(&abs_s, None).unwrap(), abs);
        assert!(user_file_path("   ").is_err());
    }
}
