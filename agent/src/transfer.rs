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

use crate::progress::{Progress, COOKIES};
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
    progress: &Progress,
) -> anyhow::Result<u64> {
    check_passphrase(passphrase)?;
    let project = store
        .projects()
        .await?
        .into_iter()
        .find(|p| p.id == project_id)
        .ok_or_else(|| anyhow::anyhow!("no such project"))?;
    let profiles = store.profiles(Some(project_id)).await?;
    if with_data {
        expect(&profiles, &profile_dir, progress);
    }
    export_profiles(store, &project.name, profiles, dest, passphrase, with_data, false, &profile_dir, core_for, progress).await
}

/// The chosen profiles into one ordinary export file: what "export" on a
/// selection does (asked for by a tester, 21.12.2026). It travels under the
/// name of the project they share, or the profile's own when it is one, so
/// the project an import makes says what is in it.
#[allow(clippy::too_many_arguments)]
pub async fn export_selected(
    store: &Store,
    ids: &[String],
    dest: &Path,
    passphrase: &str,
    with_data: bool,
    profile_dir: impl Fn(&str) -> PathBuf,
    core_for: &CoreFor<'_>,
    progress: &Progress,
) -> anyhow::Result<u64> {
    check_passphrase(passphrase)?;
    let all = store.profiles(None).await?;
    // Every one asked for or none: a file quietly short of a profile is found
    // out after the original is gone.
    let mut chosen: Vec<Profile> = Vec::new();
    for id in ids {
        if chosen.iter().any(|p| &p.id == id) {
            continue;
        }
        let p = all.iter().find(|p| &p.id == id);
        chosen.push(p.cloned().ok_or_else(|| anyhow::anyhow!("no such profile on this machine: {id}"))?);
    }
    let name = match chosen.as_slice() {
        [] => anyhow::bail!("choose at least one profile to export"),
        [one] => one.name.clone(),
        [first, rest @ ..] if rest.iter().all(|p| p.project_id == first.project_id) => store
            .projects()
            .await?
            .into_iter()
            .find(|p| Some(&p.id) == first.project_id.as_ref())
            .map_or_else(|| NO_PROJECT.to_string(), |p| p.name),
        _ => NO_PROJECT.to_string(),
    };
    if with_data {
        expect(&chosen, &profile_dir, progress);
    }
    export_profiles(store, &name, chosen, dest, passphrase, with_data, false, &profile_dir, core_for, progress).await
}

/// Tell the bar how much these profiles are.
fn expect(profiles: &[Profile], profile_dir: &impl Fn(&str) -> PathBuf, progress: &Progress) {
    fn size(dir: &Path, top: bool) -> u64 {
        let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
        entries
            .flatten()
            .filter(|e| !crate::bundle::stays_behind(&e.file_name().to_string_lossy(), top))
            .map(|e| match e.path() {
                p if p.is_dir() => size(&p, false),
                p => p.metadata().map_or(0, |m| m.len()),
            })
            .sum()
    }
    for p in profiles {
        let dir = profile_dir(&p.id);
        progress.expect(size(&dir, true));
        if crate::rekey::jar(&dir).is_some() {
            progress.expect(COOKIES);
        }
    }
}

pub fn check_passphrase(passphrase: &str) -> anyhow::Result<()> {
    if passphrase.chars().count() < 8 {
        anyhow::bail!("the passphrase must be at least 8 characters — this file holds live accounts");
    }
    Ok(())
}

/// One file of an "everything" export.
#[derive(Serialize)]
pub struct Exported {
    pub project: String,
    pub path: PathBuf,
    pub profiles: usize,
    pub bytes: u64,
}

/// The name a profile with no live project travels under. It becomes the
/// project it lands in, because an import always makes one.
pub const NO_PROJECT: &str = "No project";

/// Every project into `dir`, one ordinary export file each, all under one
/// passphrase -- the backup someone makes before an update or a move.
///
/// A folder of files rather than one file: an export is built in memory, and
/// a whole installation is many profiles of tens to hundreds of megabytes.
/// One project at a time is what a single export already holds; all of them
/// at once is what would run a machine out of memory. And each file is the
/// ordinary format, so any single project still restores on its own.
///
/// Profiles that are in no project -- taken out of one, or left by a deleted
/// one -- go into a file of their own. A backup that silently skipped them
/// would be found out on the day it is needed.
pub async fn export_all(
    store: &Store,
    dir: &Path,
    passphrase: &str,
    with_data: bool,
    profile_dir: impl Fn(&str) -> PathBuf,
    core_for: &CoreFor<'_>,
    progress: &Progress,
) -> anyhow::Result<Vec<Exported>> {
    check_passphrase(passphrase)?;

    let projects = store.projects().await?;
    let all = store.profiles(None).await?;
    let mut groups: Vec<(String, Vec<Profile>)> = projects
        .iter()
        .map(|p| {
            let members = all.iter().filter(|f| f.project_id.as_deref() == Some(p.id.as_str())).cloned().collect();
            (p.name.clone(), members)
        })
        .collect();
    let loose: Vec<Profile> = all
        .iter()
        .filter(|f| !f.project_id.as_ref().is_some_and(|id| projects.iter().any(|p| &p.id == id)))
        .cloned()
        .collect();
    if !loose.is_empty() {
        groups.push((NO_PROJECT.to_string(), loose));
    }
    if groups.is_empty() {
        anyhow::bail!("there is nothing to export: no projects and no profiles on this machine");
    }

    // A folder that already holds exports is refused rather than added to:
    // importing the folder brings back every file in it, and an old file
    // beside the new ones would come back as a second copy of its project.
    if dir.is_dir() && fury_files(dir)?.next().is_some() {
        anyhow::bail!(
            "{} already holds .fury files; choose an empty or new folder",
            dir.display()
        );
    }
    std::fs::create_dir_all(dir)?;
    let _ = fury_platform::perms::owner_only_dir(dir);

    if with_data {
        for (_, profiles) in &groups {
            expect(profiles, &profile_dir, progress);
        }
    }

    let width = groups.len().to_string().len().max(2);
    let mut out = Vec::new();
    for (n, (name, profiles)) in groups.into_iter().enumerate() {
        // Numbered, so two projects with one name stay two files and the
        // folder lists in the order they were made.
        let path = dir.join(format!("{:0width$}-{}.fury", n + 1, file_stem(&name)));
        let count = profiles.len();
        let bytes = export_profiles(store, &name, profiles, &path, passphrase, with_data, false, &profile_dir, core_for, progress)
            .await
            .map_err(|e| {
                // The profiles are counted, because a file can hold none: a
                // tester restored the one file written before a failure and
                // got an empty project (21.12.2026).
                let saved: usize = out.iter().map(|x: &Exported| x.profiles).sum();
                anyhow::anyhow!(
                    "project \"{name}\" was not exported ({e:#}). This backup is incomplete: the \
                     {n} file(s) before it, {saved} profile(s) in all, are in {}",
                    dir.display()
                )
            })?;
        out.push(Exported { project: name, path, profiles: count, bytes });
    }
    Ok(out)
}

/// Every `.fury` file in a folder, in name order.
fn fury_files(dir: &Path) -> anyhow::Result<std::vec::IntoIter<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("fury")))
        .collect();
    files.sort();
    Ok(files.into_iter())
}

/// The files an import of this folder reads: its own, or, for the automatic
/// backup's folder (backup.rs), the newest one of each profile's subfolder.
/// Its names begin with the time, so the last in name order is the newest.
fn files_to_import(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let own: Vec<PathBuf> = fury_files(dir)?.collect();
    if !own.is_empty() {
        return Ok(own);
    }
    let mut subs: Vec<PathBuf> =
        std::fs::read_dir(dir)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    subs.sort();
    // A subfolder that cannot be listed is an error, not one profile fewer.
    let mut newest = Vec::new();
    for sub in subs {
        newest.extend(fury_files(&sub)?.last());
    }
    Ok(newest)
}

/// A project name as a file name on every system it may be restored on.
/// Letters of any script are kept: a Cyrillic name turned into dashes is a
/// folder of files nobody can tell apart.
pub fn file_stem(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(60)
        .collect();
    let stem = stem.trim_matches('-');
    if stem.is_empty() { "project".to_string() } else { stem.to_string() }
}

/// One project's worth of profiles into one file.
#[allow(clippy::too_many_arguments)]
pub async fn export_profiles(
    store: &Store,
    project_name: &str,
    profiles: Vec<Profile>,
    dest: &Path,
    passphrase: &str,
    with_data: bool,
    // Refuse a profile whose cookies can no longer be read here, instead of
    // packing it signed out. For the automatic backup: such a copy would push
    // the last good one out.
    whole: bool,
    profile_dir: &impl Fn(&str) -> PathBuf,
    core_for: &CoreFor<'_>,
    progress: &Progress,
) -> anyhow::Result<u64> {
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
            if whole && rekeyed.as_ref().is_some_and(|r| r.lost) {
                anyhow::bail!(
                    "its cookies can no longer be read: the key this computer kept them under is gone. \
                     The copies made before are kept"
                );
            }
            let swaps = match &rekeyed {
                Some(r) => r.swaps(&dir),
                // Nothing to move: the jar is already under `key`, or holds no
                // encrypted row. The marker still goes, so the other side's
                // launch guard knows which key the jar expects.
                None => Vec::new(),
            };
            cookie_keys.insert(profile.id.clone(), crate::bundle::hex(&key));
            moved.push((profile.id.clone(), rekeyed, swaps));
            progress.did(COOKIES);
        }
    }

    let manifest = Manifest {
        project_name: project_name.to_string(),
        exported_at: now(),
        profiles: profiles.clone(),
        proxies: used,
        with_data,
        cookie_keys,
    };

    // tar through gzip into memory, then seal. Small enough to hold: without
    // browser data a project is kilobytes, and with it the alternative is
    // streaming encryption, which buys nothing until profiles are gigabytes.
    let mut archive =
        tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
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
            append_tree(&mut archive, &dir, &dir, &prefix, swaps, progress)?;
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
    let compressed = archive.into_inner()?.finish()?;

    // Reused while the same passphrase is at hand (`derive_key`): what must
    // never repeat under one key is the nonce, and that is 24 random bytes.
    let salt = salt_for(passphrase);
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

/// Every `.fury` file in a folder back in -- what `export_all` wrote -- each
/// into a new project, in file order. Returns the new projects and how many
/// profiles each brought.
///
/// One file failing stops there and says which came in before it: importing
/// the folder again would bring those back a second time, so the person has
/// to know which they are.
pub async fn import_dir(
    store: &Store,
    dir: &Path,
    passphrase: &str,
    profile_dir: impl Fn(&str) -> PathBuf,
    progress: &Progress,
) -> anyhow::Result<Vec<(String, usize)>> {
    let files = files_to_import(dir)?;
    if files.is_empty() {
        anyhow::bail!("{} holds no .fury files", dir.display());
    }
    for file in &files {
        progress.expect(file.metadata()?.len());
    }
    let mut done: Vec<(String, usize)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for file in &files {
        let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        match import_file(store, file, passphrase, &profile_dir, progress).await {
            Ok(got) => {
                done.push(got);
                names.push(name);
            }
            // The cause goes into the message itself, not into a context
            // layer: the socket sends `to_string()`, which is the top layer
            // only, and "x was not imported" without the why is no answer.
            Err(e) if done.is_empty() => anyhow::bail!("{name} was not imported: {e:#}"),
            Err(e) => anyhow::bail!(
                "{name} was not imported ({e:#}). Already imported: {}. Import the remaining \
                 files one by one rather than the folder again, or those come back twice",
                names.join(", ")
            ),
        }
    }
    Ok(done)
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
    progress: &Progress,
) -> anyhow::Result<(String, usize)> {
    progress.expect(std::fs::metadata(src)?.len());
    import_file(store, src, passphrase, profile_dir, progress).await
}

/// What is in one file, decrypted and unpacked in memory.
struct Opened {
    manifest: Manifest,
    /// Profile id as the file has it, path inside the profile, contents.
    data: Vec<(String, PathBuf, Vec<u8>)>,
    /// What is left of this file for the bar.
    half: u64,
}

fn open_file(src: &Path, passphrase: &str, progress: &Progress) -> anyhow::Result<Opened> {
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

    let half = raw.len() as u64 / 2;
    progress.did(half);

    let manifest = manifest.ok_or_else(|| anyhow::anyhow!("the archive has no manifest"))?;
    Ok(Opened { manifest, data, half })
}

/// One file in. Counted in the bar by its own size, half when it is unpacked
/// and half as its profiles are written: what is inside is not known before it
/// is open, and a folder of files has to add up.
async fn import_file(
    store: &Store,
    src: &Path,
    passphrase: &str,
    profile_dir: impl Fn(&str) -> PathBuf,
    progress: &Progress,
) -> anyhow::Result<(String, usize)> {
    let Opened { manifest, data, half } = open_file(src, passphrase, progress)?;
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

    let whole = data.iter().map(|(_, _, b)| b.len() as u64).sum::<u64>().max(1);
    let (mut written, mut told) = (0u64, 0u64);
    for (old_id, inner, bytes) in data {
        written += bytes.len() as u64;
        let now = (half as u128 * written as u128 / whole as u128) as u64;
        progress.did(now - told);
        told = now;
        let Some(new_id) = ids.get(&old_id) else { continue };
        let target = profile_dir(new_id).join(&inner);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &bytes)?;
    }

    Ok((project_id, manifest.profiles.len()))
}

/// Keeps a profile closed while it is replaced; `None` when it is open.
pub type Hold<'a> = dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Box<dyn Send>>> + Send + 'a>>
    + Send
    + Sync
    + 'a;

/// What an import over the profiles already here did.
#[derive(Default, Debug, Serialize)]
pub struct Restored {
    pub replaced: usize,
    pub added: usize,
    /// Left as they are, by name: open now, and in the Trash.
    pub open: Vec<String>,
    pub trashed: Vec<String>,
    /// Files and profiles that did not come in, with the reason.
    pub failed: Vec<String>,
}

/// Import a file or a folder over what is here: a profile that is already on
/// this machine is put back to what the file has, under the id and in the
/// project it has now, and one that is not here is added. Profiles the file
/// does not name are not touched (asked for by a user restoring after a lost
/// Windows password, 23.12.2026: "overwrite the ones in the backup, keep the
/// new ones").
///
/// Doing it twice gives the same result, so unlike an ordinary import one bad
/// file or an open profile does not stop the rest.
pub async fn import_over(
    store: &Store,
    src: &Path,
    passphrase: &str,
    profile_dir: impl Fn(&str) -> PathBuf,
    hold: &Hold<'_>,
    progress: &Progress,
) -> anyhow::Result<Restored> {
    let files = if src.is_dir() { files_to_import(src)? } else { vec![src.to_path_buf()] };
    if files.is_empty() {
        anyhow::bail!("{} holds no .fury files", src.display());
    }
    for file in &files {
        progress.expect(std::fs::metadata(file)?.len());
    }
    let mut out = Restored::default();
    // Profiles this import has written. Two profiles of one backup can share a
    // fingerprint seed (a project imported twice), and the second must not be
    // laid over the first.
    let mut written = std::collections::HashSet::new();
    for (n, file) in files.iter().enumerate() {
        let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let opened = match open_file(file, passphrase, progress) {
            Ok(o) => o,
            // The first one: most likely the passphrase, and the same answer
            // for each of four hundred files helps nobody.
            Err(e) if n == 0 => anyhow::bail!("{name} was not imported: {e:#}"),
            Err(e) => {
                out.failed.push(format!("{name}: {e:#}"));
                continue;
            }
        };
        let Opened { manifest, mut data, half } = opened;
        for profile in &manifest.profiles {
            let (mine, rest) = data.into_iter().partition(|(id, _, _)| *id == profile.id);
            data = rest;
            if let Err(e) = land(store, &manifest, profile, mine, &profile_dir, hold, &mut written, &mut out).await {
                out.failed.push(format!("{}: {e:#}", profile.name));
            }
        }
        progress.did(half);
    }
    Ok(out)
}

/// One profile of the file, over the one here that it is, or as a new one.
#[allow(clippy::too_many_arguments)]
async fn land(
    store: &Store,
    manifest: &Manifest,
    profile: &Profile,
    data: Vec<(String, PathBuf, Vec<u8>)>,
    profile_dir: &impl Fn(&str) -> PathBuf,
    hold: &Hold<'_>,
    written: &mut std::collections::HashSet<String>,
    out: &mut Restored,
) -> anyhow::Result<()> {
    let live = store.profiles(None).await?;
    // By id, which a backup made on this machine has. A profile that came here
    // through an ordinary import was given a new id, and then the seed tells:
    // it is random, 63 bits, and travels with the profile. Two with the same
    // one are told apart by name, or not at all.
    let here = live.iter().find(|p| p.id == profile.id).or_else(|| {
        let same: Vec<&Profile> =
            live.iter().filter(|p| p.fp_seed == profile.fp_seed && !written.contains(&p.id)).collect();
        match same.as_slice() {
            [one] => Some(*one),
            many => {
                let mut named = many.iter().filter(|p| p.name == profile.name);
                named.next().filter(|_| named.next().is_none()).copied()
            }
        }
    });
    if here.is_none() && store.deleted_profile_exists(&profile.id).await? {
        out.trashed.push(profile.name.clone());
        return Ok(());
    }

    let id = match here {
        Some(p) => p.id.clone(),
        // The file's own id when it is free, so scripts that name profiles by
        // id go on working on a machine restored from a backup. It becomes a
        // directory name, so only a real one is taken.
        None if uuid::Uuid::parse_str(&profile.id).is_ok_and(|u| u.to_string() == profile.id) => profile.id.clone(),
        None => uuid::Uuid::now_v7().to_string(),
    };
    let Some(_held) = hold(id.clone()).await else {
        out.open.push(profile.name.clone());
        return Ok(());
    };

    // The proxy that is here under the same address and login is the same
    // proxy. Its password stays, as the newer of the two, unless it is the one
    // thing that cannot be read any more.
    let mut proxy_id = None;
    if let Some(px) = profile.proxy.as_ref().and_then(|x| manifest.proxies.iter().find(|p| p.id == x.id)) {
        proxy_id = match store.refill_locked_proxy(px).await? {
            Some(id) => Some(id),
            None => store
                .proxies()
                .await?
                .into_iter()
                .find(|x| {
                    (&x.kind, &x.host, x.port) == (&px.kind, &px.host, px.port)
                        && x.username.as_deref().unwrap_or("") == px.username.as_deref().unwrap_or("")
                })
                .map(|x| x.id),
        };
        if proxy_id.is_none() {
            proxy_id = Some(store.upsert_proxy(&Proxy { id: String::new(), ..px.clone() }).await?);
        }
    }
    let project_id = match here {
        Some(p) => p.project_id.clone(),
        None if manifest.project_name == NO_PROJECT => None,
        None => match store.projects().await?.into_iter().find(|p| p.name == manifest.project_name) {
            Some(p) => Some(p.id),
            None => Some(store.create_project(&manifest.project_name, "").await?),
        },
    };
    let key = match manifest.cookie_keys.get(&profile.id) {
        Some(hex) => Some(
            crate::bundle::unhex(hex).ok_or_else(|| anyhow::anyhow!("the archive holds a damaged cookie key"))?,
        ),
        None => None,
    };

    // Written beside, then swapped: a disk that fills half way leaves the
    // profile as it was. A file without browser data leaves the data alone.
    let dir = profile_dir(&id);
    let swap = if data.is_empty() { None } else { Some(Swapped::new(&dir, &data)?) };
    let fresh = Profile { id: id.clone(), project_id, proxy: None, proxy_id, ..profile.clone() };
    store.put_back_profile(&fresh, swap.is_some().then_some(key)).await?;
    if let Some(s) = swap {
        s.keep();
    }
    if here.is_some() {
        out.replaced += 1;
    } else {
        out.added += 1;
    }
    written.insert(id);
    Ok(())
}

/// A profile directory replaced by another one, and put back if dropped before
/// `keep`.
struct Swapped {
    dir: PathBuf,
    old: Option<PathBuf>,
    kept: bool,
}

impl Swapped {
    fn new(dir: &Path, data: &[(String, PathBuf, Vec<u8>)]) -> anyhow::Result<Self> {
        let tag = uuid::Uuid::now_v7();
        let fresh = dir.with_extension(format!("incoming-{tag}"));
        let write = || -> std::io::Result<()> {
            for (_, inner, bytes) in data {
                let target = fresh.join(inner);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(target, bytes)?;
            }
            Ok(())
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_dir_all(&fresh);
            return Err(e.into());
        }
        let old = dir.exists().then(|| dir.with_extension(format!("replaced-{tag}")));
        if let Some(old) = &old {
            if let Err(e) = rename_patiently(dir, old) {
                let _ = std::fs::remove_dir_all(&fresh);
                return Err(e.into());
            }
        }
        let this = Self { dir: dir.to_path_buf(), old, kept: false };
        // Dropping `this` on the error puts the old one back.
        if let Err(e) = rename_patiently(&fresh, dir) {
            let _ = std::fs::remove_dir_all(&fresh);
            return Err(e.into());
        }
        Ok(this)
    }

    fn keep(mut self) {
        self.kept = true;
        if let Some(old) = &self.old {
            if let Err(e) = std::fs::remove_dir_all(old) {
                tracing::warn!(error = %e, dir = %old.display(), "could not remove the data a restore replaced");
            }
        }
    }
}

impl Drop for Swapped {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        if let Some(old) = &self.old {
            if let Err(e) = rename_patiently(old, &self.dir) {
                tracing::error!(error = %e, dir = %old.display(), "could not put a profile's data back; it is still here");
            }
        }
    }
}

/// On Windows a directory cannot be renamed while an antivirus or the search
/// indexer has a file in it open, which passes in moments.
fn rename_patiently(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(_) if cfg!(windows) && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

/// The key made last, and what it was made from. A backup of four hundred
/// profiles is four hundred files under one passphrase, and a second of Argon2
/// for each would be most of its time. Forgotten by `forget_key` once the work
/// that needed it is over.
type Derived = (String, Vec<u8>, Version, [u8; 32]);
static LAST_KEY: std::sync::Mutex<Option<Derived>> = std::sync::Mutex::new(None);

pub fn forget_key() {
    *LAST_KEY.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn salt_for(passphrase: &str) -> [u8; SALT_LEN] {
    LAST_KEY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|(p, _, v, _)| p == passphrase && *v == Version::V2)
        .and_then(|(_, s, _, _)| s.as_slice().try_into().ok())
        .unwrap_or_else(rand::random)
}

fn derive_key(passphrase: &str, salt: &[u8], version: Version) -> anyhow::Result<[u8; 32]> {
    if let Some((p, s, v, key)) = LAST_KEY.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if p == passphrase && s == salt && *v == version {
            return Ok(*key);
        }
    }
    let key = stretch(passphrase, salt, version)?;
    // Not held over the second above: two that work at once do not wait.
    *LAST_KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some((passphrase.to_string(), salt.to_vec(), version, key));
    Ok(key)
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
fn stretch(passphrase: &str, salt: &[u8], version: Version) -> anyhow::Result<[u8; 32]> {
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

/// A profile directory into the archive under `prefix`, without the caches and
/// the rest a team bundle leaves out too (`bundle::stays_behind`): they were
/// most of the file and of the time. What `swaps` names is not taken from
/// disk either: those files are left out here and added from
/// where they were rewritten by the caller. The key marker is always left out,
/// because the caller writes the one for the key the jar now has.
fn append_tree<W: Write>(
    archive: &mut tar::Builder<W>,
    root: &Path,
    dir: &Path,
    prefix: &Path,
    swaps: &[crate::bundle::Swap],
    progress: &Progress,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if crate::bundle::stays_behind(&entry.file_name().to_string_lossy(), dir == root) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            append_tree(archive, root, &path, prefix, swaps, progress)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root)?;
            progress.did(entry.metadata().map_or(0, |m| m.len()));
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

pub fn home_dir() -> Option<PathBuf> {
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
        export_project(&s, &project, &out, "correct horse battery", true, src_dir, &no_core, &Progress::default())
            .await
            .unwrap();

        let other_dir = crate::tmp::TempDir::new("y");
        let other = Store::open_for_tests(&other_dir.join("t.db")).await.unwrap();
        let to = other_dir.join("profiles");
        let dst = move |pid: &str| to.join(pid);
        let (new_project, _) = import_project(&other, &out, "correct horse battery", dst.clone(), &Progress::default())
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
        let err = export_project(&s, &project, &out, "correct horse battery", true, src_dir, &no_core, &Progress::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no core in tests"), "{err:#}");
        assert!(!out.exists());
        // And without browser data nothing needs moving.
        let none = |_: &str| PathBuf::from("/nonexistent");
        export_project(&s, &project, &out, "correct horse battery", false, none, &no_core, &Progress::default())
            .await
            .unwrap();
    }

    type Held = std::pin::Pin<Box<dyn std::future::Future<Output = Option<Box<dyn Send>>> + Send>>;

    /// Every profile is closed, except the ones with these ids.
    fn all_but(open: &[&str]) -> impl Fn(String) -> Held + Send + Sync {
        let open: Vec<String> = open.iter().map(|s| s.to_string()).collect();
        move |id| {
            let held = (!open.contains(&id)).then(|| Box::new(()) as Box<dyn Send>);
            Box::pin(async move { held })
        }
    }

    /// 23.12.2026, a user after a lost Windows password: put the backup's
    /// profiles back over the broken ones, and leave the newer ones alone.
    /// His were imported once, so their ids are not the file's.
    #[tokio::test]
    async fn an_import_over_replaces_what_it_has_and_leaves_the_rest() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let px = |password: &str| Proxy {
            id: String::new(),
            password: Some(password.into()),
            ..serde_json::from_value(serde_json::json!({
                "id": "", "name": "p", "kind": "http", "host": "10.0.0.1", "port": 8000, "username": "u"
            }))
            .unwrap()
        };
        let proxy = s.upsert_proxy(&px("secret")).await.unwrap();
        let first = s
            .upsert_profile(&Profile { proxy_id: Some(proxy.clone()), ..profile(&project, "a") })
            .await
            .unwrap();
        let root = dir.join("profiles");
        let at = move |pid: &str| root.join(pid);
        jar_with(&at(&first), &[b"f10\x01\x02"]).await;
        s.set_local_cookie_key(&first, &[9; 32]).await.unwrap();
        let file = dir.join("x.fury");
        let phrase = "correct horse battery";
        let bar = Progress::default();
        export_project(&s, &project, &file, phrase, true, at.clone(), &no_core, &bar).await.unwrap();

        // The same profile under another id, as an ordinary import leaves it.
        let (moved, _) = import_project(&s, &file, phrase, at.clone(), &bar).await.unwrap();
        let id = s.profiles(Some(&moved)).await.unwrap()[0].id.clone();
        s.delete_profile(&first).await.unwrap();
        s.purge_profile(&first, &at(&first)).await.unwrap();
        // Used since, broken since; and one made since.
        s.upsert_profile(&Profile { name: "renamed".into(), ..s.profile(&id).await.unwrap().unwrap() }).await.unwrap();
        s.set_local_cookie_key(&id, &[1; 32]).await.unwrap();
        std::fs::write(at(&id).join("Default/later"), "x").unwrap();
        let newer = s.upsert_profile(&profile(&project, "newer")).await.unwrap();
        std::fs::create_dir_all(at(&newer)).unwrap();
        std::fs::write(at(&newer).join("mine"), "x").unwrap();
        let proxies = s.proxies().await.unwrap().len();
        let projects = s.projects().await.unwrap().len();

        // Open: not touched, and said so.
        let got = import_over(&s, &file, phrase, at.clone(), &all_but(&[&id]), &bar).await.unwrap();
        assert_eq!((got.replaced, got.added, got.open), (0, 0, vec!["a".to_string()]));
        assert!(at(&id).join("Default/later").exists());

        for _ in 0..2 {
            let got = import_over(&s, &file, phrase, at.clone(), &all_but(&[]), &bar).await.unwrap();
            assert_eq!((got.replaced, got.added, got.failed.len()), (1, 0, 0), "{got:?}");
        }
        let p = s.profile(&id).await.unwrap().unwrap();
        assert_eq!((p.name.as_str(), p.project_id.as_deref()), ("a", Some(moved.as_str())));
        assert_eq!(s.local_cookie_key(&id).await.unwrap(), Some([9; 32]));
        assert!(!at(&id).join("Default/later").exists() && at(&id).join("Default/Network/Cookies").exists());
        assert!(at(&newer).join("mine").exists(), "a profile that is not in the file was touched");
        assert_eq!(s.proxies().await.unwrap().len(), proxies, "the proxy was here already");
        assert_eq!(s.projects().await.unwrap().len(), projects, "no empty project");
        // Nothing left lying beside the profiles.
        assert_eq!(std::fs::read_dir(dir.join("profiles")).unwrap().count(), 2);

        // Not here at all: added, under the id the file has.
        s.delete_profile(&id).await.unwrap();
        s.purge_profile(&id, &at(&id)).await.unwrap();
        let got = import_over(&s, &file, phrase, at.clone(), &all_but(&[]), &bar).await.unwrap();
        assert_eq!((got.replaced, got.added), (0, 1));
        assert!(s.profile(&first).await.unwrap().is_some());
        // In the Trash: stays there.
        s.delete_profile(&first).await.unwrap();
        let got = import_over(&s, &file, phrase, at.clone(), &all_but(&[]), &bar).await.unwrap();
        assert_eq!((got.replaced, got.added, got.trashed.len()), (0, 0, 1));
        assert!(import_over(&s, &file, "not the phrase", at, &all_but(&[]), &bar).await.is_err());
    }

    /// A file without browser data must not take the data that is here.
    #[tokio::test]
    async fn an_import_over_without_data_keeps_the_data() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let id = s.upsert_profile(&profile(&project, "a")).await.unwrap();
        let root = dir.join("profiles");
        let at = move |pid: &str| root.join(pid);
        jar_with(&at(&id), &[b"f10\x01"]).await;
        s.set_local_cookie_key(&id, &[9; 32]).await.unwrap();
        let (file, bar) = (dir.join("x.fury"), Progress::default());
        export_project(&s, &project, &file, "correct horse", false, at.clone(), &no_core, &bar).await.unwrap();
        s.set_local_cookie_key(&id, &[3; 32]).await.unwrap();
        let got = import_over(&s, &file, "correct horse", at.clone(), &all_but(&[]), &bar).await.unwrap();
        assert_eq!(got.replaced, 1);
        assert!(at(&id).join("Default/Network/Cookies").exists());
        assert_eq!(s.local_cookie_key(&id).await.unwrap(), Some([3; 32]));
    }

    #[test]
    fn data_that_was_not_kept_goes_back() {
        let dir = crate::tmp::TempDir::new("swap");
        let at = dir.join("p");
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("old"), "x").unwrap();
        let data = vec![("p".to_string(), PathBuf::from("Default/new"), b"y".to_vec())];
        let swap = Swapped::new(&at, &data).unwrap();
        assert!(at.join("Default/new").exists() && !at.join("old").exists());
        drop(swap);
        assert!(at.join("old").exists() && !at.join("Default/new").exists());
        Swapped::new(&at, &data).unwrap().keep();
        assert!(!at.join("old").exists());
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 1);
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
        // A cache stays behind; what a site stored does not.
        for d in ["Default/Cache", "Default/Local Storage", "WasmTtsEngine"] {
            std::fs::create_dir_all(profile_dir(&id).join(d)).unwrap();
            std::fs::write(profile_dir(&id).join(d).join("f"), b"x").unwrap();
        }

        let out = dir.join("export.fury");
        export_project(&s, &project, &out, "correct horse battery", true, profile_dir.clone(), &no_core, &Progress::default())
            .await
            .unwrap();

        let (new_project, count) = import_project(&s, &out, "correct horse battery", profile_dir.clone(), &Progress::default())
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
        assert!(profile_dir(&r.id).join("Default/Local Storage/f").is_file());
        assert!(!profile_dir(&r.id).join("Default/Cache").exists());
        assert!(!profile_dir(&r.id).join("WasmTtsEngine").exists());
    }

    /// "Export all": every project, and the profiles in none, come back on a
    /// machine that never had them, from one folder and one passphrase.
    #[tokio::test]
    async fn every_project_and_the_loose_profiles_come_back_from_one_folder() {
        let (s, dir) = store().await;
        let first = s.default_project().await.unwrap();
        let second = s.create_project("Магазин / DE", "").await.unwrap();
        let a = s.upsert_profile(&profile(&first, "A")).await.unwrap();
        let b = s.upsert_profile(&profile(&second, "B")).await.unwrap();
        let loose = s.upsert_profile(&profile(&first, "Loose")).await.unwrap();
        s.move_profiles(std::slice::from_ref(&loose), None).await.unwrap();

        let src = dir.join("src");
        let profile_dir = |pid: &str| src.join(pid);
        for (id, body) in [(&a, b"a" as &[u8]), (&b, b"b"), (&loose, b"l")] {
            std::fs::create_dir_all(profile_dir(id)).unwrap();
            std::fs::write(profile_dir(id).join("Cookies"), body).unwrap();
        }

        let out = dir.join("backup");
        let files = export_all(&s, &out, "correct horse battery", true, profile_dir, &no_core, &Progress::default())
            .await
            .unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files.iter().map(|f| f.profiles).sum::<usize>(), 3);
        // The Cyrillic name stays readable; the slash does not become a folder.
        assert!(
            files.iter().any(|f| f.path.file_name().unwrap().to_string_lossy().ends_with("-Магазин---DE.fury")),
            "{:?}",
            files.iter().map(|f| &f.path).collect::<Vec<_>>()
        );
        assert_eq!(files[2].project, NO_PROJECT);

        // A second run into the same folder would leave two copies to import.
        let again = export_all(&s, &out, "correct horse battery", true, profile_dir, &no_core, &Progress::default()).await;
        assert!(again.is_err());

        // Another machine.
        let (t, other) = store().await;
        let dst = other.join("dst");
        let got = import_dir(&t, &out, "correct horse battery", |pid: &str| dst.join(pid), &Progress::default())
            .await
            .unwrap();
        assert_eq!(got.len(), 3);
        let all = t.profiles(None).await.unwrap();
        let mut names: Vec<&str> = all.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["A", "B", "Loose"]);
        for p in &all {
            let want: &[u8] = match p.name.as_str() { "A" => b"a", "B" => b"b", _ => b"l" };
            assert_eq!(std::fs::read(dst.join(&p.id).join("Cookies")).unwrap(), want);
            assert!(p.project_id.is_some(), "{} landed outside a project", p.name);
        }

        // The wrong passphrase stops at the first file, before anything lands.
        let (u, _keep) = store().await;
        assert!(import_dir(&u, &out, "wrong horse battery", |pid: &str| dst.join(pid), &Progress::default()).await.is_err());
        assert!(u.profiles(None).await.unwrap().is_empty());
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
        export_project(&s, &project, &out, "correct horse battery", false, nowhere, &no_core, &Progress::default())
            .await
            .unwrap();

        let other_dir = crate::tmp::TempDir::new("y");
        let other = Store::open_for_tests(&other_dir.join("t.db")).await.unwrap();
        let (new_project, count) = import_project(&other, &out, "correct horse battery", nowhere, &Progress::default())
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

        export_project(&s, &project, &out, "the right one", false, nowhere, &no_core, &Progress::default())
            .await
            .unwrap();
        let err = import_project(&s, &out, "the wrong one", nowhere, &Progress::default())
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
        export_project(&s, &project, &out, "a good passphrase", false, nowhere, &no_core, &Progress::default())
            .await
            .unwrap();

        // Flip a byte in the ciphertext. AEAD is the reason this is detected
        // rather than silently importing corrupted rows.
        let mut raw = std::fs::read(&out).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&out, &raw).unwrap();

        assert!(import_project(&s, &out, "a good passphrase", nowhere, &Progress::default()).await.is_err());
    }

    #[tokio::test]
    async fn a_short_passphrase_is_refused_before_anything_is_written() {
        let (s, dir) = store().await;
        let project = s.default_project().await.unwrap();
        let out = dir.join("short.fury");
        let nowhere = |_: &str| dir.join("nope");
        assert!(export_project(&s, &project, &out, "abc", false, nowhere, &no_core, &Progress::default()).await.is_err());
        assert!(!out.exists(), "a refused export still wrote a file");
    }

    #[tokio::test]
    async fn a_foreign_file_is_named_as_such() {
        let (s, dir) = store().await;
        let out = dir.join("notours.fury");
        std::fs::write(&out, b"PK\x03\x04 this is a zip").unwrap();
        let err = import_project(&s, &out, "whatever", |_| dir.join("nope"), &Progress::default())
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

    /// A selection: the chosen profiles and nobody else, in one file that the
    /// ordinary import opens, named after what is in it.
    #[tokio::test]
    async fn chosen_profiles_travel_alone_and_the_bar_reaches_the_end() {
        let (s, dir) = store().await;
        let first = s.default_project().await.unwrap();
        let second = s.create_project("Second", "").await.unwrap();
        let a = s.upsert_profile(&profile(&first, "A")).await.unwrap();
        let b = s.upsert_profile(&profile(&second, "B")).await.unwrap();
        let c = s.upsert_profile(&profile(&second, "C")).await.unwrap();
        let src = dir.join("src");
        for id in [&a, &b, &c] {
            std::fs::create_dir_all(src.join(id)).unwrap();
            std::fs::write(src.join(id).join("Cookies"), vec![7u8; 5000]).unwrap();
        }
        let dirs = |pid: &str| src.join(pid);
        let phrase = "correct horse battery";

        for (ids, name) in [
            (vec![b.clone()], "B"),
            (vec![b.clone(), c.clone(), b.clone()], "Second"),
            (vec![a.clone(), c.clone()], NO_PROJECT),
        ] {
            let out = dir.join("chosen.fury");
            let bar = Progress::default();
            let _run = bar.begin().unwrap();
            export_selected(&s, &ids, &out, phrase, true, dirs, &no_core, &bar).await.unwrap();
            assert_eq!(bar.percent(), Some(99));

            let (t, other) = store().await;
            let bar = Progress::default();
            let _run = bar.begin().unwrap();
            let (project, n) = import_project(&t, &out, phrase, |pid: &str| other.join("dst").join(pid), &bar)
                .await
                .unwrap();
            assert!(bar.percent() >= Some(98), "{:?}", bar.percent());
            let mut want = ids.clone();
            want.dedup();
            want.sort();
            want.dedup();
            assert_eq!(n, want.len());
            let made = t.projects().await.unwrap().into_iter().find(|p| p.id == project).unwrap();
            assert_eq!(made.name, name);
        }

        // One that is not there stops it, and so does choosing nothing.
        for ids in [vec![a.clone(), "gone".to_string()], vec![]] {
            let out = dir.join("none.fury");
            assert!(export_selected(&s, &ids, &out, phrase, true, dirs, &no_core, &Progress::default()).await.is_err());
            assert!(!out.exists());
        }
    }
}
