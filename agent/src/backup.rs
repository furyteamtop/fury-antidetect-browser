// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Backups of this machine's profiles, made by themselves every so many hours.
//!
//! Asked for by a user on 23.12.2026 whose hoster reset the Windows password
//! of the server his profiles were on: Windows keeps the browser's and Fury's
//! keys under that password, and what it protected was gone in one reboot.
//!
//! One file per profile, in a folder of its own, in the format every export
//! has (transfer.rs), so "Import" opens any of them. Per profile and not per
//! project, because a profile can only be copied while it is closed: somebody
//! who keeps a few open all day still gets copies of the rest, and each open
//! one is copied soon after it closes.
//!
//! What this never does: remove the copies of a profile that was deleted,
//! remove an old copy before a new one is written, or keep a browser from
//! opening. A copy taken while its profile was being opened is thrown away.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::store::{Profile, Proxy, Store};

const HOUR: i64 = 3600;
/// After a copy that failed, and after one that was overtaken by a launch.
/// Not at once: each may start the browser to convert cookies.
const AGAIN_FAILED: i64 = HOUR / 2;
const AGAIN_OPENED: i64 = 600;
/// What our own files end with; nothing else in the folder is ever removed.
const ENDING: &str = " UTC.fury";

/// What the last look at one profile came to.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub name: String,
    /// When it was last found to be backed up, seconds since the epoch.
    pub checked: i64,
    /// When its newest copy was written, where, and its size.
    pub copied: i64,
    pub file: Option<PathBuf>,
    pub bytes: u64,
    /// What the profile looked like then (`signature`).
    pub signature: String,
    pub error: Option<String>,
    /// Not to be tried before this.
    pub not_before: i64,
}

/// Settings and state, one file in the data directory.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Backup {
    pub enabled: bool,
    pub hours: u32,
    pub keep: u32,
    pub dir: String,
    /// Sealed by the vault (vault.rs), never as typed.
    pub passphrase: Option<String>,
    /// What stops all of it: the folder, or the passphrase.
    pub problem: Option<Problem>,
    pub profiles: BTreeMap<String, Entry>,
    #[serde(skip)]
    path: PathBuf,
    /// "Back up now": every profile is due, whatever the clock says.
    #[serde(skip)]
    pub now_wanted: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum Problem {
    /// The saved passphrase does not open any more: this machine's key was
    /// lost with the Windows password. It has to be typed again.
    Passphrase,
    Folder(String),
}

impl Default for Backup {
    fn default() -> Self {
        Self {
            enabled: false,
            hours: 24,
            keep: 5,
            dir: default_dir().map(|d| d.display().to_string()).unwrap_or_default(),
            passphrase: None,
            problem: None,
            profiles: BTreeMap::new(),
            path: PathBuf::new(),
            now_wanted: false,
        }
    }
}

/// Not Documents or Downloads: macOS asks before a program reads those, and
/// here there may be nobody to answer.
fn default_dir() -> Option<PathBuf> {
    Some(crate::transfer::home_dir()?.join("Fury Backups"))
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Backup {
    pub fn load(path: PathBuf) -> Self {
        let read = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "the backup settings cannot be read; automatic backups are off");
                Self::default()
            }),
            Err(_) => Self::default(),
        };
        Self { path, ..read }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        let _ = fury_platform::perms::owner_only_file(&tmp);
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Change the settings. `passphrase` is only given when it is a new one.
    pub fn set(
        &mut self,
        vault: &crate::vault::Vault,
        enabled: bool,
        hours: u32,
        keep: u32,
        dir: &str,
        passphrase: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut next = self.clone();
        next.enabled = enabled;
        next.hours = hours.clamp(1, 24 * 30);
        next.keep = keep.clamp(1, 100);
        next.dir = crate::transfer::user_file_path(dir)?.display().to_string();
        if let Some(p) = passphrase.filter(|p| !p.is_empty()) {
            crate::transfer::check_passphrase(p)?;
            let sealed = vault.seal(p);
            // Without a key `seal` gives back what it was given, and the
            // passphrase of every copy would lie beside them in the clear.
            if sealed == p || !vault.opens(&sealed) {
                anyhow::bail!(
                    "this computer's credential store is not available, so the passphrase cannot be \
                     saved safely and automatic backups were not turned on"
                );
            }
            // Copies under the old one stay as they are and cannot be told
            // apart later, so each profile gets one under the new one now.
            if self.passphrase.as_deref().map(|s| vault.open_value(s)).as_deref() != Some(p) {
                next.forget_copies();
            }
            next.passphrase = Some(sealed);
        }
        if enabled {
            match &next.passphrase {
                None => anyhow::bail!("choose a passphrase for the backups first"),
                Some(s) if !vault.opens(s) => anyhow::bail!(
                    "the saved passphrase can no longer be read on this computer; type it again"
                ),
                _ => {}
            }
            probe(Path::new(&next.dir)).map_err(|e| anyhow::anyhow!("cannot write to {}: {e}", next.dir))?;
        }
        if next.dir != self.dir {
            next.forget_copies();
        }
        next.problem = None;
        next.save()?;
        *self = next;
        Ok(())
    }

    fn forget_copies(&mut self) {
        for e in self.profiles.values_mut() {
            *e = Entry { name: std::mem::take(&mut e.name), ..Default::default() };
        }
    }

    pub fn due(&self, id: &str, now: i64) -> bool {
        let Some(e) = self.profiles.get(id) else { return true };
        if self.now_wanted {
            return true;
        }
        // A clock set back would otherwise put the next copy years away.
        let waited = now.saturating_sub(e.checked);
        (e.not_before <= now || e.not_before - now > HOUR)
            && (e.error.is_some() || waited < 0 || waited >= i64::from(self.hours) * HOUR)
    }
}

fn probe(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let file = dir.join(format!(".fury-{}", uuid::Uuid::now_v7()));
    std::fs::write(&file, b"")?;
    std::fs::remove_file(file)
}

/// The folder and the passphrase, or what is wrong with them.
pub fn ready(b: &Backup, vault: &crate::vault::Vault) -> Result<(PathBuf, String), Problem> {
    let phrase = b.passphrase.as_deref().filter(|s| vault.opens(s)).ok_or(Problem::Passphrase)?;
    let dir = PathBuf::from(&b.dir);
    probe(&dir).map_err(|e| Problem::Folder(e.to_string()))?;
    Ok((dir, vault.open_value(phrase)))
}

/// Changes when anything a copy would hold changes: the settings, the proxy,
/// or a file of the browser's.
pub fn signature(profile: &Profile, proxy: Option<&Proxy>, dir: &Path) -> std::io::Result<String> {
    let mut h = sha2::Sha256::new();
    let mut p = profile.clone();
    p.proxy = None;
    p.last_opened_at = None;
    h.update(serde_json::to_vec(&p).unwrap_or_default());
    if let Some(x) = proxy {
        // Not the whole row: its last country and address change with every check.
        h.update(
            serde_json::to_vec(&(&x.name, &x.kind, &x.host, x.port, &x.username, &x.password, &x.rotate_url))
                .unwrap_or_default(),
        );
    }
    fn walk(root: &Path, dir: &Path, h: &mut sha2::Sha256) -> std::io::Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if crate::bundle::stays_behind(&e.file_name().to_string_lossy(), dir == root) {
                continue;
            }
            let path = e.path();
            if path.is_dir() {
                walk(root, &path, h)?;
            } else if path.is_file() {
                let m = std::fs::metadata(&path)?;
                h.update(path.strip_prefix(root).unwrap_or(&path).to_string_lossy().as_bytes());
                h.update(m.len().to_le_bytes());
                let at = m.modified()?.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
                h.update(at.to_le_bytes());
            }
        }
        Ok(())
    }
    if dir.exists() {
        walk(dir, dir, &mut h)?;
    }
    Ok(crate::bundle::hex(&h.finalize()))
}

/// The profile's folder: its name for the person, the end of its id for us
/// (the beginning is a time, the same for profiles made together). One that
/// was renamed since keeps its folder, under the new name.
fn folder(root: &Path, p: &Profile) -> std::io::Result<PathBuf> {
    let tail: String = p.id.chars().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect();
    let mark = format!(" {tail}");
    let want = root.join(format!("{}{mark}", crate::transfer::file_stem(&p.name)));
    if !want.is_dir() {
        let old = std::fs::read_dir(root)?
            .filter_map(|e| e.ok())
            .find(|e| e.file_name().to_string_lossy().ends_with(&mark) && e.path().is_dir());
        match old {
            // Held open by somebody looking at it: the old name does as well.
            Some(old) => return Ok(std::fs::rename(old.path(), &want).map_or(old.path(), |_| want)),
            None => std::fs::create_dir_all(&want)?,
        }
    }
    Ok(want)
}

/// The name of a new copy: the time, and always after the newest one there.
/// The order of the names is what `prune` and the import go by, and with a
/// clock that was set back the copy just made would be the first to go.
fn next_name(dir: &Path, now: chrono::DateTime<chrono::Utc>) -> std::io::Result<String> {
    const FORM: &str = "%Y-%m-%d %H-%M-%S";
    let newest = ours(dir)?.last().and_then(|p| {
        let name = p.file_name()?.to_string_lossy().into_owned();
        chrono::NaiveDateTime::parse_from_str(name.strip_suffix(ENDING)?, FORM).ok()
    });
    let at = newest.map_or(now, |n| now.max(n.and_utc() + chrono::Duration::seconds(1)));
    Ok(format!("{}{ENDING}", at.format(FORM)))
}

/// The copies in a profile's folder, oldest first.
fn ours(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut ours: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().ends_with(ENDING)))
        .collect();
    ours.sort();
    Ok(ours)
}

/// Keep the newest `keep` copies.
fn prune(dir: &Path, keep: u32) -> std::io::Result<()> {
    let ours = ours(dir)?;
    let extra = ours.len().saturating_sub(keep.max(1) as usize);
    for old in &ours[..extra] {
        std::fs::remove_file(old)?;
    }
    Ok(())
}

/// What became of one profile.
pub enum Done {
    Copied { file: PathBuf, bytes: u64, signature: String },
    /// The newest copy still says all there is to say.
    Same,
    /// It was opened, or changed, while it was being copied.
    Overtaken,
}

/// Copy one closed profile. `quiet` answers whether it is still closed.
#[allow(clippy::too_many_arguments)]
pub async fn one(
    store: &Store,
    profile: &Profile,
    last: Option<&Entry>,
    root: &Path,
    keep: u32,
    passphrase: &str,
    profile_dir: &(impl Fn(&str) -> PathBuf + Sync),
    core_for: &crate::transfer::CoreFor<'_>,
    quiet: &(dyn Fn() -> bool + Sync),
) -> anyhow::Result<Done> {
    let dir = profile_dir(&profile.id);
    let proxy = match &profile.proxy {
        Some(p) => store.proxy(&p.id).await?,
        None => None,
    };
    // A copy with no password in it is not the backup this is for.
    if let Some(p) = &proxy {
        if store.proxy_password_locked(&p.id).await? {
            anyhow::bail!("the password of its proxy can no longer be read on this computer");
        }
    }
    let before = signature(profile, proxy.as_ref(), &dir)?;
    if last.is_some_and(|e| e.signature == before && e.file.as_ref().is_some_and(|f| f.is_file())) {
        return Ok(Done::Same);
    }
    let project = match &profile.project_id {
        Some(id) => store.projects().await?.into_iter().find(|p| p.id == *id).map(|p| p.name),
        None => None,
    }
    .unwrap_or_else(|| crate::transfer::NO_PROJECT.to_string());

    let into = folder(root, profile)?;
    let part = into.join("copying.part");
    let made = Box::pin(crate::transfer::export_profiles(
        store,
        &project,
        vec![profile.clone()],
        &part,
        passphrase,
        true,
        true,
        profile_dir,
        core_for,
        &crate::progress::Progress::default(),
    ))
    .await;
    // Looked at before the error: a file that went away because the browser
    // had started is not a failure of the backup.
    let still = quiet() && signature(profile, proxy.as_ref(), &dir).is_ok_and(|s| s == before);
    if !still || made.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    if !still {
        return Ok(Done::Overtaken);
    }
    let bytes = made?;
    let file = into.join(next_name(&into, chrono::Utc::now())?);
    std::fs::rename(&part, &file)?;
    if let Err(e) = prune(&into, keep) {
        tracing::warn!(error = %e, dir = %into.display(), "an old backup could not be removed");
    }
    Ok(Done::Copied { file, bytes, signature: before })
}

impl Backup {
    /// Write down what became of a profile.
    pub fn note(&mut self, p: &Profile, done: &anyhow::Result<Done>, now: i64) {
        let e = self.profiles.entry(p.id.clone()).or_default();
        e.name = p.name.clone();
        match done {
            Ok(Done::Overtaken) => {
                e.not_before = now + AGAIN_OPENED;
                return;
            }
            Err(err) => {
                e.error = Some(format!("{err:#}"));
                e.not_before = now + AGAIN_FAILED;
                return;
            }
            Ok(Done::Same) => {}
            Ok(Done::Copied { file, bytes, signature }) => {
                e.copied = now;
                e.file = Some(file.clone());
                e.bytes = *bytes;
                e.signature = signature.clone();
            }
        }
        e.checked = now;
        e.error = None;
        e.not_before = 0;
    }

    pub fn status(&self, live: &[Profile], open: usize, running: bool) -> serde_json::Value {
        let of: Vec<&Entry> = live.iter().filter_map(|p| self.profiles.get(&p.id)).collect();
        serde_json::json!({
            "enabled": self.enabled,
            "hours": self.hours,
            "keep": self.keep,
            "dir": self.dir,
            "has_passphrase": self.passphrase.is_some(),
            "problem": self.problem,
            "running": running,
            "profiles": live.len(),
            "copied": of.iter().filter(|e| e.file.is_some()).count(),
            "open": open,
            "last": of.iter().map(|e| e.copied.max(e.checked)).max().filter(|t| *t > 0),
            "bytes": of.iter().map(|e| e.bytes).sum::<u64>(),
            "failed": of
                .iter()
                .filter_map(|e| Some(serde_json::json!({ "name": e.name, "reason": e.error.as_ref()? })))
                .collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tmp::TempDir;

    fn no_core(_: &Profile) -> anyhow::Result<(PathBuf, serde_json::Value, String)> {
        anyhow::bail!("no core in tests")
    }

    fn vault() -> crate::vault::Vault {
        crate::vault::Vault::for_tests([1; 32])
    }

    async fn setup() -> (Store, TempDir, String) {
        let tmp = TempDir::new("backup");
        let s = Store::open_for_tests(&tmp.join("t.db")).await.unwrap();
        let project = s.default_project().await.unwrap();
        let p: Profile = serde_json::from_value(serde_json::json!({
            "id": "", "project_id": project, "name": "Anna / DE", "notes": "", "tags": [],
            "persona_id": "win11-rtx4060-1920x1080", "fp_seed": 0, "timezone": null, "languages": null,
            "start_urls": [], "last_opened_at": null,
        }))
        .unwrap();
        let id = s.upsert_profile(&p).await.unwrap();
        (s, tmp, id)
    }

    fn copies(root: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(root)
            .unwrap()
            .flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap().map(|f| f.unwrap().path()))
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn a_profile_is_copied_when_it_changed_and_old_copies_go() {
        let (s, tmp, id) = setup().await;
        let data = tmp.join("profiles");
        let dir = |pid: &str| data.join(pid);
        std::fs::create_dir_all(dir(&id).join("Default")).unwrap();
        let root = tmp.join("copies");
        std::fs::create_dir_all(&root).unwrap();
        let mut b = Backup::load(tmp.join("backup.json"));
        for n in 0..4 {
            std::fs::write(dir(&id).join("Default/Bookmarks"), "x".repeat(n + 1)).unwrap();
            let p = s.profile(&id).await.unwrap().unwrap();
            for again in [false, true] {
                let r = one(&s, &p, b.profiles.get(&id), &root, 2, "correct horse", &dir, &no_core, &|| true).await;
                assert_eq!(matches!(r, Ok(Done::Same)), again, "round {n}");
                b.note(&p, &r, 1000 + n as i64);
            }
        }
        assert_eq!(copies(&root).len(), 2, "two kept of four");

        // Renamed: the same folder, so an import of the whole finds it once.
        let mut p = s.profile(&id).await.unwrap().unwrap();
        p.name = "Anna".into();
        s.upsert_profile(&p).await.unwrap();
        let r = one(&s, &p, b.profiles.get(&id), &root, 2, "correct horse", &dir, &no_core, &|| true).await;
        assert!(matches!(r, Ok(Done::Copied { .. })));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);

        // And the folder, given to the import, brings the profile back.
        std::fs::write(dir(&id).join("Default/Bookmarks"), "spoiled").unwrap();
        let hold = |_: String| -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Box<dyn Send>>> + Send>> {
            Box::pin(async { Some(Box::new(()) as Box<dyn Send>) })
        };
        let got = crate::transfer::import_over(&s, &root, "correct horse", dir, &hold, &Default::default()).await.unwrap();
        assert_eq!((got.replaced, got.added), (1, 0), "{got:?}");
        assert_eq!(std::fs::read_to_string(dir(&id).join("Default/Bookmarks")).unwrap(), "xxxx");
    }

    #[tokio::test]
    async fn a_copy_overtaken_by_a_launch_is_thrown_away() {
        let (s, tmp, id) = setup().await;
        let data = tmp.join("profiles");
        let dir = |pid: &str| data.join(pid);
        let root = tmp.join("copies");
        std::fs::create_dir_all(&root).unwrap();
        let p = s.profile(&id).await.unwrap().unwrap();
        let r = one(&s, &p, None, &root, 2, "correct horse", &dir, &no_core, &|| false).await;
        assert!(matches!(r, Ok(Done::Overtaken)));
        assert!(copies(&root).is_empty());
    }

    #[test]
    fn a_new_copy_is_the_newest_whatever_the_clock_says() {
        let dir = TempDir::new("backup-names");
        let at = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().to_utc();
        for (now, name) in [
            ("2026-12-23T10:00:00Z", "2026-12-23 10-00-00 UTC.fury"),
            ("2026-12-23T10:00:00Z", "2026-12-23 10-00-01 UTC.fury"),
            ("2025-01-01T00:00:00Z", "2026-12-23 10-00-02 UTC.fury"),
            ("2026-12-24T10:00:00Z", "2026-12-24 10-00-00 UTC.fury"),
        ] {
            assert_eq!(next_name(&dir, at(now)).unwrap(), name);
            std::fs::write(dir.join(name), b"").unwrap();
        }
        std::fs::write(dir.join("mine.fury"), b"").unwrap();
        prune(&dir, 1).unwrap();
        assert!(dir.join("mine.fury").exists() && dir.join("2026-12-24 10-00-00 UTC.fury").exists());
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 2);
    }

    #[test]
    fn the_passphrase_is_never_written_as_typed() {
        let tmp = TempDir::new("backup-set");
        let mut b = Backup::load(tmp.join("backup.json"));
        let dir = tmp.join("copies").display().to_string();
        assert!(b.set(&vault(), true, 6, 3, &dir, None).is_err(), "no passphrase yet");
        let none = crate::vault::Vault::for_tests_without_key();
        assert!(b.set(&none, true, 6, 3, &dir, Some("correct horse")).is_err());
        assert!(!b.enabled);
        b.set(&vault(), true, 6, 3, &dir, Some("correct horse")).unwrap();
        assert!(!std::fs::read_to_string(tmp.join("backup.json")).unwrap().contains("correct horse"));
        let b = Backup::load(tmp.join("backup.json"));
        assert!(b.enabled && b.hours == 6);
        assert_eq!(ready(&b, &vault()).unwrap().1, "correct horse");
        // The key went with the Windows password.
        assert_eq!(ready(&b, &crate::vault::Vault::for_tests([2; 32])).unwrap_err(), Problem::Passphrase);
    }

    #[test]
    fn a_profile_is_due_by_the_clock_and_sooner_after_a_failure() {
        let mut b = Backup { hours: 6, ..Default::default() };
        assert!(b.due("a", 0), "never copied");
        let t = 1_000_000;
        b.profiles.insert("a".into(), Entry { checked: t, ..Default::default() });
        assert!(!b.due("a", t + 5 * HOUR));
        assert!(b.due("a", t + 6 * HOUR));
        assert!(b.due("a", t - 1), "the clock was set back");
        b.profiles.insert(
            "a".into(),
            Entry { checked: t, error: Some("x".into()), not_before: t + AGAIN_FAILED, ..Default::default() },
        );
        assert!(!b.due("a", t + 60));
        assert!(b.due("a", t + AGAIN_FAILED));
        b.now_wanted = true;
        assert!(b.due("a", t + 60));
    }
}
