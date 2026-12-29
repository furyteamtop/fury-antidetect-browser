// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! A team profile whose last session never reached the server.
//!
//! Closing a team profile uploads its bundle. When that upload fails, the
//! session -- cookies, saved passwords, history -- exists only on this machine.
//! The next launch then pulled the server's bundle and unpacked it over the
//! profile directory, file by file, and the older copy replaced the newer one.
//! A tester whose team server sat behind Cloudflare, where every upload broke
//! off, reported it as "Chrome offers to save the password and it is not
//! saved", 27.09.2026.
//!
//! So a failed upload leaves a marker beside the profile directory saying which
//! server version the local copy grew from. The next launch compares:
//!
//! - the server still at that version: nobody else has written since, the local
//!   copy is strictly newer, and it is kept. The next close uploads it on top of
//!   that same version, which the server accepts.
//! - the server has moved on: a colleague uploaded in between, and both copies
//!   hold work. The local one is moved aside, not deleted, and the server's is
//!   used. The log says where the local one went.
//!
//! The marker lives beside the directory, not in it, so that it is never packed
//! into a bundle and never unpacked from one.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    /// The server version the unsent session started from.
    base_version: i32,
    /// When the upload failed, for the person reading the file.
    since: String,
}

fn marker_path(profile_id: &str) -> PathBuf {
    crate::paths::profile_dir(profile_id).with_extension("unsynced.json")
}

/// Record that this profile's local copy holds a session the server lacks.
pub fn mark(profile_id: &str, base_version: i32) {
    let marker = Marker {
        base_version,
        since: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
    };
    let path = marker_path(profile_id);
    match serde_json::to_vec_pretty(&marker) {
        Ok(bytes) => {
            if let Err(e) = std::fs::write(&path, bytes) {
                tracing::warn!(profile = %profile_id, error = %e, "could not record the unsent session");
            }
        }
        Err(e) => tracing::warn!(error = %e, "could not encode the unsent-session marker"),
    }
}

/// Is there a copy of the profile here at all? The records below lie beside
/// the directory and outlive it. The directory alone does not answer it: a
/// launch creates it before asking, and an extension added to a profile never
/// opened here makes one with nothing else inside. What a browser has written
/// does. A folder deleted by hand was taken for a copy already held, the
/// profile opened empty, and closing it uploaded the empty one (29.12.2026).
pub fn is_here(profile_id: &str) -> bool {
    let dir = crate::paths::profile_dir(profile_id);
    dir.join("Local State").is_file() || dir.join("Default").is_dir()
}

/// The server version the local copy grew from, if its last session is unsent.
pub fn base(profile_id: &str) -> Option<i32> {
    if !is_here(profile_id) {
        return None;
    }
    let bytes = std::fs::read(marker_path(profile_id)).ok()?;
    serde_json::from_slice::<Marker>(&bytes).ok().map(|m| m.base_version)
}

/// The local copy and the server agree again.
pub fn clear(profile_id: &str) {
    let _ = std::fs::remove_file(marker_path(profile_id));
}

/// The profile no longer has a copy here to compare: it was moved off the
/// team (take.rs), or its folder was deleted. The records go, so a profile of the same id opened here
/// later is downloaded whole rather than taken for one already held.
pub fn forget(profile_id: &str) {
    clear(profile_id);
    let _ = std::fs::remove_file(held_path(profile_id));
    let _ = std::fs::remove_file(extensions_path(profile_id));
}

/// Move the local copy out of the way, keeping it. Returns where it went.
pub fn set_aside(profile_id: &str) -> anyhow::Result<PathBuf> {
    let dir = crate::paths::profile_dir(profile_id);
    let aside = dir.with_extension(format!("unsent-{}", time::OffsetDateTime::now_utc().unix_timestamp()));
    std::fs::rename(&dir, &aside)?;
    clear(profile_id);
    let _ = std::fs::remove_file(held_path(profile_id));
    let _ = std::fs::remove_file(extensions_path(profile_id));
    Ok(aside)
}

// The other half of the same question: which server version the local copy IS,
// when it is one. Written after a pull has been unpacked and after a push has
// been accepted, and asked for at the next launch so that a profile this
// machine already holds is not downloaded and unpacked over itself.
//
// A session that never reached the server leaves this at the version it grew
// from, beside the marker above, and that is the right answer for it: the
// server at that version means "keep the local copy", which is what `decide`
// says too. A local copy newer than the record -- the agent killed with a
// browser open, nothing pushed and nothing marked -- is kept rather than
// overwritten with the older bundle it grew from, which is what used to happen.

fn held_path(profile_id: &str) -> PathBuf {
    crate::paths::profile_dir(profile_id).with_extension("version")
}

/// The server version this machine's copy of the profile is, if it has one.
pub fn held(profile_id: &str) -> Option<i32> {
    if !is_here(profile_id) {
        return None;
    }
    std::fs::read_to_string(held_path(profile_id)).ok()?.trim().parse().ok()
}

/// The local copy and server version `version` are the same profile.
pub fn record_held(profile_id: &str, version: i32) {
    if let Err(e) = std::fs::write(held_path(profile_id), version.to_string()) {
        tracing::warn!(profile = %profile_id, error = %e, "could not record which version is here");
    }
}

// And which extensions that copy had. An extension can be added to a closed
// team profile, and until the next close it exists only on this machine; one a
// colleague removed is also here and not in their bundle. This list is what
// tells the two apart when a newer bundle is unpacked (bundle::unpack_over).

fn extensions_path(profile_id: &str) -> PathBuf {
    crate::paths::profile_dir(profile_id).with_extension("extensions.json")
}

/// The extension directories in this machine's copy of the profile.
pub fn extensions_here(profile_id: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(crate::paths::extensions_dir(profile_id)) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// The extensions the profile had when it last matched the server, or `None`
/// when that was never recorded.
pub fn synced_extensions(profile_id: &str) -> Option<Vec<String>> {
    serde_json::from_slice(&std::fs::read(extensions_path(profile_id)).ok()?).ok()
}

pub fn record_synced_extensions(profile_id: &str, names: &[String]) {
    let written = serde_json::to_vec(names).map_err(std::io::Error::from).and_then(|b| std::fs::write(extensions_path(profile_id), b));
    if let Err(e) = written {
        // No list is safe, an old one is not: it could name an extension that
        // has been removed and added again here since.
        let _ = std::fs::remove_file(extensions_path(profile_id));
        tracing::warn!(profile = %profile_id, error = %e, "could not record which extensions the server has");
    }
}

/// What a launch does with the server's bundle.
#[derive(Debug, PartialEq, Eq)]
pub enum Pull {
    /// Unpack it: the local copy has nothing the server lacks.
    Unpack,
    /// Keep the local copy: it is the server's version plus a session the
    /// server never received.
    KeepLocal,
    /// Both moved: keep the local copy aside, then unpack the server's.
    SetAsideThenUnpack,
}

/// `local_base` is the marker's version, `server` the version on offer.
pub fn decide(local_base: Option<i32>, server: i32) -> Pull {
    match local_base {
        None => Pull::Unpack,
        Some(base) if base == server => Pull::KeepLocal,
        Some(_) => Pull::SetAsideThenUnpack,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsent_session_is_never_overwritten_by_the_version_it_grew_from() {
        assert_eq!(decide(None, 7), Pull::Unpack);
        // The tester's case: upload failed at version 7, server still at 7.
        assert_eq!(decide(Some(7), 7), Pull::KeepLocal);
        // A colleague uploaded 8 meanwhile: keep ours aside, take theirs.
        assert_eq!(decide(Some(7), 8), Pull::SetAsideThenUnpack);
        // First session of a shared profile, never uploaded (base 0), and
        // somebody has uploaded since.
        assert_eq!(decide(Some(0), 1), Pull::SetAsideThenUnpack);
    }

    #[test]
    fn a_deleted_folder_is_not_a_copy_already_held() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-held-{}", std::process::id()));
        // SAFETY: the lock above is held by every test that touches it.
        unsafe { std::env::set_var("FURY_HOME", &home) };
        let id = "01a2c066-4355-7c70-a21b-bd7e3afe5cc8";
        let dir = crate::paths::profile_dir(id);
        std::fs::create_dir_all(dir.join("Default")).unwrap();
        std::fs::write(dir.join("Local State"), b"{}").unwrap();
        record_held(id, 7);
        mark(id, 7);
        let before = (held(id), base(id));

        // Deleted by hand, then made again by the launch, and by an extension.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(crate::paths::extensions_dir(id).join("abc")).unwrap();
        let after = (held(id), base(id));

        unsafe { std::env::remove_var("FURY_HOME") };
        std::fs::remove_dir_all(&home).ok();
        assert_eq!(before, (Some(7), Some(7)));
        assert_eq!(after, (None, None));
    }
}
