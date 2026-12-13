// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! A team profile brought onto this machine: "Move to..." from a team project
//! to "On this machine".
//!
//! The other direction has existed since team mode did (`profile.uploadTo`);
//! this one did not, and a tester asked for it on 13.12.2026: nineteen
//! logged-in Reddit profiles in a team project that his automation tool could
//! not see, and "Move to..." offered only other team projects.
//!
//! What has to arrive is what makes it the same account: the persona and seed
//! (the machine a site has seen), the proxy with its credentials (the address
//! it has seen), and the browser data with its cookies (the session). The
//! cookies are encrypted under the team's cookie key for this profile, and
//! they stay under it: the key becomes the local profile's own (#67), as a
//! profile imported from a project export keeps the key it was exported with.
//! Re-encrypting them under this machine's key would need a browser run, and
//! one that went wrong would delete them.
//!
//! The browser data comes from the newest copy there is. Usually that is the
//! server's bundle. When this machine's last session of the profile never
//! reached the server (unsynced.rs), or this machine already holds the
//! server's version, it is the copy here, moved rather than downloaded.

use std::path::{Path, PathBuf};

use crate::store::{Profile, Proxy, Store};

/// Where the browser data comes from.
pub enum Source {
    /// The server's bundle, sealed under the team key for this profile.
    Bundle { bytes: Vec<u8>, wrapped: String },
    /// A directory already on this machine, moved into place.
    Here(PathBuf),
    /// Never opened by anyone: a profile with no data yet.
    Empty,
}

#[derive(Debug)]
pub struct Taken {
    pub id: String,
    /// Files unpacked from the bundle; `None` when the copy here was moved.
    pub files: Option<usize>,
    /// True when the proxy was already on this machine and was reused.
    pub proxy_reused: bool,
}

/// Make the local profile. `profile` is the team profile as the window read
/// it, with the proxy's credentials opened; its id is ignored. On any failure
/// nothing is left behind: no profile, no proxy that was made for it, and a
/// copy moved from here goes back where it was.
pub async fn into_store(
    store: &Store,
    mut profile: Profile,
    project_id: Option<String>,
    profile_key: [u8; 32],
    cookie_key: [u8; 32],
    source: Source,
    dir_of: impl Fn(&str) -> PathBuf,
) -> anyhow::Result<Taken> {
    // The same exit, if it is already here: a second copy of one proxy is two
    // rows to keep in step, and the team's nineteen profiles may share one.
    let mut proxy_reused = false;
    let mut made_proxy = None;
    if let Some(p) = profile.proxy.take() {
        let existing = store.proxies().await?.into_iter().find(|x| same_exit(x, &p));
        let id = match existing {
            Some(x) => {
                proxy_reused = true;
                x.id
            }
            None => {
                let mut fresh = p.clone();
                fresh.id = String::new();
                let id = store.upsert_proxy(&fresh).await?;
                made_proxy = Some(id.clone());
                id
            }
        };
        profile.proxy_id = Some(id);
    }

    profile.id = String::new();
    profile.project_id = project_id;
    // The seed is carried exactly: a profile that arrives with a different one
    // is a different machine to every site its account knows.
    let id = store.upsert_profile(&profile).await?;
    let dir = dir_of(&id);

    let placed = place(&source, &dir, profile_key, store, &cookie_key);
    let done = match placed {
        Ok(files) => store.set_local_cookie_key(&id, &cookie_key).await.map(|_| files),
        Err(e) => Err(e),
    };
    match done {
        Ok(files) => Ok(Taken { id, files, proxy_reused }),
        Err(e) => {
            // Back as it was. A moved copy first, because it is the only one of
            // these that holds something that exists nowhere else.
            if let Source::Here(from) = &source {
                if dir.exists() && !from.exists() {
                    let _ = std::fs::rename(&dir, from);
                }
            }
            let _ = store.delete_profile(&id).await;
            let _ = store.purge_profile(&id, &dir).await;
            if let Some(p) = made_proxy {
                let _ = store.delete_proxy(&p).await;
            }
            Err(e)
        }
    }
}

/// Put the browser data at `dir`, and check that its cookies are under the key
/// the profile will open them with.
fn place(
    source: &Source,
    dir: &Path,
    profile_key: [u8; 32],
    store: &Store,
    cookie_key: &[u8; 32],
) -> anyhow::Result<Option<usize>> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let files = match source {
        Source::Bundle { bytes, wrapped } => {
            let sealer = crate::bundle::Sealer::Shared { key: profile_key, vault: Some(store.vault()) };
            Some(crate::bundle::unpack(bytes, wrapped, &sealer, dir)?)
        }
        Source::Here(from) => {
            std::fs::rename(from, dir)?;
            None
        }
        Source::Empty => {
            std::fs::create_dir_all(dir)?;
            None
        }
    };
    // The guard the team launch has (ipc.rs, err.cookieKeyChanged): cookies
    // saved under another key are deleted by the browser that cannot read
    // them, so a profile whose marker names another key is not taken.
    let want = fury_shared::keys::key_fingerprint(cookie_key);
    let marker = dir.join(crate::rekey::KEY_MARKER);
    match std::fs::read_to_string(&marker) {
        Ok(found) if !found.trim().is_empty() && found.trim() != want => anyhow::bail!(
            "this profile's cookies were saved under a key that no longer exists (the \
             organisation key was replaced by an older Fury), so it was not moved: the \
             browser would delete them"
        ),
        _ => std::fs::write(&marker, &want)?,
    }
    Ok(files)
}

fn same_exit(a: &Proxy, b: &Proxy) -> bool {
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    a.kind == b.kind
        && a.host == b.host
        && a.port == b.port
        && text(&a.username) == text(&b.username)
        && text(&a.password) == text(&b.password)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (Store, crate::tmp::TempDir) {
        let dir = crate::tmp::TempDir::new("take");
        let s = Store::open_for_tests(&dir.join("t.db")).await.unwrap();
        (s, dir)
    }

    fn proxy(password: &str) -> Proxy {
        serde_json::from_value(serde_json::json!({
            "id": "team-proxy", "name": "Exit", "kind": "socks5", "host": "10.0.0.1", "port": 1080,
            "username": "u", "password": password, "last_country": null, "last_ip": null,
            "last_location": null,
        }))
        .unwrap()
    }

    fn team_profile(password: &str) -> Profile {
        let persona = crate::personas::all().into_iter().next().expect("a persona").id;
        serde_json::from_value(serde_json::json!({
            "id": "019fd000-0000-7000-8000-000000000001", "project_id": null, "name": "Reddit 1",
            "notes": "warmed", "tags": ["reddit"], "status": "warming", "persona_id": persona,
            "fp_seed": -1234567890123456789i64, "proxy": proxy(password), "timezone": null,
            "languages": ["pl-PL", "pl"], "start_urls": ["https://www.reddit.com/"],
            "last_opened_at": null,
        }))
        .unwrap()
    }

    /// The bundle a colleague's machine would have uploaded: a cookie jar and
    /// the marker of the key its cookies are under.
    fn bundle(profile_key: [u8; 32], cookie_key: &[u8; 32], scratch: &Path) -> Source {
        let src = scratch.join("packed");
        std::fs::create_dir_all(src.join("Default/Network")).unwrap();
        std::fs::write(src.join("Default/Network/Cookies"), b"jar").unwrap();
        std::fs::write(src.join(crate::rekey::KEY_MARKER), fury_shared::keys::key_fingerprint(cookie_key)).unwrap();
        let sealed = crate::bundle::pack(&src, &crate::bundle::Sealer::Shared { key: profile_key, vault: None }).unwrap();
        Source::Bundle { bytes: sealed.bytes, wrapped: sealed.wrapped_key }
    }

    #[tokio::test]
    async fn a_team_profile_arrives_as_the_same_machine_with_its_session_and_exit() {
        let (s, scratch) = store().await;
        let (pk, ck) = ([5u8; 32], [6u8; 32]);
        let root = scratch.join("profiles");
        let dir_of = |id: &str| root.join(id);
        let project = s.default_project().await.unwrap();

        let t = into_store(&s, team_profile("secret"), Some(project.clone()), pk, ck, bundle(pk, &ck, &scratch), dir_of)
            .await
            .unwrap();
        let p = s.profile(&t.id).await.unwrap().expect("a local profile");
        assert_ne!(p.id, "019fd000-0000-7000-8000-000000000001", "an id of this machine's own");
        assert_eq!(p.fp_seed, -1234567890123456789i64, "the seed exactly, top bit and all");
        assert_eq!((p.name.as_str(), p.notes.as_str(), p.status.as_str()), ("Reddit 1", "warmed", "warming"));
        assert_eq!(p.tags, ["reddit"]);
        assert_eq!(p.languages, Some(vec!["pl-PL".to_string(), "pl".to_string()]));
        assert_eq!(p.project_id.as_deref(), Some(project.as_str()));
        let exit = s.proxy(p.proxy.as_ref().expect("its proxy").id.as_str()).await.unwrap().unwrap();
        assert_eq!((exit.host.as_str(), exit.password.as_deref()), ("10.0.0.1", Some("secret")));
        assert_eq!(s.local_cookie_key(&t.id).await.unwrap(), Some(ck), "cookies stay under their key");
        assert_eq!(std::fs::read(dir_of(&t.id).join("Default/Network/Cookies")).unwrap(), b"jar");
        assert!(!t.proxy_reused);

        // A second profile on the same exit shares the proxy row.
        let t2 = into_store(&s, team_profile("secret"), None, pk, ck, Source::Empty, dir_of).await.unwrap();
        assert!(t2.proxy_reused);
        assert_eq!(s.proxies().await.unwrap().len(), 1);
        // The same host with another password is another exit.
        let t3 = into_store(&s, team_profile("other"), None, pk, ck, Source::Empty, dir_of).await.unwrap();
        assert!(!t3.proxy_reused);
        assert_eq!(s.proxies().await.unwrap().len(), 2);
        assert_eq!(
            std::fs::read_to_string(dir_of(&t3.id).join(crate::rekey::KEY_MARKER)).unwrap(),
            fury_shared::keys::key_fingerprint(&ck),
            "a profile with no data yet gets the marker its first launch checks"
        );
    }

    #[tokio::test]
    async fn a_copy_here_is_moved_and_put_back_when_the_move_fails() {
        let (s, scratch) = store().await;
        let (pk, ck) = ([5u8; 32], [6u8; 32]);
        let root = scratch.join("profiles");
        let dir_of = |id: &str| root.join(id);

        // The newest copy is here and holds cookies under ANOTHER key: refused,
        // and the copy is where it was, whole.
        let here = root.join("team-cache");
        std::fs::create_dir_all(&here).unwrap();
        std::fs::write(here.join("Bookmarks"), b"unsent session").unwrap();
        std::fs::write(here.join(crate::rekey::KEY_MARKER), "another-key").unwrap();
        let err = into_store(&s, team_profile("secret"), None, pk, ck, Source::Here(here.clone()), dir_of)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("no longer exists"), "{err:#}");
        assert_eq!(std::fs::read(here.join("Bookmarks")).unwrap(), b"unsent session");
        assert!(s.profiles(None).await.unwrap().is_empty(), "no profile left behind");
        assert!(s.proxies().await.unwrap().is_empty(), "nor the proxy made for it");

        // With the right key it moves.
        std::fs::write(here.join(crate::rekey::KEY_MARKER), fury_shared::keys::key_fingerprint(&ck)).unwrap();
        let t = into_store(&s, team_profile("secret"), None, pk, ck, Source::Here(here.clone()), dir_of).await.unwrap();
        assert!(!here.exists());
        assert_eq!(std::fs::read(dir_of(&t.id).join("Bookmarks")).unwrap(), b"unsent session");
    }

    #[tokio::test]
    async fn a_bundle_under_another_profile_key_is_refused_and_leaves_nothing() {
        let (s, scratch) = store().await;
        let ck = [6u8; 32];
        let root = scratch.join("profiles");
        let dir_of = |id: &str| root.join(id);
        let src = bundle([5u8; 32], &ck, &scratch);
        assert!(into_store(&s, team_profile("secret"), None, [9u8; 32], ck, src, dir_of).await.is_err());
        assert!(s.profiles(None).await.unwrap().is_empty());
        assert!(s.proxies().await.unwrap().is_empty());
    }
}
