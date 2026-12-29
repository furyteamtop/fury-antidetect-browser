// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The channel the desktop shell talks to.
//!
//! Not a TCP port, deliberately (docs/01): nothing is listening on the network,
//! and the operating system's own access control is what stands in the way. On
//! a machine where a browser is running arbitrary sites' JavaScript all day, a
//! `127.0.0.1` port is reachable from a page; a Unix socket on macOS and a
//! named pipe with an explicit DACL on Windows are not.
//!
//! Which of the two, and everything that differs between them, is
//! `fury_platform::ipc` — the transport is deliberately not visible from here,
//! so that this file is about the protocol and nothing else.
//!
//! The protocol is newline-delimited JSON, one request per line, one response
//! per line. No framing beyond that, no streaming, no subscriptions — the shell
//! polls, and a protocol it can be debugged with by `nc` is worth more here than
//! one that saves a few bytes.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use crate::launcher;
use crate::paths;
use crate::store::{Profile, Proxy, Store};

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    id: u64,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct Response {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ok: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<String>,
    /// A stable name for this failure, when it is one the interface should say
    /// in the operator's own language.
    ///
    /// The agent is written in Rust and has no idea which language the window
    /// is in, so an English sentence from here used to land verbatim in a
    /// Russian interface — see the refusal to launch a profile with no proxy,
    /// which is the one an operator meets first. `err` stays as the fallback:
    /// an untranslated sentence beats a bare code.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

/// What a team launch is handed in place of this machine's vault.
struct TeamKeys {
    /// Wraps the bundle's data key. Derived by the shell from the organisation
    /// key; never the organisation key itself.
    profile_key: [u8; 32],
    /// What the browser encrypts cookies with. Carried, not derived, once the
    /// organisation key has been rotated -- see migration 0020.
    cookie_key: Option<[u8; 32]>,
    key_generation: Option<i32>,
}

/// A 32-byte key passed as 64 hex characters, or absent.
fn key_param(params: &serde_json::Value, name: &str) -> anyhow::Result<Option<[u8; 32]>> {
    let Some(v) = params.get(name).and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let bytes: Option<Vec<u8>> = (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then(|| {
        (0..64)
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok())
            .collect()
    });
    bytes
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("{name} must be 64 hex characters"))
}

/// A failure with a name the interface can translate.
///
/// Carried through `anyhow` like any other error and recovered by downcast at
/// the edge, so nothing between here and the bail site has to learn about it.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Coded {
    pub code: &'static str,
    pub message: String,
}

/// One profile a bulk action could not take, for the interface to name.
///
/// The code goes with the sentence. Warming and mirroring launch whatever is
/// not open yet, and a launch refused there was shown as the agent's English
/// text, beside the translated banner the Open button raises for the very same
/// refusal: two notices, one of them in the wrong language.
fn refusal(id: &str, e: &anyhow::Error) -> serde_json::Value {
    serde_json::json!({ "id": id, "reason": e.to_string(), "code": e.downcast_ref::<Coded>().map(|c| c.code) })
}

/// Why a proxy check failed, as (code, sentence).
///
/// A refused login, a SOCKS server that takes no login at all and a port
/// nothing listens on all used to read "Could not connect to the proxy." A
/// tester with a working-looking socks5 line got that and nothing to act on
/// (12.10.2026). The check goes through the relay now (`relay::via`), whose
/// error names the cause; this reads the relay's error when there is one and
/// reqwest's when the proxy was fine and the request after it was not.
async fn check_failure(upstream: &crate::relay::Upstream, endpoint: &str, e: Option<&reqwest::Error>) -> (&'static str, String) {
    use crate::relay::RelayError;
    // A WireGuard peer does not refuse anything: a wrong key, a revoked config
    // or a blocked port all look like silence, because the peer drops a
    // handshake it cannot authenticate without a word. And "try the other
    // type (socks5 / http)" means nothing for a tunnel.
    // A Mihomo node: Mihomo itself answers on loopback, so a failure is the
    // node's (a wrong UUID or password, an expired subscription, a server
    // that is down or blocked), and "try socks5 / http" would send the
    // operator to the wrong place.
    if let crate::relay::Upstream::Mihomo(_) = upstream {
        return match crate::relay::explain(upstream.clone(), endpoint).await {
            Some(RelayError::ConnectRejected { reason, .. }) => {
                ("mihomoNode", format!("Mihomo could not get through this node ({reason})."))
            }
            Some(other) => ("mihomoNode", format!("The node failed ({other}).")),
            None => match e {
                Some(e) => reqwest_failure(e),
                None => ("other", "The check failed: the IP checker answered 502 Bad Gateway.".into()),
            },
        };
    }
    if let crate::relay::Upstream::WireGuard(tunnel, _) = upstream {
        // Asked of the tunnel rather than read off the error: the resolver
        // inside the tunnel gives up before the check's own timeout, so a
        // silent peer used to come back as "the tunnel is up, check DNS" —
        // measured on the 0.3.18 release agent against a port that never
        // answers (14.10.2026).
        if !tunnel.answered() {
            return ("wgSilent", "The WireGuard server did not answer.".into());
        }
        return match crate::relay::explain(upstream.clone(), endpoint).await {
            Some(RelayError::ConnectRejected { reason, .. }) => {
                ("wgTunnel", format!("The tunnel is up but could not reach the checker ({reason})."))
            }
            Some(other) => ("wgTunnel", format!("The tunnel failed ({other}).")),
            None => match e {
                Some(e) => reqwest_failure(e),
                None => ("other", "The check failed: the IP checker answered 502 Bad Gateway.".into()),
            },
        };
    }
    if e.is_some_and(|e| e.is_timeout()) {
        return ("timeout", "The proxy did not answer in time.".into());
    }
    match crate::relay::explain(upstream.clone(), endpoint).await {
        Some(RelayError::AuthRejected) => {
            return ("socksAuth", "The proxy refused the login and password.".into())
        }
        Some(RelayError::NoLoginAccepted) => {
            return ("socksNoLogin", "The proxy does not accept a login and password; it may allow this computer's IP address instead.".into())
        }
        Some(RelayError::UpstreamUnreachable(io)) => {
            return ("unreachable", format!("Nothing answers at this address and port ({io})."))
        }
        Some(RelayError::ConnectRejected { reason, .. }) => {
            return ("tunnel", format!("The proxy answered but refused to connect onward ({reason})."))
        }
        // An https:// address that is not a TLS proxy, or whose certificate
        // this machine does not trust (issue 37). The first comes with the
        // http button from `speaks_instead` when plain HTTP works.
        Some(RelayError::WrongProtocol { expected: "HTTPS", saw }) => {
            return ("notTls", format!("This address does not speak TLS: {saw}."))
        }
        Some(RelayError::ProxyCertificate(why)) => {
            return ("tlsCert", format!("The proxy speaks TLS, but this computer does not trust its certificate ({why}), so the login was not sent."))
        }
        Some(other) => return ("connect", format!("Could not connect to the proxy ({other}).")),
        None => {}
    }
    match e {
        Some(e) => reqwest_failure(e),
        None => ("other", "The check failed: the IP checker answered 502 Bad Gateway.".into()),
    }
}

fn reqwest_failure(e: &reqwest::Error) -> (&'static str, String) {
    let mut cause = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        cause = s.to_string();
        src = s.source();
    }
    if e.is_connect() {
        ("connect", format!("Could not connect to the proxy ({cause})."))
    } else {
        ("other", format!("The check failed: {cause}"))
    }
}

/// A profile that is open right now.
struct Running {
    child: std::process::Child,
    /// Set when this launch came from a team server: what to push back to, and
    /// the version that was pulled, so the upload can refuse to clobber someone
    /// who saved in between.
    server: Option<(crate::sync::Server, i32)>,
    /// For a team profile: the key its bundle is wrapped under, derived by the
    /// shell from the organisation key. Absent for a profile that lives only
    /// here, which uses this machine's vault instead.
    profile_key: Option<[u8; 32]>,
    /// The organisation key generation `profile_key` comes from, as the shell
    /// checked it. Sent with the bundle so a server whose key has been
    /// replaced since refuses it instead of storing what nobody can open.
    key_generation: Option<i32>,
    /// Proof that this machine is the one running the browser. The server
    /// requires it on upload, so it has to outlive the heartbeat that also
    /// uses it — the push happens after the browser is already gone.
    lock_token: Option<String>,
    /// Renews the lock while the browser runs. Aborted on stop — a lock kept
    /// alive after the browser closed is a profile nobody else can open.
    heartbeat: Option<tokio::task::JoinHandle<()>>,
    #[allow(dead_code)] // reported by `status`; kept for the automation API
    relay_port: u16,
    /// Present when this launch was allowed CDP. Kept so a cookie read on an
    /// already-open profile reuses the browser that is there rather than
    /// starting a second one on the same directory — two Chromiums on one
    /// user-data-dir is how a cookie jar gets corrupted.
    ws_endpoint: Option<String>,
    /// Started in the background (MCP's `background: true`). The page tools
    /// then tell the page it has focus while they act on it; see browse.rs.
    background: bool,
    /// Must be aborted explicitly when the profile closes.
    ///
    /// Dropping a JoinHandle does not stop the task — tokio detaches it — so
    /// the first version leaked a listening relay per launch. Each one still
    /// forwarded to the customer's upstream, so a day of opening and closing
    /// profiles left a machine full of live exits nothing was using.
    relay: tokio::task::JoinHandle<()>,
}

/// The backstop for an entry that leaves the map by any road but `stop`.
///
/// `stop` is the only teardown -- push, unlock, relay, heartbeat -- and it
/// aborts both tasks itself. But `profiles.list` used to drop dead entries out
/// of the map on its own, and a dropped JoinHandle detaches its task: a team
/// profile closed from its own window just before the shell refreshed its list
/// kept renewing its lock for as long as the agent lived, its session was never
/// pushed, and the row said "in use here" with a Close that did nothing and an
/// Open the server refused (tester, 12.10.2026). The reads no longer remove
/// anything; this makes the next mistake cost ninety seconds of lock rather
/// than the afternoon.
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(beat) = self.heartbeat.take() {
            beat.abort();
        }
        self.relay.abort();
    }
}

pub struct Agent {
    store: Store,
    running: Mutex<HashMap<String, Running>>,
    /// Profiles whose launch has begun and whose browser is not in `running`
    /// yet. Checked and taken under the `running` lock, with it, so that two
    /// launches of one profile cannot both get past "already open" in the
    /// seconds a launch takes (exit check, bundle pull). See [`Opening`].
    ///
    /// An extension being written into a profile holds a place here too, so
    /// no browser starts on files that are half there.
    opening: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Cloned for as long as an extension install or copy runs, so that a
    /// shell that quits does not end one half way. See [`Self::idle`].
    installs: Arc<()>,
    /// Deliberately NOT a field holding the path. See [`Self::core`].
    /// Progress of a core download, if one was asked for. Shared rather than
    /// owned because the download outlives the IPC call that started it: 134 MB
    /// is minutes, and a call that blocks for minutes is a shell that looks
    /// hung. See core_download.rs.
    core_download: crate::core_download::Shared,
    /// The synchronised-windows group, empty when none is running. See mirror.rs.
    mirror: Arc<crate::mirror::Hub>,
    /// Profiles being warmed — visiting a list of sites. See warm.rs.
    warmer: Arc<crate::warm::Warmer>,
    /// Farming plans: warm-ups on a schedule, over days. See farm.rs.
    farms: Arc<Mutex<crate::farm::Farms>>,
    /// How far the export or import that is running has got. See progress.rs.
    transfer: crate::progress::Progress,
    /// Automatic backups: settings and what was last copied. See backup.rs.
    backup: Arc<Mutex<crate::backup::Backup>>,
    /// A copy is being written right now.
    backing_up: std::sync::atomic::AtomicBool,
    /// "Back up now", so that it does not wait for the next minute.
    backup_wake: tokio::sync::Notify,
    /// The loop, to end it before the process does: a copy may have a browser
    /// running to convert cookies, and dropping the work is what closes it.
    backup_loop: std::sync::OnceLock<tokio::task::AbortHandle>,
    /// A handle back to the Arc this agent lives in, for background work
    /// that outlives the IPC call that started it — a warm-up closing its
    /// browser through `stop`, so a team profile still pushes its bundle.
    me: std::sync::OnceLock<std::sync::Weak<Agent>>,
    /// The shell quit while profiles were open: go once the last one has
    /// closed (and pushed its bundle). See `agent.shutdown`.
    exit_when_idle: std::sync::atomic::AtomicBool,
}

/// A profile's place in [`Agent::opening`], given back when dropped.
///
/// Dropped on every way out of a launch: success (the browser is in `running`
/// by then), an error at any of its `?`, and a launch future dropped half way
/// -- an IPC client that went away -- which an explicit release at each
/// return would miss.
struct Opening {
    set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    id: String,
}

impl Opening {
    /// None when a launch of this profile is already under way.
    fn take(set: &Arc<std::sync::Mutex<std::collections::HashSet<String>>>, id: &str) -> Option<Self> {
        let fresh = set.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string());
        fresh.then(|| Self { set: Arc::clone(set), id: id.to_string() })
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        self.set.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

/// What the exit checker can tell us about where a proxy comes out.
///
/// Every field optional and independently so: a checker that answers with an
/// address and no timezone is a real thing, and a struct that made them travel
/// together would force a caller to choose between using nothing and using a
/// guess.
#[derive(Debug, Default, Clone)]
pub struct ExitFacts {
    pub ip: Option<String>,
    pub country: Option<String>,
    pub timezone: Option<String>,
    /// "lat,lng" as reported. Kept as the checker wrote it so that whatever
    /// stores it and whatever reads it cannot disagree about rounding.
    pub location: Option<String>,
}

/// Split "lat,lng" into a pair, or nothing.
///
/// Refuses anything outside the real ranges rather than clamping. A clamped
/// coordinate is a coordinate somebody typed wrong, and answering a page with
/// latitude 90 because the input said 900 is worse than answering with an
/// error — a browser sitting exactly on the north pole is a browser nobody has.
pub fn parse_location(raw: &str) -> Option<(f64, f64)> {
    let (lat, lng) = raw.trim().split_once(',')?;
    let lat: f64 = lat.trim().parse().ok()?;
    let lng: f64 = lng.trim().parse().ok()?;
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng) {
        return None;
    }
    Some((lat, lng))
}

/// What to open on this launch.
///
/// The pages a profile is set to open on start open on EVERY launch. The
/// browser also restores its previous session (see launcher.rs) and pages
/// passed on top of a restored session are added to it, so a start page left
/// open at the last close comes back twice. That is the price, chosen
/// 10.11.2026: from 03.08 they opened on the first launch only, which made the
/// setting do nothing from the second launch on, editing the list included,
/// and was reported as "does not work". Telling which pages the session will
/// bring back means reading its file, and Chromium 157 is moving that file
/// under encryption (`Default/Sessions_Encrypted`).
///
/// With nothing configured, the start page opens on the first launch and
/// never again: it is proof that the disguise and the exit are working, wanted
/// once, and on the tenth launch it was a tab the operator closed by hand.
///
/// "Has it been opened before" is asked of the directory rather than of a flag
/// in the database, for the same reason `running` is: a flag can be wrong after
/// a crash, or after a bundle is unpacked from a colleague's machine, and the
/// Sessions directory is the very thing the browser will read a moment later.
fn start_urls_for(dir: &std::path::Path, configured: &[String], start_page: &str) -> Vec<String> {
    if !configured.is_empty() {
        return configured.to_vec();
    }
    if dir.join("Default").join("Sessions").is_dir() {
        return Vec::new();
    }
    // The address carries this launch's token — see `Relay::start_url`.
    vec![start_page.to_string()]
}

impl Agent {
    pub async fn new() -> anyhow::Result<Arc<Self>> {
        paths::ensure_data_dir()?;
        let store = Store::open(&paths::db_path()).await?;
        // Every installation starts with somewhere to put a profile.
        store.default_project().await?;
        // Warm the keychain on its own thread. If the OS wants to ask about it,
        // it asks while the agent is already listening rather than instead of.
        store.vault_handle().prime();

        // Put the CDM where the browser looks, if this machine has one to give.
        //
        // Never fatal, and never blocking a launch: a machine with no Chrome
        // installed is a machine that gets a browser without DRM, which is a
        // detectable browser but a working one. Refusing to start over it would
        // trade a fingerprint problem for an outage.
        //
        // Done once at startup rather than per launch — it is a file copy of
        // about 19 MB, it is idempotent, and doing it while a user waits for a
        // profile to open would be felt.
        //
        // Windows only: elsewhere each profile gets it at launch
        // (launcher::spawn). Writing into the signed core is what made
        // Gatekeeper call it damaged, and a Linux core reads none beside
        // itself (widevine.rs).
        if let Some(core) = crate::core_binary().filter(|_| cfg!(windows)) {
            match crate::widevine::destination_for(&core) {
                Some(dest) => match crate::widevine::stage(&dest) {
                    Ok(s) => tracing::info!(
                        bytes = s.bytes,
                        from = %s.from.display(),
                        "staged the Widevine CDM from the Chrome on this machine"
                    ),
                    Err(e) => tracing::warn!(
                        error = %e,
                        "no Widevine CDM staged — DRM video will not play, and \
                         requestMediaKeySystemAccess will refuse where real Chrome accepts"
                    ),
                },
                None => tracing::warn!("could not work out where the CDM belongs for this core"),
            }
        }

        let agent = Arc::new(Self {
            store,
            running: Mutex::new(HashMap::new()),
            opening: Default::default(),
            installs: Default::default(),
            core_download: Default::default(),
            mirror: crate::mirror::Hub::new(),
            warmer: crate::warm::Warmer::new(),
            farms: Arc::new(Mutex::new(crate::farm::Farms::load(paths::farms_file()))),
            transfer: Default::default(),
            backup: Arc::new(Mutex::new(crate::backup::Backup::load(paths::backup_file()))),
            backing_up: Default::default(),
            backup_wake: Default::default(),
            backup_loop: Default::default(),
            exit_when_idle: std::sync::atomic::AtomicBool::new(false),
            me: std::sync::OnceLock::new(),
        });
        let _ = agent.me.set(Arc::downgrade(&agent));
        Ok(agent)
    }

    /// Start a warm-up on a browser that is running with its debugging port.
    ///
    /// Closing afterwards goes through the same path the Close button takes,
    /// so a team profile still pushes its bundle — the cookies it just
    /// collected are the point. A farming session closes even after an error:
    /// nobody is there to close it, and an open profile is one the next
    /// session leaves alone. One the operator stopped stays open; they stopped
    /// it to look.
    async fn start_warm(&self, id: &str, name: &str, ws: &str, plan: crate::warm::Plan) -> anyhow::Result<()> {
        let agent = self.me.get().and_then(|w| w.upgrade());
        let farms = Arc::clone(&self.farms);
        let pid = id.to_string();
        let close = plan.close_after;
        let farm_id = plan.farm_id.clone();
        self.warmer
            .start(id, name, ws, plan, move |last| {
                Box::pin(async move {
                    if let Some(fid) = &farm_id {
                        farms.lock().await.report(fid, &pid, &last);
                    }
                    let close = close && !last.stopped && (last.error.is_none() || farm_id.is_some());
                    if let (true, Some(agent)) = (close, agent) {
                        let _ = agent.stop(&pid).await;
                    }
                })
            })
            .await
    }

    /// Profiles with a browser open on this machine right now.
    async fn open_ids(&self) -> std::collections::HashSet<String> {
        self.running.lock().await.keys().cloned().collect()
    }

    /// The farming loop: every half minute, close days that are over, plan
    /// the next ones, and start the local sessions that are due. Team sessions
    /// wait for the shell (`farm.due`). See farm.rs.
    pub fn start_farming(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                let Some(agent) = me.upgrade() else { return };
                let open = agent.open_ids().await;
                let starts = {
                    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::from_entropy();
                    agent.farms.lock().await.step(chrono::Utc::now(), &open, &mut rng)
                };
                for s in starts {
                    let fid = s.plan.farm_id.clone().unwrap_or_default();
                    if let Err(e) = agent.farm_local(&s).await {
                        tracing::warn!(profile = %s.profile_id, error = %e, "a farming session did not start");
                        agent.farms.lock().await.fail(&fid, &s.profile_id, &e.to_string());
                    }
                }
            }
        });
    }

    /// The backup loop: once a minute, copy the profiles that are due and
    /// closed, one after another. See backup.rs.
    pub fn start_backups(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            loop {
                let Some(agent) = me.upgrade() else { return };
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                    _ = agent.backup_wake.notified() => {}
                }
                if let Err(e) = agent.back_up().await {
                    tracing::warn!(error = format!("{e:#}"), "automatic backup");
                }
                crate::transfer::forget_key();
                agent.backing_up.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let _ = self.backup_loop.set(task.abort_handle());
    }

    fn end_backups(&self) {
        if let Some(task) = self.backup_loop.get() {
            task.abort();
        }
    }

    async fn back_up(&self) -> anyhow::Result<()> {
        use crate::backup::{self, Done};
        let taken = {
            let mut b = self.backup.lock().await;
            let forced = std::mem::take(&mut b.now_wanted);
            if !b.enabled && !forced {
                return Ok(());
            }
            let mut taken = b.clone();
            taken.now_wanted = forced;
            self.backing_up.store(forced, std::sync::atomic::Ordering::SeqCst);
            taken
        };
        let live = self.store.profiles(None).await?;
        let now = backup::now();
        let due: Vec<&Profile> = live.iter().filter(|p| taken.due(&p.id, now)).collect();
        if due.is_empty() {
            return Ok(());
        }
        let (root, phrase) = match backup::ready(&taken, self.store.vault()) {
            Ok(r) => r,
            Err(problem) => {
                let mut b = self.backup.lock().await;
                if b.problem.as_ref() != Some(&problem) {
                    tracing::warn!(?problem, "automatic backups are not being made");
                    b.problem = Some(problem);
                    b.save()?;
                }
                return Ok(());
            }
        };
        let core_for = |p: &Profile| self.export_core(p);
        for p in due {
            // An import may be putting this very profile back.
            if self.transfer.active() {
                break;
            }
            // Asked without waiting. When the list is in somebody's hands the
            // files answer: `one` also throws a copy away if they changed.
            let quiet = || {
                self.running.try_lock().map_or(true, |r| !r.contains_key(&p.id))
                    && !self.opening.lock().unwrap_or_else(|e| e.into_inner()).contains(&p.id)
            };
            let closed = !self.running.lock().await.contains_key(&p.id);
            if !closed || !quiet() {
                continue;
            }
            // As it is now: with hundreds of profiles this one's turn comes
            // minutes after the list was read.
            let Some(p) = &self.store.profile(&p.id).await? else { continue };
            self.backing_up.store(true, std::sync::atomic::Ordering::SeqCst);
            let done = backup::one(
                &self.store,
                p,
                taken.profiles.get(&p.id),
                &root,
                taken.keep,
                &phrase,
                &paths::profile_dir,
                &core_for,
                &quiet,
            )
            .await;
            match &done {
                Err(e) => tracing::warn!(profile = %p.id, error = format!("{e:#}"), "a profile was not backed up"),
                Ok(Done::Copied { bytes, .. }) => tracing::info!(profile = %p.id, bytes, "backed up"),
                Ok(_) => {}
            }
            let mut b = self.backup.lock().await;
            // The folder or the passphrase was changed meanwhile: what was
            // just written belongs to the old settings.
            if b.dir != taken.dir || b.passphrase != taken.passphrase || (taken.enabled && !b.enabled) {
                return Ok(());
            }
            b.problem = None;
            b.note(p, &done, backup::now());
            b.save()?;
            drop(b);
            tokio::task::yield_now().await;
        }
        let mut b = self.backup.lock().await;
        b.profiles.retain(|id, _| live.iter().any(|p| p.id == *id));
        b.save()
    }

    async fn backup_status(&self) -> anyhow::Result<serde_json::Value> {
        let live = self.store.profiles(None).await?;
        let open = self.open_ids().await;
        let open = live.iter().filter(|p| open.contains(&p.id)).count();
        let b = self.backup.lock().await;
        let running = b.now_wanted || self.backing_up.load(std::sync::atomic::Ordering::SeqCst);
        Ok(b.status(&live, open, running))
    }

    /// Open a local profile with its debugging port and warm it.
    async fn farm_local(&self, s: &crate::farm::Start) -> anyhow::Result<()> {
        self.launch(&s.profile_id, None, None, None, None, true, false, false).await?;
        let ws = self
            .running
            .lock()
            .await
            .get(&s.profile_id)
            .and_then(|r| r.ws_endpoint.clone())
            .ok_or_else(|| anyhow::anyhow!("no debugging port after launch"))?;
        let name = self
            .store
            .profiles(None)
            .await?
            .into_iter()
            .find(|p| p.id == s.profile_id)
            .map(|p| p.name)
            .unwrap_or_else(|| s.name.clone());
        if let Err(e) = self.start_warm(&s.profile_id, &name, &ws, s.plan.clone()).await {
            let _ = self.stop(&s.profile_id).await;
            return Err(e);
        }
        Ok(())
    }

    /// Where the browser is, looked up now rather than remembered.
    ///
    /// It used to be a field, filled once when the agent started, and that is
    /// exactly as wrong as it sounds the moment the agent installs a core
    /// itself. Reported 22.09.2026 and reproduced on the build box: the
    /// download finished, the install succeeded, `chrome.exe` was on disk --
    /// and the same agent went on answering `"core": null`, so the shell kept
    /// showing "the browser is not installed yet" over a browser that was, with
    /// no error anywhere, because nothing had failed.
    ///
    /// The bar was the visible half. The other two readers are worse: a profile
    /// would refuse to launch with "no core binary found", and `core.download`
    /// guards on this -- so the next press downloaded 146 MB again, installed it
    /// again, and changed nothing again. Only restarting the agent broke the
    /// loop, and the application never restarts it.
    ///
    /// Cheap enough to do per call: a few `exists()` on paths, and a legacy
    /// directory check that returns on its first condition once there is
    /// nothing to move.
    /// The core to launch: found, and the Chrome this agent claims to be.
    /// What an export needs to move a profile's cookies off this machine's
    /// key: the browser, and the config it accepts.
    fn export_core(
        &self,
        p: &Profile,
    ) -> anyhow::Result<(std::path::PathBuf, serde_json::Value, String)> {
        let (config, ui_locale) = quiet_config(p)?;
        let binary = self.core().ok_or_else(|| {
            anyhow::anyhow!(
                "the cookies have to be converted before they can leave this \
                 machine, and that needs the browser, which is not installed. \
                 Download it and export again"
            )
        })?;
        Ok((binary, config, ui_locale))
    }

    fn core(&self) -> Option<std::path::PathBuf> {
        crate::core_binary().filter(|exe| crate::core_outdated(exe).is_none())
    }

    /// Nothing open and nothing in flight that this process has to finish:
    /// no browser alive, no core download half done, no export half written.
    async fn idle(&self) -> bool {
        let none_open = {
            let mut running = self.running.lock().await;
            running.iter_mut().all(|(_, e)| matches!(e.child.try_wait(), Ok(Some(_))))
        };
        none_open
            && !self.core_download.lock().await.running
            && !self.transfer.active()
            && Arc::strong_count(&self.installs) == 1
    }

    /// Holds a closed profile closed: no launch begins until this is dropped.
    /// None when it is open or being opened.
    async fn hold_closed(&self, id: &str) -> Option<Opening> {
        let running = self.running.lock().await;
        if running.contains_key(id) {
            return None;
        }
        Opening::take(&self.opening, id)
    }

    /// Writes an extension into one closed profile; the error is "open" when
    /// it is not closed.
    ///
    /// Only this profile is held, and the files are written off the runtime.
    /// The whole batch used to run under the `running` lock, downloads
    /// included, and `profiles.list` waits for that lock: a tester's window
    /// lost every profile for the length of an install, 22.12.2026.
    async fn write_extension(
        &self,
        id: &str,
        work: impl FnOnce() -> anyhow::Result<crate::ext::Installed> + Send + 'static,
    ) -> anyhow::Result<crate::ext::Installed> {
        let held = self.hold_closed(id).await.ok_or_else(|| anyhow::anyhow!("open"))?;
        tokio::task::spawn_blocking(move || {
            // Here rather than in the caller, which may go away while this runs.
            let _held = held;
            work()
        })
        .await?
    }

    /// Notice browsers the operator closed from their own window.
    ///
    /// Until this existed the shell learned a profile had closed only when
    /// somebody pressed Close in the shell, or tried to launch it again — the
    /// list reported `running` straight from the supervisor map and nothing
    /// ever took a dead child out of it. So a profile closed by its own red
    /// button stayed "open" in the interface, could not be reopened, and its
    /// relay went on listening and forwarding to the customer's upstream.
    ///
    /// A poll rather than a wait per child: `stop` already does the whole
    /// teardown — SIGHUP, relay, heartbeat, lock, and the bundle push for a
    /// team profile — and reaching it from one place keeps a closed-by-hand
    /// profile and a closed-by-button profile on exactly the same path. Two
    /// seconds is far below what anyone notices and costs a `waitpid` per open
    /// profile.
    fn start_reaper(self: &Arc<Self>) {
        let agent = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let gone: Vec<String> = {
                    let mut running = agent.running.lock().await;
                    running
                        .iter_mut()
                        .filter_map(|(id, entry)| match entry.child.try_wait() {
                            Ok(Some(_)) => Some(id.clone()),
                            _ => None,
                        })
                        .collect()
                };
                for id in gone {
                    tracing::info!(profile = %id, "browser closed from its own window");
                    if let Err(e) = agent.stop(&id).await {
                        tracing::warn!(profile = %id, error = format!("{e:#}"), "could not tidy up after it");
                    }
                }
                // After the stops above, so a team profile's bundle has been
                // pushed before the process that pushes it goes.
                if agent.exit_when_idle.load(std::sync::atomic::Ordering::SeqCst) && agent.idle().await {
                    tracing::info!("the last profile closed after the shell quit; exiting");
                    agent.end_backups();
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    std::process::exit(0);
                }
            }
        });
    }

    /// Listen until the process is stopped.
    pub async fn serve(self: Arc<Self>) -> anyhow::Result<()> {
        self.start_reaper();
        // What earlier runs and earlier versions left in dock.noindex: one copy
        // per profile ever opened, each one listed by Finder's Open With.
        // Safe beside another agent: tidy keeps any copy a process runs from.
        #[cfg(target_os = "macos")]
        tokio::task::spawn_blocking(crate::dock::tidy);
        let endpoint = paths::ipc_endpoint();

        // Ask before binding. A Unix socket file left by a crash makes bind()
        // fail with "address in use" forever, and removing one that is still
        // live would be worse — so if something answers, another agent owns
        // this machine and this one should say so rather than take the address.
        //
        // The same check earns its keep on Windows for a different reason: a
        // pipe name is machine-wide, and `Stream::connect` refuses a pipe this
        // user does not own, so a squatted name is reported here as a refusal
        // rather than surfacing later as a shell that cannot talk to anything.
        if fury_platform::Stream::connect(&endpoint).await.is_ok() {
            anyhow::bail!("another fury-agent is already running on this machine ({endpoint})");
        }

        // The address is the whole authorisation story: anyone who can open it
        // can launch profiles and read proxy credentials. `bind` is what makes
        // it private — 0600 on the socket, an owner-only DACL on the pipe.
        let mut listener = fury_platform::Listener::bind(&endpoint)?;

        tracing::info!(agent = %endpoint, "agent listening");

        loop {
            // Out of descriptors is waited out, not returned. Returning it
            // ended the process, and with it every open profile's relay: a
            // tester's agent restarted 39 times in a day this way, 18.10.2026.
            let stream = match listener.accept().await {
                Ok(s) => s,
                Err(e) if fury_platform::is_out_of_descriptors(&e) => {
                    tracing::warn!(error = %e, "agent socket: out of file descriptors, waiting");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let agent = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = agent.handle_connection(stream).await {
                    tracing::debug!(error = %e, "connection ended");
                }
            });
        }
    }

    async fn handle_connection(
        self: Arc<Self>,
        stream: fury_platform::Stream,
    ) -> anyhow::Result<()> {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();

        while let Some(line) = lines.next_line().await? {
            if line.trim().is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<Request>(&line) {
                Ok(req) => {
                    let id = req.id;
                    let method = req.method.clone();
                    match self.dispatch(&req.method, req.params).await {
                        Ok(value) => Response { id, ok: Some(value), err: None, code: None },
                        Err(e) => {
                            // Launches and stops also go to the log. Their answer
                            // is the only record of why a profile did not open,
                            // and a shell that stopped waiting drops it: a
                            // tester's log showed a team launch pass the exit
                            // check and then nothing at all, 27.09.2026.
                            if method.starts_with("profile.") {
                                tracing::warn!(method = %method, error = format!("{e:#}"), "refused");
                            }
                            Response {
                            id,
                            ok: None,
                            err: Some(e.to_string()),
                            code: e.downcast_ref::<Coded>().map(|c| c.code),
                            }
                        }
                    }
                }
                Err(e) => Response {
                    id: 0,
                    ok: None,
                    err: Some(format!("malformed request: {e}")),
                    code: None,
                },
            };
            let mut bytes = serde_json::to_vec(&response)?;
            bytes.push(b'\n');
            write.write_all(&bytes).await?;
        }
        Ok(())
    }

    /// Whether this machine's own store holds the profile. The local HTTP API
    /// asks before a start or stop: an id it does not hold may be a team
    /// profile, which only the Fury window can open (http.rs, `call`).
    pub async fn has_local_profile(&self, id: &str) -> anyhow::Result<bool> {
        Ok(self.store.profile(id).await?.is_some())
    }

    /// A profile of this machine that is in the Trash (the Local API's purge
    /// takes nothing else).
    pub async fn has_trashed_profile(&self, id: &str) -> anyhow::Result<bool> {
        self.store.deleted_profile_exists(id).await
    }

    /// Whether this machine has the profile's browser open.
    pub async fn is_running(&self, id: &str) -> bool {
        self.running.lock().await.contains_key(id)
    }

    /// A team profile made into one of this machine's (take.rs). The
    /// window sends what only it can open -- the profile record with
    /// its proxy's credentials, the profile key and the cookie key --
    /// and holds the team's lock for the length of this call, so no
    /// colleague writes the bundle in between. The window removes the
    /// profile from the team afterwards; this half never touches the
    /// server beyond reading the bundle.
    ///
    /// A plain fn returning the future already boxed: a future built inside
    /// `dispatch`, even one handed straight to `Box::pin`, sits in its poll
    /// frame first, and that frame overflowed a 2 MB test-thread stack in a
    /// debug build (13.12.2026).
    fn take_from_team(
        &self,
        params: serde_json::Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<serde_json::Value>> + Send + '_>> {
        Box::pin(async move {
            use serde_json::json;
            let remote_id = str_param(&params, "remote_id")?;
            if self.running.lock().await.contains_key(&remote_id) {
                anyhow::bail!(
                    "close the profile first: a browser writes its cookie jar on its own \
                     schedule, and a copy taken mid-run arrives logged out"
                );
            }
            let profile: Profile = serde_json::from_value(
                params.get("profile").cloned().ok_or_else(|| anyhow::anyhow!("profile is required"))?,
            )?;
            let project_id = params.get("project_id").and_then(|v| v.as_str()).map(str::to_string);
            let profile_key = key_param(&params, "profile_key")?
                .ok_or_else(|| anyhow::anyhow!("profile_key is required"))?;
            // Absent: the derivation a team launch makes without one,
            // right until the organisation's first key rotation.
            let cookie_key = key_param(&params, "cookie_key")?
                .unwrap_or_else(|| fury_shared::keys::os_crypt_key(&profile_key, &remote_id));
            let server: crate::sync::Server = serde_json::from_value(
                params.get("server").cloned().ok_or_else(|| anyhow::anyhow!("server is required"))?,
            )?;

            // The newest copy, as a launch would choose it (unsynced.rs):
            // the one here when it is the server's version or a session the
            // server never got, else the server's.
            let cache = paths::profile_dir(&remote_id);
            let held = crate::unsynced::held(&remote_id);
            let unsent = crate::unsynced::base(&remote_id);
            use crate::sync::Fetched;
            use crate::take::Source;
            let source = match server.fetch_bundle(&remote_id, held).await? {
                Fetched::Unchanged(_) => Source::Here(cache.clone()),
                Fetched::Bundle { version, .. } if held == Some(version) => Source::Here(cache.clone()),
                Fetched::Bundle { version, .. }
                    if cache.is_dir()
                        && crate::unsynced::decide(unsent, version) == crate::unsynced::Pull::KeepLocal =>
                {
                    Source::Here(cache.clone())
                }
                Fetched::Bundle { bytes, wrapped, .. } => Source::Bundle { bytes, wrapped },
                Fetched::Nothing if cache.is_dir() && unsent.is_some() => Source::Here(cache.clone()),
                Fetched::Nothing => Source::Empty,
            };
            let from = match &source {
                Source::Bundle { bytes, .. } => format!("server ({} bytes)", bytes.len()),
                Source::Here(_) => "this machine".to_string(),
                Source::Empty => "nothing yet".to_string(),
            };
            let name = profile.name.clone();
            let taken = crate::take::into_store(
                &self.store,
                profile,
                project_id,
                profile_key,
                cookie_key,
                source,
                paths::profile_dir,
            )
            .await?;
            // The team's copy on this machine is the team's, and the profile
            // is not the team's any more. Moved already when it was used.
            if cache.exists() {
                if let Err(e) = std::fs::remove_dir_all(&cache) {
                    tracing::warn!(error = %e, dir = %cache.display(), "could not remove the team copy of a moved profile");
                }
            }
            crate::unsynced::forget(&remote_id);
            tracing::info!(profile = %name, from = %from, local = %taken.id, "took a team profile onto this machine");
            Ok(json!({
                "id": taken.id,
                "files": taken.files,
                "from": from,
                "proxy_reused": taken.proxy_reused,
            }))
        })
    }

    /// The same dispatch the socket uses, for the local HTTP API.
    ///
    /// Deliberately the same and not a parallel surface: two implementations of
    /// "launch a profile" is one of them being separately wrong, and the one
    /// nobody exercises is the one that rots.
    pub async fn dispatch_public(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.dispatch(method, params).await
    }

    async fn dispatch(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        use serde_json::json;

        if matches!(method, "status" | "profile.launch") {
            self.exit_when_idle.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        match method {
            // The shell's in-app update stops the agent before it replaces the
            // files: on macOS the bundle is swapped under a running agent,
            // which would go on serving the old code beside the new shell until
            // the machine restarts (Windows' installer kills it, hooks.nsh).
            //
            // Refused while a profile is open. The agent holds its lock and
            // relays, and the shell asks the person to close them first; this
            // is the same rule, kept here too so no caller can skip it.
            // `when_idle`: the shell is quitting (macOS kept showing Fury as
            // "running in background" for as long as the agent it started was
            // alive, 10.10.2026). Nothing open: exit now. Profiles open: they
            // keep their agent, which exits once the last of them has closed
            // and pushed its bundle (start_reaper). Anything that uses the
            // agent again in the meantime -- the shell reopening, a launch,
            // MCP -- calls `status` or `profile.launch` and cancels that.
            "agent.shutdown" if params.get("when_idle").and_then(|v| v.as_bool()) == Some(true) => {
                if !self.idle().await {
                    self.exit_when_idle.store(true, std::sync::atomic::Ordering::SeqCst);
                    tracing::info!("the shell quit with profiles open; exiting after the last one");
                    return Ok(json!({ "stopping": false, "when_idle": true }));
                }
                tracing::info!("the shell quit and nothing is open; exiting");
                self.end_backups();
                tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    std::process::exit(0);
                });
                Ok(json!({ "stopping": true }))
            }

            "agent.shutdown" => {
                let open = self.running.lock().await.len();
                if open > 0 {
                    anyhow::bail!("{open} profile(s) are open; close them first");
                }
                tracing::info!("shutting down on request");
                self.end_backups();
                // After the answer is written, not before: the caller waits for it.
                tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    std::process::exit(0);
                });
                Ok(json!({ "stopping": true }))
            }

            "status" => {
                // Copied out: what follows looks at the core's files, and may
                // hash it, and the profile list waits for this lock.
                let running: Vec<String> = self.running.lock().await.keys().cloned().collect();
                Ok(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    // The OS new profiles' machines come from unless a caller
                    // names another (catalogue::pick_weighted_on). A machine
                    // of another OS is caught by checkers.
                    "host_os": fury_shared::catalogue::host_os(),
                    "core": self.core().map(|p| p.display().to_string()),
                    // Installed but the wrong Chrome: what it is and what is
                    // needed, for the shell to say so in its own language.
                    "core_outdated": crate::core_binary()
                        .and_then(|exe| crate::core_outdated(&exe))
                        .map(|have| json!({ "have": have, "need": crate::CHROME_MAJOR })),
                    // The right Chrome, an older build of it. Not blocking:
                    // `have` is the release it came from, null when that was
                    // never recorded. See core_stale.
                    "core_stale": crate::core_binary()
                        .and_then(|exe| crate::core_stale(&exe))
                        .map(|have| json!({ "have": have, "need": crate::CORE_BUILD })),
                    // Why there is no core, when the reason is not "you have
                    // not installed one". The shell shows this verbatim: a
                    // stale FURY_CORE and a missing download need opposite
                    // actions, and "no browser found" describes both.
                    "core_problem": crate::core_lookup_problem(),
                    // Present always, not only while downloading: the shell
                    // needs to tell "never asked" from "finished" from "failed",
                    // and a field that appears and disappears makes that three
                    // states in two shapes.
                    "core_download": &*self.core_download.lock().await,
                    "core_dir": paths::core_dir().display().to_string(),
                    // So that "send me the log" is a path on the About screen
                    // rather than a question about where the application keeps
                    // its data on this operating system.
                    "log_file": paths::log_file().display().to_string(),
                    "running": running,
                    "data_dir": paths::data_dir().display().to_string(),
                }))
            }

            // The local automation API's switch, for Settings. Over this
            // socket only: the HTTP API's routes are a fixed list without it.
            "api.status" => Ok(crate::http::status()),
            "api.set" => {
                let enabled = params.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                let port = params
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0);
                crate::http::set(enabled, port).await
            }
            "personas.list" => Ok(serde_json::to_value(crate::personas::catalogue())?),

            "projects.list" => Ok(serde_json::to_value(self.store.projects().await?)?),
            "projects.create" => {
                let name = str_param(&params, "name")?;
                let notes = params.get("notes").and_then(|v| v.as_str()).unwrap_or("");
                Ok(json!({ "id": self.store.create_project(&name, notes).await? }))
            }
            "projects.rename" => {
                let id = str_param(&params, "id")?;
                let name = str_param(&params, "name")?;
                let notes = params.get("notes").and_then(|v| v.as_str()).unwrap_or("");
                self.store.rename_project(&id, &name, notes).await?;
                Ok(json!({}))
            }
            "projects.delete" => {
                self.store.delete_project(&str_param(&params, "id")?).await?;
                Ok(json!({}))
            }

            // Download the browser and install it, because a person pressed a
            // button. Returns at once: the download is minutes and the shell
            // watches `core_download` in `status`.
            //
            // Nothing schedules this. See core_download.rs for why that
            // sentence is the whole design.
            "core.download" => {
                // A missing core, or one older than this agent expects. The
                // second is what the "Update the browser" bar asks for, and
                // until 0.2.22 it was refused here with "a core is already
                // installed" -- which the bar swallowed, so the button did
                // nothing at all from 0.2.16 on (found 09.10.2026, by pressing
                // it). A current core is still refused: replacing a working
                // browser is not what any button here means.
                if let Some(exe) = self.core() {
                    if crate::core_stale(&exe).is_none() {
                        anyhow::bail!("the installed browser is already the build this version needs");
                    }
                    // Files of a running browser cannot be moved on Windows,
                    // and on macOS a profile would keep the old engine open.
                    if !self.running.lock().await.is_empty() {
                        return Err(Coded {
                            code: "err.closeProfilesFirst",
                            message: "close the open profiles first; the browser they run is the one being replaced".into(),
                        }
                        .into());
                    }
                }
                crate::core_download::start(Arc::clone(&self.core_download));
                Ok(json!({ "started": true }))
            }
            // Same thing the shell shows in its bar, on its own, for the CLI
            // and for anybody polling without wanting the rest of `status`.
            "core.downloadStatus" => Ok(serde_json::to_value(&*self.core_download.lock().await)?),

            "proxies.list" => Ok(serde_json::to_value(self.store.proxies().await?)?),
            // How big is it, and how much of that is throwaway.
            //
            // Profiles reach hundreds of megabytes and until now nothing showed
            // it, so the only way to reclaim anything was to delete the profile
            // and the account with it.
            "profiles.usage" => {
                let id = str_param(&params, "id")?;
                let u = crate::usage::measure(&paths::profile_dir(&id))?;
                Ok(serde_json::to_value(u)?)
            }

            // Removes the caches and nothing else. The list is
            // bundle::SKIP_CACHES — the same one the sync uses, chosen by
            // measuring real profiles, and deliberately NOT containing
            // `Service Worker` or `Network Action Predictor`.
            //
            // Refused while the browser is open. Chromium holds these
            // directories, and on Windows removing a tree with a live handle in
            // it fails halfway — a half-deleted cache is worse than a full one,
            // and the operator would have no way to tell it happened.
            "profiles.trim" => {
                let id = str_param(&params, "id")?;
                if self.running.lock().await.contains_key(&id) {
                    anyhow::bail!("close the profile first — Chromium holds its cache open");
                }
                let t = crate::usage::trim(&paths::profile_dir(&id))?;
                Ok(serde_json::to_value(t)?)
            }

            // A .crx, by path. The agent reads it rather than the shell, for
            // the same reason install-core takes a path: whatever unpacks an
            // archive into a profile directory belongs on the side that owns
            // the profile directory.
            // Which Chromium-family browsers are on this machine, and what is
            // inside them. Discovery only — nothing is copied until asked.
            "import.browsers" => {
                Ok(serde_json::to_value(crate::import_browser::discover())?)
            }

            // Copy one of them into a profile that already exists.
            //
            // Deliberately NOT "create a profile and import into it". Profiles
            // are made one way — `profiles.upsert` — and a second creation path
            // is a second place deciding what a new profile looks like, which
            // is how one of them ends up without a persona or without a seed.
            // The shell creates it the ordinary way and then calls this.
            //
            // The result carries `cookies_skipped`, and the caller is expected
            // to SHOW it. Chrome's jar is encrypted with Chrome's own key from
            // the system keychain; copying it produces a file this core cannot
            // read, and Chromium's answer to an undecryptable jar is to discard
            // the rows rather than to complain. An import that quietly carried
            // it would report success and open signed out of everything.
            "import.profile" => {
                let id = str_param(&params, "profile_id")?;
                let source = str_param(&params, "path")?;

                if self.running.lock().await.contains_key(&id) {
                    anyhow::bail!("close the profile before importing into it");
                }
                if self.store.profile(&id).await?.is_none() {
                    anyhow::bail!("no profile {id}");
                }

                let report = crate::import_browser::import(
                    std::path::Path::new(&source),
                    &paths::profile_dir(&id).join("Default"),
                )?;
                Ok(serde_json::to_value(report)?)
            }

            // Other anti-detect browsers, through their APIs
            // (import_antidetect/). Reading only: the shell creates each
            // profile the ordinary way, as with `import.profile`, and hands
            // the cookies to `profile.cookies.import`. The token is a
            // parameter of each call and is kept nowhere.
            "import.vendor.list" | "import.vendor.profile" => {
                let vendor = crate::import_antidetect::Vendor::parse(&str_param(&params, "vendor")?)?;
                let access = crate::import_antidetect::Access {
                    token: params.get("token").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                    base: params.get("base").and_then(|v| v.as_str()).map(str::to_string),
                };
                if method == "import.vendor.list" {
                    let profiles = crate::import_antidetect::list(vendor, &access).await?;
                    Ok(serde_json::to_value(profiles)?)
                } else {
                    let summary: crate::import_antidetect::Summary = serde_json::from_value(
                        params.get("profile").cloned().unwrap_or(serde_json::Value::Null),
                    )
                    .map_err(|e| anyhow::anyhow!("missing or malformed parameter \"profile\": {e}"))?;
                    let detail = crate::import_antidetect::profile(vendor, &access, &summary).await?;
                    Ok(serde_json::to_value(detail)?)
                }
            }

            // Named blocklists, shared between profiles. A profile names the
            // ones it wants; `profiles.upsert` carries the names.
            "blocklists.list" => {
                let dir = paths::blocklists_dir();
                let mut out = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                    files.sort();
                    for f in files {
                        if f.extension().and_then(|e| e.to_str()) != Some("txt") {
                            continue;
                        }
                        let name = f.file_stem().unwrap_or_default().to_string_lossy().to_string();
                        // Parsed rather than counted by lines: what matters is
                        // how many domains it will actually block, and a list
                        // is mostly comments.
                        let parsed = std::fs::read_to_string(&f)
                            .map(|t| crate::blocklist::Blocklist::parse(&t))
                            .unwrap_or_default();
                        out.push(json!({
                            "name": name,
                            "domains": parsed.len(),
                            "allow_only": parsed.is_allow_only(),
                            "local": parsed.is_local(),
                        }));
                    }
                }
                Ok(json!(out))
            }

            "blocklists.upsert" => {
                let name = str_param(&params, "name")?;
                let text = str_param(&params, "text")?;
                let file = blocklist_path(&name)?;
                std::fs::create_dir_all(paths::blocklists_dir())?;
                // Parsed before it is written, so a list that turns out to
                // contain nothing usable says so now rather than at the next
                // launch.
                let parsed = crate::blocklist::Blocklist::parse(&text);
                std::fs::write(&file, text)?;
                Ok(json!({ "name": name, "domains": parsed.len(), "allow_only": parsed.is_allow_only(), "local": parsed.is_local() }))
            }

            // The text as written, for the editor. A list is a file the
            // operator pasted; giving back the parsed set would lose their
            // comments and their order.
            "blocklists.read" => {
                let name = str_param(&params, "name")?;
                let file = blocklist_path(&name)?;
                let text = std::fs::read_to_string(&file).unwrap_or_default();
                Ok(json!({ "name": name, "text": text }))
            }

            // Saved templates for the batch dialog (5.6). Stored whole in one
            // file: the shape is the dialog's, and a table for a dozen named
            // presets would be a schema for a form.
            "templates.list" => Ok(read_templates()),
            "templates.save" => {
                let mut list = read_templates().as_array().cloned().unwrap_or_default();
                let tpl = params.get("template").cloned().unwrap_or(serde_json::Value::Null);
                let name = tpl.get("name").and_then(|v| v.as_str()).map(str::trim).unwrap_or("").to_string();
                let name = name.as_str();
                if name.is_empty() {
                    anyhow::bail!("a template needs a name");
                }
                // Same name replaces: "save" on a preset that exists is an edit.
                list.retain(|t| t.get("name").and_then(|v| v.as_str()).map(str::trim) != Some(name));
                list.push(tpl);
                list.sort_by(|a, b| {
                    a.get("name").and_then(|v| v.as_str()).unwrap_or("")
                        .to_lowercase()
                        .cmp(&b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase())
                });
                write_templates(&list)?;
                prune_stash(&list);
                Ok(json!({ "saved": name }))
            }
            "templates.delete" => {
                let name = str_param(&params, "name")?;
                let mut list = read_templates().as_array().cloned().unwrap_or_default();
                list.retain(|t| t.get("name").and_then(|v| v.as_str()) != Some(name.as_str()));
                write_templates(&list)?;
                prune_stash(&list);
                Ok(json!({ "deleted": true }))
            }

            "blocklists.delete" => {
                let name = str_param(&params, "name")?;
                let file = blocklist_path(&name)?;
                if file.is_file() {
                    std::fs::remove_file(&file)?;
                }
                Ok(json!({ "deleted": true }))
            }

            "extensions.install" => {
                let id = str_param(&params, "profile_id")?;
                tokio::task::spawn_blocking(move || {
                    let source = extension_source(&params)?;
                    // Named by id, so installing the same extension twice replaces
                    // it instead of accumulating directories that all claim the
                    // same identity.
                    let dir = paths::extensions_dir(&id).join(source.id());
                    let installed = source.install(&dir)?;
                    let mut out = serde_json::to_value(installed)?;
                    out["key_source"] = json!(source.key_source());
                    Ok(out)
                })
                .await?
            }

            // Keep an extension for a template: the package or folder the
            // window was handed, unpacked once with its key pinned, so every
            // batch made from the template installs the same id. Returns what
            // the template stores: `{ stash: <id>, name, version }`.
            "extensions.stash" => {
                tokio::task::spawn_blocking(move || {
                    let source = extension_source(&params)?;
                    let dir = paths::extension_stash_dir().join(source.id());
                    let x = source.install(&dir)?;
                    Ok(json!({
                        "stash": x.id, "name": x.name, "version": x.version,
                        "key_source": source.key_source(),
                    }))
                })
                .await?
            }

            "extensions.list" => {
                let id = str_param(&params, "profile_id")?;
                Ok(serde_json::to_value(crate::ext::installed(
                    &paths::extensions_dir(&id),
                ))?)
            }

            // Every extension in every profile on this machine, grouped by
            // extension id: the Extensions section asks "where is uBlock
            // installed", not "what does profile X have". Read from disk per
            // profile, like `extensions.list`, for the same reason it does.
            "extensions.list_all" => {
                // This machine's profiles, plus the team profiles the shell
                // names: (id, name) pairs, since only the shell knows them.
                let mut profiles: Vec<(String, String)> = self
                    .store
                    .profiles(None)
                    .await?
                    .into_iter()
                    .map(|p| (p.id, p.name))
                    .collect();
                if let Some(extra) = params.get("team").and_then(|v| v.as_array()) {
                    for t in extra {
                        if let (Some(id), Some(name)) = (t.get("id").and_then(|v| v.as_str()), t.get("name").and_then(|v| v.as_str())) {
                            // The id goes into a path; a team id is a UUID.
                            if !profiles.iter().any(|(p, _)| p == id) && uuid::Uuid::parse_str(id).is_ok() {
                                profiles.push((id.to_string(), name.to_string()));
                            }
                        }
                    }
                }
                let mut by_id: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
                for (pid, pname) in &profiles {
                    for x in crate::ext::installed(&paths::extensions_dir(pid)) {
                        let entry = by_id.entry(x.id.clone()).or_insert_with(|| {
                            json!({ "id": x.id, "name": x.name, "version": x.version, "profiles": [] })
                        });
                        // The newest version wins the label; the row shows one
                        // name for one id.
                        if entry["version"].as_str().map(|v| v < x.version.as_str()).unwrap_or(true) {
                            entry["version"] = json!(x.version);
                            entry["name"] = json!(x.name);
                        }
                        entry["profiles"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!({ "id": pid, "name": pname, "version": x.version }));
                    }
                }
                Ok(json!(by_id.into_values().collect::<Vec<_>>()))
            }

            // One .crx into many profiles. Each install is independent — a
            // profile that is open is skipped and named rather than failing the
            // batch, since the file on disk would change under a running
            // browser.
            "extensions.install_many" => {
                let ids: Vec<String> = params
                    .get("profile_ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let _install = Arc::clone(&self.installs);
                // Off the runtime, as the installs below: unpacking 1200 files
                // here left every other call unanswered for 5.5 s on Windows.
                let source = Arc::new(tokio::task::spawn_blocking(move || extension_source(&params)).await??);
                let mut installed = Vec::new();
                let mut skipped = Vec::new();
                let mut about: Option<crate::ext::Installed> = None;
                for id in ids {
                    let dir = paths::extensions_dir(&id).join(source.id());
                    let from = Arc::clone(&source);
                    match self.write_extension(&id, move || from.install(&dir)).await {
                        Ok(x) => {
                            about.get_or_insert(x);
                            installed.push(id);
                        }
                        Err(e) => skipped.push(json!({ "id": id, "reason": e.to_string() })),
                    }
                }
                let key_source = source.key_source();
                // Dropping it deletes the unpacked copy, file by file.
                tokio::task::spawn_blocking(move || drop(source));
                Ok(json!({
                    "extension": about.map(|x| json!({ "id": x.id, "name": x.name, "version": x.version })),
                    "installed": installed,
                    "skipped": skipped,
                    "key_source": key_source,
                }))
            }

            // What the Extensions section offers by one click. The list is
            // shared/extensions/catalogue.json, baked into fury-shared.
            "extensions.catalogue" => Ok(serde_json::to_value(fury_shared::extensions::all())?),

            // Install by Web Store id into many profiles. The package is
            // fetched once per distinct proxy — through that proxy — and the
            // key inside it must derive the id that was asked for (webstore.rs
            // says why both). A profile that is open is skipped and named, as
            // in `install_many`.
            "extensions.install_from_store" => {
                let ext_id = str_param(&params, "ext_id")?;
                if !fury_shared::extensions::is_id(&ext_id) {
                    anyhow::bail!("{ext_id:?} is not an extension id");
                }
                let ids: Vec<String> = params
                    .get("profile_ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let proxies = self.store.proxies().await?;
                // A team profile is not in this machine's store, and its proxy
                // lives on the server. The shell takes the profile's lock --
                // the server's own check that this person may change it --
                // opens the proxy credentials with the organisation key, and
                // passes the proxy here, exactly as it does for a launch.
                let inline: std::collections::HashMap<String, crate::store::Proxy> = params
                    .get("proxies")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| anyhow::anyhow!("proxies: {e}"))?
                    .unwrap_or_default();
                let _install = Arc::clone(&self.installs);
                // Route → the package fetched along it, or why it could not be.
                let mut fetched: std::collections::HashMap<Option<String>, Result<Arc<Vec<u8>>, String>> = Default::default();
                let mut installed = Vec::new();
                let mut skipped = Vec::new();
                let mut about: Option<crate::ext::Installed> = None;
                for id in ids {
                    // Before the download, to spare it; asked again when writing.
                    if self.is_running(&id).await {
                        skipped.push(json!({ "id": id, "reason": "open" }));
                        continue;
                    }
                    let route = if let Some(proxy) = inline.get(&id) {
                        Some(proxy.url())
                    } else {
                        let Some(profile) = self.store.profile(&id).await? else {
                            skipped.push(json!({ "id": id, "reason": "no such profile" }));
                            continue;
                        };
                        let route = profile
                            .proxy_id
                            .as_deref()
                            .and_then(|pid| proxies.iter().find(|p| p.id == pid))
                            .map(|p| p.url());
                        if profile.proxy_id.is_some() && route.is_none() {
                            skipped.push(json!({ "id": id, "reason": "proxy_missing" }));
                            continue;
                        }
                        route
                    };
                    if !fetched.contains_key(&route) {
                        let got = match crate::webstore::fetch(&ext_id, route.as_deref()).await {
                            Ok(bytes) => match crate::ext::parse(&bytes) {
                                Ok(parsed) if parsed.id == ext_id => Ok(Arc::new(bytes)),
                                Ok(parsed) => Err(format!("id_mismatch:{}", parsed.id)),
                                Err(e) => Err(e.to_string()),
                            },
                            Err(e) => Err(format!("fetch:{e:#}")),
                        };
                        fetched.insert(route.clone(), got);
                    }
                    match &fetched[&route] {
                        Err(reason) => skipped.push(json!({ "id": id, "reason": reason })),
                        Ok(bytes) => {
                            let dir = paths::extensions_dir(&id).join(&ext_id);
                            let bytes = Arc::clone(bytes);
                            match self.write_extension(&id, move || crate::ext::install(&bytes, &dir)).await {
                                Ok(x) => {
                                    about.get_or_insert(x);
                                    installed.push(id);
                                }
                                Err(e) => skipped.push(json!({ "id": id, "reason": e.to_string() })),
                            }
                        }
                    }
                }
                Ok(json!({
                    "extension": about.map(|x| json!({ "id": x.id, "name": x.name, "version": x.version })),
                    "installed": installed,
                    "skipped": skipped,
                    "routes": fetched.len(),
                }))
            }

            "extensions.remove" => {
                let profile = str_param(&params, "profile_id")?;
                let ext = str_param(&params, "id")?;
                // Joined from a component that has to look like an id, so a
                // caller cannot walk out of the directory with "../".
                if ext.len() != 32 || !ext.bytes().all(|c| (b'a'..=b'p').contains(&c)) {
                    anyhow::bail!("{ext:?} is not an extension id");
                }
                let dir = paths::extensions_dir(&profile).join(&ext);
                if dir.is_dir() {
                    std::fs::remove_dir_all(&dir)?;
                }
                Ok(json!({ "removed": true }))
            }

            // One profile's extension, signed in, into others: the extension
            // and its storage are copied, so the copies are logged in wherever
            // the source is. ext::copy_with_state says what was measured.
            //
            // Every browser involved must be closed: LevelDB copied from under
            // a running browser is a snapshot of half a write, and one copied
            // into a running browser is overwritten on its next flush.
            //
            // A team profile takes two more rules, both about the launch that
            // follows, which pulls the server's bundle and writes it over this
            // directory file by file (bundle::unpack):
            //   - it must already be on this machine (`held`). Otherwise that
            //     first pull writes the server's copy of the same LevelDB over
            //     ours, and two databases mixed file by file are one corrupt
            //     database.
            //   - it is marked unsynced at the version it holds. The next launch
            //     then keeps the local copy if nobody uploaded since, and if
            //     somebody did, moves ours aside whole and takes theirs whole --
            //     never the mix. The next close uploads the copy as usual.
            "extensions.copy_with_state" => {
                let from = str_param(&params, "from_profile_id")?;
                let ext_id = str_param(&params, "ext_id")?;
                let ids: Vec<String> = params
                    .get("profile_ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                // Ids go into paths: a local id is the store's, a team id must
                // look like the UUID it is.
                let is_known = |id: &str| uuid::Uuid::parse_str(id).is_ok();
                if !is_known(&from) {
                    anyhow::bail!("{from:?} is not a profile id");
                }
                // False copies the extension without its storage (ext::copy):
                // the profile editor's "from another profile", for a persona
                // that must not share the source's login.
                let with_state = params.get("with_state").and_then(|v| v.as_bool()).unwrap_or(true);
                let _install = Arc::clone(&self.installs);
                // The source's files do not change while it runs; its storage
                // does, so it is held closed until the last copy is made.
                let _source = if with_state {
                    Some(self.hold_closed(&from).await.ok_or_else(|| anyhow::anyhow!("source_open"))?)
                } else {
                    None
                };
                let source = paths::profile_dir(&from);
                let mut installed = Vec::new();
                let mut skipped = Vec::new();
                let mut about: Option<crate::ext::Installed> = None;
                for id in ids {
                    if id == from {
                        continue;
                    }
                    if !is_known(&id) {
                        skipped.push(json!({ "id": id, "reason": "not a profile id" }));
                        continue;
                    }
                    if self.is_running(&id).await {
                        skipped.push(json!({ "id": id, "reason": "open" }));
                        continue;
                    }
                    let team_held = if self.store.profile(&id).await?.is_some() {
                        None
                    } else {
                        match crate::unsynced::held(&id) {
                            Some(v) => Some(v),
                            None => {
                                skipped.push(json!({ "id": id, "reason": "not_here" }));
                                continue;
                            }
                        }
                    };
                    let (src, target, ext) = (source.clone(), id.clone(), ext_id.clone());
                    let copied = self
                        .write_extension(&id, move || {
                            let x = crate::ext::copy(&src, &paths::profile_dir(&target), &ext, with_state)?;
                            // An existing marker already names the version this
                            // copy grew from; replacing it would forget a session
                            // that never reached the server.
                            if let Some(v) = team_held.filter(|_| with_state) {
                                if crate::unsynced::base(&target).is_none() {
                                    crate::unsynced::mark(&target, v);
                                }
                            }
                            Ok(x)
                        })
                        .await;
                    match copied {
                        Ok(x) => {
                            about.get_or_insert(x);
                            installed.push(id);
                        }
                        // Not installed in the source is the same answer for
                        // every target; the batch stops rather than repeating it.
                        Err(e) if e.to_string() == "not_installed" => anyhow::bail!("not_installed"),
                        Err(e) => skipped.push(json!({ "id": id, "reason": format!("{e:#}") })),
                    }
                }
                Ok(json!({
                    "extension": about.map(|x| json!({ "id": x.id, "name": x.name, "version": x.version })),
                    "installed": installed,
                    "skipped": skipped,
                }))
            }

            // Saved proxies whose secrets read back blank, and asking the
            // keychain again. See Vault::retry.
            "vault.status" | "vault.retry" => {
                let available = if method == "vault.retry" {
                    // Off the runtime: the keychain may put up a dialog and
                    // block until it is answered.
                    let vault = std::sync::Arc::clone(self.store.vault_handle());
                    tokio::task::spawn_blocking(move || vault.retry()).await?
                } else {
                    self.store.vault_available()
                };
                Ok(json!({ "available": available, "unreadable": self.store.unreadable_proxies().await? }))
            }

            // Profiles whose cookies are under a key this computer lost: put
            // those cookies aside and let the profiles open signed out. `ids`
            // narrows it; without it, every such profile here. Only ever asked
            // for by the person or their script, never done by a launch: a
            // .fury file of the profile, imported again, still has the cookies.
            "profiles.lostCookies" => {
                Ok(json!({ "profiles": self.store.lost_cookie_keys().await?.into_iter().map(|(id, _)| id).collect::<Vec<_>>() }))
            }
            "profiles.forgetCookies" => {
                let only: Option<Vec<String>> = params.get("ids").filter(|v| !v.is_null()).cloned().map(serde_json::from_value).transpose()?;
                let (mut done, mut failed) = (Vec::new(), Vec::new());
                for (id, sealed) in self.store.lost_cookie_keys().await? {
                    if only.as_ref().is_some_and(|o| !o.contains(&id)) {
                        continue;
                    }
                    let dir = paths::profile_dir(&id);
                    let moved = if dir.is_dir() { crate::rekey::set_aside_locked(&dir, &sealed).map(Some) } else { Ok(None) };
                    match moved {
                        Ok(aside) => {
                            self.store.clear_local_cookie_key(&id).await?;
                            tracing::warn!(profile = %id, kept = ?aside, "cookies under a lost key put aside; the profile opens signed out");
                            done.push(id);
                        }
                        Err(e) => {
                            tracing::warn!(profile = %id, error = %e, "could not put the locked cookies aside");
                            failed.push(json!({ "id": id, "reason": e.to_string() }));
                        }
                    }
                }
                Ok(json!({ "forgotten": done, "failed": failed }))
            }

            "proxies.upsert" => {
                let proxy: Proxy = serde_json::from_value(params)?;
                Ok(json!({ "id": self.store.upsert_proxy(&proxy).await? }))
            }
            // A pasted block from a supplier.
            //
            // Parsed line by line, and every line reported back with its own
            // number and its own error — a block of two hundred with three bad
            // lines should save a hundred and ninety-seven and say which three.
            // Silently dropping the three is how an operator later finds
            // profiles pointing at nothing.
            //
            // Nothing is checked against the network here. Two hundred proxy
            // checks is two hundred round trips through two hundred different
            // exits, which takes minutes; the operator can select and check
            // afterwards, and a proxy that saves is not a proxy that works.
            "proxies.importMany" => {
                let text = str_param(&params, "text")?;
                let prefix = params
                    .get("name_prefix")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();

                let mut saved = Vec::new();
                let mut rejected = Vec::new();
                let mut repaired = std::collections::HashMap::new();
                for (line_no, parsed) in fury_shared::proxy_list::parse_block(&text) {
                    match parsed {
                        Ok(p) => {
                            // The name has to be unique enough to pick out of a
                            // list. host:port is what a person recognises, and
                            // the prefix is there for "acme batch 3".
                            let name = if prefix.is_empty() {
                                format!("{}:{}", p.host, p.port)
                            } else {
                                format!("{prefix} {}:{}", p.host, p.port)
                            };
                            let proxy = Proxy {
                                id: String::new(),
                                name,
                                kind: p.scheme.clone(),
                                host: p.host.clone(),
                                port: p.port,
                                username: p.username.clone(),
                                password: p.password.clone(),
                                last_country: None,
                                last_ip: None,
                                last_timezone: None,
                                last_location: None,
                                rotate_url: None,
                                checker_url: None,
                            };
                            // A saved one that lost its password first, then a new one.
                            // A list with the same line twice repaired both rows on
                            // the first one; the second must not add a third.
                            let line = (proxy.kind.clone(), proxy.name.clone(), proxy.username.clone(), proxy.password.clone());
                            let kept = match repaired.get(&line) {
                                Some(id) => Ok(String::clone(id)),
                                None => match self.store.refill_locked_proxy(&proxy).await {
                                    Ok(Some(id)) => {
                                        repaired.insert(line, id.clone());
                                        Ok(id)
                                    }
                                    Ok(None) => self.store.upsert_proxy(&proxy).await,
                                    Err(e) => Err(e),
                                },
                            };
                            match kept {
                                Ok(id) => saved.push(json!({
                                    "id": id,
                                    "line": line_no,
                                    "host": p.host,
                                    "port": p.port,
                                    // Shown back before anything is used: the
                                    // difference between host:port:user:pass and
                                    // user:pass:host:port is invisible in the
                                    // result and expensive when guessed wrong.
                                    "shape": format!("{:?}", p.shape),
                                })),
                                Err(e) => rejected.push(
                                    json!({ "line": line_no, "error": e.to_string() }),
                                ),
                            }
                        }
                        Err(e) => rejected.push(json!({
                            "line": line_no,
                            "error": e.message,
                            // A stable name for the reason, so the desktop can
                            // say it in the operator's own language rather than
                            // printing an English sentence beside a Russian
                            // interface.
                            "code": e.code,
                        })),
                    }
                }
                Ok(json!({ "saved": saved, "rejected": rejected }))
            }

            // Mihomo nodes out of a subscription address or pasted text (a
            // Clash config, a base64 list, share links). Read only: nothing is
            // saved here, because the desktop saves proxies through the same
            // path whether they are this machine's or a team's. Each node
            // comes back with the URL that carries it (`mihomo::url`).
            "proxies.mihomoRead" => {
                let text = match params.get("url").and_then(|v| v.as_str()).filter(|u| !u.trim().is_empty()) {
                    Some(url) => crate::mihomo_nodes::fetch(url).await?,
                    None => str_param(&params, "text")?,
                };
                let parsed = crate::mihomo_nodes::parse(&text);
                let nodes: Vec<serde_json::Value> = parsed
                    .nodes
                    .iter()
                    .map(|n| json!({
                        "name": n.name(),
                        "kind": n.kind(),
                        "server": n.server(),
                        "port": n.port(),
                        "node": n.to_json(),
                    }))
                    .collect();
                Ok(json!({ "nodes": nodes, "skipped": parsed.skipped }))
            }

            // Which protocol a pasted `host:port:user:pass` speaks. Talks only
            // to the address the operator just pasted, and without the
            // credentials — see `relay::sniff_kind`.
            "proxies.sniff" => {
                let host = str_param(&params, "host")?;
                let port = params
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| anyhow::anyhow!("missing parameter \"port\""))?;
                let kind = crate::relay::sniff_kind(host.trim(), port).await;
                tracing::info!(kind, "sniffed a pasted proxy's protocol");
                Ok(json!({ "kind": kind }))
            }

            // Does this exit actually work, and where does it come out?
            //
            // The one place the agent talks to a third party, and only when
            // someone presses the button. It has to: the exit IP is by
            // definition something only the far end can report. The service is
            // configurable for exactly that reason — an operator who does not
            // want to tell ipinfo.io that this proxy exists can point
            // FURY_IP_CHECK at their own.
            "proxies.check" => {
                let mut url = str_param(&params, "url")?;
                let stored = if url.is_empty() {
                    let id = str_param(&params, "id")?;
                    Some(self.store.proxy(&id).await?.ok_or_else(|| anyhow::anyhow!("no such proxy"))?)
                } else {
                    None
                };
                if let Some(proxy) = &stored {
                    self.password_opens(&proxy.id).await?;
                    url = proxy.url();
                }
                let upstream = crate::parse_upstream(&url)?;
                // Parsed first so a malformed proxy string fails here rather
                // than as an opaque transport error thirty seconds later.
                tracing::info!(?upstream, "checking proxy");

                // A local MMDB path in the checker field (issue #4), or by
                // default the fetched DB-IP file (geodb.rs): the exit IP
                // still comes from the far end, geo from the file.
                let checker_url = params
                    .get("checker_url")
                    .and_then(|v| v.as_str())
                    .filter(|url| !url.trim().is_empty())
                    .or_else(|| stored.as_ref().and_then(|proxy| proxy.checker_url.as_deref()));
                let checker = crate::geoip::checker(checker_url);
                let endpoint = checker.endpoint.clone();

                // Through the relay a profile uses, not reqwest's own SOCKS5
                // client: see `relay::via`. Short timeout: a proxy that takes
                // longer than this to answer is not one anybody wants to
                // browse through.
                let via = crate::relay::via(upstream.clone(), std::time::Duration::from_secs(15)).await?;

                let started = std::time::Instant::now();
                let sent = via.client().get(&endpoint).send().await;
                let body: serde_json::Value = match sent {
                    // The relay says an upstream failure with a 502. Over
                    // https that is a failed CONNECT and an Err below; over a
                    // plain http checker it is a response, and was taken for
                    // a pass with no IP: a fake proxy that refused the login
                    // "passed" (13.10.2026).
                    Ok(res) if res.status() == reqwest::StatusCode::BAD_GATEWAY => {
                        let (code, error) = check_failure(&upstream, &endpoint, None).await;
                        return Ok(json!({
                            "ok": false,
                            "error": error,
                            "error_code": code,
                            "suggested_kind": serde_json::Value::Null,
                        }));
                    }
                    Ok(res) => {
                        let status = res.status().as_u16();
                        let text = res.text().await.unwrap_or_default();
                        match crate::geoip::exit_ip(status, &text) {
                            Ok((body, _)) => body,
                            // The proxy carried the request; the checker did
                            // not say which exit it came from (issue 39).
                            Err(why) => {
                                tracing::warn!(status, why = %why, "the IP checker answered without an IP");
                                return Ok(json!({
                                    "ok": false,
                                    "error": why.to_string(),
                                    "error_code": "noIp",
                                    // The checker's own words, for the
                                    // interface's translated sentence.
                                    "error_detail": why.short(),
                                    "suggested_kind": serde_json::Value::Null,
                                }));
                            }
                        }
                    }
                    Err(e) => {
                        // Before reporting silence, find out whether the far
                        // end is simply being addressed in the wrong protocol.
                        // Measured 22.09.2026 on a mobile HTTP proxy saved as
                        // socks5: the check sat for its full fifteen seconds
                        // and then said "did not answer in time", which is true
                        // and sends the operator to their provider. The proxy
                        // was fine.
                        let suggested = crate::diagnose::speaks_instead(
                            &url,
                            checker_url,
                        )
                        .await;
                        if let Some(kind) = suggested {
                            tracing::info!(kind, "the proxy answers on another protocol");
                        }
                        let (code, error) = check_failure(&upstream, &endpoint, Some(&e)).await;
                        return Ok(json!({
                            "ok": false,
                            "error": error,
                            // For the interface's own sentence; `error` stays
                            // the fallback, and the log.
                            "error_code": code,
                            // A protocol this address does answer on. The
                            // interface offers it as a button; absent when the
                            // other family is no better.
                            "suggested_kind": suggested,
                        }))
                    }
                };

                // Remembered, so a profile that follows its exit does not pay
                // for this round trip again at launch. With a local database
                // the file wins per field and the checker is the fallback.
                let exit = crate::geoip::overlay(&body, &checker);
                if let Some(e) = &exit.db_error {
                    // The operator's own file: say so here, where the path
                    // was typed. The fetched one: the checker's answer stands.
                    if !checker.bundled {
                        return Ok(json!({
                            "ok": false,
                            "error": e,
                            "suggested_kind": serde_json::Value::Null,
                        }));
                    }
                    tracing::warn!(error = %e, "the geo database was not used for this check");
                }
                if let Some(id) = params.get("id").and_then(|v| v.as_str()) {
                    let _ = self
                        .store
                        .record_exit(
                            id,
                            exit.ip.as_deref(),
                            exit.country.as_deref(),
                            exit.timezone.as_deref(),
                            exit.location.as_deref(),
                        )
                        .await;
                }

                Ok(json!({
                    "ok": true,
                    "ip": exit.ip,
                    "country": exit.country,
                    "city": exit.city,
                    "timezone": exit.timezone,
                    "org": body.get("org"),
                    // ipinfo.io's country when the database places the exit
                    // elsewhere: where the server physically stands.
                    "checker_country": exit.checker_country,
                    "checker_timezone": exit.checker_timezone,
                    "ms": started.elapsed().as_millis() as u64,
                }))
            }

            // The check, step by step, with the first failure named. See
            // diagnose.rs for why "could not connect" was not enough.
            "proxies.diagnose" => {
                // Either the URL as typed, or the id of a stored proxy — a row
                // in the profile list knows the id and not the password, and
                // the password belongs here, not in the interface.
                let stored = match params.get("id").and_then(|v| v.as_str()) {
                    Some(id) => self.store.proxies().await?.into_iter().find(|p| p.id == id),
                    None => None,
                };
                let url = match params.get("url").and_then(|v| v.as_str()).filter(|u| !u.trim().is_empty()) {
                    Some(u) => u.to_string(),
                    None => stored
                        .as_ref()
                        .map(|p| p.url())
                        .ok_or_else(|| anyhow::anyhow!("missing parameter \"url\" (or an \"id\" of a stored proxy)"))?,
                };
                let checker_owned = params
                    .get("checker_url")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| stored.as_ref().and_then(|p| p.checker_url.clone()));
                let report = crate::diagnose::run(&url, checker_owned.as_deref()).await;
                // Remember a good exit the same way `check` does.
                if report.ok {
                    if let Some(id) = params.get("id").and_then(|v| v.as_str()) {
                        let _ = self
                            .store
                            .record_exit(
                                id,
                                report.exit.ip.as_deref(),
                                report.exit.country.as_deref(),
                                report.exit.timezone.as_deref(),
                                None,
                            )
                            .await;
                    }
                }
                Ok(serde_json::to_value(report)?)
            }

            // Ask the provider for a new exit.
            //
            // Rotating residential and mobile proxies are sold with a link that
            // does this, and an operator who has to leave the app to curl it
            // will forget to — then wonder why two profiles share an IP. The
            // request goes out *through* the proxy being rotated, because
            // providers key rotation to the session that asks.
            "proxies.rotate" => {
                let id = str_param(&params, "id")?;
                let proxy = self
                    .store
                    .proxy(&id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such proxy"))?;

                let rotate = proxy
                    .rotate_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("this proxy has no rotation link")
                    })?;

                // Through a relay of our own, which stops when `_relay` goes at
                // the end of this arm: reqwest cannot reach a WireGuard peer, and
                // reads a password holding `#` or `/` as the end of the login.
                let (route, _relay) = crate::relay::loopback(crate::parse_upstream(&proxy.url())?).await?;
                let client = reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(&route)?)
                    .timeout(std::time::Duration::from_secs(30))
                    .build()?;

                // Codes, not sentences: the shell says them in the operator's
                // language (px.rotateRefused / px.rotateFailed). The request
                // error itself is not passed on, since reqwest can quote the
                // link, and the link carries the provider's API key.
                match client.get(rotate).send().await {
                    Ok(res) if res.status().is_success() => {
                        // The provider has rotated by now, whatever the store
                        // says: a failed write must not report the rotation as
                        // failed. The old exit is cleared so nothing shows it as
                        // current; launch resolves the exit again anyway.
                        if let Err(e) = self.store.record_exit(&id, None, None, None, None).await {
                            tracing::warn!(proxy = %id, error = %e, "rotated, but the old exit could not be cleared");
                        }
                        Ok(json!({ "ok": true, "status": res.status().as_u16() }))
                    }
                    Ok(res) => Ok(json!({
                        "ok": false,
                        "status": res.status().as_u16(),
                        "error_code": "rotateRefused",
                        "error": format!("The provider refused the rotation (HTTP {})", res.status().as_u16()),
                    })),
                    Err(_) => Ok(json!({
                        "ok": false,
                        "error_code": "rotateFailed",
                        "error": "The rotation link could not be reached through this proxy",
                    })),
                }
            }

            "proxies.delete" => {
                self.store.delete_proxy(&str_param(&params, "id")?).await?;
                Ok(json!({}))
            }

            "profiles.list" => {
                // No project_id means every profile on this machine. That is
                // the Profiles view and the ordinary case; a project narrows it.
                let project = params.get("project_id").and_then(|v| v.as_str());
                let mut profiles = self.store.profiles(project).await?;
                // try_wait here as well as in the reaper: the shell asks for
                // this list the instant a window closes, and answering "open"
                // for two seconds is the difference between the interface
                // feeling alive and feeling stuck.
                //
                // Asked, never removed. Removing a dead entry here took it away
                // from the reaper, whose `stop` is what pushes a team profile's
                // session and releases its lock; see `impl Drop for Running`.
                let running: std::collections::HashSet<String> = self
                    .running
                    .lock()
                    .await
                    .iter_mut()
                    .filter_map(|(id, entry)| {
                        matches!(entry.child.try_wait(), Ok(None)).then(|| id.clone())
                    })
                    .collect();
                let rotating = self.store.rotating_proxy_ids().await?;
                // The list is the only place the shell learns what is open, so
                // the answer has to come from the supervisor rather than from a
                // flag in the database that a crash would leave stale.
                let out: Vec<serde_json::Value> = profiles
                    .drain(..)
                    .map(|p| {
                        let mut v = serde_json::to_value(&p).unwrap_or_default();
                        v["running"] = json!(running.contains(&p.id));
                        if let Some(proxy) = &p.proxy {
                            v["proxy"]["has_rotation"] = json!(rotating.contains(&proxy.id));
                        }
                        v
                    })
                    .collect();
                Ok(serde_json::to_value(out)?)
            }
            "profiles.upsert" => {
                let mut profile: Profile = serde_json::from_value(params)?;

                // The persona is checked HERE rather than only at launch.
                //
                // `launch` already refuses an inconsistent one, and that is the
                // backstop — but it means the operator finds out when they
                // click open, after the profile is made, named and filed. A
                // persona that cannot exist is a property of the profile, so
                // the moment to say so is while it is being written.
                //
                // An unknown id is refused for the same reason: it is a profile
                // that will never open, and storing it is storing a fault.
                let persona = crate::personas::load(&profile.persona_id).map_err(|_| {
                    anyhow::anyhow!(
                        "no persona {:?} — `personas.list` has the ones that exist",
                        profile.persona_id
                    )
                })?;
                if let Err(errs) = persona.validate() {
                    anyhow::bail!(
                        "persona {} is inconsistent and a profile using it would \
                         stand out:\n  {}",
                        persona.id,
                        errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n  ")
                    );
                }
                // An empty id is a profile being made; one with an id is being
                // edited and keeps the machine it has.
                if profile.id.is_empty() {
                    profile.overrides.settle_for_new_profile(&persona);
                }
                // Same reasoning for the hand-set fields: a combination that
                // cannot exist is said now, not at the first launch.
                if let Err(errs) = profile.overrides.apply(&persona, &crate::personas::all()) {
                    anyhow::bail!(
                        "these machine settings describe a machine that does not exist:\n  {}",
                        errs.join("\n  ")
                    );
                }

                Ok(json!({ "id": self.store.upsert_profile(&profile).await? }))
            }
            // Make many at once. The one-at-a-time dialog is fine for a first
            // profile and useless for the two hundredth, which is the number
            // people actually run.
            //
            // Every profile gets its OWN seed and its own persona roll. That is
            // the whole safety property: the seed drives the canvas, audio and
            // geometry noise, so two profiles sharing one would produce
            // byte-identical fingerprints and link the accounts to each other
            // permanently — the exact failure this product exists to prevent,
            // committed two hundred times in one click. `upsert_profile`
            // generates the seed when it sees zero; nothing here supplies one.
            //
            // Sharing a persona between profiles is fine and is not the same
            // thing. A persona describes a machine millions of people own.
            "profiles.createMany" => {
                let count = params.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                if !(1..=500).contains(&count) {
                    anyhow::bail!(
                        "count must be between 1 and 500 — 500 profiles is already more \
                         than a person can supervise, and a typo in this field should not \
                         fill the database"
                    );
                }
                let template: Profile = serde_json::from_value(
                    params.get("template").cloned().unwrap_or(serde_json::Value::Null),
                )
                .map_err(|e| anyhow::anyhow!("template is not a profile: {e}"))?;

                // "Shop {n}" numbers from 1. Without a placeholder the names are
                // suffixed, because two hundred profiles called the same thing
                // is a list nobody can work in.
                let pattern = params
                    .get("name_pattern")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let pattern = if pattern.is_empty() {
                    if template.name.trim().is_empty() { "Profile {n}".to_string() }
                    else { format!("{} {{n}}", template.name.trim()) }
                } else if pattern.contains("{n}") || (count == 1 && params.get("name_exact").and_then(|v| v.as_bool()) == Some(true)) {
                    // `name_exact`: one profile named as asked, for the Local
                    // API, where "Shop" should not come back as "Shop 1".
                    pattern
                } else {
                    format!("{pattern} {{n}}")
                };

                // Absent means "spread them over this computer's OS's machines
                // by how common each is" — see catalogue::pick_weighted_on.
                // `os` ("windows", "macos") spreads them over that OS's instead.
                let pick_persona = template.persona_id.trim().is_empty();
                let os: Option<&'static str> = match params.get("os").and_then(|v| v.as_str()).map(str::trim) {
                    None | Some("") => fury_shared::catalogue::host_os(),
                    Some(o) if o.to_lowercase().contains("win") => Some("Windows"),
                    Some(o) if o.to_lowercase().contains("mac") => Some("macOS"),
                    Some(o) if o.to_lowercase().contains("android") => Some("Android"),
                    Some(o) if o.to_lowercase().contains("linux") => Some("Linux"),
                    Some(o) => anyhow::bail!("os {o:?}: say windows, macos, linux or android"),
                };

                let mut made = Vec::new();
                let mut machines = Vec::new();
                let mut failed = Vec::new();
                for i in 1..=count {
                    let mut p = template.clone();
                    p.id = String::new();
                    p.fp_seed = 0;
                    p.name = pattern.replace("{n}", &i.to_string());
                    if pick_persona {
                        p.persona_id = fury_shared::catalogue::pick_weighted_on(rand::random(), os).id;
                    }
                    let persona_os = crate::personas::load(&p.persona_id).ok().map(|persona| {
                        p.overrides.settle_for_new_profile(&persona);
                        persona.os.name.clone()
                    });
                    match self.store.upsert_profile(&p).await {
                        Ok(id) => {
                            // Which machine each one got, so a caller can see
                            // it without a second request (a tester found a
                            // Mac profile on Windows only through a checker).
                            machines.push(json!({ "id": id, "name": p.name, "persona": p.persona_id, "os": persona_os }));
                            made.push(id)
                        }
                        // Partial success is the normal outcome of a loop over a
                        // database, and reporting only the count would leave an
                        // operator guessing which of the two hundred to redo.
                        Err(e) => failed.push(json!({ "n": i, "error": e.to_string() })),
                    }
                }
                // A template's extensions (tester, 04.12.2026: "a template that
                // puts the extension from a folder into every profile"). Into
                // the ones made; a failure is named per extension and does not
                // undo the batch.
                let specs = params.get("extensions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let mut out = json!({ "created": made, "machines": machines, "failed": failed });
                if !specs.is_empty() && !made.is_empty() {
                    // Boxed: the installs dispatch, and this is dispatch.
                    out["extensions"] = json!(Box::pin(install_extension_specs(self, &made, &specs)).await);
                }
                Ok(out)
            }

            // Copy a profile's setup without copying its identity.
            //
            // The line this feature lives or dies on: a clone that copies the
            // seed is not a second account, it is the same machine twice. The
            // canvas, audio and client-rects noise all derive from the seed, so
            // two profiles sharing one are byte-identical to every detector that
            // reads a canvas — which is every one of them. The accounts are then
            // linked for as long as they exist, and nothing about the interface
            // would have suggested it.
            //
            // So the seed is regenerated, and the browser data is not copied
            // either: cookies and local storage ARE the logged-in account, and a
            // clone that carried them would be two windows on one account rather
            // than two accounts. What is copied is the setup a person spent time
            // on — persona, proxy, timezone, languages, tags, notes, start URLs.
            //
            // The proxy IS shared, deliberately. Two profiles behind one exit is
            // a normal household; the operator can reassign afterwards, and
            // silently leaving the copy with no proxy would produce a profile
            // that refuses to launch for a reason nobody wrote down.
            // A different fingerprint for the same profile. Everything a site
            // has tied to the old one — canvas hash, audio hash, geometry —
            // stops matching, which is the point, and also why this is refused
            // while the browser is open: half a session on each seed is the
            // one thing worse than either.
            // This machine as a persona. Launches the installed Chrome at the
            // probe, converts, validates, returns — sends nothing. See capture.rs.
            // Synchronised windows. See mirror.rs for the design; here only the
            // plumbing: which running browsers join, and how the ones that are
            // not running get started with the debugging port the mirror needs.
            "mirror.start" => {
                let ids: Vec<String> = params
                    .get("profile_ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                if ids.len() < 2 {
                    anyhow::bail!("a synchronised group needs at least two profiles");
                }
                if let Some(t) = params.get("typing").and_then(|v| v.as_bool()) {
                    self.mirror.typing.store(t, std::sync::atomic::Ordering::Relaxed);
                }
                let mut joined = Vec::new();
                let mut refused = Vec::new();
                for id in ids {
                    // Open without the port: the mirror cannot reach it, and
                    // relaunching a browser somebody is working in is not
                    // ours to do. Say so and let them close it.
                    let open_without_cdp = {
                        let running = self.running.lock().await;
                        running.get(&id).map(|r| r.ws_endpoint.is_none()).unwrap_or(false)
                    };
                    if open_without_cdp {
                        refused.push(json!({ "id": id, "reason": "open_without_cdp" }));
                        continue;
                    }
                    let is_running = self.running.lock().await.contains_key(&id);
                    if !is_running {
                        if let Err(e) = self.launch(&id, None, None, None, None, true, false, false).await {
                            refused.push(refusal(&id, &e));
                            continue;
                        }
                    }
                    let (ws, name) = {
                        let running = self.running.lock().await;
                        let ws = running.get(&id).and_then(|r| r.ws_endpoint.clone());
                        (ws, self.store.profiles(None).await?.into_iter().find(|p| p.id == id).map(|p| p.name).unwrap_or_else(|| id.clone()))
                    };
                    match ws {
                        Some(ws) => match self.mirror.join(&id, &name, &ws).await {
                            Ok(()) => joined.push(id),
                            Err(e) => refused.push(refusal(&id, &e)),
                        },
                        None => refused.push(json!({ "id": id, "reason": "no debugging port after launch" })),
                    }
                }
                Ok(json!({ "joined": joined, "refused": refused, "status": self.mirror.status().await }))
            }

            // Warming: visit a list of sites in a profile so it has been
            // somewhere. See warm.rs for what it does and does not do.
            "warm.start" => {
                let ids: Vec<String> = params
                    .get("profile_ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let plan: crate::warm::Plan = serde_json::from_value(
                    params.get("plan").cloned().unwrap_or(serde_json::Value::Null),
                )
                .map_err(|e| anyhow::anyhow!("plan: {e}"))?;
                let mut started = Vec::new();
                let mut refused = Vec::new();
                for id in ids {
                    let open_without_cdp = {
                        let running = self.running.lock().await;
                        running.get(&id).map(|r| r.ws_endpoint.is_none()).unwrap_or(false)
                    };
                    if open_without_cdp {
                        refused.push(json!({ "id": id, "reason": "open_without_cdp" }));
                        continue;
                    }
                    let is_running = self.running.lock().await.contains_key(&id);
                    if !is_running {
                        if let Err(e) = self.launch(&id, None, None, None, None, true, false, false).await {
                            refused.push(refusal(&id, &e));
                            continue;
                        }
                    }
                    let ws = self.running.lock().await.get(&id).and_then(|r| r.ws_endpoint.clone());
                    // A team profile is not in the store; the shell that
                    // opened it passes its name.
                    let name = match params.get("names").and_then(|n| n.get(&id)).and_then(|v| v.as_str()) {
                        Some(n) => n.to_string(),
                        None => self.store.profiles(None).await?.into_iter().find(|p| p.id == id).map(|p| p.name).unwrap_or_else(|| id.clone()),
                    };
                    let Some(ws) = ws else {
                        refused.push(json!({ "id": id, "reason": "no debugging port after launch" }));
                        continue;
                    };
                    match self.start_warm(&id, &name, &ws, plan.clone()).await {
                        Ok(()) => started.push(id),
                        Err(e) => refused.push(refusal(&id, &e)),
                    }
                }
                Ok(json!({ "started": started, "refused": refused }))
            }

            "warm.status" => Ok(serde_json::to_value(self.warmer.status().await)?),

            "warm.stop" => {
                let id = str_param(&params, "id")?;
                Ok(json!({ "stopping": self.warmer.stop(&id).await }))
            }

            "warm.clear" => {
                self.warmer.clear_finished().await;
                Ok(json!({ "cleared": true }))
            }

            "warm.defaults" => Ok(json!({ "urls": crate::warm::DEFAULT_URLS })),

            // Bookmark sets: folders of links given to many profiles, written
            // into each at its next launch. See bookmarks.rs.
            "bookmarks.list" => {
                let book = crate::bookmarks::Book::load(paths::bookmarks_file());
                Ok(json!({ "sets": book.live() }))
            }
            "bookmarks.save" => {
                let set: crate::bookmarks::Set = serde_json::from_value(params.get("set").cloned().unwrap_or_default())
                    .map_err(|e| anyhow::anyhow!("bookmark set: {e}"))?;
                let mut book = crate::bookmarks::Book::load(paths::bookmarks_file());
                Ok(json!({ "id": book.save(set)? }))
            }
            "bookmarks.delete" => {
                let id = str_param(&params, "id")?;
                let mut book = crate::bookmarks::Book::load(paths::bookmarks_file());
                Ok(json!({ "deleted": book.delete(&id)? }))
            }

            // Farming: warm-ups on a schedule, over days. See farm.rs.
            "farm.list" => {
                let farms = self.farms.lock().await;
                Ok(json!({ "now_ms": chrono::Utc::now().timestamp_millis(), "farms": farms.list }))
            }
            "farm.create" => {
                let spec: crate::farm::Spec = serde_json::from_value(params.get("spec").cloned().unwrap_or_default())
                    .map_err(|e| anyhow::anyhow!("plan: {e}"))?;
                let mut targets: Vec<crate::farm::Target> =
                    serde_json::from_value(params.get("targets").cloned().unwrap_or_default())
                        .map_err(|e| anyhow::anyhow!("profiles: {e}"))?;
                // A local profile's clock is known here, and may have changed
                // since the shell's list was drawn.
                let local = self.store.profiles(None).await?;
                let proxies = self.store.proxies().await?;
                for t in targets.iter_mut().filter(|t| t.is_local()) {
                    if let Some(p) = local.iter().find(|p| p.id == t.id) {
                        t.name = p.name.clone();
                        let exit = p.proxy.as_ref().and_then(|x| proxies.iter().find(|q| q.id == x.id)).and_then(|q| q.last_timezone.clone());
                        t.timezone = p.timezone.clone().or(exit).or(t.timezone.take());
                    }
                }
                let id = self.farms.lock().await.create(spec, targets, chrono::Utc::now().timestamp_millis().max(0) as u64)?;
                Ok(json!({ "id": id }))
            }
            "farm.delete" => {
                let id = str_param(&params, "id")?;
                Ok(json!({ "deleted": self.farms.lock().await.delete(&id) }))
            }
            "farm.pause" => {
                let id = str_param(&params, "id")?;
                let paused = params.get("paused").and_then(|v| v.as_bool()).unwrap_or(true);
                Ok(json!({ "found": self.farms.lock().await.pause(&id, paused) }))
            }
            "farm.due" => {
                let open = self.open_ids().await;
                Ok(serde_json::to_value(self.farms.lock().await.due(chrono::Utc::now(), &open))?)
            }
            "farm.claim" => {
                let (farm, profile) = (str_param(&params, "farm_id")?, str_param(&params, "profile_id")?);
                let open = self.open_ids().await;
                let plan = self.farms.lock().await.claim(&farm, &profile, chrono::Utc::now(), &open)?;
                Ok(serde_json::to_value(plan)?)
            }
            "farm.fail" => {
                let (farm, profile) = (str_param(&params, "farm_id")?, str_param(&params, "profile_id")?);
                let error = params.get("error").and_then(|v| v.as_str()).unwrap_or("could not start");
                self.farms.lock().await.fail(&farm, &profile, error);
                Ok(json!({ "ok": true }))
            }
            "farm.stage_applied" => {
                let (farm, profile) = (str_param(&params, "farm_id")?, str_param(&params, "profile_id")?);
                self.farms.lock().await.stage_applied(&farm, &profile);
                Ok(json!({ "ok": true }))
            }

            "mirror.stop" => {
                self.mirror.stop().await;
                Ok(json!({ "stopped": true }))
            }

            "mirror.status" => Ok(serde_json::to_value(self.mirror.status().await)?),

            "mirror.typing" => {
                let on = params.get("on").and_then(|v| v.as_bool()).unwrap_or(true);
                self.mirror.typing.store(on, std::sync::atomic::Ordering::Relaxed);
                Ok(json!({ "typing": on }))
            }

            "persona.capture" => {
                let captured = crate::capture::run().await.map_err(anyhow::Error::msg)?;
                Ok(serde_json::to_value(captured)?)
            }

            "profiles.reseed" => {
                let id = str_param(&params, "id")?;
                if self.running.lock().await.contains_key(&id) {
                    anyhow::bail!("close the profile first — a fingerprint must not change mid-session");
                }
                // The cookies first: if they cannot be removed, the profile is
                // left as it was rather than with a new fingerprint and the
                // old sign-ins, which is the pair this was asked to avoid.
                if params.get("clear_site_data").and_then(|v| v.as_bool()).unwrap_or(false) {
                    if self.store.profile(&id).await?.is_none() {
                        anyhow::bail!("no such profile");
                    }
                    crate::usage::clear_site_data(&paths::profile_dir(&id))
                        .map_err(|e| anyhow::anyhow!("the cookies could not be cleared, and the fingerprint was not changed: {e}"))?;
                }
                let seed = self.store.reseed_profile(&id).await?;
                Ok(json!({ "id": id, "fp_seed": seed }))
            }

            "profiles.clone" => {
                let id = str_param(&params, "id")?;
                let source = self
                    .store
                    .profile(&id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no such profile"))?;

                let count = params.get("count").and_then(|v| v.as_u64()).unwrap_or(1);
                if !(1..=500).contains(&count) {
                    anyhow::bail!("count must be between 1 and 500");
                }

                let mut made = Vec::new();
                let mut failed = Vec::new();
                for i in 1..=count {
                    let mut p = source.clone();
                    p.id = String::new();
                    // Regenerated by upsert_profile. Explicit rather than
                    // inherited: this zero is the whole safety property.
                    p.fp_seed = 0;
                    p.last_opened_at = None;
                    p.name = match params.get("name").and_then(|v| v.as_str()) {
                        Some(pattern) if pattern.contains("{n}") => {
                            pattern.replace("{n}", &i.to_string())
                        }
                        Some(pattern) if count == 1 => pattern.to_string(),
                        Some(pattern) => format!("{pattern} {i}"),
                        None if count == 1 => format!("{} copy", source.name),
                        None => format!("{} copy {i}", source.name),
                    };
                    // A copy is a new machine, so it starts the way a new one
                    // does. A memory set on the source was copied above and stays.
                    if let Ok(persona) = crate::personas::load(&p.persona_id) {
                        p.overrides.settle_for_new_profile(&persona);
                    }
                    match self.store.upsert_profile(&p).await {
                        Ok(new_id) => made.push(new_id),
                        Err(e) => failed.push(json!({ "n": i, "error": e.to_string() })),
                    }
                }
                Ok(json!({ "created": made, "failed": failed }))
            }

            "profiles.move" => {
                let ids: Vec<String> = params
                    .get("ids")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .ok_or_else(|| anyhow::anyhow!("missing parameter \"ids\""))?;
                // Absent or null means "out of every project", which is a
                // destination like any other, not a missing argument.
                let project = params.get("project_id").and_then(|v| v.as_str());
                Ok(json!({ "moved": self.store.move_profiles(&ids, project).await? }))
            }
            "profiles.delete" => {
                self.store.delete_profile(&str_param(&params, "id")?).await?;
                Ok(json!({}))
            }

            // What a profile will claim to be, before it exists.
            //
            // The competition builds a fingerprint from independent dropdowns —
            // pick a user agent here, a GPU renderer there — which lets anyone
            // assemble a machine that cannot exist: a macOS user agent with an
            // NVIDIA renderer, a 15px Windows scrollbar on a Mac. Those are not
            // weaker disguises, they are *signals*: no real device looks like
            // that, so the combination itself is the tell. Deriving from a
            // measured persona and showing the result before saving is the
            // difference between choosing a device and inventing one.
            "profile.preview" => {
                let mut base = crate::personas::load(&str_param(&params, "persona_id")?)?;
                // "As the machine has it" names what this Mac will report.
                crate::personas::fit_to_host(&mut base, Default::default());
                let catalogue = crate::personas::all();
                let mut overrides: fury_shared::overrides::MachineOverrides = params
                    .get("overrides")
                    .filter(|v| !v.is_null())
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()?
                    .unwrap_or_default();
                // The dialog of a profile not saved yet has to show what saving
                // it will store, not the persona's own value.
                let is_new = params.get("is_new").and_then(|v| v.as_bool()).unwrap_or(false);
                if is_new {
                    overrides.settle_for_new_profile(&base);
                }
                // What the pickers may offer for this machine, answered with the
                // preview so the dialog never lists a value for the wrong OS.
                let options = fury_shared::overrides::options_for(&base, &catalogue);
                // An override that makes an impossible machine is shown, not
                // hidden: the preview falls back to the persona as it is and
                // lists the problems, and Save stays disabled on them.
                let (mut persona, override_problems) = match overrides.apply(&base, &catalogue) {
                    Ok(p) => (p, Vec::new()),
                    Err(errs) => (base.clone(), errs),
                };
                crate::personas::fit_to_host(&mut persona, (&overrides).into());
                let seed = params.get("fp_seed").and_then(|v| v.as_i64()).unwrap_or(1);
                let languages: Vec<String> = params
                    .get("languages")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_else(|| vec!["en-US".into(), "en".into()]);
                let mut ctx = fury_shared::persona::ProfileContext {
                    timezone: params
                        .get("timezone")
                        .and_then(|v| v.as_str())
                        .unwrap_or("UTC")
                        .to_string(),
                    // The preview is what the profile WILL claim, so it resolves
                    // the UI locale exactly as the launch does. A preview that
                    // showed a different locale from the launch would be worse
                    // than no preview: it is read as a check that passed.
                    ui_locale: fury_shared::locale::ui_locale_for(
                        languages.first().map(|s| s.as_str()),
                    ),
                    // The preview has no proxy to ask, so it cannot know where
                    // the profile will come out. Showing a position here would
                    // be showing one the launch may not use.
                    geolocation: None,
                    languages,
                    chrome_major: crate::CHROME_MAJOR,
                    chrome_full_version: crate::CHROME_FULL_VERSION.to_string(),
                };

                overrides.apply_context(&mut ctx);

                let mut problems: Vec<String> = persona
                    .validate()
                    .err()
                    .map(|errs| errs.iter().map(|e| e.to_string()).collect())
                    .unwrap_or_default();
                problems.extend(override_problems);

                let mut cfg = persona.derive_core_config(seed.max(1) as u64, &ctx);
                overrides.apply_config(&mut cfg);
                let get = |path: &str| -> serde_json::Value {
                    path.split('.')
                        .try_fold(&cfg, |n, part| n.get(part))
                        .cloned()
                        .unwrap_or(serde_json::Value::Null)
                };
                let real_screen = get("screen.size").as_str() == Some("real");

                // The raw value is what sites read and stays as it is; on
                // Windows it is not the release (7.0.0 is Windows 10 1809),
                // so the release is named beside it. "Windows 7.0.0" alone
                // read as a bug (13.10.2026).
                let client_hints = {
                    let platform = get("clientHints.platform").as_str().unwrap_or("").to_string();
                    let version = get("clientHints.platformVersion").as_str().unwrap_or("").to_string();
                    let release = if platform == "Windows" {
                        fury_shared::persona::windows_release_name(&version)
                            .map(|r| format!(" ({r})"))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    format!(
                        "{platform} {version}{release} · {} · {}-bit",
                        get("clientHints.architecture").as_str().unwrap_or(""),
                        get("clientHints.bitness").as_str().unwrap_or("")
                    )
                };
                Ok(json!({
                    "user_agent": get("navigator.userAgent"),
                    "platform": get("navigator.platform"),
                    "languages": get("navigator.languages"),
                    "timezone": get("locale.timezone"),
                    "hardware_concurrency": get("navigator.hardwareConcurrency"),
                    "device_memory": get("navigator.deviceMemory"),
                    // Null when the profile reports the monitor it runs on
                    // (overrides::MONITOR_KEYS): the panel says so instead of
                    // showing the persona's size, which nothing reports.
                    "screen": (!real_screen).then(|| format!(
                        "{}×{}",
                        get("screen.width").as_i64().unwrap_or(0),
                        get("screen.height").as_i64().unwrap_or(0)
                    )),
                    "gpu_vendor": get("gpu.webglParams.UNMASKED_VENDOR_WEBGL"),
                    "gpu_renderer": get("gpu.webglParams.UNMASKED_RENDERER_WEBGL"),
                    "client_hints_platform": get("clientHints.platform"),
                    // The rest of what a page can read, so the panel shows
                    // what the persona claims rather than a tenth of it. A
                    // competitor lists 25 rows here; ours were 10, and a
                    // reader concluded there were 10 things spoofed (docs/12,
                    // audit of 12.09.2026).
                    "chrome_version": get("clientHints.fullVersion"),
                    "client_hints": client_hints,
                    "avail": (!real_screen).then(|| format!(
                        "{}×{}",
                        get("screen.availWidth").as_i64().unwrap_or(0),
                        get("screen.availHeight").as_i64().unwrap_or(0)
                    )),
                    "device_pixel_ratio": get("screen.devicePixelRatio"),
                    "color_depth": get("screen.colorDepth"),
                    "max_touch_points": get("navigator.maxTouchPoints"),
                    "webgpu": match (get("gpu.webgpu.vendor").as_str(), get("gpu.webgpu.architecture").as_str()) {
                        (Some(v), Some(a)) => serde_json::Value::String(format!("{v} · {a}")),
                        _ => serde_json::Value::Null,
                    },
                    "webgl_extensions": get("gpu.webglExtensions").as_array().map(|a| a.len()).unwrap_or(0),
                    "audio_sample_rate": get("audio.sampleRate"),
                    "voices": get("speech.voices").as_array().map(|a| a.len()),
                    "media_devices": match get("mediaDevices") {
                        serde_json::Value::Null => serde_json::Value::Null,
                        m => serde_json::Value::String(format!(
                            "{} mic · {} cam · {} out",
                            m.get("audioInputCount").and_then(|v| v.as_u64()).unwrap_or(0),
                            m.get("videoInputCount").and_then(|v| v.as_u64()).unwrap_or(0),
                            m.get("audioOutputCount").and_then(|v| v.as_u64()).unwrap_or(0)
                        )),
                    },
                    "ui_locale": get("locale.locale"),
                    "webrtc": get("webrtc.ipHandlingPolicy"),
                    "js_heap_gb": get("engine.jsHeapSizeLimit").as_f64().map(|b| (b / 1073741824.0 * 10.0).round() / 10.0),
                    "persona_source": persona.source,
                    "persona_weight": persona.weight,
                    "fonts": get("fonts").as_array().map(|a| a.len()).unwrap_or(0),
                    // Named individually rather than as one "noise: on": these
                    // are independent streams, and a profile with canvas noise
                    // off is a materially different thing from one with it on.
                    "noise": {
                        "canvas": !get("noise.canvasSeed").is_null(),
                        "audio": !get("noise.audioSeed").is_null(),
                        "client_rects": !get("noise.clientRectsSeed").is_null(),
                    },
                    "problems": problems,
                    "options": options,
                    // A Mac persona on a Mac names this Mac's chip whatever is
                    // picked (issue #56), so the dialog says so instead of
                    // offering a card the launch would not claim.
                    "host_chip": (base.os.name == "macOS").then(crate::personas::host_chip).flatten(),
                    "geolocation": get("geolocation"),
                    // The persona's own values, so a picker can say what
                    // "as the machine has it" means.
                    "base": {
                        "screen": [base.screen.width, base.screen.height],
                        "device_pixel_ratio": base.screen.device_pixel_ratio,
                        "cores": base.cpu.cores,
                        "memory_gb": if is_new { overrides.memory_gb.unwrap_or(base.memory_gb) } else { base.memory_gb },
                        "gpu": base.gpu.webgl_renderer,
                    },
                }))
            }

            // The folder a bare file name in the export field goes to, so the
            // field can show the whole path before anything is written.
            "projects.export_dir" => Ok(json!({
                "dir": crate::transfer::default_dir().map(|d| d.display().to_string()),
                "sep": std::path::MAIN_SEPARATOR.to_string(),
            })),

            "projects.export" => {
                let id = str_param(&params, "id")?;
                let dest = crate::transfer::user_file_path(&str_param(&params, "path")?)?;
                let passphrase = str_param(&params, "passphrase")?;
                let with_data = params
                    .get("with_data")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

                // Nothing may be open: a browser writes its cookie jar on its
                // own schedule, so exporting a running profile copies a
                // half-written database that restores as a logged-out account.
                {
                    let running = self.running.lock().await;
                    let live = self.store.profiles(Some(&id)).await?;
                    if live.iter().any(|p| running.contains_key(&p.id)) {
                        anyhow::bail!(
                            "close the profiles in this project first — a browser writes its \
                             cookies on its own schedule, and copying them while it runs \
                             produces a profile that restores logged out"
                        );
                    }
                }

                let _bar = self.transfer.begin()?;
                let core_for = |p: &Profile| self.export_core(p);
                let bytes = Box::pin(crate::transfer::export_project(
                    &self.store, &id, &dest, &passphrase, with_data, paths::profile_dir, &core_for, &self.transfer,
                ))
                .await?;
                Ok(json!({ "path": dest.display().to_string(), "bytes": bytes }))
            }

            // The profiles ticked in the list, into one file.
            "profiles.export" => {
                let ids: Vec<String> = serde_json::from_value(params.get("ids").cloned().unwrap_or_default())
                    .map_err(|_| anyhow::anyhow!("ids is a list of profile ids"))?;
                let dest = crate::transfer::user_file_path(&str_param(&params, "path")?)?;
                let passphrase = str_param(&params, "passphrase")?;
                let with_data = params.get("with_data").and_then(|v| v.as_bool()).unwrap_or(true);
                {
                    let running = self.running.lock().await;
                    if ids.iter().any(|id| running.contains_key(id)) {
                        anyhow::bail!(
                            "close the chosen profiles first — a browser writes its cookies on \
                             its own schedule, and copying them while it runs produces a profile \
                             that restores logged out"
                        );
                    }
                }
                let _bar = self.transfer.begin()?;
                let core_for = |p: &Profile| self.export_core(p);
                let bytes = Box::pin(crate::transfer::export_selected(
                    &self.store, &ids, &dest, &passphrase, with_data, paths::profile_dir, &core_for, &self.transfer,
                ))
                .await?;
                Ok(json!({ "path": dest.display().to_string(), "bytes": bytes }))
            }

            // Automatic backups (backup.rs): what is set, and how it goes.
            "backup.status" => self.backup_status().await,

            "backup.set" => {
                let num = |k: &str, or: u32| params.get(k).and_then(|v| v.as_u64()).map_or(or, |n| n.min(100_000) as u32);
                {
                    let mut b = self.backup.lock().await;
                    let dir = params.get("dir").and_then(|v| v.as_str()).filter(|d| !d.trim().is_empty());
                    let dir = dir.map_or_else(|| b.dir.clone(), str::to_string);
                    let (hours, keep) = (num("hours", b.hours), num("keep", b.keep));
                    let enabled = params.get("enabled").and_then(|v| v.as_bool()).unwrap_or(b.enabled);
                    let phrase = params.get("passphrase").and_then(|v| v.as_str());
                    b.set(self.store.vault(), enabled, hours, keep, &dir, phrase)?;
                }
                self.backup_wake.notify_one();
                self.backup_status().await
            }

            // Every closed profile now, whatever the clock says.
            "backup.run" => {
                {
                    let mut b = self.backup.lock().await;
                    if b.passphrase.is_none() {
                        anyhow::bail!("choose a passphrase for the backups first");
                    }
                    b.now_wanted = true;
                }
                self.backup_wake.notify_one();
                self.backup_status().await
            }

            // How far the export or import has got; null when none runs.
            "projects.progress" => Ok(json!({ "percent": self.transfer.percent() })),

            // Every project at once, one file each, into a folder: the backup
            // before an update or a move (transfer::export_all says why a
            // folder). Refused while anything runs, for the reason above.
            "projects.export_all" => {
                let dir = crate::transfer::user_file_path(&str_param(&params, "path")?)?;
                let passphrase = str_param(&params, "passphrase")?;
                let with_data = params
                    .get("with_data")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if !self.running.lock().await.is_empty() {
                    anyhow::bail!(
                        "close every open profile first — a browser writes its cookies on its \
                         own schedule, and copying them while it runs produces a profile that \
                         restores logged out"
                    );
                }
                let _bar = self.transfer.begin()?;
                let core_for = |p: &Profile| self.export_core(p);
                let files = Box::pin(crate::transfer::export_all(
                    &self.store, &dir, &passphrase, with_data, paths::profile_dir, &core_for, &self.transfer,
                ))
                .await?;
                Ok(json!({
                    "path": dir.display().to_string(),
                    "projects": files.len(),
                    "profiles": files.iter().map(|f| f.profiles).sum::<usize>(),
                    "bytes": files.iter().map(|f| f.bytes).sum::<u64>(),
                    "files": files,
                }))
            }

            // A file is one project; a folder is what "export all" wrote, and
            // every file in it comes back.
            "projects.import" => {
                let src = crate::transfer::user_file_path(&str_param(&params, "path")?)?;
                let passphrase = str_param(&params, "passphrase")?;
                let _bar = self.transfer.begin()?;
                // Over the profiles already here instead of beside them.
                if params.get("replace").and_then(|v| v.as_bool()) == Some(true) {
                    let hold = |id: String| -> std::pin::Pin<
                        Box<dyn std::future::Future<Output = Option<Box<dyn Send>>> + Send + '_>,
                    > { Box::pin(async move { self.hold_closed(&id).await.map(|h| Box::new(h) as Box<dyn Send>) }) };
                    let got = Box::pin(crate::transfer::import_over(
                        &self.store, &src, &passphrase, paths::profile_dir, &hold, &self.transfer,
                    ))
                    .await?;
                    return Ok(serde_json::to_value(got)?);
                }
                if src.is_dir() {
                    let got = crate::transfer::import_dir(
                        &self.store, &src, &passphrase, paths::profile_dir, &self.transfer,
                    )
                    .await?;
                    return Ok(json!({
                        "project_id": got.first().map(|(id, _)| id.clone()),
                        "projects": got.len(),
                        "profiles": got.iter().map(|(_, n)| n).sum::<usize>(),
                    }));
                }
                let (project_id, count) = crate::transfer::import_project(
                    &self.store, &src, &passphrase, paths::profile_dir, &self.transfer,
                )
                .await?;
                Ok(json!({ "project_id": project_id, "projects": 1, "profiles": count }))
            }

            // Seal a profile into a bundle, and open one back.
            //
            // Here before sync needs it, and reachable on its own, because the
            // encryption is the part that has to be right: a sync layer built
            // on top of an untested seal would be discovered wrong by a server
            // holding readable cookies.
            // Cookies out, and cookies in.
            //
            // Both go through the browser rather than through its SQLite file —
            // see cookies.rs for why the file is not readable out-of-browser on
            // Windows at all, and why a badly written row costs a whole site's
            // session rather than one cookie.
            //
            // A closed profile is opened for the exchange and closed again.
            // Deliberately the ordinary launch and the ordinary stop, not a
            // quiet side path: in team mode the launch pulls the bundle and
            // takes the lock, and the stop packs and pushes. An import that
            // spawned its own browser would skip all four, and the cookies
            // would be on this machine and nowhere else.
            "profile.cookies.export" | "profile.cookies.import" => {
                let id = str_param(&params, "id")?;
                let importing = method.ends_with("import");

                let incoming: Vec<serde_json::Value> = if importing {
                    let raw = params
                        .get("cookies")
                        .ok_or_else(|| anyhow::anyhow!("missing parameter \"cookies\""))?;
                    serde_json::from_value(raw.clone())
                        .map_err(|e| anyhow::anyhow!("cookies must be a JSON array: {e}"))?
                } else {
                    Vec::new()
                };

                let open = self
                    .running
                    .lock()
                    .await
                    .get(&id)
                    .and_then(|r| r.ws_endpoint.clone());

                let (ws, opened_here) = match open {
                    Some(ws) => (ws, false),
                    None => {
                        if self.running.lock().await.contains_key(&id) {
                            anyhow::bail!(
                                "this profile is open without a debugging port, so its cookies \
                                 cannot be reached. Close it and try again, or launch it with \
                                 CDP enabled"
                            );
                        }
                        let out = self.launch(&id, None, None, None, None, true, false, false).await?;
                        let ws = out
                            .get("ws_endpoint")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "the browser started but never wrote a debugging endpoint, so \
                                     there is nothing to read cookies through"
                                )
                            })?;
                        (ws, true)
                    }
                };

                let result = if importing {
                    crate::cookies::import(&ws, &incoming).await.map(|r| {
                        json!({
                            "imported": r.accepted,
                            // Named rather than buried: a session cookie does
                            // not survive the profile closing, and this call
                            // closes it.
                            "session_only": r.session_only,
                            "skipped": r.skipped,
                        })
                    })
                } else {
                    crate::cookies::export(&ws)
                        .await
                        .map(|c| json!({ "cookies": c }))
                };

                // Closed whatever happened. A browser left running because the
                // import failed is a locked profile nobody else can open, and
                // the operator has no reason to know it is there.
                if opened_here {
                    if let Err(e) = self.stop(&id).await {
                        tracing::warn!(error = %e, "could not close the profile after a cookie exchange");
                    }
                }
                result
            }

            "profile.pack" => {
                let id = str_param(&params, "id")?;
                {
                    let running = self.running.lock().await;
                    if running.contains_key(&id) {
                        anyhow::bail!(
                            "close the profile first — a browser writes its cookie jar on its \
                             own schedule, and a bundle taken mid-run restores logged out"
                        );
                    }
                }
                let sealed = crate::bundle::pack(
                    &paths::profile_dir(&id),
                    &crate::bundle::Sealer::Machine(self.store.vault()),
                )?;
                let out = paths::data_dir().join("bundles");
                std::fs::create_dir_all(&out)?;
                let path = out.join(format!("{id}.bundle"));
                std::fs::write(&path, &sealed.bytes)?;
                Ok(json!({
                    "path": path.display().to_string(),
                    "bytes": sealed.bytes.len(),
                    "sha256": sealed.sha256,
                    "wrapped_key": sealed.wrapped_key,
                }))
            }

            // Send a profile that lives on this machine to a team server.
            //
            // The half only the agent can do. A local profile's browser data is
            // sealed under the MACHINE key -- deliberately, nothing else needs
            // to open it -- and a copy on the server has to be sealed under the
            // key derived from the organisation key, or the colleague it was
            // uploaded for cannot open it. Both keys are here and in no other
            // process: the machine key never leaves the vault, and the shell
            // hands down the one profile subkey rather than the organisation
            // key it came from.
            //
            // The profile must be closed, for the same reason profile.pack
            // insists: a browser writes its cookie jar on its own schedule, and
            // a bundle taken mid-run restores logged out.
            "profile.uploadTo" => {
                let id = str_param(&params, "id")?;
                let remote_id = str_param(&params, "remote_id")?;
                let key_hex = str_param(&params, "key")?;
                let lock_token = str_param(&params, "lock_token")?;
                let server = crate::sync::Server {
                    url: str_param(&params, "url")?,
                    token: str_param(&params, "token")?,
                };

                {
                    let running = self.running.lock().await;
                    if running.contains_key(&id) {
                        anyhow::bail!(
                            "close the profile first — a browser writes its cookie jar on its \
                             own schedule, and a bundle taken mid-run restores logged out"
                        );
                    }
                }

                let mut key = [0u8; 32];
                let raw = (0..key_hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map_err(|_| anyhow::anyhow!("the profile key is not hex"))?;
                if raw.len() != 32 {
                    anyhow::bail!("the profile key is not 32 bytes");
                }
                key.copy_from_slice(&raw);

                // The cookies first. They are under this machine's key, and
                // packed as they are they would arrive unreadable, which the
                // colleague's browser answers by deleting them. See rekey.rs.
                //
                // Refused when it cannot be done, not sent anyway: a profile
                // that stays here intact can be sent tomorrow, and one that
                // arrived signed out has already been saved that way.
                let dir = paths::profile_dir(&id);
                // A profile imported from a project export keeps its cookies
                // under a key of its own (#67). Those rows are not machine-bound,
                // but the team's browser cannot read them either.
                let own_key = self.store.local_cookie_key(&id).await?;
                let rekeyed = match crate::rekey::jar(&dir) {
                    Some(jar)
                        if own_key.is_some()
                            || crate::rekey::census(&dir.join(&jar)).await?.machine_bound > 0 =>
                    {
                        let profile = self
                            .store
                            .profile(&id)
                            .await?
                            .ok_or_else(|| anyhow::anyhow!("no such profile"))?;
                        let (config, ui_locale) = quiet_config(&profile)?;
                        let binary = self.core().ok_or_else(|| {
                            anyhow::anyhow!(
                                "this profile's cookies have to be converted before they can \
                                 leave this machine, and that needs the browser, which is not \
                                 installed. Download it and send the profile again"
                            )
                        })?;
                        let core = crate::rekey::Core {
                            binary: &binary,
                            config: &config,
                            ui_locale: &ui_locale,
                        };
                        Box::pin(crate::rekey::rekey_from(
                            &dir,
                            &core,
                            own_key,
                            fury_shared::keys::os_crypt_key(&key, &remote_id),
                        ))
                        .await
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "the profile was not sent: its cookies could not be converted \
                                 for the team ({e:#}). Nothing was changed on this machine"
                            )
                        })?
                    }
                    _ => None,
                };
                let swaps = rekeyed.as_ref().map(|r| r.swaps(&dir)).unwrap_or_default();

                let sealed = crate::bundle::pack_with(
                    &dir,
                    &crate::bundle::Sealer::Shared {
                        key,
                        vault: Some(self.store.vault()),
                    },
                    &swaps,
                )?;

                // base_version 0: this profile has never been on that server,
                // so there is no version to be behind. A conflict here would
                // mean somebody else uploaded to the same fresh id, which is
                // worth failing on rather than overwriting.
                let version = server
                    .push_bundle(&remote_id, &sealed.bytes, &sealed.wrapped_key, &sealed.sha256, 0, &lock_token, None)
                    .await?;

                Ok(json!({
                    "bytes": sealed.bytes.len(),
                    "version": version,
                    "cookies_converted": rekeyed.as_ref().map(|r| r.read - r.refused),
                    "cookies_refused": rekeyed.as_ref().map(|r| r.refused),
                }))
            }

            // A team profile made into one of this machine's: see
            // `take_from_team`, which says why it is not inline.
            "profile.takeFromTeam" => self.take_from_team(params).await,

            "profile.unpack" => {
                let id = str_param(&params, "id")?;
                let path = std::path::PathBuf::from(str_param(&params, "path")?);
                let wrapped_key = str_param(&params, "wrapped_key")?;
                let files = crate::bundle::unpack(
                    &std::fs::read(&path)?,
                    &wrapped_key,
                    &crate::bundle::Sealer::Machine(self.store.vault()),
                    &paths::profile_dir(&id),
                )?;
                Ok(json!({ "files": files }))
            }

            "profiles.trash" => {
                // Carries `running: false` explicitly. Nothing in the trash can
                // be open, but the shell reads one shape for both listings, and
                // a field that is merely usually absent is a field that breaks
                // something later.
                let rows = self.store.deleted_profiles().await?;
                let out: Vec<serde_json::Value> = rows
                    .into_iter()
                    .map(|p| {
                        let mut v = serde_json::to_value(&p).unwrap_or_default();
                        v["running"] = json!(false);
                        v
                    })
                    .collect();
                Ok(serde_json::to_value(out)?)
            }
            "profiles.restore" => {
                self.store.restore_profile(&str_param(&params, "id")?).await?;
                Ok(json!({}))
            }
            "profiles.purge" => {
                let id = str_param(&params, "id")?;
                // Chromium holds the directory while it runs; see profiles.trim.
                if self.running.lock().await.contains_key(&id) {
                    anyhow::bail!("the profile is open; close it first");
                }
                self.store.purge_profile(&id, &paths::profile_dir(&id)).await?;
                Ok(json!({}))
            }

            "profile.launch" => {
                let server: Option<crate::sync::Server> = params
                    .get("server")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok());
                let lock_token = params
                    .get("lock_token")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                // Present for a team profile, whose record lives on the
                // server rather than in this machine's store.
                let inline: Option<Profile> = params
                    .get("profile")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?;
                // Hex, because it is a key and hex is what the rest of this
                // protocol uses for one. Absent means "use this machine's
                // vault", which is what a local profile wants.
                let team = key_param(&params, "profile_key")?
                    .map(|profile_key| -> anyhow::Result<TeamKeys> {
                        Ok(TeamKeys {
                            profile_key,
                            // From a shell older than carried cookie keys: the
                            // derivation it would have made, which is right until
                            // the organisation's first rotation.
                            cookie_key: key_param(&params, "cookie_key")?,
                            key_generation: params
                                .get("key_generation")
                                .and_then(|v| v.as_i64())
                                .map(|g| g as i32),
                        })
                    })
                    .transpose()?;
                // Off unless asked for. A debugging port nobody requested is a
                // way into the browser nobody is watching.
                let cdp = params.get("cdp").and_then(|v| v.as_bool()).unwrap_or(false);
                let background = params.get("background").and_then(|v| v.as_bool()).unwrap_or(false);
                // No window at all, for scripts running many profiles at once
                // (tester, 07.12.2026: 5-10 windows load the GPU, and a
                // minimized one is throttled). Measured against the checkers
                // before it was offered: see launcher.rs `headless`.
                let headless = params.get("headless").and_then(|v| v.as_bool()).unwrap_or(false);
                self.launch(
                    &str_param(&params, "id")?,
                    server,
                    lock_token,
                    inline,
                    team,
                    cdp,
                    background,
                    headless,
                )
                .await
            }
            "profile.stop" => self.stop(&str_param(&params, "id")?).await,

            // The page of an open profile, for an assistant over MCP. See
            // browse.rs. Only a profile this agent opened with the debugging
            // port has one to drive; anything else is refused with a reason
            // the assistant can act on.
            "page.navigate" | "page.read" | "page.click" | "page.type" | "page.press" | "page.scroll"
            | "page.upload" | "page.screenshot" => {
                let id = str_param(&params, "id")?;
                let ws = {
                    let mut running = self.running.lock().await;
                    // A browser that has gone is not open, and its entry stays
                    // for the reaper to tear down (see profiles.list).
                    let alive = running
                        .get_mut(&id)
                        .is_some_and(|entry| matches!(entry.child.try_wait(), Ok(None)));
                    match running.get(&id).filter(|_| alive) {
                        None => {
                            return Err(Coded {
                                code: "err.pageNotOpen",
                                message: "this profile is not open. Start it with fury_start_profile first".into(),
                            }
                            .into())
                        }
                        Some(r) => (r.ws_endpoint.clone(), r.background),
                    }
                };
                let (ws, background) = ws;
                let Some(ws) = ws else {
                    return Err(Coded {
                        code: "err.pageNoCdp",
                        message: "this profile was opened without the automation port (from the Fury window, \
                                  for instance), so its page cannot be driven. Close it with fury_stop_profile \
                                  and start it again with fury_start_profile"
                            .into(),
                    }
                    .into());
                };
                crate::browse::dispatch(method, &ws, &params, background).await
            }

            "credentials.list" => {
                let profile_id = str_param(&params, "profile_id")?;
                Ok(serde_json::to_value(self.store.credentials(&profile_id).await?)?)
            }
            "credentials.upsert" => {
                let c: crate::store::Credential = serde_json::from_value(params)?;
                Ok(json!({ "id": self.store.upsert_credential(&c).await? }))
            }
            "credentials.delete" => {
                self.store.delete_credential(&str_param(&params, "id")?).await?;
                Ok(json!({ "deleted": true }))
            }

            // The code for one login, now.
            //
            // Generated here rather than in the shell, and the seed never
            // leaves this process: the webview is a browser engine, and a
            // secret that reaches it is a secret in a heap somebody can dump.
            // The shell receives six digits and how long they last.
            "credentials.code" => {
                let id = str_param(&params, "id")?;
                let profile_id = str_param(&params, "profile_id")?;
                let cred = self
                    .store
                    .credentials(&profile_id)
                    .await?
                    .into_iter()
                    .find(|c| c.id == id)
                    .ok_or_else(|| anyhow::anyhow!("no such login"))?;
                let raw = cred
                    .totp
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("this login has no two-factor seed"))?;
                let totp = fury_shared::totp::Totp::parse(raw)?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Ok(json!({
                    "code": totp.code_at(now),
                    "seconds_remaining": totp.seconds_remaining(now),
                    // The next one as well. An operator watching two seconds
                    // tick down does not have to wait to know what to paste,
                    // and a code handed over with two seconds left is a login
                    // that fails for a reason nobody blames on the clock.
                    "next": totp.code_at(now + totp.seconds_remaining(now)),
                }))
            }

            other => anyhow::bail!("unknown method {other:?}"),
        }
    }

    /// Ask a proxy where its traffic comes out.
    ///
    /// The same request the operator's "where does it come out?" button makes,
    /// so a launch and a check can never disagree about an exit.
    ///
    /// `url` is absent for a profile opening with no proxy. The question is the
    /// same one and the answer is this machine — asked directly, because there
    /// is nothing in between.
    async fn resolve_exit(
        upstream: Option<crate::relay::Upstream>,
        checker_url: Option<&str>,
    ) -> anyhow::Result<ExitFacts> {
        let checker = crate::geoip::checker(checker_url);

        // Through the relay, as the profile's own traffic and the check go:
        // see `relay::via`. Held in `via` until the body is read.
        let timeout = std::time::Duration::from_secs(15);
        let via = match upstream {
            Some(u) => Some(crate::relay::via(u, timeout).await?),
            None => None,
        };
        let direct;
        let client = match &via {
            Some(v) => v.client(),
            // Explicit rather than merely absent: reqwest reads the system
            // proxy environment by default, and a profile told to go out
            // without a proxy must not pick one up from a shell variable.
            None => {
                direct = reqwest::Client::builder().timeout(timeout).no_proxy().build()?;
                &direct
            }
        };

        let res = client.get(&checker.endpoint).send().await?;
        let status = res.status().as_u16();
        let text = res.text().await?;
        // An answer with no IP is an error here, not empty facts: the caller
        // keeps the exit it remembered rather than recording blanks over it
        // (issue 39).
        let (body, _) = crate::geoip::exit_ip(status, &text)?;
        // `loc` is "lat,lng" and was being thrown away. It comes from the same
        // request as the timezone and describes the same place, which is exactly
        // the property geolocation needs: a profile whose clock follows Berlin
        // while its position follows the host machine is the contradiction the
        // timezone work existed to remove, one field over.
        //
        // Same overlay as `proxies.check` so a launch and a check can never
        // disagree about an exit. A database that will not open, or has no
        // record for this exit, does not throw away the checker's answer,
        // which is already in hand: the launch carries on with that and the
        // log says why the file was not used. (The check button, by contrast,
        // reports a failing file the operator named, because that is where
        // they are looking at the path.)
        let exit = crate::geoip::overlay(&body, &checker);
        if let Some(e) = &exit.db_error {
            tracing::warn!(error = %e, "the GeoIP database was not used for this launch");
        }
        Ok(ExitFacts {
            ip: exit.ip,
            country: exit.country,
            timezone: exit.timezone,
            location: exit.location,
        })
    }

    /// Refuse to use a saved proxy whose password does not open. Without it the
    /// browser came up, the proxy answered 407 and every page failed: "the
    /// internet does not work in the profiles" (23.12.2026).
    async fn password_opens(&self, proxy_id: &str) -> anyhow::Result<()> {
        if self.store.proxy_password_locked(proxy_id).await? {
            return Err(Coded {
                code: "err.proxyLocked",
                message: "the saved password of this proxy cannot be read on this computer, so it was not used. \
                          The Proxies section says why; pasting the proxy again with its password repairs it"
                    .into(),
            }
            .into());
        }
        Ok(())
    }

    async fn launch(
        &self,
        profile_id: &str,
        server: Option<crate::sync::Server>,
        lock_token: Option<String>,
        inline: Option<Profile>,
        team: Option<TeamKeys>,
        cdp: bool,
        background: bool,
        headless: bool,
    ) -> anyhow::Result<serde_json::Value> {
        let profile_key = team.as_ref().map(|t| t.profile_key);
        let key_generation = team.as_ref().and_then(|t| t.key_generation);
        // The lock is renewed from here, before the exit check and the bundle
        // pull, either of which can take longer than the lock lives. Aborted by
        // the guard if the launch fails, so a lock is never kept alive for a
        // browser that did not start. See sync::keep_alive.
        struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }
        let mut heartbeat_guard = AbortOnDrop(match (server.as_ref(), lock_token.as_ref()) {
            (Some(srv), Some(token)) => Some(crate::sync::keep_alive(
                srv.clone(),
                profile_id.to_string(),
                token.clone(),
            )),
            _ => None,
        });
        // Held to the end of this function: by then the browser is in
        // `running`, or the launch failed and the profile is free again.
        let (closed_unseen, _opening) = {
            let mut running = self.running.lock().await;
            let closed_unseen = match running.get_mut(profile_id) {
                // try_wait rather than a stored flag: the browser may have been
                // closed from its own window, and reporting it as open would
                // leave the operator with a profile they cannot start.
                Some(existing) => {
                    if existing.child.try_wait()?.is_none() {
                        anyhow::bail!("this profile is already open");
                    }
                    true
                }
                None => false,
            };
            // The same sentence: to whoever clicked twice, it is open.
            let opening = Opening::take(&self.opening, profile_id).ok_or_else(|| {
                if Arc::strong_count(&self.installs) > 1 {
                    anyhow::anyhow!(
                        "this profile is already open, or an extension is being added to it; \
                         try again in a moment"
                    )
                } else {
                    anyhow::anyhow!("this profile is already open")
                }
            })?;
            (closed_unseen, opening)
        };
        // Closed from its own window and not yet reaped. The whole teardown,
        // not just the relay: this used to abort the relay and drop the entry,
        // so a team profile reopened within two seconds of closing never
        // pushed the session it had just finished.
        if closed_unseen {
            if let Err(e) = self.stop(profile_id).await {
                tracing::warn!(profile = %profile_id, error = format!("{e:#}"), "could not tidy up after it");
            }
        }

        // A team profile does not exist in this machine's store — it lives on
        // the server, and the shell has already fetched it, opened the proxy
        // credentials with the organisation key, and handed the result down.
        //
        // The shell does that unsealing, not the agent, and deliberately: the
        // organisation key opens every proxy and every profile in the team, and
        // this is the process that runs a browser executing other people's
        // JavaScript all day. It gets the one profile it was asked for.
        let from_server = inline.is_some();
        let profile = match inline {
            Some(p) => p,
            None => self
                .store
                .profile(profile_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no such profile"))?,
        };

        // A profile with no proxy is refused, unless its owner has said in as
        // many words that this one may open without.
        //
        // The refusal is the default and stays the default — everything the
        // core does goes through the proxy, and without one it goes out through
        // this machine — but it was absolute, and that made the application
        // useless for the ordinary cases that have no account to protect:
        // reading documentation, testing a fingerprint, filling the profile in
        // before its proxy has been bought.
        //
        // `from_server` is checked as well as the flag. A team profile's row
        // lives on the server, which refuses to hand out a launch spec with no
        // proxy at all, and a flag arriving inline could otherwise be set by
        // anything that could reach this socket.
        let proxy = profile.proxy.as_ref();
        if proxy.is_none() && (from_server || !profile.allow_no_proxy) {
            return Err(Coded {
                // Two codes for one sentence, because what to do next differs:
                // a profile of this machine's can be given the permission in
                // its own settings, and a team one cannot be given it at all.
                code: if from_server { "err.noProxyTeam" } else { "err.noProxy" },
                message: "this profile has no proxy. Everything the core does goes through one, \
                          so launching without it would send traffic from this machine's own \
                          address"
                    .into(),
            }
            .into());
        }

        if let (false, Some(p)) = (from_server, proxy) {
            self.password_opens(&p.id).await?;
        }

        let core = self.core().ok_or_else(|| {
            // The reason matters more than the fact. "No core" with a stale
            // FURY_CORE set reads as "you never installed one", and the person
            // goes and installs a second copy that is also not used.
            match crate::core_lookup_problem() {
                Some(why) => anyhow::anyhow!("no core binary: {why}"),
                None => anyhow::anyhow!(
                    "no core binary found. Install one with `fury-agent install-core <file>`, \
                     build it, or point FURY_CORE at one"
                ),
            }
        })?;

        // The persona as this profile presents it, with anything the operator
        // pinned by hand applied and the whole re-validated: an override that
        // makes an impossible machine is refused here exactly like a bad
        // catalogue entry, not launched.
        let persona = crate::personas::load(&profile.persona_id)?;
        let mut persona = profile
            .overrides
            .apply(&persona, &crate::personas::all())
            .map_err(|errs| {
                anyhow::anyhow!(
                    "the machine settings of this profile describe a machine that does not exist:\n  {}",
                    errs.join("\n  ")
                )
            })?;
        crate::personas::fit_to_host(&mut persona, (&profile.overrides).into());
        if let Err(errs) = persona.validate() {
            anyhow::bail!(
                "persona {} is inconsistent and would stand out:\n  {}",
                persona.id,
                errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n  ")
            );
        }

        let upstream = match proxy {
            // The persona's OS goes with it: through WireGuard the site's view
            // of this machine's TCP is ours to make, and it has to be the same
            // machine the User-Agent describes (`syn_shape`).
            Some(p) => crate::parse_upstream(&p.url())?
                .for_os(crate::syn_shape::Os::from_persona(&persona.os.name)),
            // Still through the relay: the blocklist, the start page and the
            // refusal to reach this machine's own services all live there, and
            // a browser pointed straight at the network would have none of them.
            None => {
                tracing::warn!(
                    profile = %profile.name,
                    "opening with no proxy: this profile is allowed to, and every site it \
                     visits sees this machine's own address"
                );
                crate::relay::Upstream::Direct
            }
        };
        // The profile's lists, unioned. Read at launch rather than held in
        // memory: a list edited between launches should take effect on the
        // next one without anything having to notice it changed.
        let blocked = {
            let mut all = load_blocklists(&profile.blocklists);
            // This machine's `@local` lists, whichever profile this is,
            // personal or team: what is reachable on the local network is a
            // fact about the machine, not about a profile. Only ever local
            // entries, so nothing here can loosen what follows.
            all.merge(load_local_lists());
            // The organisation's lists, by grant. Same parser, same merge rule
            // — a whitelist among them narrows, a blocklist subtracts — and
            // nothing the operator's own machine holds can loosen them.
            for l in &profile.inline_lists {
                all.merge(crate::blocklist::Blocklist::parse(&l.body));
            }
            std::sync::Arc::new(all)
        };
        // Kept for the exit lookup below, which has to leave the same way —
        // through WireGuard, the very same tunnel (`wg_stack::Shared`).
        let exit_upstream = proxy.map(|_| upstream.clone());
        let relay = crate::relay::Relay::new(upstream).blocking(blocked);
        let start_page = relay.start_url();
        let (relay_port, relay_task) = relay.serve(0).await?;
        // The detect-suite probe, on the relay's own loopback address rather
        // than on `fury.invalid`, and the difference is not cosmetic: loopback
        // is a potentially trustworthy origin, so the page is a secure context
        // and `navigator.deviceMemory`, `navigator.gpu`, `enumerateDevices()`
        // and service workers all exist in it — every one is absent on plain
        // http, which is why the start page shows "?" for memory. The browser
        // still reaches the address through the relay (`<-loopback>` removed
        // the bypass) and the relay recognises its own port. Same token as the
        // start page; see `Relay::route`.
        let probe_url = format!(
            "http://127.0.0.1:{relay_port}/{}/probe/",
            start_page.trim_end_matches('/').rsplit('/').next().unwrap_or_default()
        );

        // A profile that pins neither its timezone nor its languages follows its
        // exit for both, and both come out of one lookup.
        //
        // Claiming UTC while leaving through Berlin is the cheapest thing a
        // detector checks: one subtraction between
        // Intl.DateTimeFormat().resolvedOptions().timeZone and the geolocation
        // of the address the request came from. Announcing `en-US,en` from that
        // same Berlin exit is the same check one field over — Accept-Language
        // against the exit country — and it used to be hardcoded here.
        //
        // Asked for once. The stored answer is used when there is one; a second
        // in front of a launch is worth less than an account, but two seconds
        // for two questions with one answer is waste.
        let want_timezone = profile.timezone.is_none();
        let want_languages = profile.languages.is_none();
        let mut exit_country = proxy.and_then(|p| p.last_country.clone());
        let mut exit_timezone = proxy.and_then(|p| p.last_timezone.clone());
        let mut exit_location = proxy.and_then(|p| p.last_location.clone());
        // The address this launch leaves from, for patch 0071's srflx
        // candidate. Never the stored one: a rotating proxy's last answer is a
        // different address by the next launch, and a srflx candidate that
        // disagrees with the address the site's own server sees is a
        // contradiction any page can check -- worse than no candidate, which is
        // what the profile falls back to when the lookup fails.
        let mut exit_ip: Option<String> = None;

        // The position joins the same lookup: one round trip answers where the
        // exit is, what time it is there and what language it speaks, and asking
        // separately would let the three drift apart.
        //
        // Asked on every launch through a proxy since 0071 (13.11.2026), for
        // the address above; before, a launch with all three stored skipped it.
        if proxy.is_some()
            || (want_timezone && exit_timezone.is_none())
            || (want_languages && exit_country.is_none())
            || exit_location.is_none()
        {
            // With no proxy the question is still worth asking, and the answer
            // is this machine. A profile that follows its exit and then claims
            // UTC from a Warsaw address is the contradiction all of this exists
            // to avoid, and it does not stop being one because the address is
            // the operator's own. The request goes out directly — which is
            // where every request from this profile is about to go anyway.
            let exit_started = std::time::Instant::now();
            let resolved = Self::resolve_exit(
                exit_upstream.clone(),
                proxy.and_then(|p| p.checker_url.as_deref()),
            )
            .await;
            let exit_ms = exit_started.elapsed().as_millis() as u64;
            match resolved {
                Ok(facts) => {
                    // Remembered against the proxy row, when there is one.
                    // Nothing to remember it against otherwise, and this
                    // machine's address is not a thing to cache: it changes
                    // with the network the laptop is on.
                    if let Some(px) = proxy {
                        let _ = self
                            .store
                            .record_exit(
                                &px.id,
                                facts.ip.as_deref(),
                                facts.country.as_deref(),
                                facts.timezone.as_deref(),
                                facts.location.as_deref(),
                            )
                            .await;
                    }
                    // Only overwrite with an answer. A checker that returns a
                    // timezone and no country must not blank a country we
                    // already had.
                    exit_ip = facts.ip.clone();
                    exit_country = facts.country.or(exit_country);
                    exit_timezone = facts.timezone.or(exit_timezone);
                    exit_location = facts.location.or(exit_location);
                }
                Err(e) => {
                    tracing::warn!(error = format!("{e:#}"), exit_ms, "could not resolve the proxy exit");
                }
            }
        }

        let timezone = profile.timezone.clone().unwrap_or_else(|| {
            // UTC only when the exit could not be reached at all. It is a guess,
            // and the log says so rather than letting a launch look like it
            // followed something.
            exit_timezone.clone().unwrap_or_else(|| {
                tracing::warn!(
                    profile = %profile.name,
                    "launching with UTC: this profile follows its exit and the exit did not answer"
                );
                "UTC".into()
            })
        });

        // What a Chrome installed in that country would say. Not our opinion of
        // it: `fury_shared::locale` is generated from Chromium's own shipped
        // locales and its own IDS_ACCEPT_LANGUAGES values, so a German exit
        // gets `de-DE,de,en-US,en` because that is the string Chrome ships for
        // a German install — including the English tail, which is why this does
        // not make the profile look like a monolingual German.
        let exit_locale = exit_country
            .as_deref()
            .and_then(fury_shared::locale::for_country);
        if want_languages && exit_locale.is_none() {
            tracing::warn!(
                profile = %profile.name,
                country = ?exit_country,
                "launching with en-US: this profile follows its exit and the exit country \
                 is unknown or has no locale row"
            );
        }
        let locale = exit_locale.unwrap_or(fury_shared::locale::FALLBACK);

        let languages = profile.languages.clone().unwrap_or_else(|| {
            locale.languages.iter().map(|s| (*s).to_string()).collect()
        });

        // The UI locale for --lang, which is how a real Chrome ends up with a
        // matching ICU default. A profile that pins its own languages picks the
        // UI locale from the first of them, so the two never disagree; see
        // `ui_locale_for`.
        let ui_locale = match &profile.languages {
            Some(langs) => fury_shared::locale::ui_locale_for(langs.first().map(|s| s.as_str())),
            None => locale.ui.to_string(),
        };

        let mut ctx = fury_shared::persona::ProfileContext {
            timezone,
            languages,
            ui_locale,
            // Same lookup as the timezone, so the two cannot disagree.
            geolocation: exit_location.as_deref().and_then(parse_location),
            chrome_major: crate::CHROME_MAJOR,
            chrome_full_version: crate::CHROME_FULL_VERSION.to_string(),
        };
        // A pinned UI locale or position wins over the exit. The UI locale is
        // read back out of the context for `--lang` below, so the command line
        // and the config cannot disagree about it.
        profile.overrides.apply_context(&mut ctx);
        let ui_locale = ctx.ui_locale.clone();
        let mut config = persona.derive_core_config(profile.fp_seed as u64, &ctx);
        profile.overrides.apply_config(&mut config);
        add_webrtc_exit(&mut config, exit_ip.as_deref());
        // The window's name on the Windows taskbar (patch 0904). Not part of
        // the persona: it is what the operator calls the profile, and nothing
        // a page can read -- the window title is the browser's own.
        if let Some(name) = crate::dock::display_name(&profile.name) {
            config["window"] = serde_json::json!({ "profileName": name });
        }

        // Local mode has no roles to enforce: whoever can reach this socket
        // owns the machine and the data. Restrictions are a team-server concept
        // and are computed there.
        let restrictions = fury_shared::rbac::LaunchRestrictions::for_perms(
            fury_shared::rbac::PermSet::full_profile_work(),
        );
        // Asked for, and allowed. A profile whose restrictions deny CDP passes
        // no flag, so waiting for a file the browser will never write would
        // stall every such launch for the length of the timeout.
        let wants_cdp = cdp && !restrictions.deny_cdp;

        let dir = paths::profile_dir(&profile.id);
        std::fs::create_dir_all(&dir)?;
        // Left behind by the previous run, and indistinguishable from this
        // one's once the browser is up.
        let _ = std::fs::remove_file(dir.join("DevToolsActivePort"));

        // Pull before launching, not after. A browser started on stale data and
        // then overwritten mid-session is worse than one that waited: the pages
        // it already loaded belong to the old cookie jar.
        let sealer = match profile_key {
            Some(key) => crate::bundle::Sealer::Shared {
                key,
                vault: Some(self.store.vault()),
            },
            None => crate::bundle::Sealer::Machine(self.store.vault()),
        };

        // The key the browser will encrypt this profile's cookies with, and the
        // guard that stops a wrong one destroying them.
        //
        // Only for a profile that has a key of its own — a team profile. A local
        // one keeps using the machine's keychain, which is what it does today
        // and which is correct for something that never leaves.
        //
        // The guard matters more than the key. Chromium does not skip a cookie
        // row it cannot decrypt: it deletes every row in that eTLD+1 group, and
        // `stop` then packs the emptied jar and pushes it. So a mismatch has to
        // be caught HERE, before the browser sees the directory, because after
        // that the damage is done and saved. Refusing to launch is the only
        // answer that leaves the data intact.
        let os_crypt_key = match team.as_ref() {
            Some(t) => Some(
                t.cookie_key
                    .unwrap_or_else(|| fury_shared::keys::os_crypt_key(&t.profile_key, &profile.id)),
            ),
            // A local profile with a key of its own: one that came in from a
            // project export, its cookies moved off the other machine's key on
            // the way out (#67). An error here -- the key is stored and will
            // not open -- refuses the launch, for the reason the guard below
            // gives.
            None => self.store.local_cookie_key(&profile.id).await?,
        };
        let key_marker = dir.join("Fury Key Id");
        if let Some(key) = os_crypt_key.as_ref() {
            let want = fury_shared::keys::key_fingerprint(key);
            if let Ok(found) = std::fs::read_to_string(&key_marker) {
                let found = found.trim();
                if !found.is_empty() && found != want {
                    // Coded, because this one lands in the Open banner: it
                    // reached a Russian window as the English sentence below.
                    return Err(Coded {
                        code: "err.cookieKeyChanged",
                        // Since 0.3.20 a rotation carries the cookie key over
                        // (migration 0020) and a retired organisation key is
                        // caught by the shell before it gets here, so what is
                        // left is a profile last opened before a rotation made
                        // by an older Fury, which did not.
                        message: "this profile's cookies were saved under a key that no longer \
                                  exists: the organisation key was replaced by a version of Fury \
                                  that did not carry the cookie key over. Opening the profile \
                                  would make the browser delete those cookies, so it was not opened"
                            .into(),
                    }
                    .into());
                }
            }
        }

        let mut pulled_version = 0;
        if let Some(srv) = server.as_ref() {
            // Timed, both halves. A tester's launch took two minutes between the
            // exit check and "pulled bundle" while his server said it answered
            // in 0.1 s, and the log could not say whether the time went on the
            // wire or on writing the profile to disk. Now it says.
            let fetch_started = std::time::Instant::now();
            // The folder was deleted: what is recorded beside it, the
            // extensions it had among them, describes a copy that is gone.
            if !crate::unsynced::is_here(&profile.id) {
                crate::unsynced::forget(&profile.id);
            }
            let held = crate::unsynced::held(&profile.id);
            let fetched = srv.fetch_bundle(&profile.id, held).await?;
            let fetch_ms = fetch_started.elapsed().as_millis() as u64;
            use crate::sync::Fetched;
            match fetched {
                // The copy here is the server's current one, so there is
                // nothing to download and nothing to unpack. A server older
                // than the If-None-Match answer sends the bundle anyway, and
                // the version says the same thing; that saves the unpack.
                Fetched::Unchanged(version) => {
                    tracing::info!(profile = %profile.name, version, fetch_ms, "this machine already holds the server's version");
                    pulled_version = version;
                }
                Fetched::Bundle { version, bytes, .. } if held == Some(version) => {
                    tracing::info!(
                        profile = %profile.name,
                        version,
                        bytes = bytes.len(),
                        fetch_ms,
                        "this machine already holds the server's version; downloaded anyway, because this server does not answer If-None-Match yet"
                    );
                    pulled_version = version;
                }
                Fetched::Bundle { bytes, wrapped, version } => {
                    let size = bytes.len();
                    // Not over a session this machine never managed to upload.
                    // See unsynced.rs.
                    use crate::unsynced::Pull;
                    match crate::unsynced::decide(crate::unsynced::base(&profile.id), version) {
                        Pull::KeepLocal => tracing::warn!(
                            profile = %profile.name,
                            version,
                            "keeping this machine's copy: its last session never reached the \
                             server and nobody has uploaded since; it goes up when this one closes"
                        ),
                        pull => {
                            if pull == Pull::SetAsideThenUnpack {
                                let aside = crate::unsynced::set_aside(&profile.id)?;
                                tracing::warn!(
                                    profile = %profile.name,
                                    version,
                                    kept = %aside.display(),
                                    "this machine's last session never reached the server, and \
                                     someone uploaded since; theirs is used, ours is kept aside"
                                );
                            }
                            let unpack_started = std::time::Instant::now();
                            let done = crate::bundle::unpack_over(
                                &bytes,
                                &wrapped,
                                &sealer,
                                &dir,
                                crate::unsynced::synced_extensions(&profile.id).as_deref(),
                            )?;
                            crate::unsynced::record_held(&profile.id, version);
                            crate::unsynced::record_synced_extensions(&profile.id, &done.extensions);
                            tracing::info!(
                                profile = %profile.name,
                                version,
                                bytes = size,
                                files = done.written,
                                removed = done.removed,
                                fetch_ms,
                                unpack_ms = unpack_started.elapsed().as_millis() as u64,
                                "pulled bundle"
                            );
                        }
                    }
                    pulled_version = version;
                }
                // A profile shared before it was ever opened has a row and no
                // bytes. Starting empty is correct; refusing would make the
                // first launch of every shared profile fail.
                Fetched::Nothing => tracing::info!(profile = %profile.name, fetch_ms, "no bundle on the server yet"),
            }
            // Bundles packed before 0.2.11 carry the packer's DevToolsActivePort
            // (bundle.rs, SKIP), and unpacking one put it back after the removal
            // above. Removed again for those.
            let _ = std::fs::remove_file(dir.join("DevToolsActivePort"));
        }

        // The bookmark sets this profile has, onto its bookmarks bar. Never a
        // reason not to open the browser: a profile without its working links
        // is still a profile somebody needs open.
        match crate::bookmarks::apply(&dir, &crate::bookmarks::Book::load(paths::bookmarks_file()).sets, &profile.id) {
            Ok(true) => tracing::info!(profile = %profile.name, "wrote the profile's bookmark sets"),
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, profile = %profile.name, "could not write the profile's bookmark sets"),
        }

        // Last time it was killed rather than closed (or the machine went
        // down): without this Chromium would not restore the tabs.
        if crate::launcher::forget_unclean_exit(&dir) {
            tracing::info!(profile = %profile.name, "last session ended uncleanly; its tabs will be restored");
        }

        // The profile's own pages on every launch, the start page on the first.
        let start_urls = start_urls_for(&dir, &profile.start_urls, &start_page);

        // Whatever has been installed for this profile. Read from disk rather
        // than from the database: the directory is what the browser will
        // actually be handed, and a row saying otherwise after a bundle arrived
        // from a colleague's machine would be a row that is wrong.
        let extensions: Vec<std::path::PathBuf> =
            crate::ext::installed(&paths::extensions_dir(&profile.id))
                .into_iter()
                .map(|e| std::path::PathBuf::from(e.path))
                .collect();

        let child = launcher::spawn(&launcher::LaunchSpec {
            dock_name: Some((&profile.id, &profile.name)),
            core_binary: &core,
            user_data_dir: &dir,
            config: &config,
            relay_port,
            extensions: &extensions,
            // Local mode has no roles to enforce: whoever can reach this socket
            // owns the machine and the data. Restrictions are a team-server
            // concept and are computed there.
            restrictions: restrictions.clone(),
            start_urls: &start_urls,
            os_crypt_key,
            ui_locale: &ui_locale,
            // Port 0 asks Chromium to pick one and write it to
            // DevToolsActivePort in the profile directory. Choosing a free port
            // here instead would race: something else can take it between the
            // check and the exec, and the failure lands as a browser that
            // started without CDP for no visible reason.
            debug_port: wants_cdp.then_some(0),
            // One or the other: a headless browser has no window to put behind.
            background: background && !headless,
            headless,
            // The screen a window on this machine would get, so the page
            // cannot tell headless from a window by it (launcher.rs).
            monitor: if headless { fury_platform::display::primary() } else { None },
        })?;

        let pid = child.id();

        // The address a script attaches to, if one was asked for.
        //
        // Read from the file rather than guessed: line one is the port, line two
        // is the browser's WebSocket path, and both are what Puppeteer's
        // connect_over_cdp wants. Absent after a second and a half means the
        // core refused the flag — deny_cdp does exactly that — and the answer
        // says so by carrying no endpoint rather than a wrong one.
        let cdp_endpoint = if wants_cdp {
            devtools_endpoint(&dir).await
        } else {
            None
        };
        // Only for a profile this machine owns. A team profile's last-opened
        // time belongs to the server, which already records the launch in its
        // audit log when the lock is taken.
        if !from_server {
            self.store.touch_opened(&profile.id).await?;
        }

        // Already beating since the launch began; the running entry owns it now.
        let heartbeat = heartbeat_guard.0.take();

        self.running.lock().await.insert(
            profile.id.clone(),
            Running {
                child,
                relay_port,
                ws_endpoint: cdp_endpoint.as_ref().map(|(_, ws)| ws.clone()),
                // A headless page has no focus either; the page tools give it
                // one the same way.
                background: background || headless,
                relay: relay_task,
                server: server.map(|s| (s, pulled_version)),
                profile_key,
                key_generation,
                lock_token,
                heartbeat,
            },
        );

        // Written only once the browser is actually up: a marker recorded for a
        // launch that failed would refuse the next, correct one.
        //
        // It goes inside the profile directory, so it travels in the bundle. A
        // colleague unpacking it finds the fingerprint of the key they are about
        // to derive — matching, when they hold the current organisation key, and
        // not matching when the key has been replaced since. The second case is
        // the one worth catching, and this is what catches it.
        if let Some(key) = os_crypt_key.as_ref() {
            let id = fury_shared::keys::key_fingerprint(key);
            if let Err(e) = std::fs::write(&key_marker, &id) {
                tracing::warn!(error = %e, "could not record the cookie key id");
            }
        }

        tracing::info!(profile = %profile.name, pid, relay_port, "launched");
        // The probe address travels with the launch result and is kept on the
        // running entry, so "what does a site see in this profile" can be
        // opened later without a second launch. See docs/16, 5.16.
        let mut out = serde_json::json!({ "pid": pid, "relay_port": relay_port, "probe_url": probe_url });
        if let Some((port, ws)) = cdp_endpoint {
            out["debug_port"] = serde_json::json!(port);
            out["ws_endpoint"] = serde_json::json!(ws);
            // Both names, because the two libraries people actually use spell
            // it differently and neither accepts the other's.
            out["ws"] = serde_json::json!({ "puppeteer": ws, "selenium": ws });
        }
        Ok(out)
    }

    async fn stop(&self, profile_id: &str) -> anyhow::Result<serde_json::Value> {
        // A browser that closes leaves the synchronised group; its socket is
        // about to die anyway, and a member with no browser is a target that
        // swallows every mirrored action.
        self.mirror.leave(profile_id).await;
        // Taken out of the map before the upload, which can take a while: the
        // list must stop reporting it as open the moment the browser is gone.
        let mut entry = {
            let mut running = self.running.lock().await;
            match running.remove(profile_id) {
                Some(e) => e,
                None => return Ok(serde_json::json!({ "stopped": false })),
            }
        };
        // Terminate, not kill. Chromium flushes its cookie jar on exit, and a
        // profile directory taken from a SIGKILLed browser holds the last write
        // it happened to manage rather than the session the operator just
        // finished.
        //
        // This used to apply only when there was a server to upload to, on the
        // reasoning that a local profile has nothing to push. It has something
        // to LOSE: the directory is the account. Measured — an import that
        // wrote two cookies over CDP and closed the profile exported zero
        // afterwards, because the browser never got to write them down. Local
        // profiles were quietly dropping the tail of every session.
        //
        // `ask_to_close` is a SIGHUP on macOS and a WM_CLOSE on Windows; see
        // fury_platform::process for why it is a function both platforms have
        // to implement rather than a `#[cfg(unix)]` one of them can skip.
        let asked = fury_platform::ask_to_close(&entry.child);
        let close_started = std::time::Instant::now();
        // A WM_CLOSE needs a window to go to. Started from Session 0 or over
        // SSH there is none this process can see, `asked` comes back false,
        // and the wait below used to end in a kill that lost the cookie jar
        // (#68). A profile opened with a debugging endpoint can still be asked
        // over CDP: Browser.close is the same orderly exit, jar written. Also
        // tried halfway through the wait when the window was asked and the
        // browser did not go. Boxed: a websocket handshake inlined into
        // stop()'s future overflowed the test thread's stack.
        let mut cdp_asked = false;
        if !asked {
            cdp_asked = Box::pin(close_over_cdp(entry.ws_endpoint.as_deref())).await;
        }
        // Bounded: a browser that will not close must not hold the UI.
        let mut exited = false;
        for round in 0..50 {
            if entry.child.try_wait()?.is_some() {
                exited = true;
                break;
            }
            if round == 25 && !cdp_asked {
                cdp_asked = Box::pin(close_over_cdp(entry.ws_endpoint.as_deref())).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        // Said either way. A kill loses whatever the browser had not written
        // yet, and "closing took ten seconds and the cookies were gone" is a
        // report that needs this line to be explained rather than guessed at.
        let close_ms = close_started.elapsed().as_millis() as u64;
        if exited {
            tracing::info!(profile = %profile_id, asked, cdp_asked, close_ms, "browser closed");
        } else {
            tracing::warn!(
                profile = %profile_id,
                asked,
                cdp_asked,
                close_ms,
                "the browser did not close when asked and was killed; what it had not written yet is lost"
            );
        }
        let _ = entry.child.kill();
        let _ = entry.child.wait();

        // Its copy of the core goes too, so Finder's Open With does not list a
        // Fury per profile (dock.rs). Not awaited: closing does not wait on it.
        // A few seconds late because the browser's helpers run from the same
        // copy and can outlive it briefly; tidy leaves a copy anything still
        // runs from, and the next close or start picks it up.
        #[cfg(target_os = "macos")]
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            let _ = tokio::task::spawn_blocking(crate::dock::tidy).await;
        });

        // The lock stops being renewed the moment the browser is gone, not when
        // the next request happens to notice.
        if let Some(beat) = entry.heartbeat.take() {
            beat.abort();
        }

        // The relay goes with the browser whatever happens next -- including a
        // failed upload, which used to return before this line and leave a port
        // forwarding to the customer's proxy with nothing behind it.
        entry.relay.abort();

        let mut pushed = serde_json::Value::Null;
        if let Some((srv, base)) = entry.server.take() {
            // A server launch always carries a lock; the pair is set together at
            // launch. Refusing here rather than uploading without one keeps the
            // impossible case from becoming an unauthenticated write.
            let token = entry.lock_token.take().ok_or_else(|| {
                anyhow::anyhow!("this profile was launched against a server without a lock")
            })?;
            let sealer = match entry.profile_key {
                Some(key) => crate::bundle::Sealer::Shared {
                    key,
                    vault: Some(self.store.vault()),
                },
                None => crate::bundle::Sealer::Machine(self.store.vault()),
            };
            // Timed and sized, both halves, as the pull is. A tester called
            // closing a team profile slow, 01.10.2026, and the log had nothing
            // to say about it: the pull was measured, the push never was.
            let pack_started = std::time::Instant::now();
            // Listed before packing: one added while the upload runs is then
            // taken for this machine's own, which it is.
            let extensions = crate::unsynced::extensions_here(profile_id);
            let pushed_result = match crate::bundle::pack(&paths::profile_dir(profile_id), &sealer) {
                Ok(sealed) => {
                    let pack_ms = pack_started.elapsed().as_millis() as u64;
                    let push_started = std::time::Instant::now();
                    let result = srv
                        .push_bundle(
                            profile_id,
                            &sealed.bytes,
                            &sealed.wrapped_key,
                            &sealed.sha256,
                            base,
                            &token,
                            entry.key_generation,
                        )
                        .await;
                    let push_ms = push_started.elapsed().as_millis() as u64;
                    match &result {
                        Ok(version) => tracing::info!(
                            profile = %profile_id,
                            version,
                            bytes = sealed.bytes.len(),
                            pack_ms,
                            push_ms,
                            "pushed bundle"
                        ),
                        Err(e) => tracing::warn!(
                            profile = %profile_id,
                            bytes = sealed.bytes.len(),
                            pack_ms,
                            push_ms,
                            error = format!("{e:#}"),
                            "push failed"
                        ),
                    }
                    result
                }
                Err(e) => Err(e),
            };

            // And hand the lock back, after the bundle and not before: the push
            // is what the lock authorises, so releasing first would be racing
            // ourselves for it.
            //
            // The unsent-session marker follows the outcome: set when this
            // machine is left holding work the server lacks, gone once they
            // agree. See unsynced.rs.
            match &pushed_result {
                Ok(version) => {
                    crate::unsynced::clear(profile_id);
                    crate::unsynced::record_held(profile_id, *version);
                    crate::unsynced::record_synced_extensions(profile_id, &extensions);
                }
                Err(_) => crate::unsynced::mark(profile_id, base),
            }

            // Also after a push that FAILED. It used to return first, and the
            // lock then sat on the server until it lapsed, ninety seconds after
            // the heartbeat stopped: every colleague saw the profile "in use"
            // for a browser closed a minute and a half ago, which is how a
            // tester described it on 27.09.2026. Holding it protects nothing --
            // it lapses anyway -- and the work stays on this machine either
            // way; the error below says so.
            if let Err(e) = srv.release_lock(profile_id, &token).await {
                tracing::warn!(profile = %profile_id, error = %e, "could not release the lock");
            }
            pushed = serde_json::json!(pushed_result?);
        }
        Ok(serde_json::json!({ "stopped": true, "uploaded_version": pushed }))
    }
}

/// A config the core will start with, for a browser that loads no page.
///
/// The profile's own persona and seed, so it is a config the core has already
/// accepted, with nothing asked of the proxy: the timezone and languages a
/// launch takes from the exit are fixed here, because no site will see them.
fn quiet_config(profile: &Profile) -> anyhow::Result<(serde_json::Value, String)> {
    let persona = crate::personas::load(&profile.persona_id)?;
    let mut persona = profile
        .overrides
        .apply(&persona, &crate::personas::all())
        .map_err(|errs| {
            anyhow::anyhow!(
                "the machine settings of this profile describe a machine that does not exist:\n  {}",
                errs.join("\n  ")
            )
        })?;
    crate::personas::fit_to_host(&mut persona, (&profile.overrides).into());
    let mut ctx = fury_shared::persona::ProfileContext {
        timezone: "UTC".into(),
        languages: vec!["en-US".into(), "en".into()],
        ui_locale: "en-US".into(),
        geolocation: None,
        chrome_major: crate::CHROME_MAJOR,
        chrome_full_version: crate::CHROME_FULL_VERSION.to_string(),
    };
    profile.overrides.apply_context(&mut ctx);
    let ui_locale = ctx.ui_locale.clone();
    let mut config = persona.derive_core_config(profile.fp_seed as u64, &ctx);
    profile.overrides.apply_config(&mut config);
    Ok((config, ui_locale))
}

/// Where Chromium wrote the port it chose, and the browser's WebSocket path.
///
/// Polled rather than waited on once: the file appears a moment after the
/// process does, and how long that takes depends on whether the profile
/// directory is cold.
/// Ask a browser to quit over its debugging endpoint. True when the command
/// went out; the reply may never come, because the browser is closing the very
/// socket it would arrive on, so it is not waited for long. Bounded throughout:
/// stop() must not hang on a browser that also stopped answering CDP.
async fn close_over_cdp(ws_endpoint: Option<&str>) -> bool {
    let Some(ws) = ws_endpoint else { return false };
    let attempt = async {
        let mut cdp = crate::cookies::Cdp::connect(ws).await?;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            cdp.call("Browser.close", serde_json::json!({})),
        )
        .await;
        anyhow::Ok(())
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), attempt).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "Browser.close over CDP could not be sent");
            false
        }
        Err(_) => false,
    }
}

pub(crate) async fn devtools_endpoint(profile_dir: &std::path::Path) -> Option<(u16, String)> {
    let path = profile_dir.join("DevToolsActivePort");
    // Twenty seconds, because that is what a cold start costs: a fresh profile
    // directory, a first run, and a machine doing other things. Measured at
    // about six on a warm one, and the first version waited one and a half and
    // reported no endpoint for a browser that was about to publish one.
    //
    // The file survives a previous run, so a stale one would be read as this
    // run's. Removed before the browser starts — see `launch`.
    for _ in 0..200 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        let (Some(port), Some(ws_path)) = (lines.next(), lines.next()) else {
            continue;
        };
        let Ok(port) = port.trim().parse::<u16>() else {
            continue;
        };
        return Some((port, format!("ws://127.0.0.1:{port}{}", ws_path.trim())));
    }
    None
}

/// One list file, with the name checked rather than trusted.
///
/// The name comes from a caller and is joined onto a path, so anything that
/// could climb out of the directory is refused here rather than sanitised —
/// sanitising invents a name the caller did not ask for.
fn blocklist_path(name: &str) -> anyhow::Result<std::path::PathBuf> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    if !ok {
        anyhow::bail!("a blocklist name may only be letters, digits, - and _");
    }
    Ok(paths::blocklists_dir().join(format!("{name}.txt")))
}

fn read_templates() -> serde_json::Value {
    std::fs::read_to_string(paths::templates_file())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| serde_json::json!([]))
}

fn write_templates(list: &[serde_json::Value]) -> anyhow::Result<()> {
    paths::ensure_data_dir()?;
    let path = paths::templates_file();
    // Written beside and renamed over: a crash mid-write leaves the old file,
    // not half of the new one.
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(list)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Every named list, unioned into one. A name that no longer exists is skipped
/// rather than fatal: deleting a list must not make the profiles that referred
/// to it unlaunchable.
fn load_blocklists(names: &[String]) -> crate::blocklist::Blocklist {
    // One file at a time, then merged — not concatenated. An `@allow-only`
    // directive applies to the file it is in; pasted together, it would turn
    // the next file's blocked domains into permitted ones.
    let mut all = crate::blocklist::Blocklist::default();
    for name in names {
        if let Ok(path) = blocklist_path(name) {
            if let Ok(body) = std::fs::read_to_string(&path) {
                all.merge(crate::blocklist::Blocklist::parse(&body));
            }
        }
    }
    all
}

/// Every `@local` list in this machine's list directory, unioned. Applied to
/// every launch on this machine, so nobody has to tick one on each profile and
/// a team profile, which has no lists of its own here, gets them too.
fn load_local_lists() -> crate::blocklist::Blocklist {
    let mut all = crate::blocklist::Blocklist::default();
    let Ok(entries) = std::fs::read_dir(paths::blocklists_dir()) else { return all };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().and_then(|e| e.to_str()) != Some("txt") {
            continue;
        }
        if let Ok(body) = std::fs::read_to_string(&path) {
            let list = crate::blocklist::Blocklist::parse(&body);
            if list.is_local() {
                all.merge(list);
            }
        }
    }
    all
}

/// Patch 0071: the exit address a page's srflx candidate carries, and the mDNS
/// name of its host candidate.
///
/// IPv4 only, because a srflx candidate is what an IPv4 NAT answers; an IPv6
/// exit, or none, leaves the profile gathering no candidates, as before 0071.
/// The name is new on every launch and the same for every frame of one, which
/// is how a stock Chrome's mDNS responder behaves.
pub(crate) fn add_webrtc_exit(config: &mut serde_json::Value, exit_ip: Option<&str>) {
    let Some(ip) = exit_ip.filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()) else {
        return;
    };
    let Some(webrtc) = config.get_mut("webrtc").and_then(|v| v.as_object_mut()) else {
        return;
    };
    let name = uuid::Builder::from_random_bytes(rand::random()).into_uuid();
    webrtc.insert("publicIp".into(), serde_json::json!(ip));
    webrtc.insert("hostName".into(), serde_json::json!(format!("{name}.local")));
}

/// What `extensions.install` and `extensions.install_many` were handed: a .crx
/// or a .zip as base64 (`crx_b64`, the name it had when only a .crx was taken,
/// or `package_b64`), a folder as `files` -- `[{ "path", "b64" }]`, each path
/// relative to the folder chosen -- or a `path` on this machine.
///
/// Bytes rather than paths because the desktop has no native file dialog: a
/// file or folder chosen in the webview is bytes in JavaScript, not a path the
/// agent could open, and an extension is a few megabytes, which the pipe
/// carries without ceremony.
fn extension_source(params: &serde_json::Value) -> anyhow::Result<crate::ext::Source> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    // A kept extension (a template's) and a folder on disk (the Local API's
    // `path`) are both folders, read the way the window reads a chosen one.
    let folder = match (params.get("stash").and_then(|v| v.as_str()), params.get("path").and_then(|v| v.as_str())) {
        (Some(id), _) => {
            // Joined into a path, so it has to look like an id.
            if !fury_shared::extensions::is_id(id) {
                anyhow::bail!("{id:?} is not an extension id");
            }
            let dir = paths::extension_stash_dir().join(id);
            if !dir.is_dir() {
                anyhow::bail!("the template's extension {id} is no longer kept on this machine; add it to the template again");
            }
            Some(dir)
        }
        (None, Some(path)) if std::path::Path::new(path).is_dir() => Some(std::path::PathBuf::from(path)),
        _ => None,
    };
    if let Some(dir) = folder {
        return crate::ext::Source::new(None, Some(read_folder(&dir)?), &paths::extension_keys_file());
    }
    let bytes = match params.get("package_b64").or_else(|| params.get("crx_b64")).and_then(|v| v.as_str()) {
        Some(text) => Some(b64.decode(text).map_err(|e| anyhow::anyhow!("the package is not base64: {e}"))?),
        None => match params.get("path").and_then(|v| v.as_str()) {
            Some(path) => Some(std::fs::read(path).map_err(|e| anyhow::anyhow!("reading {path}: {e}"))?),
            None => None,
        },
    };
    let files = match params.get("files").and_then(|v| v.as_array()) {
        Some(list) => Some(
            list.iter()
                .map(|f| {
                    let path = f.get("path").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("a file without a path"))?;
                    let data = f.get("b64").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("a file without contents"))?;
                    let data = b64.decode(data).map_err(|e| anyhow::anyhow!("{path} is not base64: {e}"))?;
                    Ok((path.to_string(), data))
                })
                .collect::<anyhow::Result<Vec<_>>>()?,
        ),
        None => None,
    };
    crate::ext::Source::new(bytes, files, &paths::extension_keys_file())
}

/// An unpacked extension's files, paths relative to `dir`, as the window sends
/// a chosen folder (ExtensionPackage.tsx): hidden entries left out, and the
/// same 100 MB ceiling, because a folder bigger than that is a parent folder
/// or a project with node_modules, not one extension.
fn read_folder(dir: &std::path::Path) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    const MAX: u64 = 100 * 1024 * 1024;
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(&at).map_err(|e| anyhow::anyhow!("reading {}: {e}", at.display()))? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                total += entry.metadata()?.len();
                if total > MAX {
                    anyhow::bail!("{} is over 100 MB: not one extension", dir.display());
                }
                let rel = entry.path().strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
                out.push((rel, std::fs::read(entry.path())?));
            }
        }
    }
    Ok(out)
}

/// What one template or API caller asked to have installed, after a batch:
/// a kept extension (`stash`), a folder or package on disk (`path`), or a Web
/// Store id (`store_id`, fetched through each profile's own proxy). One result
/// per entry, in order; a failure is reported in its entry and the others go on.
pub(crate) async fn install_extension_specs(
    agent: &Agent,
    profile_ids: &[String],
    specs: &[serde_json::Value],
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for spec in specs {
        let r = if let Some(id) = spec.get("store_id").and_then(|v| v.as_str()) {
            Box::pin(agent.dispatch("extensions.install_from_store", serde_json::json!({ "profile_ids": profile_ids, "ext_id": id })))
                .await
        } else if spec.get("stash").is_some() || spec.get("path").is_some() {
            let mut params = serde_json::json!({ "profile_ids": profile_ids });
            for k in ["stash", "path"] {
                if let Some(v) = spec.get(k) {
                    params[k] = v.clone();
                }
            }
            Box::pin(agent.dispatch("extensions.install_many", params)).await
        } else {
            Err(anyhow::anyhow!("an extension needs store_id, path or stash"))
        };
        out.push(match r {
            Ok(mut v) => {
                v["spec"] = spec.clone();
                v
            }
            Err(e) => serde_json::json!({ "spec": spec, "error": format!("{e:#}") }),
        });
    }
    out
}

/// The kept extensions no template names any more are removed: a template is
/// the only reason one is kept.
fn prune_stash(templates: &[serde_json::Value]) {
    let named: std::collections::HashSet<String> = templates
        .iter()
        .filter_map(|t| t.get("extensions").and_then(|v| v.as_array()))
        .flatten()
        .filter_map(|e| e.get("stash").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let Ok(entries) = std::fs::read_dir(paths::extension_stash_dir()) else { return };
    // Kept a day after the last template let go of it: the batch dialog keeps
    // one for a batch that is not saved as a template, and deleting another
    // template while that dialog is open must not take it away.
    let fresh = |e: &std::fs::DirEntry| {
        e.metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < std::time::Duration::from_secs(24 * 3600))
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !named.contains(&name) && !fresh(&entry) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn str_param(params: &serde_json::Value, name: &str) -> anyhow::Result<String> {
    params
        .get(name)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("missing parameter {name:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_launch_with_an_ipv4_exit_gives_webrtc_its_address_and_a_fresh_name() {
        let base = serde_json::json!({ "webrtc": { "ipHandlingPolicy": "disable_non_proxied_udp" } });

        let mut a = base.clone();
        add_webrtc_exit(&mut a, Some("203.0.113.7"));
        assert_eq!(a["webrtc"]["publicIp"], "203.0.113.7");
        let name = a["webrtc"]["hostName"].as_str().unwrap().to_string();
        let uuid = name.strip_suffix(".local").expect("an mDNS name ends in .local");
        assert_eq!(uuid::Uuid::parse_str(uuid).unwrap().get_version_num(), 4, "{name}");
        assert_eq!(uuid, uuid.to_lowercase(), "Chrome writes it in lower case");
        assert_eq!(a["webrtc"]["ipHandlingPolicy"], "disable_non_proxied_udp", "the policy stays");

        let mut b = base.clone();
        add_webrtc_exit(&mut b, Some("203.0.113.7"));
        assert_ne!(b["webrtc"]["hostName"], a["webrtc"]["hostName"], "a new name per launch");

        // No answer, or an IPv6 exit: nothing is added, and the profile gathers
        // no candidates as before.
        for exit in [None, Some("2001:db8::1"), Some("not an address")] {
            let mut c = base.clone();
            add_webrtc_exit(&mut c, exit);
            assert_eq!(c, base, "{exit:?}");
        }
    }

    #[test]
    fn a_coordinate_is_taken_or_refused_but_never_repaired() {
        assert_eq!(parse_location("60.1695,24.9354"), Some((60.1695, 24.9354)));
        // ipinfo sends it with no space; other checkers pad it. Both are the
        // same place and both must parse, because a profile that silently
        // reports the host machine's position because of a space is exactly the
        // failure this whole field exists to prevent.
        assert_eq!(parse_location("  -33.87, 151.21 "), Some((-33.87, 151.21)));
        assert_eq!(parse_location("0,0"), Some((0.0, 0.0)));

        // Refused rather than clamped or reordered. A checker that answers with
        // a longitude where the latitude goes is a checker we do not understand,
        // and using half of what it said is how a profile ends up somewhere its
        // address is not.
        assert_eq!(parse_location("900,10"), None);
        assert_eq!(parse_location("24.9354,60.1695,7"), None);
        assert_eq!(parse_location("60.1695"), None);
        assert_eq!(parse_location("Helsinki"), None);
        assert_eq!(parse_location(""), None);
    }

    #[test]
    fn start_urls_open_on_every_launch_and_the_start_page_once() {
        let tmp = std::env::temp_dir().join(format!("fury-su-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // First launch: what the profile asks for.
        assert_eq!(
            start_urls_for(&tmp, &["https://shop.example/".to_string()], "http://fury.invalid/t/"),
            vec!["https://shop.example/".to_string()]
        );
        // First launch with nothing configured: the page that proves the
        // disguise and the exit are working.
        assert_eq!(start_urls_for(&tmp, &[], "http://fury.invalid/t/"), vec!["http://fury.invalid/t/".to_string()]);

        // Once the browser has been here: the pages the profile is set to open
        // still open, the start page does not.
        std::fs::create_dir_all(tmp.join("Default").join("Sessions")).unwrap();
        assert_eq!(
            start_urls_for(&tmp, &["https://shop.example/".to_string()], "http://fury.invalid/t/"),
            vec!["https://shop.example/".to_string()]
        );
        assert!(start_urls_for(&tmp, &[], "http://fury.invalid/t/").is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_missing_parameter_is_named() {
        let err = str_param(&serde_json::json!({}), "project_id").unwrap_err();
        assert!(err.to_string().contains("project_id"));
    }

    #[test]
    fn responses_omit_the_half_that_did_not_happen() {
        // The shell distinguishes success from failure by which key is present,
        // so serialising both would make every error look like a success.
        let ok = Response { id: 1, ok: Some(serde_json::json!({})), err: None, code: None };
        let text = serde_json::to_string(&ok).unwrap();
        assert!(text.contains("\"ok\""));
        assert!(!text.contains("\"err\""));

        let bad = Response { id: 2, ok: None, err: Some("no".into()), code: None };
        let text = serde_json::to_string(&bad).unwrap();
        assert!(text.contains("\"err\""));
        assert!(!text.contains("\"ok\""));
        // An uncoded failure carries no code at all, rather than a null the
        // shell would have to tell from an absent one.
        assert!(!text.contains("\"code\""));
    }

    /// The shell translates on `code` and falls back to `err`. A refusal that
    /// dropped its code on the way out would be an English sentence in a
    /// Russian window — which is exactly what the no-proxy refusal was.
    #[test]
    fn a_coded_refusal_carries_its_name_to_the_shell() {
        let e: anyhow::Error = Coded {
            code: "err.noProxy",
            message: "this profile has no proxy".into(),
        }
        .into();
        let r = Response {
            id: 3,
            ok: None,
            err: Some(e.to_string()),
            code: e.downcast_ref::<Coded>().map(|c| c.code),
        };
        let text = serde_json::to_string(&r).unwrap();
        assert!(text.contains("err.noProxy"), "{text}");
        assert!(text.contains("this profile has no proxy"), "{text}");
    }

    /// The same, for a profile a bulk action could not take: warming one with
    /// no proxy showed the English sentence beside the translated banner.
    #[test]
    fn a_bulk_refusal_keeps_its_code() {
        let e: anyhow::Error = Coded {
            code: "err.noProxy",
            message: "this profile has no proxy".into(),
        }
        .into();
        let r = refusal("p1", &e);
        assert_eq!(r["code"], "err.noProxy");
        assert_eq!(r["reason"], "this profile has no proxy");
        assert!(refusal("p1", &anyhow::anyhow!("plain"))["code"].is_null());
    }
}

#[cfg(test)]
mod blocklist_name_tests {
    /// The name is joined onto a path, so it is checked rather than trusted.
    /// Sanitising would be worse than refusing: it invents a file name the
    /// caller did not ask for and then writes to it.
    #[test]
    fn a_name_that_could_climb_out_of_the_directory_is_refused() {
        for bad in ["../secrets", "a/b", "..", "", "with space", "quote\"", "a".repeat(65).as_str()] {
            assert!(super::blocklist_path(bad).is_err(), "accepted {bad:?}");
        }
        for good in ["easylist", "my_list", "ads-2026", "A1"] {
            let p = super::blocklist_path(good).expect(good);
            assert_eq!(p.extension().unwrap(), "txt");
            assert!(p.parent().unwrap().ends_with("blocklists"), "{p:?}");
        }
    }

    /// Deleting a list must not make the profiles that named it unlaunchable.
    #[test]
    fn a_name_that_no_longer_exists_is_skipped_rather_than_fatal() {
        let list = super::load_blocklists(&[
            "definitely-not-there".to_string(),
            "../../etc/hosts".to_string(),
        ]);
        assert!(list.is_empty());
    }
}

#[cfg(test)]
mod exit_check_tests {
    /// The exit check must not work when the proxy does not.
    ///
    /// It asks a third party where the traffic comes out, and the only thing
    /// that makes that acceptable is that the question travels through the
    /// proxy: the third party sees the exit's address, never the operator's.
    /// The way that stops being true is a client built without the proxy — a
    /// one-line mistake that leaves every check working, faster, and reporting
    /// the host machine's own country as if it were the exit's.
    ///
    /// So the test is the negative one. A dead proxy must produce a failure; a
    /// check that succeeds through a port with nothing behind it went direct.
    /// The shell quitting with a profile open must not take the profile's
    /// agent with it: the agent waits for the browser, a shell or launch that
    /// comes back cancels the wait, and once the browser is gone it is idle.
    /// A `sleep` stands in for the browser; the reaper's exit is not run here.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn quitting_the_shell_waits_for_open_profiles() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-quit-test-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe { std::env::set_var("FURY_HOME", &home) };
        let agent = super::Agent::new().await.expect("an agent in a scratch home");
        let child = std::process::Command::new("sleep").arg("1").spawn().unwrap();
        agent.running.lock().await.insert(
            "p1".into(),
            super::Running {
                child,
                server: None,
                profile_key: None,
                key_generation: None,
                lock_token: None,
                heartbeat: None,
                relay_port: 0,
                ws_endpoint: None,
                background: false,
                relay: tokio::spawn(async {}),
            },
        );
        let flag = || agent.exit_when_idle.load(std::sync::atomic::Ordering::SeqCst);

        let r = agent.dispatch("agent.shutdown", serde_json::json!({ "when_idle": true })).await.unwrap();
        assert_eq!(r["stopping"], false, "{r}");
        assert!(flag(), "an open profile should make the agent wait, not go");
        assert!(!agent.idle().await);

        agent.dispatch("status", serde_json::json!({})).await.unwrap();
        assert!(!flag(), "the shell coming back must cancel the wait");

        agent.dispatch("agent.shutdown", serde_json::json!({ "when_idle": true })).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(flag());
        assert!(agent.idle().await, "the browser is gone; the reaper may let the agent go");
        std::fs::remove_dir_all(&home).ok();
    }

    /// 8 GB is where a new Windows profile on a 16 GB machine starts. The other
    /// half is the one that matters more: a profile that already exists keeps the
    /// machine it has, because a warmed account must not change under its owner.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn only_a_new_windows_profile_starts_on_8_gb() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-memory-test-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe { std::env::set_var("FURY_HOME", &home) };
        let agent = super::Agent::new().await.expect("an agent in a scratch home");
        let of = |os: &str| -> &'static str {
            let found = crate::personas::all().into_iter().find(|p| p.os.name == os && p.memory_gb == 16);
            Box::leak(found.expect("a machine on 16 GB").id.into_boxed_str())
        };
        let (windows, mac) = (of("Windows"), of("macOS"));
        let row = |id: &str, name: &str, persona: &str, overrides: serde_json::Value| {
            serde_json::json!({
                "id": id, "project_id": null, "name": name, "notes": "", "tags": [], "status": "",
                "persona_id": persona, "fp_seed": 0, "proxy": null, "proxy_id": null,
                "timezone": null, "languages": null, "overrides": overrides,
                "start_urls": [], "allow_no_proxy": false, "last_opened_at": null,
            })
        };
        let make = |name: &'static str, persona: &'static str, overrides: serde_json::Value| {
            let body = row("", name, persona, overrides);
            let agent = &agent;
            async move {
                agent.dispatch("profiles.upsert", body).await.unwrap()["id"].as_str().unwrap().to_string()
            }
        };
        let memory = |id: String| {
            let agent = &agent;
            async move {
                let all = agent.dispatch("profiles.list", serde_json::json!({})).await.unwrap();
                let found = all.as_array().unwrap().iter().find(|p| p["id"] == id.as_str()).cloned();
                found.unwrap()["overrides"]["memory_gb"].as_u64()
            }
        };

        let fresh = make("new", windows, serde_json::json!({})).await;
        assert_eq!(memory(fresh.clone()).await, Some(8));
        let chosen = make("chosen", windows, serde_json::json!({ "memory_gb": 16 })).await;
        assert_eq!(memory(chosen).await, Some(16), "a value somebody picked stays");
        let mac = make("mac", mac, serde_json::json!({})).await;
        assert_eq!(memory(mac).await, None, "macOS is left alone");

        // What every profile made before this looks like: no override at all.
        let row_old = row(&fresh, "old", windows, serde_json::json!({}));
        agent.dispatch("profiles.upsert", row_old.clone()).await.unwrap();
        assert_eq!(memory(fresh.clone()).await, None, "an edit must not hand it a new machine");
        agent.dispatch("profiles.upsert", row_old).await.unwrap();
        assert_eq!(memory(fresh.clone()).await, None);

        let copies = agent
            .dispatch("profiles.clone", serde_json::json!({ "id": fresh, "count": 1 }))
            .await
            .unwrap();
        let copy = copies["created"][0].as_str().unwrap().to_string();
        assert_eq!(memory(copy).await, Some(8), "a copy is a new machine");
        assert_eq!(memory(fresh).await, None, "and its source does not move");

        let many = agent
            .dispatch(
                "profiles.createMany",
                serde_json::json!({ "count": 2, "name_pattern": "m {n}", "template": row("", "m", windows, serde_json::json!({})) }),
            )
            .await
            .unwrap();
        for id in many["created"].as_array().unwrap() {
            assert_eq!(memory(id.as_str().unwrap().to_string()).await, Some(8));
        }

        let preview = |is_new: bool| {
            let agent = &agent;
            async move {
                let spec = serde_json::json!({ "persona_id": windows, "fp_seed": 1, "is_new": is_new, "overrides": {} });
                agent.dispatch("profile.preview", spec).await.unwrap()["base"]["memory_gb"].as_u64()
            }
        };
        assert_eq!(preview(true).await, Some(8), "the dialog says what saving will store");
        assert_eq!(preview(false).await, Some(16));
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    async fn a_dead_proxy_means_no_answer_rather_than_a_direct_one() {
        // Port 9 discards. Nothing is listening for SOCKS5 there.
        let err = super::Agent::resolve_exit(Some(crate::parse_upstream("socks5://127.0.0.1:9").unwrap()), None)
            .await
            .expect_err("the exit check answered through a proxy that does not exist");
        let msg = err.to_string();
        assert!(
            msg.contains("error")
                || msg.contains("connect")
                || msg.contains("refused")
                || msg.contains("timed out"),
            "failed for an unclear reason: {msg}"
        );
    }
}

#[cfg(test)]
mod double_launch_tests {
    /// An install held the `running` lock from its first download to its last
    /// file, and `profiles.list` takes the same lock: the window's list timed
    /// out after thirty seconds, a tester saw "the agent did not answer" and no
    /// profiles at all (22.12.2026). Here the download hangs on a proxy that
    /// accepts and never answers, and the list is asked for meanwhile.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn an_install_in_flight_does_not_hold_up_the_list() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-install-list-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe { std::env::set_var("FURY_HOME", &home) };
        let agent = super::Agent::new().await.expect("an agent in a scratch home");
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let hold = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                kept.push(s);
            }
        });
        let id = uuid::Uuid::now_v7().to_string();
        let mut install = Box::pin(agent.dispatch(
            "extensions.install_from_store",
            serde_json::json!({
                "ext_id": "a".repeat(32), "profile_ids": [id.clone()],
                "proxies": { id: {
                    "id": "px", "name": "px", "kind": "socks5", "host": "127.0.0.1", "port": port,
                    "username": null, "password": null, "last_country": null, "last_ip": null,
                    "last_timezone": null, "last_location": null, "rotate_url": null, "checker_url": null
                } },
            }),
        ));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(700), &mut install).await.is_err(),
            "the install should still be waiting on the silent proxy"
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), agent.dispatch("profiles.list", serde_json::json!({})))
            .await
            .expect("the list must answer while an install is under way")
            .unwrap();
        // What the window asks before it draws anything.
        tokio::time::timeout(std::time::Duration::from_secs(2), agent.dispatch("status", serde_json::json!({})))
            .await
            .expect("status must answer while an install is under way")
            .unwrap();
        assert!(!agent.idle().await, "a shell that quits must not end the install");
        drop(install);
        hold.abort();
        std::fs::remove_dir_all(&home).ok();
    }

    /// A second launch of a profile whose first launch has not finished is
    /// refused, not run beside it.
    ///
    /// "Already open" was checked at the start of a launch and the profile
    /// entered the open set only once its browser had spawned, seconds later:
    /// the exit check, a bundle pull and the clone all lie between. Two
    /// launches in that window both passed, and started two browsers on one
    /// user-data-dir -- how a cookie jar is corrupted -- each re-making the
    /// profile's Dock copy under it (a tester found two in one folder,
    /// 20.11.2026). Here the first launch hangs in its exit check, on a proxy
    /// that accepts and never answers, and the second is asked meanwhile.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_launch_in_flight_refuses_a_second_one() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-double-launch-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe {
            std::env::set_var("FURY_HOME", &home);
            // Exists and is never run: the launch is stopped long before.
            std::env::set_var("FURY_CORE", "/usr/bin/true");
        }
        let agent = super::Agent::new().await.expect("an agent in a scratch home");

        // A proxy that takes the connection and says nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let hold = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                kept.push(s);
            }
        });
        let persona = crate::personas::all().into_iter().next().expect("a persona").id;
        let profile: super::Profile = serde_json::from_value(serde_json::json!({
            "id": "p-double", "project_id": null, "name": "double", "notes": "", "tags": [],
            "persona_id": persona, "fp_seed": 1, "proxy_id": "px",
            "proxy": {
                "id": "px", "name": "px", "kind": "socks5", "host": "127.0.0.1", "port": port,
                "username": null, "password": null, "last_country": null, "last_ip": null,
                "last_timezone": null, "last_location": null, "rotate_url": null, "checker_url": null
            },
            "timezone": null, "languages": null, "start_urls": [], "last_opened_at": null
        }))
        .unwrap();
        let launch = || agent.launch("p-double", None, None, Some(profile.clone()), None, false, false, false);

        // Boxed, so that dropping it below drops the launch and not a pin.
        let mut first = Box::pin(launch());
        // Far enough in to be waiting on the proxy.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(500), &mut first).await.is_err(),
            "the first launch should still be waiting on the silent proxy"
        );
        let second = tokio::time::timeout(std::time::Duration::from_secs(2), launch())
            .await
            .expect("the second launch must answer at once, not wait on the proxy too");
        let err = format!("{:#}", second.expect_err("a second launch of a profile being opened"));
        assert!(err.contains("already open"), "{err}");

        // A launch that goes away -- here dropped, in life failed -- frees the
        // profile: the next one gets as far as the proxy again.
        drop(first);
        let third = tokio::time::timeout(std::time::Duration::from_millis(500), launch()).await;
        assert!(
            third.is_err(),
            "after the first launch is gone, a new one must be let through: {:?}",
            third.map(|r| r.map_err(|e| format!("{e:#}")))
        );

        hold.abort();
        // SAFETY: as above.
        unsafe { std::env::remove_var("FURY_CORE") };
        std::fs::remove_dir_all(&home).ok();
    }
}
