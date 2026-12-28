// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The local automation API.
//!
//! Every competitor ships one on a fixed loopback port — AdsPower :50325,
//! Dolphin :3001, Octo :58888 — because it is what makes the product
//! scriptable from any language that can make an HTTP request. A Unix socket
//! speaking newline-delimited JSON is fine for the shell that ships beside it
//! and useless to a customer's Python.
//!
//! # Why this is dangerous, and what stops it
//!
//! `ipc.rs` says plainly why the shell uses a socket: on a machine where a
//! browser runs arbitrary sites' JavaScript all day, `127.0.0.1` is reachable
//! from a page. A profile visiting a hostile site could `fetch()` this port and
//! read the organisation's proxy list. Opening it without answering that would
//! undo the reason the socket was chosen.
//!
//! Four things answer it, and each is load-bearing:
//!
//! 1. **A bearer token**, generated on first run into a 0600 file. A page
//!    cannot read that file, so it cannot form an authorised request.
//! 2. **Any request carrying `Origin` is refused.** A browser attaches that
//!    header to every cross-origin `fetch` and `XMLHttpRequest`; a script does
//!    not. This is what actually keeps pages out, token or no token, and it
//!    holds even if a token leaks into a page's reach.
//! 3. **`Host` must be loopback.** Otherwise a name that resolves to 127.0.0.1
//!    lets a page treat this as same-origin — DNS rebinding, which defeats (2)
//!    by removing the cross-origin-ness.
//! 4. **Bound to 127.0.0.1**, so nothing off the machine can reach it at all.
//!
//! Off unless switched on. A port that exists because it shipped enabled is a
//! port on the machines of everyone who never wanted it.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The conventional port for the automation API.
///
/// Nothing binds it by default — the API is off until `FURY_API_PORT` says
/// otherwise ([`env_port`], or the switch in Settings). This is the number the examples and the
/// documentation use, so that scripts agree with each other.
///
/// Not one of the competitors' numbers: a script pointed at the wrong product
/// should fail to connect rather than half-work against it.
pub const DEFAULT_PORT: u16 = 35000;

/// Where the token lives. Mode 0600, beside the database.
pub fn token_path() -> std::path::PathBuf {
    crate::paths::data_dir().join("api-token")
}

/// The token, created on first use.
pub fn token() -> anyhow::Result<String> {
    let path = token_path();
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }

    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();

    std::fs::write(&path, &token)?;
    // The whole authorisation story, in one file — so it is restricted to this
    // user explicitly rather than left to inherit whatever the directory had.
    fury_platform::perms::owner_only_file(&path)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// On and off
//
// The API used to exist only when the agent was started with FURY_API_PORT,
// which no one using the app can do: the desktop starts the agent. Now it is a
// switch in Settings. Still off until somebody turns it on, for the reason at
// the top of this file; turning it on binds here and now, without restarting
// the agent (a restart would cut off open profiles), and the choice is kept in
// `local-api.json` beside the token so the next agent start brings it back.
//
// FURY_API_PORT, when set, still wins: it is how developers and the examples
// run it, and Settings says so instead of fighting it.
//
// Not reachable over HTTP: the routes below are a fixed list, and this is not
// on it. Only the shell's socket switches the API.

/// Where the choice is kept. Present means on, at that port.
pub fn settings_path() -> std::path::PathBuf {
    crate::paths::data_dir().join("local-api.json")
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    port: u16,
}

fn saved_port() -> Option<u16> {
    let text = std::fs::read_to_string(settings_path()).ok()?;
    serde_json::from_str::<Saved>(&text).ok().map(|s| s.port).filter(|p| *p > 0)
}

/// `FURY_API_PORT=35000` turns it on; `0` and anything unparseable leave it
/// to Settings, so a typo fails closed.
pub fn env_port() -> Option<u16> {
    std::env::var("FURY_API_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
}

struct Live {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Switch {
    agent: Option<std::sync::Weak<crate::ipc::Agent>>,
    live: Option<Live>,
    /// Why the last attempt to listen failed, for Settings to say.
    error: Option<String>,
}

static SWITCH: std::sync::Mutex<Switch> = std::sync::Mutex::new(Switch { agent: None, live: None, error: None });

fn switch() -> std::sync::MutexGuard<'static, Switch> {
    SWITCH.lock().unwrap_or_else(|e| e.into_inner())
}

/// At agent start: remember the agent, and listen if FURY_API_PORT or
/// Settings says so.
pub async fn start(agent: &Arc<crate::ipc::Agent>) {
    switch().agent = Some(Arc::downgrade(agent));
    if let Some(port) = env_port().or_else(saved_port) {
        if let Err(e) = listen(port).await {
            tracing::error!(port, error = %format!("{e:#}"), "the local API could not start");
            switch().error = Some(format!("{e:#}"));
        }
    }
}

async fn listen(port: u16) -> anyhow::Result<()> {
    let agent = switch()
        .agent
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
        .ok_or_else(|| anyhow::anyhow!("the agent is not running"))?;
    let token = token()?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| anyhow::anyhow!("port {port} on 127.0.0.1 is not free ({e})"))?;
    stop();
    let task = tokio::spawn(async move {
        if let Err(e) = serve_on(listener, agent, token).await {
            tracing::error!(error = %e, "the local API stopped");
        }
    });
    let mut s = switch();
    s.live = Some(Live { port, task });
    s.error = None;
    Ok(())
}

fn stop() {
    if let Some(live) = switch().live.take() {
        live.task.abort();
        tracing::info!(port = live.port, "local automation API closed");
    }
}

/// What Settings shows.
pub fn status() -> serde_json::Value {
    let s = switch();
    serde_json::json!({
        "enabled": s.live.is_some(),
        "port": s.live.as_ref().map(|l| l.port),
        "saved_port": saved_port(),
        "default_port": DEFAULT_PORT,
        "from_env": env_port(),
        "error": s.error,
        "token_path": token_path().display().to_string(),
    })
}

/// Settings' switch. Listening comes first and the choice is written only once
/// it works, so a busy port is reported and nothing claims the API is on.
///
/// Boxed with a named type because the call is circular at the type level:
/// the API it starts dispatches IPC, and IPC is where this is called from.
pub fn set(
    enabled: bool,
    port: Option<u16>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<serde_json::Value>> + Send>> {
    Box::pin(set_inner(enabled, port))
}

async fn set_inner(enabled: bool, port: Option<u16>) -> anyhow::Result<serde_json::Value> {
    if let Some(p) = env_port() {
        anyhow::bail!("FURY_API_PORT={p} is set for the agent, which decides instead of Settings");
    }
    if enabled {
        let port = port.or_else(saved_port).unwrap_or(DEFAULT_PORT);
        anyhow::ensure!(port >= 1024, "use a port from 1024 up");
        let already = switch().live.as_ref().map(|l| l.port) == Some(port);
        if !already {
            if let Err(e) = listen(port).await {
                switch().error = Some(format!("{e:#}"));
                return Err(e);
            }
        }
        std::fs::write(settings_path(), serde_json::to_vec(&Saved { port })?)?;
        tracing::info!(port, "local automation API turned on in Settings");
    } else {
        stop();
        switch().error = None;
        match std::fs::remove_file(settings_path()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        tracing::info!("local automation API turned off in Settings");
    }
    Ok(status())
}

/// For FURY_API_PORT callers that start the API themselves (tests).
#[allow(dead_code)]
pub async fn serve(agent: Arc<crate::ipc::Agent>, port: u16) -> anyhow::Result<()> {
    let token = token()?;
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    serve_on(listener, agent, token).await
}

async fn serve_on(listener: TcpListener, agent: Arc<crate::ipc::Agent>, token: String) -> anyhow::Result<()> {
    tracing::info!(
        port = listener.local_addr().map(|a| a.port()).unwrap_or(0),
        token = %token_path().display(),
        "local automation API listening"
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let agent = Arc::clone(&agent);
        let token = token.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, agent, token).await {
                tracing::debug!(error = %e, "api connection ended");
            }
        });
    }
}

struct Request {
    method: String,
    path: String,
    body: String,
    origin: Option<String>,
    host: Option<String>,
    auth: Option<String>,
}

async fn handle(
    mut stream: TcpStream,
    agent: Arc<crate::ipc::Agent>,
    token: String,
) -> anyhow::Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };

    // (2) and (3) before anything else, and before the token is even compared:
    // a page must not be able to learn whether its guess was right.
    if req.origin.is_some() {
        return respond(
            &mut stream,
            403,
            &serde_json::json!({
                "error": "origin_present",
                "message": "This endpoint refuses requests from a browser. It is for scripts.",
            }),
        )
        .await;
    }
    let host_ok = req
        .host
        .as_deref()
        .map(|h| {
            let name = h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h);
            name == "127.0.0.1" || name == "localhost" || name == "[::1]"
        })
        .unwrap_or(false);
    if !host_ok {
        return respond(
            &mut stream,
            403,
            &serde_json::json!({
                "error": "bad_host",
                "message": "Address this by its loopback address.",
            }),
        )
        .await;
    }

    let presented = req
        .auth
        .as_deref()
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Constant time, because the comparison is against a secret and the
    // attacker controls one side of it.
    if !constant_time_eq(presented.as_bytes(), token.as_bytes()) {
        return respond(
            &mut stream,
            401,
            &serde_json::json!({
                "error": "unauthenticated",
                "message": "Send the token from the api-token file as a bearer token.",
            }),
        )
        .await;
    }

    let params: serde_json::Value =
        serde_json::from_str(&req.body).unwrap_or(serde_json::Value::Null);
    let params = if params.is_null() {
        serde_json::json!({})
    } else {
        params
    };

    // Thin on purpose: every route is one IPC method, so the HTTP surface
    // cannot drift away from what the shell uses and be separately wrong.
    let route = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/status") => Some(("status", params)),
        ("GET", "/v1/profiles") => Some(("profiles.list", params)),
        ("GET", "/v1/proxies") => Some(("proxies.list", params)),
        ("GET", "/v1/personas") => Some(("personas.list", params)),
        ("POST", "/v1/profiles/start") => Some(("profile.launch", params)),
        ("POST", "/v1/profiles/stop") => Some(("profile.stop", params)),
        // Making and changing profiles (tester, 04.12.2026: a script that had
        // to ask the person to set a proxy up in the window first, "because
        // the Local API cannot create profiles"). Each is a few IPC calls, the
        // same ones the window and MCP make, so not one-to-one like the above.
        ("POST", "/v1/profiles") => Some(("api.create", params)),
        ("POST", "/v1/profiles/update") => Some(("api.update", params)),
        ("POST", "/v1/profiles/trash") => Some(("api.trash", params)),
        // Gone for good, from the Trash only (tester, 04.12.2026: "is
        // deleting a profile over the API in this update?"). Two steps on
        // purpose: a script with a wrong id moves a live profile to the Trash,
        // where the person can still get it back, and never straight to
        // nothing.
        ("GET", "/v1/trash") => Some(("profiles.trash", params)),
        ("POST", "/v1/profiles/purge") => Some(("api.purge", params)),
        ("POST", "/v1/profiles/extensions") => Some(("api.extensions", params)),
        // Out of `err.cookieKeyLost`, by the script's own decision.
        ("POST", "/v1/profiles/forget-cookies") => Some(("api.forgetCookies", params)),
        ("GET", "/v1/templates") => Some(("templates.list", params)),
        _ => None,
    };

    let Some((method, params)) = route else {
        return respond(
            &mut stream,
            404,
            &serde_json::json!({ "error": "not_found", "message": "No such endpoint." }),
        )
        .await;
    };

    match call(&agent, method, params).await {
        Ok(value) => respond(&mut stream, 200, &serde_json::json!({ "ok": true, "data": value })).await,
        Err(e) => {
            respond(
                &mut stream,
                400,
                &serde_json::json!({
                    "error": "failed",
                    "message": e.to_string(),
                    "code": e.downcast_ref::<crate::ipc::Coded>().map(|c| c.code),
                }),
            )
            .await
        }
    }
}

/// One route's work. Start and stop of a profile this machine does not hold go
/// to the Fury window, because that is where team profiles open.
///
/// The agent has no team: the session and the organisation key live in the
/// desktop, which hands the agent one profile at a time, at launch. So a
/// script asking the agent to start a team profile got "no such profile" --
/// which is what a tester's Interactive Warmup printed on 04.12.2026, run from
/// the Fury window on a profile the window itself listed. The window answers
/// through the same socket MCP uses (desktop/src-tauri/src/broker.rs), with
/// the same code as its Open and Stop buttons: the team's lock, the bundle,
/// the proxy opened with the organisation key, and the upload on close.
///
/// Whether it answers is the window's decision, not this one's: it opens a
/// team profile for an automation the person started there, on the profiles
/// they chose, or for anyone while they have opened team profiles to
/// assistants. The local store is asked first so that a local profile never
/// costs a request to the window.
async fn call(
    agent: &Arc<crate::ipc::Agent>,
    method: &'static str,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let team_method = match method {
        "profile.launch" => "team.launch",
        "profile.stop" => "team.stop",
        // Boxed, every one: the agent's dispatch is a very large future, and
        // nesting it inline in these overflowed a 2 MB test-thread stack
        // (debug build, 04.12.2026). Tokio's workers have the same 2 MB.
        "api.create" => return Box::pin(create(agent, &params)).await,
        "api.update" => {
            let id = local_id(agent, &params).await?;
            return Box::pin(crate::mcp::update_local(&*backend_of(agent), &id, &params)).await;
        }
        "api.trash" => {
            let id = local_id(agent, &params).await?;
            Box::pin(agent.dispatch_public("profiles.delete", serde_json::json!({ "id": id }))).await?;
            return Ok(serde_json::json!({ "trashed": id }));
        }
        "api.purge" => {
            let id = text_of(&params, "id").ok_or_else(|| anyhow::anyhow!("id is required"))?.to_string();
            if agent.has_local_profile(&id).await? {
                anyhow::bail!("{id} is not in the Trash; POST /v1/profiles/trash first");
            }
            if !agent.has_trashed_profile(&id).await? {
                anyhow::bail!("{id} is not in this machine's Trash (GET /v1/trash lists it)");
            }
            if agent.is_running(&id).await {
                anyhow::bail!("the profile is open; close it first");
            }
            Box::pin(agent.dispatch_public("profiles.purge", serde_json::json!({ "id": id }))).await?;
            return Ok(serde_json::json!({ "purged": id }));
        }
        "api.forgetCookies" => {
            let mut ids: Vec<String> = match params.get("ids") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
                _ => Vec::new(),
            };
            ids.extend(text_of(&params, "id").map(str::to_string));
            let all = params.get("all").and_then(serde_json::Value::as_bool) == Some(true);
            if ids.is_empty() && !all {
                anyhow::bail!("say which: \"id\", \"ids\", or \"all\": true for every profile whose cookie key is lost");
            }
            let ask = if all { serde_json::json!({}) } else { serde_json::json!({ "ids": ids }) };
            return Box::pin(agent.dispatch_public("profiles.forgetCookies", ask)).await;
        }
        "api.extensions" => return Box::pin(extensions(agent, &params)).await,
        "profiles.list" => {
            let here = Box::pin(agent.dispatch_public(method, params)).await?;
            return Ok(with_team(here, crate::mcp::shell_call("team.list", serde_json::json!({})).await));
        }
        _ => return Box::pin(agent.dispatch_public(method, params)).await,
    };
    let id = params.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    if id.is_empty() || agent.has_local_profile(&id).await? {
        return agent.dispatch_public(method, params).await;
    }
    let mut ask = serde_json::json!({ "id": id });
    if team_method == "team.launch" {
        // Debugging port always: the window opens a team profile for a
        // caller only so that the caller can drive it.
        ask["background"] = params.get("background").cloned().unwrap_or(serde_json::json!(false));
        ask["headless"] = params.get("headless").cloned().unwrap_or(serde_json::json!(false));
    }
    let r = crate::mcp::shell_call(team_method, ask).await.map_err(|e| {
        anyhow::anyhow!(
            "{id} is not a profile on this machine, and the Fury window did not open it as a team profile: {e:#}"
        )
    })?;
    if r.get("already_open").and_then(|v| v.as_bool()) == Some(true) {
        // Opened from the window, without the debugging port a script needs,
        // or left open by an earlier run. Taking it over is not this call's
        // place: the person may be working in it.
        anyhow::bail!(
            "team profile {id} is already open on this machine. Close it in the Fury window and run again"
        );
    }
    Ok(r)
}

/// `GET /v1/profiles`: this machine's profiles, then the team's, each row
/// with its `origin`. The team's come from the Fury window, as MCP's list does
/// (mcp.rs, `fury_list_profiles`), and in the same shape: no notes, no proxy
/// address, plus `can_open` and `in_use_on`. A tester, 13.12.2026: his
/// automation tool read this list, saw none of the 19 team profiles it was
/// meant to run, although start and stop already took their ids.
///
/// A window that is closed, signed out or has team profiles closed to scripts
/// (the AI assistants screen) leaves the team's out and the call succeeds:
/// the answer stays the array a script already reads, and the local profiles
/// do not depend on the window.
fn with_team(here: serde_json::Value, team: anyhow::Result<serde_json::Value>) -> serde_json::Value {
    let mut rows: Vec<serde_json::Value> = here.as_array().cloned().unwrap_or_default();
    for r in &mut rows {
        r["origin"] = serde_json::json!("local");
    }
    match team {
        Ok(serde_json::Value::Array(team)) => rows.extend(team.into_iter().map(|mut r| {
            r["origin"] = serde_json::json!("team");
            r
        })),
        Ok(_) => {}
        Err(e) => tracing::debug!("team profiles not listed: {e:#}"),
    }
    serde_json::Value::Array(rows)
}

/// The agent as MCP's backend, so the Local API reuses MCP's proxy lookup and
/// profile change instead of keeping a second copy of each.
fn backend_of(agent: &Arc<crate::ipc::Agent>) -> Box<crate::mcp::Backend> {
    let agent = Arc::clone(agent);
    Box::new(move |method, params| {
        let agent = Arc::clone(&agent);
        Box::pin(async move { agent.dispatch_public(method, params).await })
    })
}

fn text_of<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty())
}

/// `id` of a profile this machine holds. Team profiles are changed in the
/// window, where the organisation key and the server are.
async fn local_id(agent: &Arc<crate::ipc::Agent>, params: &serde_json::Value) -> anyhow::Result<String> {
    let id = text_of(params, "id").ok_or_else(|| anyhow::anyhow!("id is required"))?.to_string();
    if !agent.has_local_profile(&id).await? {
        anyhow::bail!("{id} is not a profile on this machine (team profiles are changed in the Fury window)");
    }
    Ok(id)
}

/// `POST /v1/profiles`: one profile or a batch, optionally from a saved
/// template (the batch dialog's), with its extensions installed.
///
/// What is not taken from the caller is the fingerprint: a seed per profile,
/// and a persona per profile picked among this computer's OS (or `os`) by how
/// common each machine is, unless `persona` names one -- as in the window.
async fn create(agent: &Arc<crate::ipc::Agent>, p: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    use serde_json::{json, Value};
    let backend = backend_of(agent);
    let template = match text_of(p, "template") {
        Some(name) => {
            let all = Box::pin(agent.dispatch_public("templates.list", json!({}))).await?;
            all.as_array()
                .and_then(|a| a.iter().find(|t| t.get("name").and_then(Value::as_str) == Some(name)).cloned())
                .ok_or_else(|| anyhow::anyhow!("no template {name:?} (GET /v1/templates lists them)"))?
        }
        None => json!({}),
    };
    // The caller's value, else the template's, else nothing.
    let field = |k: &str, tk: &str| -> Option<Value> {
        p.get(k).filter(|v| !v.is_null()).or_else(|| template.get(tk).filter(|v| !v.is_null())).cloned()
    };
    let strings = |k: &str| -> Option<Vec<String>> {
        field(k, k).and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()))
    };
    let string = |k: &str, tk: &str| -> String {
        field(k, tk).and_then(|v| v.as_str().map(|s| s.trim().to_string())).unwrap_or_default()
    };

    let count = p.get("count").and_then(Value::as_u64).unwrap_or(1);
    if !(1..=500).contains(&count) {
        anyhow::bail!("count must be 1-500");
    }
    let name = match string("name", "pattern") {
        n if n.is_empty() => "Profile {n}".to_string(),
        n => n,
    };
    let proxy_id: Option<String> = match (text_of(p, "proxy"), text_of(p, "proxy_line")) {
        (Some(px), _) => Some(crate::mcp::proxy_ref(&*backend, px).await?),
        (None, Some(line)) => Some(crate::mcp::import_one_proxy(&*backend, line).await?),
        (None, None) => Some(string("proxy_id", "proxy_id")).filter(|s| !s.is_empty()),
    };
    let languages = strings("languages").filter(|l| !l.is_empty());
    let timezone = Some(string("timezone", "timezone")).filter(|s| !s.is_empty());
    let profile = json!({
        "id": "", "project_id": null, "name": "",
        "notes": string("notes", "notes"),
        "tags": strings("tags").unwrap_or_default(),
        "status": string("stage", "status"),
        "persona_id": text_of(p, "persona").unwrap_or_default(),
        "fp_seed": 0, "proxy": null, "proxy_id": proxy_id,
        "timezone": timezone, "languages": languages, "overrides": {},
        "start_urls": strings("start_urls").unwrap_or_default(),
        "allow_no_proxy": false, "last_opened_at": null,
    });
    // A named machine has to exist (a typo would make profiles that never
    // open), and one of another OS than this computer's is allowed but said:
    // checkers catch it (the profile dialog warns the same way).
    let host = fury_shared::catalogue::host_os();
    let mut other_os: Option<String> = None;
    if let Some(want) = text_of(p, "persona") {
        let all = Box::pin(agent.dispatch_public("personas.list", json!({}))).await?;
        let found = all
            .as_array()
            .and_then(|a| a.iter().find(|x| x.get("id").and_then(Value::as_str) == Some(want)).cloned())
            .ok_or_else(|| anyhow::anyhow!("no machine {want:?} (GET /v1/personas lists them)"))?;
        let os = found.get("os").and_then(Value::as_str).unwrap_or_default().split(' ').next().unwrap_or_default().to_string();
        if host.is_some_and(|h| h != os) {
            other_os = Some(os);
        }
    } else if let Some(os) = text_of(p, "os") {
        let os = os.to_lowercase();
        let named = if os.contains("win") { "Windows" } else if os.contains("mac") { "macOS" } else if os.contains("android") { "Android" } else if os.contains("linux") { "Linux" } else { "" };
        if host.is_some_and(|h| !named.is_empty() && h != named) {
            other_os = Some(named.to_string());
        }
    }
    let extensions = field("extensions", "extensions").unwrap_or_else(|| json!([]));
    if !extensions.is_array() {
        anyhow::bail!("extensions is a list: [{{\"path\": \"/path/to/folder\"}}, {{\"store_id\": \"...\"}}]");
    }
    let mut r = Box::pin(agent.dispatch_public(
        "profiles.createMany",
        json!({
            "count": count, "name_pattern": name, "name_exact": true, "template": profile,
            "os": text_of(p, "os"), "extensions": extensions,
        }),
    ))
    .await?;
    if proxy_id.is_none() {
        r["note"] = json!("No proxy: these profiles will not open until one is set (POST /v1/profiles/update with proxy or proxy_line).");
    } else if count > 1 {
        r["note"] = json!("All of them share one proxy. Give each account its own exit before using them.");
    }
    if let (Some(os), Some(h)) = (other_os, host) {
        r["warning"] = json!(format!(
            "These are {os} machines on a {h} computer. Checkers such as fingerprint.com flag a profile whose OS is not the computer's; leave out os and persona to get {h} machines."
        ));
    }
    Ok(r)
}

/// `POST /v1/profiles/extensions`: install into profiles of this machine.
/// `ids` (or `id`), and `extensions` as in `POST /v1/profiles` -- or one
/// extension's `path` / `store_id` given directly.
async fn extensions(agent: &Arc<crate::ipc::Agent>, p: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    use serde_json::{json, Value};
    let mut ids: Vec<String> = p
        .get("ids")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if let Some(id) = text_of(p, "id") {
        ids.push(id.to_string());
    }
    if ids.is_empty() {
        anyhow::bail!("ids is required");
    }
    let mut here = Vec::new();
    let mut skipped = Vec::new();
    for id in ids {
        if agent.has_local_profile(&id).await? {
            here.push(id);
        } else {
            skipped.push(json!({ "id": id, "reason": "not_here" }));
        }
    }
    let specs: Vec<Value> = match p.get("extensions").and_then(Value::as_array) {
        Some(list) => list.clone(),
        None => {
            let mut one = json!({});
            for k in ["path", "store_id"] {
                if let Some(v) = text_of(p, k) {
                    one[k] = json!(v);
                }
            }
            if one.as_object().is_some_and(|o| o.is_empty()) {
                anyhow::bail!("give path (a folder, .crx or .zip on this machine) or store_id");
            }
            vec![one]
        }
    };
    let results = if here.is_empty() { vec![] } else { Box::pin(crate::ipc::install_extension_specs(agent, &here, &specs)).await };
    Ok(json!({ "results": results, "skipped": skipped }))
}

async fn read_request(stream: &mut TcpStream) -> anyhow::Result<Option<Request>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];

    // Headers first. Bounded, because an unbounded read from an unauthenticated
    // socket is a way to exhaust this process's memory from a page that cannot
    // even authenticate.
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            anyhow::bail!("request head too large");
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let start = lines.next().unwrap_or_default();
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or("").to_string();

    let header = |name: &str| -> Option<String> {
        head.lines()
            .skip(1)
            .find(|l| l.to_ascii_lowercase().starts_with(&format!("{name}:")))
            .map(|l| l[l.find(':').unwrap() + 1..].trim().to_string())
    };

    let length: usize = header("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if length > 1024 * 1024 {
        anyhow::bail!("request body too large");
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(Some(Request {
        method,
        path,
        body: String::from_utf8_lossy(&body).to_string(),
        origin: header("origin"),
        host: header("host"),
        auth: header("authorization"),
    }))
}

async fn respond(
    stream: &mut TcpStream,
    status: u16,
    body: &serde_json::Value,
) -> anyhow::Result<()> {
    let body = serde_json::to_vec(body)?;
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        match status {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Bad Request",
        },
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_list_carries_team_profiles_when_the_window_gives_them() {
        use serde_json::json;
        let here = json!([{ "id": "l1", "name": "Mine" }]);
        let both = super::with_team(here.clone(), Ok(json!([{ "id": "t1", "name": "Reddit 1", "can_open": true }])));
        assert_eq!(
            both,
            json!([
                { "id": "l1", "name": "Mine", "origin": "local" },
                { "id": "t1", "name": "Reddit 1", "can_open": true, "origin": "team" },
            ])
        );
        let alone = super::with_team(here, Err(anyhow::anyhow!("the Fury window is not open")));
        assert_eq!(alone, json!([{ "id": "l1", "name": "Mine", "origin": "local" }]), "still the array, local only");
    }

    use super::*;

    #[test]
    fn tokens_compare_without_leaking_where_they_differ() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn a_loopback_host_is_accepted_and_a_rebound_name_is_not() {
        // The check as `handle` performs it. A name that resolves to 127.0.0.1
        // would otherwise make this same-origin for a page, which is the whole
        // of DNS rebinding.
        let ok = |h: &str| {
            let name = h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h);
            name == "127.0.0.1" || name == "localhost" || name == "[::1]"
        };
        assert!(ok("127.0.0.1:35000"));
        assert!(ok("localhost:35000"));
        assert!(ok("127.0.0.1"));
        assert!(!ok("api.attacker.example:35000"));
        assert!(!ok("fury.local:35000"));
    }

    /// The Settings switch: on listens and is remembered, a busy port is an
    /// error and nothing is remembered, off closes the port and forgets, and
    /// FURY_API_PORT is not overruled.
    /// A start or stop for an id this machine does not hold goes to the Fury
    /// window (a team profile, as a tester's Interactive Warmup asked for on
    /// 04.12.2026), and a local one never touches it. A fake window stands in
    /// for broker.rs: it records what it was asked and answers as it does.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_team_profile_starts_and_stops_through_the_window() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-api-team-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        std::fs::create_dir_all(&home).unwrap();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe {
            std::env::set_var("FURY_HOME", &home);
            std::env::set_var("FURY_SHELL_SOCKET", home.join("shell.sock"));
        }
        let agent = crate::ipc::Agent::new().await.expect("an agent in a scratch home");

        // No window: the error says where team profiles come from.
        let err = super::call(&agent, "profile.launch", serde_json::json!({ "id": "t1" })).await.unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("not a profile on this machine") && err.contains("window is not open"), "{err}");

        // A window that answers, one request per connection, as shell_call makes them.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let mut listener = fury_platform::Listener::bind(&fury_platform::shell_endpoint()).unwrap();
        let log = seen.clone();
        let window = tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                if BufReader::new(read).read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                log.lock().unwrap().push(req.clone());
                let ok = match (req["method"].as_str(), req["params"]["id"].as_str()) {
                    (Some("team.launch"), Some("busy")) => serde_json::json!({ "already_open": true }),
                    (Some("team.launch"), _) => serde_json::json!({ "pid": 7, "ws_endpoint": "ws://127.0.0.1:9/x", "relay_port": 5 }),
                    (Some("team.list"), _) => serde_json::json!([{ "id": "t1", "name": "Reddit 1", "can_open": true }]),
                    _ => serde_json::json!({ "stopped": true }),
                };
                let mut bytes = serde_json::to_vec(&serde_json::json!({ "id": req["id"], "ok": ok })).unwrap();
                bytes.push(b'\n');
                write.write_all(&bytes).await.ok();
                write.flush().await.ok();
            }
        });

        let r = super::call(&agent, "profile.launch", serde_json::json!({ "id": "t1", "cdp": true })).await.unwrap();
        assert_eq!(r["ws_endpoint"], "ws://127.0.0.1:9/x", "the window's launch is the reply: {r}");
        super::call(&agent, "profile.stop", serde_json::json!({ "id": "t1" })).await.unwrap();
        let err = super::call(&agent, "profile.launch", serde_json::json!({ "id": "busy" })).await.unwrap_err();
        assert!(format!("{err:#}").contains("already open"), "{err:#}");
        {
            let seen = seen.lock().unwrap();
            let asked: Vec<(&str, &str)> = seen
                .iter()
                .map(|r| (r["method"].as_str().unwrap(), r["params"]["id"].as_str().unwrap()))
                .collect();
            assert_eq!(asked, [("team.launch", "t1"), ("team.stop", "t1"), ("team.launch", "busy")]);
            assert_eq!(seen[0]["params"]["background"], false, "a warm-up runs in front");
            assert_eq!(seen[0]["params"]["headless"], false);
        }

        // A profile of this machine's own stays with the agent.
        let persona = crate::personas::all().into_iter().next().expect("a persona").id;
        let local = agent
            .dispatch_public(
                "profiles.upsert",
                serde_json::json!({
                    "id": "", "project_id": null, "name": "local", "notes": "", "tags": [], "status": "",
                    "persona_id": persona, "fp_seed": 0, "proxy": null, "proxy_id": null,
                    "timezone": null, "languages": null, "overrides": {},
                    "start_urls": [], "allow_no_proxy": false, "last_opened_at": null,
                }),
            )
            .await
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let _ = super::call(&agent, "profile.stop", serde_json::json!({ "id": local })).await;
        assert_eq!(seen.lock().unwrap().len(), 3, "a local profile never asks the window");

        // The list a script reads has both, each with where it lives.
        let list = super::call(&agent, "profiles.list", serde_json::json!({})).await.unwrap();
        let rows: Vec<(&str, &str)> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["id"].as_str().unwrap(), p["origin"].as_str().unwrap()))
            .collect();
        assert_eq!(rows, [(local.as_str(), "local"), ("t1", "team")], "{list}");

        window.abort();
        unsafe {
            std::env::remove_var("FURY_SHELL_SOCKET");
            std::env::remove_var("FURY_HOME");
        }
        std::fs::remove_dir_all(&home).ok();
    }

    /// The routes a script makes profiles with (tester, 04.12.2026): a batch
    /// with an extension from a folder, a saved template that carries an
    /// extension the window handed over, a change, the Trash. No network: a
    /// proxy is named, never dialled, and the extension is a folder.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_script_creates_profiles_with_extensions_changes_and_trashes_them() {
        use serde_json::json;
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-api-create-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        std::fs::create_dir_all(&home).unwrap();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe { std::env::set_var("FURY_HOME", &home) };
        let agent = crate::ipc::Agent::new().await.expect("an agent in a scratch home");

        // An unpacked extension, as a developer keeps one.
        let ext = home.join("my-ext");
        std::fs::create_dir_all(ext.join(".git")).unwrap();
        std::fs::write(ext.join(".git/HEAD"), "ref").unwrap();
        std::fs::write(ext.join("manifest.json"), r#"{"manifest_version":3,"name":"My helper","version":"1.2"}"#).unwrap();
        std::fs::write(ext.join("bg.js"), "1").unwrap();

        let r = super::call(&agent, "api.create", json!({
            "name": "Shop {n}", "count": 2, "os": "windows", "tags": ["api"],
            "extensions": [{ "path": ext.display().to_string() }],
        })).await.unwrap();
        let ids: Vec<String> = serde_json::from_value(r["created"].clone()).unwrap();
        assert_eq!(ids.len(), 2, "{r}");
        assert!(r["note"].as_str().unwrap().contains("No proxy"), "{r}");
        assert_eq!(r["machines"][0]["os"], "Windows", "the answer names each machine: {r}");
        assert_eq!(
            r.get("warning").is_some(),
            fury_shared::catalogue::host_os().is_some_and(|h| h != "Windows"),
            "a machine of another OS is said, and only then: {r}"
        );
        let err = super::call(&agent, "api.create", json!({ "name": "x", "persona": "no-such-machine" })).await.unwrap_err();
        assert!(format!("{err:#}").contains("GET /v1/personas"), "{err:#}");
        let st = super::call(&agent, "status", json!({})).await.unwrap();
        assert_eq!(st["host_os"], json!(fury_shared::catalogue::host_os()));
        let installed = &r["extensions"][0];
        assert_eq!(installed["installed"].as_array().unwrap().len(), 2, "{r}");
        let ext_id = installed["extension"]["id"].as_str().unwrap().to_string();
        let list = agent.dispatch_public("profiles.list", json!({})).await.unwrap();
        for id in &ids {
            let p = list.as_array().unwrap().iter().find(|p| p["id"] == json!(id)).unwrap();
            assert!(p["name"].as_str().unwrap().starts_with("Shop "), "{p}");
            assert_eq!(p["tags"], json!(["api"]));
            let persona = crate::personas::load(p["persona_id"].as_str().unwrap()).unwrap();
            assert_eq!(persona.os.name, "Windows", "os decides the machine");
            let dir = crate::paths::extensions_dir(id).join(&ext_id);
            assert!(dir.join("bg.js").is_file() && !dir.join(".git").exists(), "{}", dir.display());
        }

        // One, named exactly; os left out means this computer's.
        let one = super::call(&agent, "api.create", json!({ "name": "Solo" })).await.unwrap();
        assert!(one.get("warning").is_none(), "this computer's OS is not warned about: {one}");
        let solo = one["created"][0].as_str().unwrap().to_string();
        let list = agent.dispatch_public("profiles.list", json!({})).await.unwrap();
        let p = list.as_array().unwrap().iter().find(|p| p["id"] == json!(solo)).unwrap();
        assert_eq!(p["name"], "Solo");
        if let Some(host) = fury_shared::catalogue::host_os() {
            assert_eq!(crate::personas::load(p["persona_id"].as_str().unwrap()).unwrap().os.name, host);
        }

        // A template as the window saves one: the extension kept by the agent.
        let kept = agent.dispatch_public("extensions.stash", json!({ "path": ext.display().to_string() })).await.unwrap();
        assert_eq!(kept["stash"], json!(ext_id), "the same key, so the same id: {kept}");
        std::fs::remove_dir_all(&ext).unwrap();
        agent.dispatch_public("templates.save", json!({ "template": {
            "name": "Shops", "pattern": "T {n}", "proxy_id": "", "tags": ["tpl"], "status": "warming",
            "start_urls": [], "languages": [], "timezone": "", "notes": "",
            "extensions": [{ "stash": kept["stash"], "name": kept["name"], "version": kept["version"] }],
        }})).await.unwrap();
        let t = super::call(&agent, "templates.list", json!({})).await.unwrap();
        assert_eq!(t[0]["name"], "Shops");
        let r = super::call(&agent, "api.create", json!({ "template": "Shops", "count": 1 })).await.unwrap();
        let tid = r["created"][0].as_str().unwrap().to_string();
        assert_eq!(r["extensions"][0]["installed"], json!([tid]), "{r}");
        let list = agent.dispatch_public("profiles.list", json!({})).await.unwrap();
        let p = list.as_array().unwrap().iter().find(|p| p["id"] == json!(tid)).unwrap();
        assert_eq!((p["name"].as_str(), p["status"].as_str()), (Some("T 1"), Some("warming")));
        assert!(super::call(&agent, "api.create", json!({ "template": "Nope" })).await.is_err());

        // Changed and trashed; a stranger's id is refused.
        super::call(&agent, "api.update", json!({ "id": solo, "name": "Solo 2", "tags": ["x"] })).await.unwrap();
        let list = agent.dispatch_public("profiles.list", json!({})).await.unwrap();
        let p = list.as_array().unwrap().iter().find(|p| p["id"] == json!(solo)).unwrap();
        assert_eq!((p["name"].as_str(), p["tags"].clone()), (Some("Solo 2"), json!(["x"])));
        let err = super::call(&agent, "api.update", json!({ "id": "nope", "name": "x" })).await.unwrap_err();
        assert!(format!("{err:#}").contains("not a profile on this machine"), "{err:#}");
        let r = super::call(&agent, "api.extensions", json!({ "ids": [solo, "nope"], "extensions": [{ "stash": ext_id }] })).await.unwrap();
        assert_eq!(r["results"][0]["installed"], json!([solo]), "{r}");
        assert_eq!(r["skipped"][0]["reason"], "not_here");
        let err = super::call(&agent, "api.purge", json!({ "id": solo })).await.unwrap_err();
        assert!(format!("{err:#}").contains("not in the Trash"), "{err:#}");
        assert!(agent.has_local_profile(&solo).await.unwrap(), "a live profile survives a purge");
        super::call(&agent, "api.trash", json!({ "id": solo })).await.unwrap();
        assert!(!agent.has_local_profile(&solo).await.unwrap(), "in the Trash");
        let trash = super::call(&agent, "profiles.trash", json!({})).await.unwrap();
        assert!(trash.as_array().unwrap().iter().any(|p| p["id"] == json!(solo)), "{trash}");
        let dir = crate::paths::profile_dir(&solo);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Cookies"), b"x").unwrap();
        let r = super::call(&agent, "api.purge", json!({ "id": solo })).await.unwrap();
        assert_eq!(r["purged"], json!(solo));
        assert!(!agent.has_trashed_profile(&solo).await.unwrap() && !dir.exists(), "gone, data and all");
        let err = super::call(&agent, "api.purge", json!({ "id": solo })).await.unwrap_err();
        assert!(format!("{err:#}").contains("not in this machine's Trash"), "{err:#}");

        // The same over the socket a script uses: the routes are wired, and a
        // page is still refused.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = super::token().unwrap();
        let server = tokio::spawn(super::serve_on(listener, std::sync::Arc::clone(&agent), token.clone()));
        let http = |method: &'static str, path: &'static str, body: String, origin: bool| {
            let token = token.clone();
            async move {
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let head = format!(
                    "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n{}Content-Length: {}\r\n\r\n{body}",
                    if origin { "Origin: https://site.example\r\n" } else { "" },
                    body.len()
                );
                s.write_all(head.as_bytes()).await.unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).await.unwrap();
                out
            }
        };
        let r = http("POST", "/v1/profiles", json!({ "name": "Wire" }).to_string(), false).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"created\""), "{r}");
        let r = http("GET", "/v1/profiles", String::new(), false).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"origin\":\"local\""), "no window here, local rows: {r}");
        let r = http("GET", "/v1/templates", String::new(), false).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("Shops"), "{r}");
        let r = http("POST", "/v1/profiles/update", json!({ "id": "nope" }).to_string(), false).await;
        assert!(r.starts_with("HTTP/1.1 400") && r.contains("not a profile on this machine"), "{r}");
        let r = http("GET", "/v1/trash", String::new(), false).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"data\""), "{r}");
        let r = http("POST", "/v1/profiles/purge", json!({ "id": "nope" }).to_string(), false).await;
        assert!(r.starts_with("HTTP/1.1 400") && r.contains("Trash"), "{r}");
        let r = http("POST", "/v1/profiles", "{}".into(), true).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        server.abort();

        unsafe { std::env::remove_var("FURY_HOME") };
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn the_settings_switch_listens_remembers_and_closes() {
        let _guard = crate::ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("fury-api-switch-{}", std::process::id()));
        std::fs::remove_dir_all(&home).ok();
        // SAFETY: the mutex above is what makes this single-threaded.
        unsafe {
            std::env::set_var("FURY_HOME", &home);
            std::env::remove_var("FURY_API_PORT");
        }
        let agent = crate::ipc::Agent::new().await.expect("an agent in a scratch home");
        super::start(&agent).await;
        assert_eq!(super::status()["enabled"], false, "off until asked for");

        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let on = super::set(true, Some(free)).await.unwrap();
        assert_eq!(on["enabled"], true);
        assert_eq!(on["port"], free);
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", free)).await.is_ok(), "listening");
        assert_eq!(super::saved_port(), Some(free), "remembered for the next start");

        // A port something else holds: refused, and the switch stays where it was.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = held.local_addr().unwrap().port();
        let err = super::set(true, Some(busy)).await.unwrap_err();
        assert!(format!("{err:#}").contains("not free"), "{err:#}");
        assert_eq!(super::saved_port(), Some(free), "a failed switch writes nothing");
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", free)).await.is_ok(), "still on the old port");

        let off = super::set(false, None).await.unwrap();
        assert_eq!(off["enabled"], false);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", free)).await.is_err(), "closed");
        assert!(!super::settings_path().exists(), "forgotten");

        // SAFETY: still under the mutex.
        unsafe { std::env::set_var("FURY_API_PORT", "35000") };
        assert!(super::set(true, Some(free)).await.is_err(), "FURY_API_PORT decides");
        unsafe {
            std::env::remove_var("FURY_API_PORT");
            std::env::remove_var("FURY_HOME");
        }
        drop(held);
        std::fs::remove_dir_all(&home).ok();
    }
}
