// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Team profiles for an AI assistant.
//!
//! `fury-agent mcp` talks to the agent, and the agent has no team: the session
//! token and the organisation key live in this process and in a keychain entry
//! only this binary can read (session.rs), and the agent is handed one profile
//! at a time, at launch. So an assistant asked about team profiles found none
//! and said so -- a tester read that as the assistant being confused
//! (01.12.2026: "does Fury's MCP not do team profiles, or is my Claude
//! dumb?").
//!
//! This is the missing half: a socket beside the agent's, owner-only like it
//! (fury_platform::Listener), answering four requests with the same code the
//! window's buttons run. Nothing here hands out a key, a token or a proxy
//! credential; the most it does is open a profile the person could open
//! themselves, which the agent then drives as it drives a local one.
//!
//! Any program running as this person can reach the socket, which is why it
//! answers only while `assistants_team` is on (the AI assistants screen) and
//! the window is signed in -- or, without the switch, to open and close the
//! profiles of an automation the person started here (`allowed`). The team's own rule still applies on top: a
//! profile whose member may not export cookies has no debugging port
//! (`deny_cdp`), so it opens for them and is refused to an assistant.
//!
//! Protocol: the agent's. One JSON line `{id, method, params}` in, one line
//! `{id, ok}` or `{id, err, code}` out.

use serde_json::{json, Value};
use tauri::{AppHandle, Manager};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::commands::{self, ApiErr, AppState};

/// Listen for as long as the process lives. A failure to bind is logged and
/// costs only this feature: the window works the same without it.
pub async fn serve(app: AppHandle) {
    let endpoint = fury_platform::shell_endpoint();
    // Something already answering is another copy of this shell (the
    // single-instance guard makes that a debug build beside an installed one
    // sharing a data directory). Taking its address over would leave its
    // assistant talking to a window that is not the one on screen.
    if fury_platform::Stream::connect(&endpoint).await.is_ok() {
        tracing::warn!(%endpoint, "another Fury window answers for assistants; not listening");
        return;
    }
    let mut listener = match fury_platform::Listener::bind(&endpoint) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(%endpoint, "assistants cannot reach team profiles: {e}");
            return;
        }
    };
    tracing::info!(%endpoint, "listening for assistants");
    loop {
        match listener.accept().await {
            Ok(stream) => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = connection(app, stream).await {
                        tracing::debug!("assistant connection ended: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::warn!("assistant socket: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

async fn connection(app: AppHandle, stream: fury_platform::Stream) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => {
                let id = msg.get("id").cloned().unwrap_or(Value::Null);
                let method = msg.get("method").and_then(Value::as_str).unwrap_or_default().to_string();
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                match dispatch(&app, &method, params).await {
                    Ok(ok) => json!({ "id": id, "ok": ok }),
                    Err(e) => json!({ "id": id, "err": e.message, "code": e.code }),
                }
            }
            Err(e) => json!({ "id": null, "err": format!("not JSON: {e}") }),
        };
        let mut bytes = serde_json::to_vec(&reply).unwrap_or_default();
        bytes.push(b'\n');
        write.write_all(&bytes).await?;
        write.flush().await?;
    }
    Ok(())
}

fn id_param(params: &Value) -> Result<String, ApiErr> {
    params
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiErr::local("id is required"))
}

/// Whether a request may go further. The assistants switch opens everything
/// here to any caller. Without it, only an automation the person started in
/// this window, and only to open and close the profiles that run was started
/// on (automations.rs, `running_job_holds`): the script reaches the window
/// through the agent's local API (agent/src/http.rs), so pressing Run has to
/// be what lets it through, or a team profile cannot be warmed from the
/// Automations screen at all (a tester, 04.12.2026: "no such profile").
///
/// Any program running as this person can reach the socket and could ask
/// for one of those profiles while the run lasts. It gets what the run was
/// going to do anyway, to profiles the person picked; and the team's own
/// rule still holds (`deny_cdp`).
fn allowed(assistants_team: bool, method: &str, run_holds: bool) -> bool {
    assistants_team || (matches!(method, "team.launch" | "team.stop") && run_holds)
}

async fn dispatch(app: &AppHandle, method: &str, params: Value) -> Result<Value, ApiErr> {
    let state = app.state::<AppState>();
    let switch = state.settings.lock().unwrap().assistants_team;
    let run_holds = id_param(&params).map(|id| crate::automations::running_job_holds(&id)).unwrap_or(false);
    if !allowed(switch, method, run_holds) {
        return Err(ApiErr::coded(
            "err.aiTeamOff",
            "Team profiles are not open to assistants or scripts on this machine. An automation started \
             from the Fury window can open the team profiles it was started on; for anything else the \
             person can turn team profiles on in Fury, on the AI assistants screen.",
        ));
    }
    if !commands::team_mode(&state) {
        // Nothing to list rather than an error: a person working locally has
        // no team profiles, and an assistant should not report one missing.
        return match method {
            "team.list" => Ok(json!([])),
            _ => Err(ApiErr::local("This Fury is not connected to a team server.")),
        };
    }
    if state.session.token().is_none() {
        return Err(ApiErr::coded(
            "err.aiTeamSignedOut",
            "Fury is signed out of the team server. The person has to sign in in the Fury window first.",
        ));
    }
    match method {
        "team.list" => {
            let rows = commands::profiles(app.state(), None, None).await?;
            let here = running_here().await;
            let rows: Vec<Value> = rows
                .iter()
                .filter_map(|p| serde_json::to_value(p).ok())
                .filter(|p| p.get("origin").and_then(Value::as_str) == Some("team"))
                .map(|p| summary(&p, &here))
                .collect();
            Ok(Value::Array(rows))
        }
        "team.launch" => {
            let id = id_param(&params)?;
            // Opened here already, from the window or by an earlier request:
            // taking the lock again would be refused as this machine's own.
            if running_here().await.contains(&id) {
                return Ok(json!({ "already_open": true }));
            }
            let flag = |k: &str| params.get(k).and_then(Value::as_bool).unwrap_or(false);
            let show = commands::Show { background: flag("background"), headless: flag("headless") };
            tracing::info!(profile = %id, ?show, "assistant opens a team profile");
            commands::launch_for_assistant(&state, &id, show).await
        }
        "team.stop" => {
            let id = id_param(&params)?;
            tracing::info!(profile = %id, "assistant closes a team profile");
            Ok(commands::stop(app.state(), id, Some("team".into())).await?)
        }
        "team.warm" => {
            let targets = serde_json::from_value(params.get("targets").cloned().unwrap_or(Value::Null))
                .map_err(|e| ApiErr::local(format!("targets: {e}")))?;
            let plan = params.get("plan").cloned().unwrap_or_else(|| json!({}));
            tracing::info!("assistant warms team profiles");
            Ok(commands::warm_start(app.state(), targets, plan).await?)
        }
        other => Err(ApiErr::local(format!("no method {other:?}"))),
    }
}

/// Ids of the profiles the agent has open on this machine.
pub(crate) async fn running_here() -> Vec<String> {
    crate::agent::call::<Value>("status", json!({}))
        .await
        .ok()
        .and_then(|s| s.get("running").cloned())
        .and_then(|r| serde_json::from_value(r).ok())
        .unwrap_or_default()
}

/// A team row as an assistant needs it. Like the agent's own summary
/// (agent/src/mcp.rs): no notes, no proxy host or credentials, and no
/// colleague's address -- only the name of the machine a profile is open on.
fn summary(p: &Value, here: &[String]) -> Value {
    let id = p.get("id").and_then(Value::as_str).unwrap_or_default();
    let perms: Vec<&str> = p
        .get("permissions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let open_here = here.iter().any(|h| h == id);
    let in_use_on = p
        .get("lock")
        .filter(|l| !l.is_null() && !open_here)
        .and_then(|l| l.get("machine_name").cloned());
    json!({
        "id": id,
        "name": p.get("name"),
        "tags": p.get("tags"),
        "stage": p.get("status"),
        "project": p.get("project_name"),
        "proxy": p.get("proxy").filter(|x| !x.is_null()).map(|x| json!({
            "name": x.get("name"), "type": x.get("kind"), "country": x.get("country"),
        })),
        "open": open_here,
        "in_use_on": in_use_on,
        "can_open": perms.contains(&"launch"),
        // The team closes the debugging port to anyone who may not export
        // cookies (rbac.rs, deny_cdp), and the page tools need it.
        "can_drive": perms.contains(&"export_cookies"),
        "last_opened": p.get("last_opened_at"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_opens_only_its_own_profiles_and_only_to_open_and_close_them() {
        assert!(allowed(true, "team.list", false), "the switch opens everything");
        assert!(allowed(false, "team.launch", true), "a run on this profile");
        assert!(allowed(false, "team.stop", true));
        assert!(!allowed(false, "team.launch", false), "no run on this profile");
        assert!(!allowed(false, "team.list", true), "a run does not list the team");
        assert!(!allowed(false, "team.warm", true), "nor warm through the window's own warm-up");
    }

    #[test]
    fn a_team_row_leaves_without_notes_host_or_a_colleagues_address() {
        let row = json!({
            "id": "t1", "name": "Shop US", "tags": ["warm"], "status": "warming", "project_name": "US",
            "notes": "login: me / pass: secret",
            "proxy": { "id": "x", "name": "us1", "kind": "socks5", "display": "us.exit:1080", "country": "US" },
            "lock": { "user_id": "u", "user_email": "colleague@example.com", "machine_name": "WIN-7" },
            "permissions": ["view", "launch"],
            "origin": "team",
        });
        let s = summary(&row, &[]).to_string();
        assert!(!s.contains("secret") && !s.contains("us.exit") && !s.contains("colleague@"), "{s}");
        let v = summary(&row, &[]);
        assert_eq!(v["in_use_on"], "WIN-7");
        assert_eq!((v["can_open"].as_bool(), v["can_drive"].as_bool()), (Some(true), Some(false)));
        let mine = summary(&row, &["t1".to_string()]);
        assert_eq!(mine["open"], true);
        assert!(mine["in_use_on"].is_null(), "open here is not in use elsewhere: {mine}");
    }
}
