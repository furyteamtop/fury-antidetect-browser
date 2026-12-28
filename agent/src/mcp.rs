// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! `fury-agent mcp`: Fury as an MCP server, for Claude Desktop, Cursor, Claude
//! Code and any other client that speaks the Model Context Protocol.
//!
//! It is this binary rather than a script because a script needs an
//! interpreter, and the Python one that came before it (tools/mcp/fury-mcp.py,
//! removed in 0.2.18) also needed the local HTTP API switched on with an
//! environment variable no ordinary install sets. So it worked for whoever
//! wrote it. A tester looking for MCP "like AdsPower has" found the paragraph
//! in the README and nothing in the application (08.10.2026).
//!
//! Every installed copy has this binary, so the desktop can point a client at
//! it with one button. It talks to the agent over the same socket the desktop
//! uses -- no port, no token -- and starts the agent if nothing answers.
//!
//! Team profiles are the one thing the agent cannot answer for: their lock and
//! keys live in the desktop shell. Requests for them (`team.*`) go to the
//! shell's own socket instead (desktop/src-tauri/src/broker.rs), which answers
//! only while the window is open, signed in, and the person has allowed it. A
//! tester asked for it on 01.12.2026, reading "only profiles on this machine"
//! as his assistant being confused.
//!
//! What it may do is a fixed list (TOOLS), and that list is the whole surface:
//! there is no "call any method" tool. It can read the profile list, create
//! profiles and save proxies, rename, tag and re-proxy a profile, move one to
//! the Trash, open and close profiles, warm them, and drive the page of one it
//! opened. Creating was added on a tester's request (08.10.2026): "AdsPower's
//! AI does everything". It cannot erase a profile, change a fingerprint,
//! export cookies or read passwords; proxy passwords and notes are cut out of
//! everything it returns, because what it returns goes to a model provider.
//!
//! Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout. Nothing else may
//! ever be written to stdout -- logging goes to stderr and the log file.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// The skill, delivered by the server itself: clients put `instructions` from
/// the handshake in front of the model, so it knows how Fury works without the
/// person installing anything else. The same text ships as SKILL.md from the
/// desktop for clients that read skills from disk.
pub const SKILL: &str = include_str!("../../shared/mcp/SKILL.md");

/// The skill without its front matter, which is for skill loaders, not for
/// the model.
pub fn instructions() -> &'static str {
    SKILL
        .strip_prefix("---")
        .and_then(|rest| rest.split_once("\n---"))
        .map(|(_, body)| body.trim_start())
        .unwrap_or(SKILL)
}

type Reply = Pin<Box<dyn Future<Output = anyhow::Result<Value>> + Send>>;
/// One request to the agent. A function rather than the socket itself, so the
/// tests can answer for the agent.
pub type Backend = dyn Fn(&'static str, Value) -> Reply + Send + Sync;

struct Tool {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
}

fn profile_arg() -> Value {
    json!({ "type": "string", "description": "Profile id, or its exact name as shown in Fury" })
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "fury_status",
        description: "Fury's version, whether the browser is installed, and which profiles are open.",
        schema: || json!({ "type": "object", "properties": {} }),
    },
    Tool {
        name: "fury_list_profiles",
        description: "The profiles: this machine's own and, while the Fury window is open and allows it, the team's \
                      (origin: team). Id, name, tags, stage, project, proxy and whether each is open; a team profile \
                      also says where it is in use and whether it can be opened and driven here. \
                      Filter by text, tag or project; with none, everything.",
        schema: || json!({ "type": "object", "properties": {
            "query": { "type": "string", "description": "Part of the name, a tag or a proxy host" },
            "tag": { "type": "string", "description": "Only profiles with this tag" },
            "project": { "type": "string", "description": "Only profiles in this project (name)" },
            "open_only": { "type": "boolean", "description": "Only profiles that are open now" },
        }}),
    },
    Tool {
        name: "fury_list_proxies",
        description: "Saved proxies: name, type, host, port, last seen country and IP. Passwords are never returned.",
        schema: || json!({ "type": "object", "properties": {} }),
    },
    Tool {
        name: "fury_list_personas",
        description: "The machines a profile can be: id, OS, GPU, the machine's own screen, and how common each is among \
                      real users. A desktop profile does not report that screen: unless a size is chosen in the \
                      profile's settings, sites see the monitor it runs on. A phone reports its own. \
                      Prefer common ones; the OS should usually match the person's own computer.",
        schema: || json!({ "type": "object", "properties": {
            "os": { "type": "string", "description": "Only this OS: windows, macos, linux" },
        }}),
    },
    Tool {
        name: "fury_create_profiles",
        description: "Create one profile or a batch on this machine. Each gets its own fingerprint seed. \
                      Without a persona, machines of this computer's OS (or of `os`) are spread by how common they are. \
                      Give each account its own proxy: profiles sharing one exit are linked by it.",
        schema: || json!({ "type": "object", "properties": {
            "name": { "type": "string", "description": "Name, or a pattern with {n} for a batch, e.g. \"Shop {n}\"" },
            "count": { "type": "integer", "description": "How many, 1-50 (default 1)" },
            "tags": { "type": "array", "items": { "type": "string" } },
            "proxy": { "type": "string", "description": "A saved proxy's id or name (fury_list_proxies)" },
            "proxy_line": { "type": "string", "description": "Or a proxy as a line, e.g. socks5://user:pass@host:port; it is saved first" },
            "persona": { "type": "string", "description": "Persona id from fury_list_personas" },
            "os": { "type": "string", "description": "Or just the OS: windows, macos, linux" },
            "start_urls": { "type": "array", "items": { "type": "string" } },
            "stage": { "type": "string", "description": "The account's stage, e.g. warming" },
        }, "required": ["name"] }),
    },
    Tool {
        name: "fury_update_profile",
        description: "Change a profile on this machine: name, tags, stage, proxy, start pages. \
                      Only the fields given change. The fingerprint is never changed here. Not team profiles.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "name": { "type": "string" },
            "tags": { "type": "array", "items": { "type": "string" } },
            "stage": { "type": "string" },
            "proxy": { "type": "string", "description": "A saved proxy's id or name; empty string removes the proxy" },
            "start_urls": { "type": "array", "items": { "type": "string" } },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_add_proxies",
        description: "Save proxies from text, one per line, in any common format (host:port:user:pass, \
                      user:pass@host:port, scheme://...). Returns what was saved and which lines were not understood.",
        schema: || json!({ "type": "object", "properties": {
            "lines": { "type": "string" },
            "name_prefix": { "type": "string", "description": "Optional prefix for their names" },
        }, "required": ["lines"] }),
    },
    Tool {
        name: "fury_move_to_trash",
        description: "Move a profile to Fury's Trash. It can be restored from there; nothing is erased. \
                      Ask the person before doing this.",
        schema: || json!({ "type": "object", "properties": { "profile": profile_arg() }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_start_profile",
        description: "Open a profile's browser window, through its proxy, ready to be driven with the page tools. \
                      A visible window opens on the person's screen; with background it opens behind their \
                      other windows without taking focus, and stays there until they switch to it.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "background": { "type": "boolean", "description": "open the window behind the person's other \
                windows without taking focus, for work they do not need to watch. Not headless: it is an \
                ordinary window, and they can switch to it at any time" },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_stop_profile",
        description: "Close a profile's browser. Cookies and history are kept in the profile.",
        schema: || json!({ "type": "object", "properties": { "profile": profile_arg() }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_open_url",
        description: "Go to an address in an open profile's current tab and wait for it to load.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "url": { "type": "string", "description": "http(s) address; a bare domain is taken as https" },
        }, "required": ["profile", "url"] }),
    },
    Tool {
        name: "fury_read_page",
        description: "The current page of an open profile: address, title, visible text, and a numbered list of \
                      links, buttons, fields, radio buttons, drop-downs and options, with their state (checked, \
                      selected, expanded, value). Use the numbers with fury_click, fury_type and fury_scroll. \
                      File inputs come in a list of their own, file_inputs, for fury_upload. To read less, pass \
                      dialog (only inside the open dialog), within (only inside element N) or filter (only \
                      elements whose label contains this text); the numbers stay the same either way.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "max_chars": { "type": "integer", "description": "Text to return, default 8000, at most 100000" },
            "dialog": { "type": "boolean", "description": "Only the text and elements inside the open dialog (the one on top)" },
            "within": { "type": "integer", "description": "Only the text and elements inside element N" },
            "filter": { "type": "string", "description": "Only elements whose label, or the text beside a nameless control (`near`), contains this text (any case)" },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_click",
        description: "Click element N from the last fury_read_page, as a mouse click at its position. For something \
                      the read does not list, click a point instead: x and y are pixels of the picture \
                      fury_screenshot returns (its width and height say the size).",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "element": { "type": "integer", "description": "The number from fury_read_page" },
            "x": { "type": "number", "description": "Or a point: pixels from the left of the screenshot" },
            "y": { "type": "number", "description": "and pixels from its top" },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_type",
        description: "Type text into element N (it is clicked first), or into whatever has focus. The text goes in \
                      at the cursor, after what the field already holds; replace: true replaces the field's \
                      contents instead (with empty text it clears the field). submit presses Enter afterwards.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "text": { "type": "string" },
            "element": { "type": "integer", "description": "The number from fury_read_page" },
            "replace": { "type": "boolean", "description": "Replace what the field holds instead of adding to it" },
            "submit": { "type": "boolean" },
        }, "required": ["profile", "text"] }),
    },
    Tool {
        name: "fury_press",
        description: "Press a key in an open profile, sent to whatever has focus: Enter, Tab, Escape, Backspace, \
                      Delete, Space, ArrowUp/Down/Left/Right, Home, End, PageUp, PageDown, a letter or a digit, \
                      with modifiers joined by +, e.g. Shift+Tab or Cmd+A. Returns what has focus afterwards.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "key": { "type": "string", "description": "e.g. Enter, Escape, ArrowDown, Shift+Tab, Cmd+A" },
            "times": { "type": "integer", "description": "Press it this many times, 1-50 (default 1)" },
        }, "required": ["profile", "key"] }),
    },
    Tool {
        name: "fury_scroll",
        description: "Turn the mouse wheel in an open profile: over element N, over a point of the screenshot, or \
                      over the middle of the page. What is under the pointer scrolls, so a panel with its own \
                      scroll bar scrolls on its own. Default is most of a screen down. moved says whether \
                      anything moved (false at the end of the list).",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "element": { "type": "integer", "description": "Scroll with the pointer over this element" },
            "x": { "type": "number", "description": "Or over this point of the screenshot" },
            "y": { "type": "number" },
            "dy": { "type": "number", "description": "Pixels down; negative is up" },
            "dx": { "type": "number", "description": "Pixels right; negative is left" },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_upload",
        description: "Give files to a file input on the page, as choosing them in the system's file dialog would, \
                      with no dialog and no size limit. Open the page's upload dialog first; fury_read_page lists \
                      the inputs under file_inputs. If the page shows nothing after that, pass the button that \
                      opens the file dialog instead (element, or x,y of the screenshot): it is clicked, the \
                      system dialog is caught before it shows, and the files go to the input the page asked \
                      for. Only files in the person's home folder can be sent, not in hidden or application \
                      folders. Ask the person before uploading anything they did not name.",
        schema: || json!({ "type": "object", "properties": {
            "profile": profile_arg(),
            "path": { "type": "string", "description": "Full path of the file" },
            "paths": { "type": "array", "items": { "type": "string" }, "description": "Or several, for an input that takes several" },
            "input": { "type": "integer", "description": "Which file input, from file_inputs; not needed when there is one" },
            "element": { "type": "integer", "description": "Or the button that opens the file dialog, from fury_read_page" },
            "x": { "type": "number", "description": "Or that button as a point of the screenshot: pixels from the left" },
            "y": { "type": "number", "description": "and pixels from its top" },
        }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_screenshot",
        description: "A picture of what an open profile's tab shows now, at the page's own size: width and height \
                      are the picture's, and a point in it is what fury_click and fury_scroll take as x and y.",
        schema: || json!({ "type": "object", "properties": { "profile": profile_arg() }, "required": ["profile"] }),
    },
    Tool {
        name: "fury_warm_up",
        description: "Warm profiles: open each, visit sites with human-like pauses and scrolling so it collects \
                      ordinary cookies, optionally close it after. Runs in the background; see fury_warm_status.",
        schema: || json!({ "type": "object", "properties": {
            "profiles": { "type": "array", "items": { "type": "string" }, "description": "Ids or exact names" },
            "urls": { "type": "array", "items": { "type": "string" }, "description": "Sites to visit; default is Fury's list" },
            "close_after": { "type": "boolean", "description": "Close each profile when done (default true)" },
        }, "required": ["profiles"] }),
    },
    Tool {
        name: "fury_warm_status",
        description: "Progress of warm-ups: which site each profile is on, cookies collected, finished or failed.",
        schema: || json!({ "type": "object", "properties": {} }),
    },
    Tool {
        name: "fury_farm_plan",
        description: "Farm profiles on a schedule: every day for a number of days, each opens a few of the sites at \
                      random times within the given hours (in the profile's own timezone), reads them like a warm-up \
                      and closes. Runs while Fury's agent runs; see fury_farm_status.",
        schema: || json!({ "type": "object", "properties": {
            "profiles": { "type": "array", "items": { "type": "string" }, "description": "Ids or exact names" },
            "days": { "type": "integer", "description": "How many days (1-90)" },
            "sites_min": { "type": "integer", "description": "Fewest sites a day (default 5)" },
            "sites_max": { "type": "integer", "description": "Most sites a day (default 12)" },
            "hour_from": { "type": "integer", "description": "Earliest local hour (default 10)" },
            "hour_to": { "type": "integer", "description": "Local hour to stop by (default 22)" },
            "urls": { "type": "array", "items": { "type": "string" }, "description": "Sites to draw from; default is Fury's list" },
            "name": { "type": "string", "description": "A name for the plan" },
        }, "required": ["profiles", "days"] }),
    },
    Tool {
        name: "fury_farm_status",
        description: "Farming plans: for each profile, days done of days, sites read, cookies, when the next session is, \
                      and the last error.",
        schema: || json!({ "type": "object", "properties": {} }),
    },
];

pub async fn serve() -> anyhow::Result<()> {
    let backend: Box<Backend> = Box::new(|method, params| {
        if method.starts_with("team.") {
            Box::pin(shell_call(method, params))
        } else {
            Box::pin(agent_call(method, params))
        }
    });
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&*backend, msg).await,
            Err(e) => Some(json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32700, "message": format!("not JSON: {e}") },
            })),
        };
        if let Some(reply) = reply {
            let mut bytes = serde_json::to_vec(&reply)?;
            bytes.push(b'\n');
            out.write_all(&bytes).await?;
            out.flush().await?;
        }
    }
    Ok(())
}

/// One message in, at most one out. Notifications get nothing back.
pub async fn handle(backend: &Backend, msg: Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or_default();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let ok = |result: Value| Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    let err = |code: i64, message: String| {
        Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }))
    };
    match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or_default();
            let version = PROTOCOLS.iter().find(|v| **v == asked).copied().unwrap_or(PROTOCOLS[0]);
            ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "fury", "title": "Fury", "version": env!("CARGO_PKG_VERSION") },
                "instructions": instructions(),
            }))
        }
        "ping" => ok(json!({})),
        "tools/list" => ok(json!({ "tools": TOOLS.iter().map(|t| json!({
            "name": t.name, "description": t.description, "inputSchema": (t.schema)(),
        })).collect::<Vec<_>>() })),
        // Asked for by some clients whatever the capabilities say; an empty
        // answer is better than an error in their log.
        "resources/list" => ok(json!({ "resources": [] })),
        "prompts/list" => ok(json!({ "prompts": [] })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
            if !TOOLS.iter().any(|t| t.name == name) {
                return err(-32602, format!("no tool {name:?}"));
            }
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            // A failure is the tool's answer, not a protocol error: the model
            // reads it and can do something about it.
            match call_tool(backend, name, &args).await {
                Ok(content) => ok(json!({ "content": content, "isError": false })),
                Err(e) => ok(json!({ "content": [{ "type": "text", "text": format!("{e:#}") }], "isError": true })),
            }
        }
        _ => err(-32601, format!("no method {method:?}")),
    }
}

fn text(v: &Value) -> Vec<Value> {
    vec![json!({ "type": "text", "text": serde_json::to_string_pretty(v).unwrap_or_default() })]
}

fn s<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty())
}

async fn call_tool(backend: &Backend, name: &str, args: &Value) -> anyhow::Result<Vec<Value>> {
    match name {
        "fury_status" => {
            let st = backend("status", json!({})).await?;
            Ok(text(&json!({
                "version": st.get("version"),
                "browser_installed": st.get("core").is_some_and(|c| !c.is_null()),
                "browser_problem": st.get("core_problem"),
                "open_profiles": st.get("running"),
            })))
        }
        "fury_list_profiles" => {
            let all = backend("profiles.list", json!({})).await?;
            let mut rows: Vec<Value> = all.as_array().map(|a| a.iter().map(summary).collect()).unwrap_or_default();
            let team = backend("team.list", json!({})).await;
            let team_note = match team {
                Ok(list) => {
                    rows.extend(list.as_array().into_iter().flatten().map(|p| {
                        let mut p = p.clone();
                        p["origin"] = json!("team");
                        p
                    }));
                    None
                }
                Err(e) => Some(format!("{e:#}")),
            };
            rows.retain(|p| keep(p, args));
            let mut out = json!({ "count": rows.len(), "profiles": rows });
            if let Some(n) = team_note {
                out["team_profiles"] = json!(format!("not listed: {n}"));
            }
            Ok(text(&out))
        }
        "fury_list_proxies" => {
            let all = backend("proxies.list", json!({})).await?;
            let rows: Vec<Value> = all.as_array().map(|a| a.iter().map(proxy_summary).collect()).unwrap_or_default();
            Ok(text(&json!({ "count": rows.len(), "proxies": rows })))
        }
        "fury_list_personas" => {
            let all = backend("personas.list", json!({})).await?;
            let want = s(args, "os").map(os_word);
            let rows: Vec<Value> = all
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|p| want.as_deref().is_none_or(|w| os_word(p.get("os").and_then(Value::as_str).unwrap_or_default()) == w))
                        .map(|p| json!({ "id": p.get("id"), "os": p.get("os"), "gpu": p.get("gpu"), "screen": p.get("screen"), "share": p.get("weight") }))
                        .collect()
                })
                .unwrap_or_default();
            Ok(text(&json!({ "count": rows.len(), "personas": rows })))
        }
        "fury_create_profiles" => {
            let count = args.get("count").and_then(Value::as_u64).unwrap_or(1);
            // Fifty, not the five hundred the window allows: a model that
            // misread "5" as "500" should not get to fill the list.
            if !(1..=50).contains(&count) {
                anyhow::bail!("count must be 1-50 here; for more, create them in the Fury window");
            }
            let name = s(args, "name").ok_or_else(|| anyhow::anyhow!("name is required"))?;
            let proxy_id: Option<String> = match (s(args, "proxy"), s(args, "proxy_line")) {
                (Some(p), _) => Some(proxy_ref(backend, p).await?),
                (None, Some(line)) => Some(import_one_proxy(backend, line).await?),
                (None, None) => None,
            };
            let strings = |k: &str| -> Vec<String> {
                args.get(k)
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default()
            };
            let (tags, start_urls) = (strings("tags"), strings("start_urls"));
            let mut created = Vec::new();
            let mut failed = Vec::new();
            for n in 1..=count {
                let this = if name.contains("{n}") {
                    name.replace("{n}", &n.to_string())
                } else if count == 1 {
                    name.to_string()
                } else {
                    format!("{name} {n}")
                };
                // A persona per profile, not one for the batch: a batch on one
                // persona is a crowd of identical machines, which is the one
                // thing a batch of accounts must not look like.
                let persona = match s(args, "persona") {
                    Some(p) => p.to_string(),
                    None => pick_persona(backend, s(args, "os")).await?,
                };
                // Through profiles.upsert, the window's own path: id and seed
                // left empty are generated by the store, a fresh seed each.
                let profile = json!({
                    "id": "", "project_id": null, "name": this, "notes": "",
                    "tags": tags, "status": s(args, "stage").unwrap_or_default(),
                    "persona_id": persona, "fp_seed": 0, "proxy": null, "proxy_id": proxy_id,
                    "timezone": null, "languages": null, "overrides": {},
                    "start_urls": start_urls, "allow_no_proxy": false, "last_opened_at": null,
                });
                match backend("profiles.upsert", profile).await {
                    Ok(r) => created.push(json!({ "name": this, "id": r.get("id"), "persona": persona })),
                    Err(e) => failed.push(json!({ "name": this, "error": format!("{e:#}") })),
                }
            }
            let mut out = json!({ "created": created, "failed": failed });
            // Said when the machines are of another OS than this computer's:
            // allowed, because the person may mean it, but checkers flag it.
            if let Some(host) = fury_shared::catalogue::host_os() {
                let asked = match (s(args, "persona"), s(args, "os")) {
                    (Some(id), _) => backend("personas.list", json!({})).await?
                        .as_array()
                        .and_then(|a| a.iter().find(|p| p.get("id").and_then(Value::as_str) == Some(id)).cloned())
                        .and_then(|p| p.get("os").and_then(Value::as_str).map(os_word)),
                    (None, Some(os)) => Some(os_word(os)),
                    (None, None) => None,
                };
                if asked.is_some_and(|o| o != os_word(host)) {
                    out["warning"] = json!(format!(
                        "These machines are not {host}, the OS of this computer. Sites such as fingerprint.com flag that; \
                         tell the person, and create them without os/persona to get {host} machines."
                    ));
                }
            }
            if proxy_id.is_none() {
                out["note"] = json!("No proxy: these profiles will not open until one is set (fury_update_profile).");
            } else if count > 1 {
                out["note"] = json!("All of them share one proxy. Give each account its own exit before using them.");
            }
            Ok(text(&out))
        }
        "fury_update_profile" => {
            let id = resolve(backend, args).await?.local_only()?.id;
            Ok(text(&update_local(backend, &id, args).await?))
        }
        "fury_add_proxies" => {
            let lines = s(args, "lines").ok_or_else(|| anyhow::anyhow!("lines is required"))?;
            let r = backend("proxies.importMany", json!({ "text": lines, "name_prefix": s(args, "name_prefix").unwrap_or_default() })).await?;
            Ok(text(&r))
        }
        "fury_move_to_trash" => {
            let Found { id, name, .. } = resolve(backend, args).await?.local_only()?;
            backend("profiles.delete", json!({ "id": id })).await?;
            Ok(text(&json!({ "moved_to_trash": name, "id": id, "restore": "Fury → Trash → Restore" })))
        }
        "fury_start_profile" => {
            let Found { id, name, team } = resolve(backend, args).await?;
            let background = args.get("background").and_then(Value::as_bool).unwrap_or(false);
            let r = if team {
                // Through the window: it takes the team's lock, opens the
                // proxy with the organisation key and hands the agent one
                // profile, as its Open button does.
                let r = backend("team.launch", json!({ "id": id, "background": background })).await?;
                if r.get("already_open").and_then(Value::as_bool) == Some(true) {
                    return Ok(text(&json!({ "opened": name, "id": id, "team": true, "already_open": true,
                        "note": "it was already open on this machine; if a page tool says it has no automation \
                                 port, it was opened from the Fury window: close it with fury_stop_profile and start it again" })));
                }
                r
            } else {
                backend("profile.launch", json!({ "id": id, "cdp": true, "background": background })).await?
            };
            if r.get("ws_endpoint").is_none() {
                // The launch worked but the core refused the debugging port: a
                // restriction on this profile, and the page tools will say so.
                return Ok(text(&json!({ "opened": name, "id": id, "page_tools": false,
                    "note": "the window is open, but this profile does not allow automation" })));
            }
            Ok(text(&json!({ "opened": name, "id": id, "page_tools": true, "background": background })))
        }
        "fury_stop_profile" => {
            let Found { id, name, team } = resolve(backend, args).await?;
            if team {
                // The window's Stop: the agent packs the profile, sends it to
                // the server under the lock, and gives the lock back.
                backend("team.stop", json!({ "id": id })).await?;
            } else {
                backend("profile.stop", json!({ "id": id })).await?;
            }
            Ok(text(&json!({ "closed": name, "id": id })))
        }
        "fury_open_url" => {
            let id = open_id(backend, args).await?;
            let url = s(args, "url").ok_or_else(|| anyhow::anyhow!("url is required"))?;
            Ok(text(&backend("page.navigate", json!({ "id": id, "url": url })).await?))
        }
        "fury_read_page" => {
            let id = open_id(backend, args).await?;
            let mut p = json!({ "id": id });
            for key in ["max_chars", "within"] {
                if let Some(n) = args.get(key).and_then(Value::as_u64) {
                    p[key] = json!(n);
                }
            }
            if args.get("dialog").and_then(Value::as_bool) == Some(true) {
                p["dialog"] = json!(true);
            }
            if let Some(f) = s(args, "filter") {
                p["filter"] = json!(f);
            }
            Ok(text(&backend("page.read", p).await?))
        }
        "fury_click" => {
            let id = open_id(backend, args).await?;
            let mut p = json!({ "id": id });
            match (
                args.get("element").and_then(Value::as_u64),
                args.get("x").and_then(Value::as_f64),
                args.get("y").and_then(Value::as_f64),
            ) {
                (Some(n), None, None) => p["element"] = json!(n),
                (None, Some(x), Some(y)) => {
                    p["x"] = json!(x);
                    p["y"] = json!(y);
                }
                (Some(_), _, _) => anyhow::bail!("give an element number or x and y, not both"),
                _ => anyhow::bail!("element, or x and y from fury_screenshot, is required"),
            }
            Ok(text(&backend("page.click", p).await?))
        }
        "fury_type" => {
            let id = open_id(backend, args).await?;
            let mut p = json!({
                "id": id,
                "text": args.get("text").and_then(Value::as_str).unwrap_or_default(),
                "submit": args.get("submit").and_then(Value::as_bool).unwrap_or(false),
                "replace": args.get("replace").and_then(Value::as_bool).unwrap_or(false),
            });
            if let Some(n) = args.get("element").and_then(Value::as_u64) {
                p["element"] = json!(n);
            }
            Ok(text(&backend("page.type", p).await?))
        }
        "fury_press" => {
            let id = open_id(backend, args).await?;
            let key = s(args, "key").ok_or_else(|| anyhow::anyhow!("key is required, e.g. Enter or Shift+Tab"))?;
            let mut p = json!({ "id": id, "key": key });
            if let Some(n) = args.get("times").and_then(Value::as_u64) {
                p["times"] = json!(n);
            }
            Ok(text(&backend("page.press", p).await?))
        }
        "fury_scroll" => {
            let id = open_id(backend, args).await?;
            let mut p = json!({ "id": id });
            for key in ["element", "x", "y", "dx", "dy"] {
                if let Some(v) = args.get(key).filter(|v| v.is_number()) {
                    p[key] = v.clone();
                }
            }
            Ok(text(&backend("page.scroll", p).await?))
        }
        "fury_upload" => {
            let id = open_id(backend, args).await?;
            let mut p = json!({ "id": id });
            if let Some(path) = s(args, "path") {
                p["path"] = json!(path);
            }
            if let Some(list) = args.get("paths").and_then(Value::as_array) {
                p["paths"] = json!(list);
            }
            if p.get("path").is_none() && p.get("paths").is_none() {
                anyhow::bail!("path is required: the full path of the file");
            }
            for key in ["input", "element"] {
                if let Some(n) = args.get(key).and_then(Value::as_u64) {
                    p[key] = json!(n);
                }
            }
            for key in ["x", "y"] {
                if let Some(n) = args.get(key).and_then(Value::as_f64) {
                    p[key] = json!(n);
                }
            }
            Ok(text(&backend("page.upload", p).await?))
        }
        "fury_screenshot" => {
            let id = open_id(backend, args).await?;
            let mut r = backend("page.screenshot", json!({ "id": id })).await?;
            let image = r.as_object_mut().and_then(|o| o.remove("image")).unwrap_or(Value::Null);
            let mut content = text(&r);
            if let (Some(data), Some(mime)) = (image.get("data"), image.get("mime")) {
                content.push(json!({ "type": "image", "data": data, "mimeType": mime }));
            }
            Ok(content)
        }
        "fury_warm_up" => {
            let names: Vec<String> = args
                .get("profiles")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            if names.is_empty() {
                anyhow::bail!("profiles: name at least one");
            }
            let mut found = Vec::new();
            for n in &names {
                found.push(resolve(backend, &json!({ "profile": n })).await?);
            }
            let urls: Vec<String> = match args.get("urls").and_then(Value::as_array) {
                Some(a) if !a.is_empty() => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => backend("warm.defaults", json!({}))
                    .await?
                    .get("urls")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
            };
            let plan = json!({
                "urls": urls,
                "close_after": args.get("close_after").and_then(Value::as_bool).unwrap_or(true),
            });
            if found.iter().any(|f| f.team) {
                // The window opens the team ones first (lock, keys) and hands
                // the whole list on to the agent's warm-up.
                let targets: Vec<Value> = found.iter().map(|f| json!({ "id": f.id, "origin": f.origin() })).collect();
                return Ok(text(&backend("team.warm", json!({ "targets": targets, "plan": plan })).await?));
            }
            let ids: Vec<&str> = found.iter().map(|f| f.id.as_str()).collect();
            Ok(text(&backend("warm.start", json!({ "profile_ids": ids, "plan": plan })).await?))
        }
        "fury_warm_status" => Ok(text(&backend("warm.status", json!({})).await?)),
        "fury_farm_plan" => {
            let names: Vec<String> = args
                .get("profiles")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            if names.is_empty() {
                anyhow::bail!("profiles: name at least one");
            }
            let mut targets = Vec::new();
            for n in &names {
                let f = resolve(backend, &json!({ "profile": n })).await?;
                targets.push(json!({ "id": f.id, "name": f.name, "origin": f.origin() }));
            }
            let urls: Vec<String> = match args.get("urls").and_then(Value::as_array) {
                Some(a) if !a.is_empty() => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => backend("warm.defaults", json!({}))
                    .await?
                    .get("urls")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
            };
            let int = |k: &str, d: u64| args.get(k).and_then(Value::as_u64).unwrap_or(d);
            let spec = json!({
                "name": s(args, "name").unwrap_or_default(),
                "urls": urls,
                "days": int("days", 7),
                "sites_per_day": [int("sites_min", 5), int("sites_max", 12)],
                "hours": [int("hour_from", 10), int("hour_to", 22)],
                "follow_link": true,
                "set_stage": true,
            });
            Ok(text(&backend("farm.create", json!({ "spec": spec, "targets": targets })).await?))
        }
        "fury_farm_status" => Ok(text(&farm_summary(&backend("farm.list", json!({})).await?))),
        other => anyhow::bail!("no tool {other:?}"),
    }
}

/// The plans as a model needs them: per profile, where it is and what is
/// next, rather than every session of every day.
fn farm_summary(list: &Value) -> Value {
    let farms = list.get("farms").and_then(Value::as_array).cloned().unwrap_or_default();
    let out: Vec<Value> = farms
        .iter()
        .map(|f| {
            let days = f.pointer("/spec/days").cloned().unwrap_or(Value::Null);
            let profiles: Vec<Value> = f
                .get("targets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|t| {
                    let id = t.get("id").and_then(Value::as_str).unwrap_or_default();
                    let tr = f.pointer(&format!("/tracks/{id}")).cloned().unwrap_or_else(|| json!({}));
                    let next = tr
                        .get("sessions")
                        .and_then(Value::as_array)
                        .and_then(|a| a.iter().find(|s| s.get("started_ms").is_none_or(Value::is_null) && s.get("ended").is_none_or(Value::is_null)))
                        .and_then(|s| s.get("at_ms").cloned());
                    json!({
                        "name": t.get("name"),
                        "days_done": tr.get("days_done").cloned().unwrap_or(json!(0)),
                        "days": days,
                        "sites_read": tr.get("sites").cloned().unwrap_or(json!(0)),
                        "cookies": tr.get("cookies"),
                        "next_session_unix_ms": next,
                        "last_error": tr.get("last_error"),
                    })
                })
                .collect();
            json!({ "id": f.get("id"), "name": f.pointer("/spec/name"), "paused": f.get("paused"), "profiles": profiles })
        })
        .collect();
    json!({ "now_unix_ms": list.get("now_ms"), "plans": out })
}

/// Change a profile of this machine: only the fields given. Shared with the
/// Local API's `POST /v1/profiles/update` (http.rs), so the two cannot come to
/// disagree about what a change may touch. Never the fingerprint.
pub(crate) async fn update_local(backend: &Backend, id: &str, args: &Value) -> anyhow::Result<Value> {
    let all = backend("profiles.list", json!({})).await?;
    let mut p = all
        .as_array()
        .and_then(|a| a.iter().find(|p| p.get("id").and_then(Value::as_str) == Some(id)).cloned())
        .ok_or_else(|| anyhow::anyhow!("that profile is not on this machine"))?;
    if p.get("running").and_then(Value::as_bool) == Some(true) {
        anyhow::bail!("the profile is open; close it first");
    }
    if let Some(n) = s(args, "name") { p["name"] = json!(n); }
    if let Some(t) = args.get("tags").filter(|v| v.is_array()) { p["tags"] = t.clone(); }
    if let Some(st) = args.get("stage").and_then(Value::as_str) { p["status"] = json!(st.trim()); }
    if let Some(u) = args.get("start_urls").filter(|v| v.is_array()) { p["start_urls"] = u.clone(); }
    if let Some(n) = args.get("notes").and_then(Value::as_str) { p["notes"] = json!(n); }
    if let Some(px) = args.get("proxy").and_then(Value::as_str) {
        p["proxy_id"] = if px.trim().is_empty() { Value::Null } else { json!(proxy_ref(backend, px.trim()).await?) };
        p["proxy"] = Value::Null;
    } else if let Some(line) = s(args, "proxy_line") {
        p["proxy_id"] = json!(import_one_proxy(backend, line).await?);
        p["proxy"] = Value::Null;
    }
    backend("profiles.upsert", p).await?;
    Ok(json!({ "updated": id }))
}

/// "Windows 11", "windows", "macOS 15", "mac" -> "windows" | "macos".
fn os_word(os: &str) -> String {
    let o = os.to_lowercase();
    if o.contains("win") { "windows".into() } else if o.contains("mac") || o.contains("os x") { "macos".into() } else { o }
}

/// A saved proxy by id or by name.
pub(crate) async fn proxy_ref(backend: &Backend, want: &str) -> anyhow::Result<String> {
    let all = backend("proxies.list", json!({})).await?;
    let all = all.as_array().cloned().unwrap_or_default();
    let field = |p: &Value, k: &str| p.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    if let Some(p) = all.iter().find(|p| field(p, "id") == want) {
        return Ok(field(p, "id"));
    }
    let by_name: Vec<&Value> = all.iter().filter(|p| field(p, "name").eq_ignore_ascii_case(want)).collect();
    match by_name.as_slice() {
        [one] => Ok(field(one, "id")),
        [] => anyhow::bail!("no saved proxy {want:?}; fury_list_proxies shows them, fury_add_proxies saves new ones"),
        _ => anyhow::bail!("{} proxies are called {want:?}; use the id", by_name.len()),
    }
}

/// Save one proxy line and return its id.
pub(crate) async fn import_one_proxy(backend: &Backend, line: &str) -> anyhow::Result<String> {
    let r = backend("proxies.importMany", json!({ "text": line })).await?;
    if let Some(id) = r.pointer("/saved/0/id").and_then(Value::as_str) {
        return Ok(id.to_string());
    }
    let why = r.pointer("/rejected/0/error").and_then(Value::as_str).unwrap_or("not understood");
    anyhow::bail!("the proxy line was not saved: {why}")
}

/// A persona of this OS, the common ones more likely, as the window does.
async fn pick_persona(backend: &Backend, os: Option<&str>) -> anyhow::Result<String> {
    // No OS asked for: this computer's, as the window's batch does. A Mac
    // persona on a Windows machine is caught by fingerprint.com and the like
    // (the profile dialog warns about it); a tester on Windows showed a
    // checker flagging a Mac persona on 04.12.2026.
    let want = os.map(os_word).or_else(|| fury_shared::catalogue::host_os().map(os_word));
    let all = backend("personas.list", json!({})).await?;
    let pool: Vec<(String, f64)> = all
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|p| want.as_deref().is_none_or(|w| os_word(p.get("os").and_then(Value::as_str).unwrap_or_default()) == w))
                .map(|p| {
                    (
                        p.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
                        p.get("weight").and_then(Value::as_f64).unwrap_or(1.0).max(0.0001),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if pool.is_empty() {
        anyhow::bail!("no persona for {:?}; fury_list_personas shows what there is", os.unwrap_or_default());
    }
    let total: f64 = pool.iter().map(|(_, w)| w).sum();
    let mut x = rand::random::<f64>() * total;
    for (id, w) in &pool {
        if x < *w {
            return Ok(id.clone());
        }
        x -= w;
    }
    Ok(pool[pool.len() - 1].0.clone())
}

fn keep(p: &Value, args: &Value) -> bool {
    let field = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or_default().to_lowercase();
    let tags: Vec<String> = p
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_lowercase).collect())
        .unwrap_or_default();
    if let Some(t) = s(args, "tag") {
        if !tags.contains(&t.to_lowercase()) {
            return false;
        }
    }
    if let Some(pr) = s(args, "project") {
        if field("project") != pr.to_lowercase() {
            return false;
        }
    }
    if args.get("open_only").and_then(Value::as_bool) == Some(true)
        && p.get("open").and_then(Value::as_bool) != Some(true)
    {
        return false;
    }
    if let Some(q) = s(args, "query") {
        let q = q.to_lowercase();
        let host = p.pointer("/proxy/host").and_then(Value::as_str).unwrap_or_default().to_lowercase();
        if !(field("name").contains(&q) || tags.iter().any(|t| t.contains(&q)) || host.contains(&q)) {
            return false;
        }
    }
    true
}

/// What the model needs to choose a profile, and nothing it should not carry
/// off: no proxy password, no notes (operators keep logins in them).
fn summary(p: &Value) -> Value {
    let proxy = p.get("proxy").filter(|v| !v.is_null()).map(|x| {
        json!({
            "name": x.get("name"), "type": x.get("kind"), "host": x.get("host"), "port": x.get("port"),
            "country": x.get("last_country"),
        })
    });
    json!({
        "id": p.get("id"),
        "name": p.get("name"),
        "tags": p.get("tags"),
        "stage": p.get("status"),
        "project": p.get("project_name"),
        "proxy": proxy,
        "open": p.get("running"),
        "last_opened": p.get("last_opened_at"),
        "origin": "local",
    })
}

fn proxy_summary(x: &Value) -> Value {
    json!({
        "id": x.get("id"), "name": x.get("name"), "type": x.get("kind"),
        "host": x.get("host"), "port": x.get("port"), "username": x.get("username"),
        "country": x.get("last_country"), "ip": x.get("last_ip"),
    })
}

/// A profile a tool was pointed at.
struct Found {
    id: String,
    name: String,
    /// On the team server rather than in this machine's store: opened,
    /// closed and warmed through the Fury window (broker.rs).
    team: bool,
}

impl Found {
    fn origin(&self) -> &'static str {
        if self.team { "team" } else { "local" }
    }

    /// For the tools that change a profile, which work on this machine's own.
    fn local_only(self) -> anyhow::Result<Self> {
        if self.team {
            anyhow::bail!(
                "{:?} is a team profile; it is changed in the Fury window. Here a team profile can be listed, \
                 opened, closed, driven and warmed",
                self.name
            );
        }
        Ok(self)
    }
}

/// An id or an exact name to a profile, this machine's own first. Names are
/// what a person says; ids are what the agent takes. The team's list is asked
/// for only when this machine's does not have it, because it costs a request
/// to the team server.
async fn resolve(backend: &Backend, args: &Value) -> anyhow::Result<Found> {
    let want = s(args, "profile")
        .or_else(|| s(args, "id"))
        .ok_or_else(|| anyhow::anyhow!("profile is required: an id or a name from fury_list_profiles"))?;
    let all = backend("profiles.list", json!({})).await?;
    let all = all.as_array().cloned().unwrap_or_default();
    let name_of = |p: &Value| p.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
    let id_of = |p: &Value| p.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    if let Some(p) = all.iter().find(|p| p.get("id").and_then(Value::as_str) == Some(want)) {
        return Ok(Found { id: want.to_string(), name: name_of(p), team: false });
    }
    let (team, team_err) = match backend("team.list", json!({})).await {
        Ok(v) => (v.as_array().cloned().unwrap_or_default(), None),
        Err(e) => (Vec::new(), Some(format!("{e:#}"))),
    };
    if let Some(p) = team.iter().find(|p| p.get("id").and_then(Value::as_str) == Some(want)) {
        return Ok(Found { id: want.to_string(), name: name_of(p), team: true });
    }
    let mut matches: Vec<Found> = Vec::new();
    for (list, is_team) in [(&all, false), (&team, true)] {
        for p in list.iter().filter(|p| name_of(p).eq_ignore_ascii_case(want)) {
            matches.push(Found { id: id_of(p), name: name_of(p), team: is_team });
        }
    }
    match matches.len() {
        1 => Ok(matches.pop().unwrap()),
        0 => match team_err {
            Some(e) => anyhow::bail!(
                "no profile {want:?} on this machine; fury_list_profiles shows the ones there are. \
                 Team profiles could not be searched: {e}"
            ),
            None => anyhow::bail!("no profile {want:?}; fury_list_profiles shows the ones there are"),
        },
        n => anyhow::bail!("{n} profiles are called {want:?}; use the id from fury_list_profiles"),
    }
}

/// The id of a profile a page tool works on. An open one is enough, and the
/// agent knows which are open, team ones included: asking the team server for
/// its list on every click would be a request to it per click.
async fn open_id(backend: &Backend, args: &Value) -> anyhow::Result<String> {
    if let Some(want) = s(args, "profile").or_else(|| s(args, "id")) {
        let running: Vec<String> = backend("status", json!({}))
            .await
            .ok()
            .and_then(|st| st.get("running").cloned())
            .and_then(|r| serde_json::from_value(r).ok())
            .unwrap_or_default();
        if running.iter().any(|r| r == want) {
            return Ok(want.to_string());
        }
    }
    Ok(resolve(backend, args).await?.id)
}

/// One request to the running agent over its socket, starting it first if
/// nothing answers -- Fury does not have to be open for the assistant to work.
async fn agent_call(method: &'static str, params: Value) -> anyhow::Result<Value> {
    let endpoint = crate::paths::ipc_endpoint();
    let stream = match fury_platform::Stream::connect(&endpoint).await {
        Ok(s) => s,
        Err(_) => {
            start_agent()?;
            let mut tries = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(150)).await;
                match fury_platform::Stream::connect(&endpoint).await {
                    Ok(s) => break s,
                    Err(_) if tries < 60 => tries += 1,
                    Err(e) => anyhow::bail!("Fury's agent did not start: {e}. Open the Fury app once and try again"),
                }
            }
        }
    };
    let (read, mut write) = stream.into_split();
    let mut bytes = serde_json::to_vec(&json!({ "id": 1, "method": method, "params": params }))?;
    bytes.push(b'\n');
    write.write_all(&bytes).await?;
    write.flush().await?;
    let mut line = String::new();
    // A local profile pulls nothing (team ones go through shell_call), but a
    // first launch can still take a while; a page load is bounded inside.
    let within = if method == "profile.launch" || method.starts_with("page.") { 120 } else { 30 };
    tokio::time::timeout(Duration::from_secs(within), BufReader::new(read).read_line(&mut line))
        .await
        .map_err(|_| anyhow::anyhow!("Fury's agent did not answer {method}"))??;
    let r: Value = serde_json::from_str(&line)?;
    if let Some(e) = r.get("err").and_then(Value::as_str) {
        anyhow::bail!("{e}");
    }
    Ok(r.get("ok").cloned().unwrap_or(Value::Null))
}

/// One request to the Fury window, for a team profile (broker.rs); the local
/// HTTP API sends its team starts and stops here too (http.rs). Nothing is
/// started when it does not answer: the window is where the person signs in,
/// and only they can open it.
pub(crate) async fn shell_call(method: &'static str, params: Value) -> anyhow::Result<Value> {
    let endpoint = fury_platform::shell_endpoint();
    let stream = fury_platform::Stream::connect(&endpoint).await.map_err(|_| {
        anyhow::anyhow!(
            "the Fury window is not open. Team profiles are reached through it: the person has to open Fury \
             and sign in to the team"
        )
    })?;
    let (read, mut write) = stream.into_split();
    let mut bytes = serde_json::to_vec(&json!({ "id": 1, "method": method, "params": params }))?;
    bytes.push(b'\n');
    write.write_all(&bytes).await?;
    write.flush().await?;
    let mut line = String::new();
    // A team profile's first open on this machine downloads its bundle, the
    // window's own wait for that is six minutes (desktop agent.rs); a warm-up
    // opens several.
    let within = match method {
        "team.launch" | "team.warm" => 600,
        "team.stop" => 360,
        _ => 30,
    };
    tokio::time::timeout(Duration::from_secs(within), BufReader::new(read).read_line(&mut line))
        .await
        .map_err(|_| anyhow::anyhow!("the Fury window did not answer {method}"))??;
    let r: Value = serde_json::from_str(&line)?;
    if let Some(e) = r.get("err").and_then(Value::as_str) {
        anyhow::bail!("{e}");
    }
    Ok(r.get("ok").cloned().unwrap_or(Value::Null))
}

/// The same start the desktop does (desktop/src-tauri/src/agent.rs), with the
/// same reason for CREATE_NO_WINDOW.
fn start_agent() -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("serve")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake() -> Box<Backend> {
        Box::new(|method, params| {
            Box::pin(async move {
                Ok(match method {
                    "profiles.list" => json!([
                        { "id": "p1", "name": "Shop DE", "tags": ["warm"], "status": "warming", "project_name": "EU",
                          "notes": "login: me / pass: secret", "running": false,
                          "proxy": { "name": "de1", "kind": "socks5", "host": "de.exit", "port": 1080,
                                     "username": "u", "password": "hunter2", "last_country": "DE" } },
                        { "id": "p2", "name": "Shop FR", "tags": [], "running": true, "proxy": null },
                    ]),
                    "proxies.list" => json!([{ "id": "x", "name": "de1", "kind": "socks5", "host": "de.exit",
                                              "port": 1080, "username": "u", "password": "hunter2" }]),
                    "profile.launch" => json!({ "pid": 1, "ws_endpoint": "ws://127.0.0.1:1/x", "echo": params }),
                    "page.screenshot" => json!({ "url": "https://a", "image": { "mime": "image/jpeg", "data": "QUJD" } }),
                    _ => json!({ "method": method, "params": params }),
                })
            })
        })
    }

    async fn call(b: &Backend, name: &str, args: Value) -> Value {
        handle(b, json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": { "name": name, "arguments": args } }))
            .await
            .unwrap()["result"]
            .clone()
    }

    #[tokio::test]
    async fn the_handshake_carries_the_skill_and_a_version_the_client_knows() {
        let b = fake();
        let r = handle(&*b, json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": { "protocolVersion": "2025-03-26" } })).await.unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        let skill = r["result"]["instructions"].as_str().unwrap();
        assert!(skill.contains("fury_read_page") && skill.starts_with("# Fury"), "{skill}");
        let r = handle(&*b, json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize",
                                    "params": { "protocolVersion": "1999-01-01" } })).await.unwrap();
        assert_eq!(r["result"]["protocolVersion"], PROTOCOLS[0]);
        assert!(handle(&*b, json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await.is_none());
    }

    #[tokio::test]
    async fn every_tool_is_listed_with_a_schema() {
        let b = fake();
        let r = handle(&*b, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await.unwrap();
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), TOOLS.len());
        assert!(tools.iter().all(|t| t["inputSchema"]["type"] == "object"));
    }

    #[tokio::test]
    async fn no_password_and_no_notes_leave_through_a_list() {
        let b = fake();
        for tool in ["fury_list_profiles", "fury_list_proxies"] {
            let r = call(&*b, tool, json!({})).await.to_string();
            assert!(!r.contains("hunter2"), "{tool}: {r}");
            assert!(!r.contains("secret"), "{tool}: {r}");
        }
    }

    #[tokio::test]
    async fn profiles_filter_by_tag_and_text() {
        let b = fake();
        let r = call(&*b, "fury_list_profiles", json!({ "tag": "WARM" })).await;
        assert!(r.to_string().contains("Shop DE") && !r.to_string().contains("Shop FR"));
        let r = call(&*b, "fury_list_profiles", json!({ "query": "de.exit" })).await;
        assert!(r.to_string().contains("\\\"count\\\": 1"), "{r}");
    }

    #[tokio::test]
    async fn a_profile_is_found_by_name_and_opened_with_the_port() {
        let b = fake();
        let r = call(&*b, "fury_start_profile", json!({ "profile": "shop de" })).await;
        assert_eq!(r["isError"], false, "{r}");
        assert!(r.to_string().contains("p1"));
        let r = call(&*b, "fury_start_profile", json!({ "profile": "nobody" })).await;
        assert_eq!(r["isError"], true);
    }

    #[tokio::test]
    async fn a_background_start_reaches_the_launch_and_is_off_by_default() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let log = seen.clone();
        let b: Box<Backend> = Box::new(move |method, params| {
            let log = log.clone();
            Box::pin(async move {
                Ok(match method {
                    "profiles.list" => json!([{ "id": "p1", "name": "Shop DE", "tags": [], "running": false }]),
                    "profile.launch" => {
                        log.lock().unwrap().push(params);
                        json!({ "pid": 1, "ws_endpoint": "ws://127.0.0.1:1/x" })
                    }
                    _ => json!({}),
                })
            })
        });
        let r = call(&*b, "fury_start_profile", json!({ "profile": "p1", "background": true })).await;
        assert_eq!(r["isError"], false, "{r}");
        call(&*b, "fury_start_profile", json!({ "profile": "p1" })).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0]["background"], true, "{seen:?}");
        assert_eq!(seen[1]["background"], false, "a plain start must stay in front: {seen:?}");
        assert!(seen.iter().all(|p| p["cdp"] == true));
    }

    #[tokio::test]
    async fn a_screenshot_is_an_image() {
        let b = fake();
        let r = call(&*b, "fury_screenshot", json!({ "profile": "p2" })).await;
        let content = r["content"].as_array().unwrap();
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/jpeg");
        assert!(!content[0]["text"].as_str().unwrap().contains("QUJD"), "the picture is not repeated as text");
    }

    #[tokio::test]
    async fn an_unknown_tool_is_refused() {
        let b = fake();
        let r = handle(&*b, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": { "name": "profiles.delete", "arguments": {} } })).await.unwrap();
        assert_eq!(r["error"]["code"], -32602);
    }

    /// What each page tool hands the agent, through a backend that records it.
    fn recorder() -> (Box<Backend>, std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let b: Box<Backend> = Box::new(move |method, params| {
            let log = log.clone();
            Box::pin(async move {
                Ok(match method {
                    "profiles.list" => json!([{ "id": "p1", "name": "Studio", "tags": [], "running": true }]),
                    "status" => json!({ "running": ["p1"] }),
                    _ => {
                        log.lock().unwrap().push((method.to_string(), params));
                        json!({ "url": "https://a" })
                    }
                })
            })
        });
        (b, seen)
    }

    #[tokio::test]
    async fn a_click_takes_an_element_or_a_point_but_not_both() {
        let (b, seen) = recorder();
        assert_eq!(call(&*b, "fury_click", json!({ "profile": "p1", "x": 120, "y": 48.5 })).await["isError"], false);
        assert_eq!(call(&*b, "fury_click", json!({ "profile": "p1", "element": 4 })).await["isError"], false);
        assert_eq!(call(&*b, "fury_click", json!({ "profile": "p1", "element": 4, "x": 1, "y": 2 })).await["isError"], true);
        assert_eq!(call(&*b, "fury_click", json!({ "profile": "p1", "x": 1 })).await["isError"], true);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "refused calls reach nothing: {seen:?}");
        assert_eq!((seen[0].1["x"].as_f64(), seen[0].1["y"].as_f64()), (Some(120.0), Some(48.5)));
        assert!(seen[0].1.get("element").is_none());
        assert_eq!(seen[1].1["element"], 4);
    }

    #[tokio::test]
    async fn type_replaces_only_when_asked() {
        let (b, seen) = recorder();
        call(&*b, "fury_type", json!({ "profile": "p1", "text": "Not Again, Ray", "element": 2, "replace": true })).await;
        call(&*b, "fury_type", json!({ "profile": "p1", "text": "more" })).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].1["replace"], true);
        assert_eq!(seen[1].1["replace"], false, "appending stays the default: {seen:?}");
    }

    #[tokio::test]
    async fn keys_scrolls_reads_and_uploads_reach_the_agent_as_given() {
        let (b, seen) = recorder();
        call(&*b, "fury_press", json!({ "profile": "p1", "key": "Shift+Tab", "times": 3 })).await;
        call(&*b, "fury_scroll", json!({ "profile": "p1", "element": 9, "dy": -300, "x": "junk" })).await;
        call(&*b, "fury_read_page", json!({ "profile": "p1", "within": 12, "filter": " Brasil ", "max_chars": 500 })).await;
        call(&*b, "fury_upload", json!({ "profile": "p1", "path": "/Users/me/Movies/ep1.mp4", "input": 1 })).await;
        assert_eq!(call(&*b, "fury_upload", json!({ "profile": "p1" })).await["isError"], true);
        assert_eq!(call(&*b, "fury_press", json!({ "profile": "p1" })).await["isError"], true);
        let seen = seen.lock().unwrap();
        let methods: Vec<&str> = seen.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(methods, ["page.press", "page.scroll", "page.read", "page.upload"]);
        assert_eq!((seen[0].1["key"].as_str(), seen[0].1["times"].as_u64()), (Some("Shift+Tab"), Some(3)));
        assert_eq!(seen[1].1["dy"], -300);
        assert!(seen[1].1.get("x").is_none(), "a non-number is not passed on: {:?}", seen[1].1);
        assert_eq!((seen[2].1["within"].as_u64(), seen[2].1["filter"].as_str()), (Some(12), Some("Brasil")));
        assert_eq!(seen[3].1["path"], "/Users/me/Movies/ep1.mp4");
        assert_eq!(seen[3].1["input"], 1);
    }

    #[tokio::test]
    async fn an_upload_can_go_through_the_button_and_a_read_through_the_dialog() {
        let (b, seen) = recorder();
        call(&*b, "fury_upload", json!({ "profile": "p1", "path": "/Users/me/thumb.jpg", "element": 30 })).await;
        call(&*b, "fury_upload", json!({ "profile": "p1", "path": "/Users/me/thumb.jpg", "x": 677.5, "y": 585 })).await;
        call(&*b, "fury_read_page", json!({ "profile": "p1", "dialog": true, "filter": "Adicionar" })).await;
        call(&*b, "fury_read_page", json!({ "profile": "p1", "dialog": false })).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].1["element"], 30);
        assert_eq!((seen[1].1["x"].as_f64(), seen[1].1["y"].as_f64()), (Some(677.5), Some(585.0)));
        assert_eq!(seen[2].1["dialog"], true);
        assert!(seen[3].1.get("dialog").is_none(), "{:?}", seen[3].1);
    }

    /// A machine with one local profile and a team behind the window: what
    /// each call reached, and the window's answers.
    fn with_team(team: Option<Value>) -> (Box<Backend>, std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let b: Box<Backend> = Box::new(move |method, params| {
            let log = log.clone();
            let team = team.clone();
            Box::pin(async move {
                log.lock().unwrap().push((method.to_string(), params.clone()));
                match method {
                    "profiles.list" => Ok(json!([{ "id": "p1", "name": "Shop DE", "tags": ["warm"], "running": false,
                                                  "proxy": { "host": "de.exit" } }])),
                    "status" => Ok(json!({ "running": ["t1"] })),
                    "team.list" => team.ok_or_else(|| anyhow::anyhow!("the Fury window is not open")),
                    "team.launch" | "profile.launch" => Ok(json!({ "pid": 1, "ws_endpoint": "ws://127.0.0.1:1/x" })),
                    "warm.defaults" => Ok(json!({ "urls": ["https://a"] })),
                    _ => Ok(json!({ "url": "https://a" })),
                }
            })
        });
        (b, seen)
    }

    fn team_rows() -> Value {
        json!([
            { "id": "t1", "name": "Shop US", "tags": ["warm"], "stage": "warming", "project": "US",
              "open": true, "can_open": true, "can_drive": true },
            { "id": "t2", "name": "Shop DE", "tags": [], "open": false, "in_use_on": "WIN-7",
              "can_open": true, "can_drive": false },
        ])
    }

    fn methods(seen: &std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>) -> Vec<String> {
        seen.lock().unwrap().iter().map(|(m, _)| m.clone()).collect()
    }

    #[tokio::test]
    async fn team_profiles_are_listed_beside_local_ones_and_filtered_the_same() {
        let (b, _) = with_team(Some(team_rows()));
        let r = call(&*b, "fury_list_profiles", json!({})).await;
        let body: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["count"], 3, "{body}");
        assert!(body.get("team_profiles").is_none(), "{body}");
        let origins: Vec<&str> = body["profiles"].as_array().unwrap().iter().map(|p| p["origin"].as_str().unwrap()).collect();
        assert_eq!(origins, ["local", "team", "team"]);
        let r = call(&*b, "fury_list_profiles", json!({ "tag": "warm", "open_only": true })).await;
        let body: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["count"], 1, "{body}");
        assert_eq!(body["profiles"][0]["id"], "t1");
        let r = call(&*b, "fury_list_profiles", json!({ "project": "us" })).await;
        assert!(r.to_string().contains("Shop US") && !r.to_string().contains("p1"), "{r}");
    }

    #[tokio::test]
    async fn without_the_window_the_list_says_why_team_profiles_are_missing() {
        let (b, _) = with_team(None);
        let r = call(&*b, "fury_list_profiles", json!({})).await;
        assert_eq!(r["isError"], false, "local profiles still come: {r}");
        let body: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["count"], 1);
        assert!(body["team_profiles"].as_str().unwrap().contains("window is not open"), "{body}");
    }

    #[tokio::test]
    async fn a_team_profile_opens_and_closes_through_the_window() {
        let (b, seen) = with_team(Some(team_rows()));
        let r = call(&*b, "fury_start_profile", json!({ "profile": "Shop US", "background": true })).await;
        assert_eq!(r["isError"], false, "{r}");
        call(&*b, "fury_stop_profile", json!({ "profile": "t1" })).await;
        let seen = seen.lock().unwrap();
        let launch = seen.iter().find(|(m, _)| m == "team.launch").expect("launched through the window");
        assert_eq!((launch.1["id"].as_str(), launch.1["background"].as_bool()), (Some("t1"), Some(true)));
        assert!(seen.iter().any(|(m, p)| m == "team.stop" && p["id"] == "t1"));
        assert!(!seen.iter().any(|(m, _)| m == "profile.launch" || m == "profile.stop"), "{seen:?}");
    }

    #[tokio::test]
    async fn a_local_profile_found_first_never_asks_the_team() {
        let (b, seen) = with_team(Some(team_rows()));
        call(&*b, "fury_start_profile", json!({ "profile": "p1" })).await;
        assert_eq!(methods(&seen), ["profiles.list", "profile.launch"]);
    }

    #[tokio::test]
    async fn one_name_on_this_machine_and_in_the_team_needs_the_id() {
        let (b, seen) = with_team(Some(team_rows()));
        let r = call(&*b, "fury_start_profile", json!({ "profile": "shop de" })).await;
        assert_eq!(r["isError"], true);
        assert!(r.to_string().contains("2 profiles"), "{r}");
        assert!(!methods(&seen).iter().any(|m| m.ends_with("launch")));
    }

    #[tokio::test]
    async fn a_team_profile_is_not_changed_or_trashed_from_here() {
        let (b, seen) = with_team(Some(team_rows()));
        for tool in ["fury_update_profile", "fury_move_to_trash"] {
            let r = call(&*b, tool, json!({ "profile": "t2", "name": "x" })).await;
            assert_eq!(r["isError"], true, "{tool}: {r}");
            assert!(r.to_string().contains("team profile"), "{r}");
        }
        assert!(!methods(&seen).iter().any(|m| m == "profiles.upsert" || m == "profiles.delete"));
    }

    #[tokio::test]
    async fn the_page_of_an_open_team_profile_is_driven_without_asking_the_team() {
        let (b, seen) = with_team(Some(team_rows()));
        let r = call(&*b, "fury_read_page", json!({ "profile": "t1" })).await;
        assert_eq!(r["isError"], false, "{r}");
        assert_eq!(methods(&seen), ["status", "page.read"]);
    }

    #[tokio::test]
    async fn a_warm_up_with_a_team_profile_goes_through_the_window_and_farms_keep_the_origin() {
        let (b, seen) = with_team(Some(team_rows()));
        call(&*b, "fury_warm_up", json!({ "profiles": ["p1", "Shop US"] })).await;
        call(&*b, "fury_warm_up", json!({ "profiles": ["p1"] })).await;
        call(&*b, "fury_farm_plan", json!({ "profiles": ["p1", "t1"], "days": 3 })).await;
        let seen = seen.lock().unwrap();
        let warm = seen.iter().find(|(m, _)| m == "team.warm").expect("a mixed warm-up goes to the window");
        assert_eq!(warm.1["targets"], json!([{ "id": "p1", "origin": "local" }, { "id": "t1", "origin": "team" }]));
        assert_eq!(warm.1["plan"]["urls"], json!(["https://a"]));
        let local = seen.iter().find(|(m, _)| m == "warm.start").expect("a local-only warm-up stays with the agent");
        assert_eq!(local.1["profile_ids"], json!(["p1"]));
        let farm = seen.iter().find(|(m, _)| m == "farm.create").unwrap();
        let origins: Vec<&str> = farm.1["targets"].as_array().unwrap().iter().map(|t| t["origin"].as_str().unwrap()).collect();
        assert_eq!(origins, ["local", "team"]);
    }
}
