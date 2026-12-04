// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov, devrahmanbd and the Fury authors

//! Managing and running community automations from the desktop shell.
//!
//! Discovers automation packages (automation.json manifests), provides
//! execution controls, and spawns automation scripts with live log streaming.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

use crate::commands::ApiErr;
mod builtin;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutomationManifest {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub drives: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    pub entry: String,
    #[serde(default)]
    pub licence: String,
    #[serde(default)]
    pub fury: String,
    /// The automation API the package was written for (see
    /// [`AUTOMATION_API`]). Missing means 1, the API before the field existed.
    #[serde(default)]
    pub api: Option<u32>,
    /// Why this build cannot run the package, worked out here and never read
    /// from the manifest.
    #[serde(default, skip_deserializing)]
    pub incompatible: Option<Incompatible>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub inputs: Vec<serde_json::Value>,
}

/// The automation API this build gives a package: the Local API endpoints it
/// calls, the variables the runner sets (`FURY_API_PORT`, `FURY_PROFILE_IDS`,
/// `FURY_HOME`, the inputs) and how the entry script is started.
///
/// Raised when one of those changes so that a package written against the old
/// one would break. [`OLDEST_AUTOMATION_API`] is raised with it only when this
/// build stops supporting the old behaviour, so older packages are marked
/// incompatible instead of failing halfway through a run. Adding an endpoint
/// or a variable is not a change: old packages keep working.
///
/// `examples/automations/check.py` names the same number; a test below keeps
/// the two equal.
pub const AUTOMATION_API: u32 = 1;
pub const OLDEST_AUTOMATION_API: u32 = 1;

/// Why a package cannot run on this build. `needs` is the version the package
/// asked for, as the card shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Incompatible {
    /// `newerFury`, `newerApi`, `olderApi` or `badFury`: the end of an
    /// `auto.compat.*` key in the interface.
    pub reason: &'static str,
    pub needs: String,
}

/// `>=0.7.9`, `0.7.9`, `>=0.7` or `>=1` as (major, minor, patch); anything
/// else is not a version. Only `>=` is accepted: a package says the oldest
/// Fury it needs, and an upper bound would be a guess about releases that do
/// not exist yet; the `api` number covers breaking changes instead.
fn min_fury(spec: &str) -> Option<(u32, u32, u32)> {
    let v = spec.trim();
    let v = v.strip_prefix(">=").unwrap_or(v).trim();
    let mut parts = v.split('.');
    let mut next = |required: bool| match parts.next() {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok(),
        None if !required => Some(0),
        _ => None,
    };
    let version = (next(true)?, next(false)?, next(false)?);
    parts.next().is_none().then_some(version)
}

fn compatibility(m: &AutomationManifest, fury_version: &str) -> Option<Incompatible> {
    let api = m.api.unwrap_or(1);
    if api > AUTOMATION_API {
        return Some(Incompatible {
            reason: "newerApi",
            needs: api.to_string(),
        });
    }
    if api < OLDEST_AUTOMATION_API {
        return Some(Incompatible {
            reason: "olderApi",
            needs: api.to_string(),
        });
    }
    if m.fury.trim().is_empty() {
        return None;
    }
    let Some(needs) = min_fury(&m.fury) else {
        return Some(Incompatible {
            reason: "badFury",
            needs: m.fury.clone(),
        });
    };
    let have = min_fury(fury_version).unwrap_or((u32::MAX, 0, 0));
    (needs > have).then(|| Incompatible {
        reason: "newerFury",
        needs: format!("{}.{}.{}", needs.0, needs.1, needs.2),
    })
}

fn mark_compatibility(m: &mut AutomationManifest) {
    m.incompatible = compatibility(m, env!("CARGO_PKG_VERSION"));
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunRequest {
    pub automation_id: String,
    #[serde(default)]
    pub approved_digest: Option<String>,
    pub profile_ids: Vec<String>,
    #[serde(default)]
    pub proxy_mode: Option<String>,
    #[serde(default)]
    pub bulk_proxies: Option<String>,
    #[serde(default)]
    pub concurrency: Option<u32>,
    #[serde(default)]
    pub run_count: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)]
    pub custom_user_agent: Option<String>,
    #[serde(default)]
    pub dwell_seconds: Option<(u64, u64)>,
    #[serde(default)]
    pub custom_urls: Option<Vec<String>>,
    #[serde(default)]
    pub background: Option<bool>,
    #[serde(default)]
    pub headless: Option<bool>,
    #[serde(default)]
    pub custom_inputs: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveJobInfo {
    pub id: String,
    pub automation_id: String,
    pub automation_name: String,
    pub profile_ids: Vec<String>,
    pub started_at_ms: u64,
    pub status: String, // "running", "finished", "failed", "stopped"
    pub logs: Vec<String>,
    pub error: Option<String>,
}

struct ManagedChild {
    child: Arc<Mutex<Option<Child>>>,
    job: ActiveJobInfo,
}

static JOBS: std::sync::LazyLock<Mutex<HashMap<String, ManagedChild>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn builtin_manifest() -> Result<Option<AutomationManifest>, ApiErr> {
    let Some((_, json)) = builtin::FILES
        .iter()
        .find(|(name, _)| *name == "automation.json")
    else {
        return Ok(None);
    };
    let mut manifest: AutomationManifest = serde_json::from_str(json).map_err(package_error)?;
    manifest.id = builtin::ID.into();
    manifest.is_builtin = true;
    manifest.path = String::new();
    mark_compatibility(&mut manifest);
    Ok(Some(manifest))
}

#[tauri::command]
pub async fn automations_list() -> Result<Vec<AutomationManifest>, ApiErr> {
    let mut out: Vec<_> = builtin_manifest()?.into_iter().collect();
    scan_automations_dir(
        &fury_platform::dirs::data_dir().join("automations"),
        &mut out,
    );
    Ok(out)
}

fn scan_automations_dir(dir: &Path, out: &mut Vec<AutomationManifest>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let folder_name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        if folder_name.starts_with('_') || folder_name.starts_with('.') {
            continue;
        }

        let manifest_file = p.join("automation.json");
        if !manifest_file.is_file() {
            continue;
        }

        if let Ok(content) = std::fs::read_to_string(&manifest_file) {
            if let Ok(mut manifest) = serde_json::from_str::<AutomationManifest>(&content) {
                if manifest.id.is_empty() {
                    manifest.id = folder_name;
                }
                if out.iter().any(|existing| existing.id == manifest.id) {
                    continue;
                }
                if manifest.summary.is_empty() {
                    manifest.summary = manifest.description.clone().unwrap_or_default();
                }
                manifest.path = p.display().to_string();
                manifest.is_builtin = false;
                mark_compatibility(&mut manifest);
                out.push(manifest);
            }
        }
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// The interpreter an automation runs under: one installed on this machine,
/// never one inside the package.
///
/// The package folder used to be searched first (`.venv/bin/python3`,
/// `.venv/Scripts/python.exe`). An imported `.fury` is a zip from someone
/// else, and on Windows an `.exe` in it runs as it is: the package chose the
/// program that was started, and the approval screen never showed it.
/// Dependencies go in the package's `vendor/` folder instead, which is on
/// `PYTHONPATH` and covered by the approval like every other file.
fn find_python_binary() -> PathBuf {
    if let Ok(p) = std::env::var("PYTHON3").or_else(|_| std::env::var("PYTHON")) {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return pb;
        }
    }

    #[cfg(windows)]
    {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut win_candidates = Vec::new();
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local_app_data)
                .join("Programs")
                .join("Python");
            if let Ok(entries) = std::fs::read_dir(&p) {
                for entry in entries.flatten() {
                    let exe = entry.path().join("python.exe");
                    if exe.is_file() {
                        win_candidates.push(exe);
                    }
                }
            }
        }
        for ver in &["313", "312", "311", "310", "39"] {
            win_candidates.push(PathBuf::from(format!(
                r"{}\Python{}\python.exe",
                sys_drive, ver
            )));
            win_candidates.push(PathBuf::from(format!(
                r"{}\Program Files\Python{}\python.exe",
                sys_drive, ver
            )));
        }
        for p in win_candidates {
            if p.is_file() {
                return p;
            }
        }
        on_host_path("python.exe").unwrap_or_else(|| PathBuf::from("python.exe"))
    }

    #[cfg(not(windows))]
    {
        let candidates = [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
            "/opt/local/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
        ];

        for c in candidates {
            let p = Path::new(c);
            if p.is_file() {
                return p.to_path_buf();
            }
        }

        if let Some(home) = home_dir() {
            let user_candidates = [
                home.join(".pyenv/shims/python3"),
                home.join(".asdf/shims/python3"),
                home.join("miniconda3/bin/python3"),
                home.join("anaconda3/bin/python3"),
                home.join(".local/bin/python3"),
            ];
            for p in user_candidates {
                if p.is_file() {
                    return p;
                }
            }
        }

        on_host_path("python3").unwrap_or_else(|| PathBuf::from("python3"))
    }
}

/// Node, as an absolute path. The child's `PATH` is cut down to the system
/// folders (`build_sanitized_path`), and on Windows that is `System32` and
/// its neighbours, so a bare `node.exe` was never found there.
fn find_node_binary() -> PathBuf {
    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
            if let Ok(dir) = std::env::var(var) {
                candidates.push(PathBuf::from(dir).join("nodejs").join("node.exe"));
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join("Programs").join("nodejs").join("node.exe"));
        }
        if let Some(p) = on_host_path("node.exe").or_else(|| candidates.into_iter().find(|p| p.is_file())) {
            return p;
        }
        PathBuf::from("node.exe")
    }

    #[cfg(not(windows))]
    {
        // A Finder-launched app has a short PATH, so the usual places first.
        let candidates = ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"];
        if let Some(p) = candidates.iter().map(PathBuf::from).find(|p| p.is_file()) {
            return p;
        }
        on_host_path("node").unwrap_or_else(|| PathBuf::from("node"))
    }
}

/// `name` in this process's own `PATH`, as an absolute path. Skips the
/// Windows Store stubs in `WindowsApps`, which open the Store instead of
/// running anything.
fn on_host_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .filter(|dir| !dir.to_string_lossy().to_ascii_lowercase().contains("windowsapps"))
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

fn build_sanitized_path() -> String {
    // Only well-known system-wide directories. User developer paths (.cargo/bin, .pyenv/shims,
    // .local/bin) and the ambient $PATH are intentionally excluded: they encode the host
    // operator's username and installed toolchain layout, exposing host filesystem structure
    // to the automation child process and negating the isolation that env_clear() provides.
    //
    // The Python interpreter is resolved to an absolute path by find_python_binary() before
    // the child is spawned, so user-local pythons (pyenv, conda, asdf, ~/.local) are still
    // used — they just are not advertised inside the child's PATH.
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let parts = [
            format!(r"{}\System32", sys_root),
            sys_root.clone(),
            format!(r"{}\System32\Wbem", sys_root),
            format!(r"{}\System32\WindowsPowerShell\v1.0", sys_root),
        ];
        parts.join(";")
    }

    #[cfg(not(windows))]
    {
        let parts = [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ];
        parts.join(":")
    }
}

/// Launches an automation subprocess.
#[tauri::command]
pub async fn automations_run(req: RunRequest) -> Result<ActiveJobInfo, ApiErr> {
    let list = automations_list().await?;
    let auto = list
        .into_iter()
        .find(|a| a.id == req.automation_id || (!a.path.is_empty() && a.path == req.automation_id))
        .ok_or_else(|| ApiErr::local("automation_not_found"))?;

    if let Some(why) = &auto.incompatible {
        return Err(ApiErr::coded(
            "auto.err.incompatible",
            format!(
                "This automation does not work with this version of Fury ({}: {}).",
                why.reason, why.needs
            ),
        ));
    }
    validate_entry(&auto, req.approved_digest.as_deref())?;
    // The port the agent is listening on, as Settings or FURY_API_PORT set
    // it; then a knock to make sure it is really the API answering.
    let status: serde_json::Value = crate::agent::call("api.status", serde_json::json!({}))
        .await
        .map_err(|_| api_unavailable())?;
    let port = status["port"].as_u64().map(|p| p.to_string());
    let port = enabled_api_port(Some(port.as_deref().unwrap_or("0"))).await?;
    let resources = if auto.is_builtin {
        let dir = tempfile::tempdir().map_err(package_error)?;
        for (name, content) in builtin::FILES {
            std::fs::write(dir.path().join(name), content).map_err(package_error)?;
        }
        Some(dir)
    } else {
        None
    };
    let auto_dir = resources
        .as_ref()
        .map(|d| d.path().to_owned())
        .unwrap_or_else(|| PathBuf::from(&auto.path));
    let entry_file = auto_dir.join(&auto.entry);
    if !entry_file.is_file() {
        return Err(ApiErr::local(format!(
            "entry script not found: {}",
            entry_file.display()
        )));
    }

    let job_id = uuid::Uuid::now_v7().to_string();
    let is_node = auto.entry.ends_with(".mjs")
        || auto.entry.ends_with(".js")
        || auto.runtime.as_deref() == Some("node");
    let mut cmd = if is_node {
        Command::new(find_node_binary())
    } else {
        Command::new(find_python_binary())
    };
    // Principle 4: Isolate execution environment. Strip all ambient host variables (USER,
    // LOGNAME, SHELL, LANG, HOME, host proxies, developer tool paths, etc.) to prevent host
    // environment leaks into automation runtimes.
    cmd.env_clear();
    cmd.env("PATH", build_sanitized_path());

    let fury_data = fury_platform::dirs::data_dir();
    cmd.env("FURY_HOME", fury_data.display().to_string());
    // HOME is intentionally NOT injected: fury.py reads the api-token from FURY_HOME, not HOME.
    // Injecting the host user's home directory would expose the operator's username and
    // filesystem layout to the automation child process, defeating env_clear() isolation.
    #[cfg(windows)]
    {
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }
        if let Ok(tmp) = std::env::var("TEMP").or_else(|_| std::env::var("TMP")) {
            cmd.env("TMPDIR", &tmp);
            cmd.env("TEMP", &tmp);
            cmd.env("TMP", &tmp);
        } else {
            cmd.env("TMPDIR", r"C:\Windows\Temp");
            cmd.env("TEMP", r"C:\Windows\Temp");
            cmd.env("TMP", r"C:\Windows\Temp");
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(tmp) = std::env::var("TMPDIR") {
            cmd.env("TMPDIR", tmp);
        } else {
            cmd.env("TMPDIR", "/tmp");
        }
    }

    cmd.current_dir(&auto_dir);

    if !is_node {
        cmd.arg("-u");
        cmd.env("PYTHONUNBUFFERED", "1");
        cmd.env("PYTHONIOENCODING", "utf-8");
        // No `__pycache__` written into the package: every file in it is in
        // the approval digest, and a run must not change what was approved.
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    }

    cmd.arg(&entry_file);

    // Profile argument if supplied
    for pid in &req.profile_ids {
        cmd.arg(pid);
    }

    // Dynamic arguments
    if let Some((min_d, max_d)) = req.dwell_seconds {
        cmd.arg("--min-dwell").arg(min_d.to_string());
        cmd.arg("--max-dwell").arg(max_d.to_string());
    }
    if let Some(count) = req.run_count {
        cmd.arg("--sites").arg(count.to_string());
    }
    if let Some(ref urls) = req.custom_urls {
        if !urls.is_empty() {
            cmd.arg("--custom-urls");
            for u in urls {
                cmd.arg(u);
            }
        }
    }

    // Environment variables
    cmd.env("FURY_API_PORT", port.to_string());
    cmd.env("FURY_PROFILE_IDS", req.profile_ids.join(","));
    if let Some(ref proxies) = req.bulk_proxies {
        cmd.env("FURY_BULK_PROXIES", proxies);
    }
    if let Some(ref pm) = req.proxy_mode {
        cmd.env("FURY_PROXY_MODE", pm);
    }
    if let Some(c) = req.concurrency {
        cmd.env("FURY_CONCURRENCY", c.to_string());
    }
    // Note: custom_user_agent is intentionally not injected to preserve Fury's C++ persona spoofing
    if let Some(ref inputs) = req.custom_inputs {
        if let Ok(json_str) = serde_json::to_string(inputs) {
            cmd.env("FURY_INPUTS_JSON", json_str);
        }
        for (k, v) in inputs {
            let env_key = format!("FURY_INPUT_{}", k.to_uppercase());
            let val_str = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            cmd.env(&env_key, &val_str);

            // Skip fields already handled as top-level CLI flags to prevent duplicates
            if matches!(
                k.as_str(),
                "sites"
                    | "run_count"
                    | "min_dwell"
                    | "max_dwell"
                    | "dwell_seconds"
                    | "background"
                    | "headless"
                    | "custom_urls"
                    | "profiles"
            ) {
                continue;
            }

            if let serde_json::Value::Bool(true) = v {
                cmd.arg(format!("--{}", k.replace('_', "-")));
            } else if let serde_json::Value::String(s) = v {
                if !s.is_empty() {
                    cmd.arg(format!("--{}", k.replace('_', "-"))).arg(s);
                }
            } else if let serde_json::Value::Number(n) = v {
                cmd.arg(format!("--{}", k.replace('_', "-")))
                    .arg(n.to_string());
            }
        }
    }

    cmd.env("PYTHONPATH", python_path(&auto_dir)?);

    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut spawned = cmd
        .spawn()
        .map_err(|e| ApiErr::local(format!("failed to start process: {e}")))?;

    let stdout = spawned.stdout.take();
    let stderr = spawned.stderr.take();

    let initial_log = format!("Started {} (job: {})", auto.name, &job_id[..8]);
    let child_handle = Arc::new(Mutex::new(Some(spawned)));
    let logs_arc = Arc::new(Mutex::new(vec![initial_log.clone()]));

    let job_info = ActiveJobInfo {
        id: job_id.clone(),
        automation_id: auto.id.clone(),
        automation_name: auto.name.clone(),
        profile_ids: req.profile_ids.clone(),
        started_at_ms: now_ms(),
        status: "running".into(),
        logs: vec![initial_log],
        error: None,
    };

    // Store in global registry
    {
        let mut jobs = JOBS.lock().unwrap();
        jobs.insert(
            job_id.clone(),
            ManagedChild {
                child: child_handle.clone(),
                job: job_info.clone(),
            },
        );
    }

    // Reader thread for stdout
    let jid_clone1 = job_id.clone();
    let logs_clone1 = logs_arc.clone();
    if let Some(out) = stdout {
        std::thread::spawn(move || {
            let reader = BufReader::new(out);
            for line in reader.lines().map_while(Result::ok) {
                let mut logs = logs_clone1.lock().unwrap();
                if logs.len() > 500 {
                    logs.remove(0);
                }
                logs.push(line.clone());
                // Update job log
                let mut jobs = JOBS.lock().unwrap();
                if let Some(m) = jobs.get_mut(&jid_clone1) {
                    m.job.logs = logs.clone();
                }
            }
        });
    }

    // Reader thread for stderr + exit wait
    let jid_clone2 = job_id.clone();
    let logs_clone2 = logs_arc.clone();
    let child_for_wait = child_handle.clone();
    if let Some(err) = stderr {
        std::thread::spawn(move || {
            let _resources = resources;
            let reader = BufReader::new(err);
            for line in reader.lines().map_while(Result::ok) {
                let mut logs = logs_clone2.lock().unwrap();
                if logs.len() > 500 {
                    logs.remove(0);
                }
                logs.push(format!("[err] {}", line));
                let mut jobs = JOBS.lock().unwrap();
                if let Some(m) = jobs.get_mut(&jid_clone2) {
                    m.job.logs = logs.clone();
                }
            }

            // Wait for exit
            let mut opt_child = child_for_wait.lock().unwrap();
            if let Some(mut child) = opt_child.take() {
                let exit_status = child.wait();
                let mut jobs = JOBS.lock().unwrap();
                if let Some(m) = jobs.get_mut(&jid_clone2) {
                    match exit_status {
                        Ok(st) if st.success() => {
                            m.job.status = "finished".into();
                            m.job.logs.push("Automation completed successfully.".into());
                        }
                        Ok(st) => {
                            m.job.status = "failed".into();
                            let err_msg = format!("Process exited with status {}", st);
                            m.job.error = Some(err_msg.clone());
                            m.job.logs.push(format!("[err] {}", err_msg));
                        }
                        Err(e) => {
                            m.job.status = "failed".into();
                            let err_msg = e.to_string();
                            m.job.error = Some(err_msg.clone());
                            m.job
                                .logs
                                .push(format!("[err] Failed to wait for process: {}", err_msg));
                        }
                    }
                }
            }
        });
    }

    Ok(job_info)
}

/// Whether an automation the person started in this window is running on
/// this profile. The broker (broker.rs) opens and closes a team profile for
/// such a run without the assistants switch: pressing Run on profiles chosen
/// in the dialog is the person's say-so for those profiles, for as long as
/// that run lasts, and for nothing else.
pub(crate) fn running_job_holds(profile_id: &str) -> bool {
    JOBS.lock()
        .unwrap()
        .values()
        .any(|m| m.job.status == "running" && m.job.profile_ids.iter().any(|p| p == profile_id))
}

/// Stops an active automation run.
#[tauri::command]
pub async fn automations_stop(job_id: String) -> Result<(), ApiErr> {
    let mut jobs = JOBS.lock().unwrap();
    if let Some(managed) = jobs.get_mut(&job_id) {
        let mut opt = managed.child.lock().unwrap();
        if let Some(mut child) = opt.take() {
            let _ = child.kill();
        }
        managed.job.status = "stopped".into();
        managed.job.logs.push("Stopped by operator".into());
        return Ok(());
    }
    Err(ApiErr::local("job_not_found"))
}

/// Polls active automation runs and their logs.
#[tauri::command]
pub async fn automations_status() -> Result<Vec<ActiveJobInfo>, ApiErr> {
    let jobs = JOBS.lock().unwrap();
    let mut out: Vec<ActiveJobInfo> = jobs.values().map(|m| m.job.clone()).collect();
    out.sort_by_key(|j| j.started_at_ms);
    Ok(out)
}

async fn enabled_api_port(configured: Option<&str>) -> Result<u16, ApiErr> {
    let port = configured
        .unwrap_or("35000")
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(api_unavailable)?;
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .map_err(package_error)?
        .get(format!("http://127.0.0.1:{port}/v1/status"))
        .send()
        .await
        .map_err(|_| api_unavailable())?;
    if response.status() != reqwest::StatusCode::UNAUTHORIZED
        || response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("error").cloned())
            != Some(serde_json::json!("unauthenticated"))
    {
        return Err(api_unavailable());
    }
    Ok(port)
}

fn python_path(dir: &Path) -> Result<std::ffi::OsString, ApiErr> {
    let vendor = dir.join("vendor");
    std::env::join_paths([vendor.as_path(), dir].into_iter().filter(|p| p.is_dir()))
        .map_err(package_error)
}

fn api_unavailable() -> ApiErr {
    ApiErr::coded(
        "auto.err.apiOff",
        "The local API is off. Turn it on in Settings, Data, Local API; automations use it to reach your profiles.",
    )
}

fn package_error(e: impl std::fmt::Display) -> ApiErr {
    ApiErr::local(e.to_string())
}

// Validate the portable ZIP spelling before interpreting it on the host OS.
fn package_path(name: &str) -> Result<&Path, ApiErr> {
    for part in name.split('/') {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
            || part.ends_with(['.', ' '])
            || part.chars().any(char::is_control)
            || matches!(
                stem.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || ["COM", "LPT"].iter().any(|prefix| {
                stem.strip_prefix(prefix)
                    .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
            })
        {
            return Err(ApiErr::local(format!("Invalid package path: {name}")));
        }
    }
    Ok(Path::new(name))
}

#[derive(Serialize)]
pub struct EntryReview {
    source: String,
    digest: String,
    /// Every file the run can load, so the approval is for what runs and
    /// not only for the entry script.
    files: Vec<PackageFile>,
}

#[derive(Serialize)]
pub struct PackageFile {
    path: String,
    size: u64,
}

/// Every file in the package, sorted, as (path with `/`, absolute path, size).
///
/// All of them and not only the entry script. The package folder is the
/// working directory and on `PYTHONPATH`, so any module in it can be imported,
/// and a `sitecustomize.py` there runs before the entry script does. An
/// approval that covered only the entry let all of those run unseen, and let
/// them change afterwards without asking again.
///
/// A symbolic link anywhere is refused: what it points to is outside what was
/// read here and can change after the approval.
fn package_files(root: &Path) -> Result<Vec<(String, PathBuf, u64)>, ApiErr> {
    let mut out = Vec::new();
    for item in walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let item = item.map_err(package_error)?;
        let rel = item
            .path()
            .strip_prefix(root)
            .map_err(package_error)?
            .to_str()
            .ok_or_else(|| ApiErr::local("Non-UTF8 package path"))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        if item.path_is_symlink() {
            return Err(ApiErr::local(format!(
                "This package contains a link ({rel}). Fury does not run packages with links: what a link points to can change after you approve it."
            )));
        }
        if item.file_type().is_file() {
            let size = item.metadata().map_err(package_error)?.len();
            out.push((rel, item.path().to_owned(), size));
        }
    }
    Ok(out)
}

fn review_entry(auto: &AutomationManifest) -> Result<EntryReview, ApiErr> {
    use sha2::{Digest, Sha256};
    let root = Path::new(&auto.path)
        .canonicalize()
        .map_err(package_error)?;
    let entry = root
        .join(package_path(&auto.entry)?)
        .canonicalize()
        .map_err(package_error)?;
    if !entry.starts_with(&root) || !entry.is_file() {
        return Err(ApiErr::local(
            "Entry script must be a file inside the package",
        ));
    }
    let files = package_files(&root)?;
    let mut hasher = Sha256::new();
    for value in [
        auto.id.as_str(),
        &auto.path,
        &auto.entry,
        auto.runtime.as_deref().unwrap_or(""),
    ] {
        hasher.update(value.as_bytes());
        hasher.update([0]);
    }
    // Each file as its path, its length and its bytes: with the length in,
    // no two different packages hash the same by moving bytes between files.
    for (rel, path, _) in &files {
        let bytes = std::fs::read(path).map_err(package_error)?;
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    let source = std::fs::read(&entry).map_err(package_error)?;
    Ok(EntryReview {
        source: String::from_utf8_lossy(&source).into_owned(),
        digest: format!("{:x}", hasher.finalize()),
        files: files
            .into_iter()
            .map(|(path, _, size)| PackageFile { path, size })
            .collect(),
    })
}

#[tauri::command]
pub async fn automations_review(automation_id: String) -> Result<EntryReview, ApiErr> {
    let auto = automations_list()
        .await?
        .into_iter()
        .find(|a| !a.is_builtin && a.id == automation_id)
        .ok_or_else(|| ApiErr::local("automation_not_found"))?;
    review_entry(&auto)
}

fn validate_entry(auto: &AutomationManifest, approved: Option<&str>) -> Result<(), ApiErr> {
    package_path(&auto.entry)?;
    if !auto.is_builtin && approved != Some(review_entry(auto)?.digest.as_str()) {
        return Err(ApiErr::local(
            "Review and approve the current entry script before running this package.",
        ));
    }
    Ok(())
}

fn import_zip(
    reader: impl Read + std::io::Seek,
    fallback: &str,
    root: &Path,
) -> Result<AutomationManifest, ApiErr> {
    let mut archive = zip::ZipArchive::new(reader).map_err(package_error)?;
    std::fs::create_dir_all(root).map_err(package_error)?;
    let staging = tempfile::Builder::new()
        .prefix(".import-")
        .tempdir_in(root)
        .map_err(package_error)?;
    let mut manifest_path = None;
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).map_err(package_error)?;
        let name = file.name().map_err(package_error)?;
        let rel = package_path(name.strip_suffix('/').unwrap_or(&name))?;
        let dest = staging.path().join(rel);
        if file.is_symlink() {
            return Err(ApiErr::local("Package contains a symbolic link"));
        }
        if file.is_dir() {
            std::fs::create_dir_all(dest).map_err(package_error)?;
        } else {
            std::fs::create_dir_all(dest.parent().unwrap()).map_err(package_error)?;
            let mut output = std::fs::File::create_new(&dest).map_err(package_error)?;
            std::io::copy(&mut file, &mut output).map_err(package_error)?;
            if dest.file_name().is_some_and(|s| s == "automation.json")
                && manifest_path.replace(dest).is_some()
            {
                return Err(ApiErr::local("Multiple automation manifests"));
            }
        }
    }
    let path = manifest_path.ok_or_else(|| ApiErr::local("Missing automation.json"))?;
    let mut manifest: AutomationManifest =
        serde_json::from_reader(std::fs::File::open(&path).map_err(package_error)?)
            .map_err(package_error)?;
    if manifest.id.is_empty() {
        manifest.id = fallback.to_owned();
    }
    package_path(&manifest.id)?;
    if manifest.id.starts_with(['.', '_'])
        || manifest.id.contains('/')
        || builtin_manifest()?.is_some_and(|b| b.id == manifest.id)
    {
        return Err(ApiErr::local("Invalid or reserved automation ID"));
    }
    let source = path.parent().unwrap();
    if !source.join(package_path(&manifest.entry)?).is_file() {
        return Err(ApiErr::local("Package entry script missing"));
    }
    let dest = root.join(&manifest.id);
    if dest.try_exists().map_err(package_error)? {
        return Err(ApiErr::local(
            "An automation with this ID is already installed",
        ));
    }
    std::fs::rename(source, &dest).map_err(package_error)?;
    manifest.path = dest.display().to_string();
    manifest.is_builtin = false;
    mark_compatibility(&mut manifest);
    if manifest.summary.is_empty() {
        manifest.summary = manifest.description.clone().unwrap_or_default();
    }
    Ok(manifest)
}

fn import_named(
    reader: impl Read + std::io::Seek,
    name: &str,
) -> Result<AutomationManifest, ApiErr> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    import_zip(
        reader,
        stem,
        &fury_platform::dirs::data_dir().join("automations"),
    )
}

#[tauri::command]
pub async fn automations_import(archive_path: String) -> Result<AutomationManifest, ApiErr> {
    import_named(
        std::fs::File::open(&archive_path).map_err(package_error)?,
        &archive_path,
    )
}

#[tauri::command]
pub async fn automations_import_b64(
    name: String,
    data_b64: String,
) -> Result<AutomationManifest, ApiErr> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .map_err(package_error)?;
    import_named(std::io::Cursor::new(bytes), &name)
}

async fn export_zip<W: Write + std::io::Seek>(id: &str, output: W) -> Result<W, ApiErr> {
    let auto = automations_list()
        .await?
        .into_iter()
        .find(|a| a.id == id || (!a.path.is_empty() && a.path == id))
        .ok_or_else(|| ApiErr::local("automation_not_found"))?;
    let mut archive = zip::ZipWriter::new(output);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    if auto.is_builtin {
        for &(name, content) in builtin::FILES {
            archive.start_file(name, options).map_err(package_error)?;
            archive
                .write_all(content.as_bytes())
                .map_err(package_error)?;
        }
    } else {
        let root = Path::new(&auto.path);
        for file in walkdir::WalkDir::new(root) {
            let file = file.map_err(package_error)?;
            if !file.file_type().is_file() {
                continue;
            }
            let base = file.file_name().to_string_lossy();
            if base.starts_with('.') || base.ends_with(".pyc") || base.ends_with(".fury") {
                continue;
            }
            let path = file
                .path()
                .strip_prefix(root)
                .map_err(package_error)?
                .to_str()
                .ok_or_else(|| ApiErr::local("Non-UTF8 package path"))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            package_path(&path)?;
            archive.start_file(path, options).map_err(package_error)?;
            std::io::copy(
                &mut std::fs::File::open(file.path()).map_err(package_error)?,
                &mut archive,
            )
            .map_err(package_error)?;
        }
    }
    archive.finish().map_err(package_error)
}

#[tauri::command]
pub async fn automations_export(
    automation_id: String,
    target_path: String,
) -> Result<String, ApiErr> {
    let parent = Path::new(&target_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(package_error)?;
    let mut output = tempfile::Builder::new()
        .prefix(".export-")
        .tempfile_in(parent)
        .map_err(package_error)?;
    export_zip(&automation_id, output.as_file_mut()).await?;
    output.persist(&target_path).map_err(package_error)?;
    Ok(target_path)
}

#[tauri::command]
pub async fn automations_export_b64(automation_id: String) -> Result<String, ApiErr> {
    use base64::Engine;
    let bytes = export_zip(&automation_id, std::io::Cursor::new(Vec::new()))
        .await?
        .into_inner();
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

#[cfg(test)]
mod tests {

    /// The broker's say-so for a team profile (broker.rs, `allowed`): only a
    /// run still going, and only on the profiles it was started on.
    #[test]
    fn a_run_holds_its_profiles_while_it_runs() {
        let job = |id: &str, status: &str, profiles: &[&str]| ManagedChild {
            child: Arc::new(Mutex::new(None)),
            job: ActiveJobInfo {
                id: id.into(),
                automation_id: "interactive-warmup".into(),
                automation_name: "Interactive Warmup".into(),
                profile_ids: profiles.iter().map(|p| p.to_string()).collect(),
                started_at_ms: 0,
                status: status.into(),
                logs: vec![],
                error: None,
            },
        };
        {
            let mut jobs = JOBS.lock().unwrap();
            jobs.insert("test-run".into(), job("test-run", "running", &["team-a"]));
            jobs.insert("test-done".into(), job("test-done", "finished", &["team-b"]));
        }
        assert!(running_job_holds("team-a"));
        assert!(!running_job_holds("team-b"), "a finished run lets go");
        assert!(!running_job_holds("team-c"), "a profile no run was started on");
        let mut jobs = JOBS.lock().unwrap();
        jobs.remove("test-run");
        jobs.remove("test-done");
    }
    use super::*;

    fn package(entries: &[(&str, &str)]) -> std::io::Cursor<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for &(name, content) in entries {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(content.as_bytes()).unwrap();
        }
        zip.finish().unwrap()
    }

    #[tokio::test]
    async fn disabled_api_fails_before_starting_any_process() {
        for value in ["0", "", "invalid", "65536"] {
            assert!(enabled_api_port(Some(value))
                .await
                .unwrap_err()
                .message
                .contains("Settings"));
        }
    }

    #[test]
    fn python_path_contains_only_package_directories() {
        let root = tempfile::tempdir().unwrap();
        let vendor = root.path().join("vendor");
        std::fs::create_dir(&vendor).unwrap();
        let paths: Vec<_> = std::env::split_paths(&python_path(root.path()).unwrap()).collect();
        assert_eq!(paths, [vendor, root.path().to_owned()]);
    }

    const MANIFEST: &str = r#"{"name":"Test","entry":"main.py","is_builtin":true}"#;

    #[test]
    fn nested_package_requires_consent_after_import_and_rediscovery() {
        let root = tempfile::tempdir().unwrap();
        let bytes = package(&[
            ("example/automation.json", MANIFEST),
            ("example/main.py", ""),
        ]);
        let imported = import_zip(bytes, "example", root.path()).unwrap();
        assert!(!imported.is_builtin);
        let mut found = Vec::new();
        scan_automations_dir(root.path(), &mut found);
        assert_eq!(found.len(), 1);
        assert!(!found[0].is_builtin);
        assert!(validate_entry(&found[0], None).is_err());
        assert!(validate_entry(&found[0], Some("other.py")).is_err());
        let reviewed = review_entry(&found[0]).unwrap();
        validate_entry(&found[0], Some(&reviewed.digest)).unwrap();
        std::fs::write(Path::new(&found[0].path).join("main.py"), "# changed").unwrap();
        assert!(validate_entry(&found[0], Some(&reviewed.digest)).is_err());
    }

    #[test]
    fn approval_covers_every_file_not_only_the_entry() {
        let root = tempfile::tempdir().unwrap();
        let bytes = package(&[
            ("automation.json", MANIFEST),
            ("main.py", "print('hi')"),
            ("helper.py", ""),
        ]);
        let auto = import_zip(bytes, "example", root.path()).unwrap();
        let reviewed = review_entry(&auto).unwrap();
        let listed: Vec<_> = reviewed.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(listed, ["automation.json", "helper.py", "main.py"]);
        validate_entry(&auto, Some(&reviewed.digest)).unwrap();

        // A module beside the entry, changed after the approval.
        std::fs::write(Path::new(&auto.path).join("helper.py"), "import os").unwrap();
        assert!(validate_entry(&auto, Some(&reviewed.digest)).is_err());

        // A file that Python runs before the entry, added after the approval.
        let again = review_entry(&auto).unwrap();
        std::fs::write(Path::new(&auto.path).join("sitecustomize.py"), "").unwrap();
        assert!(validate_entry(&auto, Some(&again.digest)).is_err());
        assert!(review_entry(&auto).unwrap().files.iter().any(|f| f.path == "sitecustomize.py"));
    }

    #[cfg(unix)]
    #[test]
    fn a_package_with_a_link_is_not_run() {
        let root = tempfile::tempdir().unwrap();
        let bytes = package(&[("automation.json", MANIFEST), ("main.py", "")]);
        let auto = import_zip(bytes, "example", root.path()).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", Path::new(&auto.path).join("data.txt")).unwrap();
        assert!(review_entry(&auto).is_err());
        assert!(validate_entry(&auto, Some("anything")).is_err());
    }

    #[test]
    fn invalid_member_or_manifest_cannot_escape_staging() {
        let root = tempfile::tempdir().unwrap();
        for name in [
            "../escaped",
            "/absolute",
            "C:/file",
            r"..\outside",
            "aux.txt",
            "dir/../main.py",
        ] {
            assert!(package_path(name).is_err(), "{name}");
        }
        for (manifest, extra) in [
            (MANIFEST, "../escaped"),
            (
                r#"{"id":"../outside","name":"Test","entry":"main.py"}"#,
                "extra",
            ),
            (r#"{"name":"Test","entry":"../main.py"}"#, "extra"),
        ] {
            let bytes = package(&[("automation.json", manifest), ("main.py", ""), (extra, "")]);
            assert!(import_zip(bytes, "example", root.path()).is_err());
            assert_eq!(root.path().read_dir().unwrap().count(), 0);
        }
    }

    fn manifest(fury: &str, api: Option<u32>) -> AutomationManifest {
        let mut m: AutomationManifest = serde_json::from_str(MANIFEST).unwrap();
        m.fury = fury.into();
        m.api = api;
        m
    }

    #[test]
    fn a_package_says_the_oldest_fury_it_needs() {
        assert_eq!(min_fury(">=0.7.9"), Some((0, 7, 9)));
        assert_eq!(min_fury("0.7.9"), Some((0, 7, 9)));
        assert_eq!(min_fury(">= 0.7"), Some((0, 7, 0)));
        assert_eq!(min_fury(">=1"), Some((1, 0, 0)));
        for bad in ["", ">=", "<0.8", "^0.7", "0.7.x", "0.7.9.1", "0..1", "latest", ">=0.7.9-beta"] {
            assert_eq!(min_fury(bad), None, "{bad}");
        }

        assert_eq!(compatibility(&manifest("", None), "0.7.11"), None);
        assert_eq!(compatibility(&manifest(">=0.6.9", None), "0.7.11"), None);
        assert_eq!(compatibility(&manifest(">=0.7.11", Some(1)), "0.7.11"), None);
        assert_eq!(
            compatibility(&manifest(">=0.7.12", None), "0.7.11"),
            Some(Incompatible { reason: "newerFury", needs: "0.7.12".into() })
        );
        assert_eq!(
            compatibility(&manifest(">=0.10", None), "0.7.11"),
            Some(Incompatible { reason: "newerFury", needs: "0.10.0".into() }),
            "compared as numbers, not as text"
        );
        assert_eq!(compatibility(&manifest("soon", None), "0.7.11").unwrap().reason, "badFury");
    }

    #[test]
    fn a_package_for_another_automation_api_does_not_run() {
        assert_eq!(
            compatibility(&manifest("", Some(AUTOMATION_API + 1)), "0.7.11").unwrap().reason,
            "newerApi"
        );
        if OLDEST_AUTOMATION_API > 0 {
            assert_eq!(
                compatibility(&manifest("", Some(OLDEST_AUTOMATION_API - 1)), "0.7.11")
                    .unwrap()
                    .reason,
                "olderApi"
            );
        }
        let root = tempfile::tempdir().unwrap();
        let bytes = package(&[
            ("automation.json", r#"{"name":"Test","entry":"main.py","api":99}"#),
            ("main.py", ""),
        ]);
        let auto = import_zip(bytes, "future", root.path()).unwrap();
        assert_eq!(auto.incompatible.unwrap().reason, "newerApi");
        // The manifest cannot declare itself compatible.
        let mut found = Vec::new();
        std::fs::write(
            Path::new(&auto.path).join("automation.json"),
            r#"{"name":"Test","entry":"main.py","api":99,"incompatible":null}"#,
        )
        .unwrap();
        scan_automations_dir(root.path(), &mut found);
        assert_eq!(found[0].incompatible.as_ref().unwrap().reason, "newerApi");
    }

    #[test]
    fn the_shipped_packages_run_on_this_build() {
        let builtin = builtin_manifest().unwrap().unwrap();
        assert_eq!(builtin.incompatible, None);
        assert_eq!(builtin.api, Some(AUTOMATION_API));
    }

    /// The contributors' checker states the API number on its own, so that it
    /// runs without the repository; it must say the same as this build.
    #[test]
    fn the_package_checker_knows_this_automation_api() {
        let checker = include_str!("../../../examples/automations/check.py");
        assert!(checker.contains(&format!("\nAUTOMATION_API = {AUTOMATION_API}\n")));
        assert!(checker.contains(&format!("\nOLDEST_AUTOMATION_API = {OLDEST_AUTOMATION_API}\n")));
    }
}
