// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Proxies that only Mihomo speaks: VLESS, Trojan, Shadowsocks, VMess,
//! Hysteria2, TUIC and the rest (issue #60).
//!
//! ## How a node reaches the relay
//!
//! Like WireGuard, a node is a whole config rather than an address and a
//! login, and like WireGuard it rides where a proxy's password goes:
//! `mihomo://node:<node as JSON, unpadded base64url>@<server>:<port>`. Every
//! path a proxy takes (a stored proxy at launch, the form's check, a team
//! proxy, sealing on a team server) already carries a URL with a secret in
//! it, so none of them had to learn anything new. Host and port are the
//! node's server repeated for display.
//!
//! The node is a Clash/Mihomo proxy entry, the same map a subscription's
//! `proxies:` list holds (`type`, `server`, `port`, and whatever that type
//! needs), kept as JSON. Links (`vless://`, `ss://`, ...) are turned into that
//! map on import (`mihomo_nodes`), so there is one shape here.
//!
//! ## What runs
//!
//! One Mihomo process per node config per agent, started on the first
//! connection and shared by every profile on that node (`Shared`, the way
//! `wg_stack::Shared` shares a tunnel). It listens for SOCKS5 on 127.0.0.1 on
//! a free port, with a random login, so another program on this machine
//! cannot use the operator's node through it, and it sends everything to the
//! one node: `rules: [MATCH, node]`, no rule set, no GeoIP, no DNS of its own.
//! The relay dials that listener exactly as it dials any SOCKS5 upstream:
//! hostnames go to Mihomo unresolved (SOCKS5h), and Mihomo hands them to the
//! node, so this machine's resolver never hears what the profile opens.
//!
//! Kill switch: if Mihomo is not running or the node refuses, the relay's
//! SOCKS5 connect fails and the browser gets the relay's 502, as with any
//! other proxy. There is no direct path in the config to fall back to.
//!
//! ## Where Mihomo comes from
//!
//! Downloaded on first use from the project's GitHub release, a pinned
//! version, and checked against the SHA-256 GitHub publishes for that file
//! before it is unpacked. Fetched directly, not through a proxy, like the geo
//! database (`geodb`): it is a public file. `FURY_MIHOMO` names a binary to use
//! instead (development, or a machine that cannot reach GitHub).
//!
//! Mihomo is MIT licensed (github.com/MetaCubeX/mihomo).

use anyhow::{bail, Context as _, Result};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const VERSION: &str = "v1.19.34";

/// A release file and the SHA-256 GitHub lists for it (`digest` on the
/// release asset, read 03.12.2026).
struct Asset {
    name: &'static str,
    sha256: &'static str,
}

/// The file for this machine. x86-64 takes the `-v1-` build, which runs on
/// any x86-64 CPU; the plain `amd64` build needs AVX2-era instructions (v3).
fn asset() -> Option<Asset> {
    let a = |name, sha256| Some(Asset { name, sha256 });
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => a(
            "mihomo-darwin-arm64-v1.19.34.gz",
            "1a7a20eca63fbbaec90137717465bfde488d0db2a3a79b8fadebf9b2545b6e4c",
        ),
        ("macos", "x86_64") => a(
            "mihomo-darwin-amd64-v1-v1.19.34.gz",
            "84af3a9ffd4699e02f14b89859c58b4fc380f6a2135037c6e88e6822347ae657",
        ),
        ("windows", "x86_64") => a(
            "mihomo-windows-amd64-v1-v1.19.34.zip",
            "703e325bfeee582f874b06d054eaae55ab7c194645d1835411685aafa85da5ea",
        ),
        ("windows", "aarch64") => a(
            "mihomo-windows-arm64-v1.19.34.zip",
            "076cb04a21377675bcf009b8d1dd83006ce2464aa537e37bce1faf6d3504f554",
        ),
        ("linux", "x86_64") => a(
            "mihomo-linux-amd64-v1-v1.19.34.gz",
            "0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c",
        ),
        ("linux", "aarch64") => a(
            "mihomo-linux-arm64-v1.19.34.gz",
            "daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f",
        ),
        _ => None,
    }
}

/// Larger than any Mihomo build (~22 MB packed in v1.19.34).
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;

fn home() -> PathBuf {
    crate::paths::data_dir().join("mihomo")
}

fn binary_path() -> PathBuf {
    home().join(VERSION).join(if cfg!(windows) { "mihomo.exe" } else { "mihomo" })
}

/// The Mihomo binary, downloaded and checked if this is the first time.
pub async fn binary() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("FURY_MIHOMO").map(PathBuf::from) {
        anyhow::ensure!(p.is_file(), "FURY_MIHOMO names {}, which is not a file", p.display());
        return Ok(p);
    }
    let target = binary_path();
    if target.is_file() {
        return Ok(target);
    }
    // One download at a time: two profiles on two nodes opened together would
    // otherwise both fetch 20 MB and race to rename it into place.
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    if target.is_file() {
        return Ok(target);
    }
    let asset = asset().with_context(|| {
        format!(
            "Mihomo has no build for {} {} that Fury knows of",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let url = format!("https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/{}", asset.name);
    tracing::info!(%url, "downloading Mihomo");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(300))
        .user_agent(concat!("fury-agent/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let mut response = client
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("could not download Mihomo from {url}"))?;
    let mut packed = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        packed.extend_from_slice(&chunk);
        anyhow::ensure!(packed.len() <= MAX_DOWNLOAD, "the Mihomo download is larger than any Mihomo build");
    }
    let target2 = target.clone();
    tokio::task::spawn_blocking(move || install(&packed, &asset, &target2)).await??;
    Ok(target)
}

/// Check, unpack and put the binary in place. The check comes first: nothing
/// from a file that is not the one GitHub listed is ever written as a program.
fn install(packed: &[u8], asset: &Asset, target: &Path) -> Result<()> {
    use sha2::{Digest, Sha256};
    let got = format!("{:x}", Sha256::digest(packed));
    anyhow::ensure!(
        got == asset.sha256,
        "the downloaded {} is not the file Mihomo published (SHA-256 {got}, expected {})",
        asset.name,
        asset.sha256
    );
    let program = if asset.name.ends_with(".zip") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(packed))?;
        let index = (0..zip.len())
            .find(|&i| zip.by_index(i).is_ok_and(|f| f.name().is_ok_and(|n| n.ends_with(".exe"))))
            .context("the Mihomo archive holds no .exe")?;
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(zip.by_index(index)?, MAX_DOWNLOAD as u64 * 4), &mut out)?;
        out
    } else {
        let mut out = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(flate2::read::GzDecoder::new(packed), MAX_DOWNLOAD as u64 * 4),
            &mut out,
        )?;
        out
    };
    let dir = target.parent().context("no parent directory")?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".download-{}", uuid::Uuid::now_v7()));
    std::fs::write(&tmp, &program)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// A node

/// The types Mihomo dials out through. Not `direct`, `dns`, `reject`, or the
/// group types: none of those is a node, and `direct` is this machine.
const TYPES: &[&str] = &[
    "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "anytls", "snell", "mieru",
    "socks5", "http", "ssh", "wireguard",
];

/// Keys a node may not carry. `dialer-proxy` names another proxy to go
/// through, which does not exist in a one-node config; `interface-name` and
/// `routing-mark` pick this machine's network for it, which is not a node's to
/// choose.
const DROPPED: &[&str] = &["dialer-proxy", "interface-name", "routing-mark"];

/// One proxy entry, as a subscription's `proxies:` list writes it.
#[derive(Clone, PartialEq)]
pub struct Node(Map<String, Value>);

impl Node {
    pub fn from_value(v: Value) -> Result<Node> {
        let Value::Object(mut map) = v else { bail!("a Mihomo node is a map of settings") };
        let kind = map.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if !TYPES.contains(&kind.as_str()) {
            bail!("Mihomo node type {kind:?} is not one Fury can use as a proxy");
        }
        map.insert("type".into(), Value::String(kind));
        let server = map.get("server").and_then(Value::as_str).unwrap_or("").to_string();
        anyhow::ensure!(!server.is_empty(), "this node has no server");
        let port = port_of(map.get("port")).context("this node has no port")?;
        map.insert("port".into(), Value::from(port));
        for k in DROPPED {
            map.remove(*k);
        }
        if !map.get("name").is_some_and(Value::is_string) {
            map.insert("name".into(), Value::String(format!("{server}:{port}")));
        }
        Ok(Node(map))
    }

    pub fn kind(&self) -> &str {
        self.0.get("type").and_then(Value::as_str).unwrap_or("")
    }
    pub fn name(&self) -> &str {
        self.0.get("name").and_then(Value::as_str).unwrap_or("")
    }
    pub fn server(&self) -> &str {
        self.0.get("server").and_then(Value::as_str).unwrap_or("")
    }
    pub fn port(&self) -> u16 {
        port_of(self.0.get("port")).unwrap_or(0)
    }
    pub fn to_json(&self) -> String {
        Value::Object(self.0.clone()).to_string()
    }
    /// The proxy URL that carries this node (see the top of this file).
    pub fn url(&self) -> String {
        url(&self.to_json(), self.server(), self.port())
    }
}

fn port_of(v: Option<&Value>) -> Option<u16> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|p| *p != 0)
}

/// By hand: a node's password, UUID or private key is in the map, and an
/// `Upstream` is logged on every launch.
impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mihomo {} {}:{}", self.kind(), self.server(), self.port())
    }
}

/// `mihomo://node:<JSON as unpadded base64url>@host:port`. base64url for the
/// reason `wireguard::url` uses it: the alphabet has no `@`, `:` or `/` for
/// the URL parser to split on. The desktop builds the same string
/// (`desktop/src/proxyUrl.ts`, `commands.rs::proxy_url`).
pub fn url(node_json: &str, host: &str, port: u16) -> String {
    use base64::Engine;
    let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(node_json.as_bytes());
    format!("mihomo://node:{blob}@{host}:{port}")
}

/// The node back out of the password slot of such a URL.
pub fn from_url_secret(secret: &str) -> Result<Node> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(secret.trim_end_matches('='))
        .map_err(|_| anyhow::anyhow!("the Mihomo node in this proxy is damaged (not base64url)"))?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the Mihomo node in this proxy is damaged (not JSON)"))?;
    Node::from_value(v)
}

// ---------------------------------------------------------------------------
// The process

/// One Mihomo for one node, shared by everything in this agent that uses the
/// node, started on the first connection and again if it has died.
pub struct Shared {
    node: Node,
    running: tokio::sync::Mutex<Option<Running>>,
}

struct Running {
    port: u16,
    username: String,
    password: String,
    child: tokio::process::Child,
    dir: PathBuf,
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where Mihomo listens for this node, and the login it wants.
pub struct Socks {
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Shared {
    pub fn for_node(node: Node) -> Arc<Shared> {
        use std::sync::{Mutex, OnceLock, Weak};
        static LIVE: OnceLock<Mutex<Vec<Weak<Shared>>>> = OnceLock::new();
        let mut live = LIVE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|w| w.strong_count() > 0);
        if let Some(same) = live.iter().filter_map(Weak::upgrade).find(|s| s.node == node) {
            return same;
        }
        let shared = Arc::new(Shared { node, running: tokio::sync::Mutex::new(None) });
        live.push(Arc::downgrade(&shared));
        shared
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    /// The listener, starting Mihomo if it is not running.
    pub async fn socks(&self) -> Result<Socks> {
        let mut slot = self.running.lock().await;
        let alive = match slot.as_mut() {
            Some(r) => matches!(r.child.try_wait(), Ok(None)),
            None => false,
        };
        if !alive {
            if let Some(dead) = slot.take() {
                tracing::warn!(node = ?self.node, log = ?tail(&dead.log), "Mihomo had stopped; starting it again");
            }
            *slot = Some(start(&self.node).await?);
        }
        let r = slot.as_ref().unwrap();
        Ok(Socks { port: r.port, username: r.username.clone(), password: r.password.clone() })
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.node.fmt(f)
    }
}

/// The name the node takes inside the config, whatever it was called: a
/// subscription's names carry emoji, quotes and flags, and the rule below has
/// to name it.
const NODE: &str = "fury-node";

/// The whole config for one node. JSON, which Mihomo reads as YAML.
pub fn config(node: &Node, port: u16, username: &str, password: &str) -> Value {
    let mut proxy = node.0.clone();
    proxy.insert("name".into(), Value::String(NODE.into()));
    serde_json::json!({
        "socks-port": port,
        "bind-address": "127.0.0.1",
        "allow-lan": false,
        "authentication": [format!("{username}:{password}")],
        // Mihomo can let loopback in without the login; nothing here may.
        "skip-auth-prefixes": [],
        "mode": "rule",
        "log-level": "warning",
        "ipv6": true,
        "find-process-mode": "off",
        "geo-auto-update": false,
        "profile": { "store-selected": false, "store-fake-ip": false },
        "proxies": [Value::Object(proxy)],
        "rules": [format!("MATCH,{NODE}")],
    })
}

async fn start(node: &Node) -> Result<Running> {
    let bin = binary().await?;
    sweep_once();
    let port = {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        l.local_addr()?.port()
    };
    let username = random_hex(12);
    let password = random_hex(24);
    let dir = home().join("run").join(uuid::Uuid::now_v7().to_string());
    std::fs::create_dir_all(&dir)?;
    let conf = dir.join("config.yaml");
    std::fs::write(&conf, serde_json::to_vec_pretty(&config(node, port, &username, &password))?)?;

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("-d").arg(&dir).arg("-f").arg(&conf);
    // Nothing of this machine's environment: proxy variables in particular,
    // which would be an exit the operator did not choose.
    cmd.env_clear();
    #[cfg(windows)]
    {
        for k in ["SystemRoot", "SystemDrive", "TEMP", "TMP", "windir"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(windows))]
    if let Some(v) = std::env::var_os("TMPDIR") {
        cmd.env("TMPDIR", v);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().with_context(|| format!("could not start Mihomo ({})", bin.display()))?;
    let _ = std::fs::write(dir.join("pid"), child.id().map(|p| p.to_string()).unwrap_or_default());

    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    for out in [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
    ]
    .into_iter()
    .flatten()
    {
        let log = log.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut l = log.lock().unwrap_or_else(|e| e.into_inner());
                if l.len() >= 40 {
                    l.remove(0);
                }
                l.push(line);
            }
        });
    }

    let mut running = Running { port, username, password, child, dir, log };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if let Ok(Some(status)) = running.child.try_wait() {
            // Give the readers a moment to collect what it said on the way out.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            bail!("Mihomo would not start with this node ({status}): {}", tail(&running.log));
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            tracing::info!(node = ?node, port, "Mihomo is listening");
            return Ok(running);
        }
        if tokio::time::Instant::now() > deadline {
            let said = tail(&running.log);
            let _ = running.child.start_kill();
            bail!("Mihomo did not start listening within 15 s: {said}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn tail(log: &std::sync::Mutex<Vec<String>>) -> String {
    let l = log.lock().unwrap_or_else(|e| e.into_inner());
    let lines: Vec<&str> = l.iter().rev().take(4).map(String::as_str).collect();
    if lines.is_empty() {
        "it printed nothing".into()
    } else {
        lines.into_iter().rev().collect::<Vec<_>>().join(" | ")
    }
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Once per agent: the run folders a previous agent left behind (it was
/// killed, or the machine went down), and on Unix the Mihomo processes still
/// serving them. A process is stopped only if its command line names that
/// folder's config, so a reused PID is never someone else's program.
fn sweep_once() {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        let Ok(entries) = std::fs::read_dir(home().join("run")) else { return };
        for e in entries.flatten() {
            let dir = e.path();
            #[cfg(unix)]
            if let Some(pid) = std::fs::read_to_string(dir.join("pid")).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                let conf = dir.join("config.yaml");
                let cmdline = std::process::Command::new("ps")
                    .args(["-p", &pid.to_string(), "-o", "command="])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                    .unwrap_or_default();
                if cmdline.contains(&*conf.to_string_lossy()) {
                    let _ = std::process::Command::new("kill").arg(pid.to_string()).status();
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless() -> Value {
        serde_json::json!({
            "name": "🇩🇪 Frankfurt \"1\"", "type": "VLESS", "server": "de.example.net", "port": "443",
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": true, "servername": "de.example.net",
            "dialer-proxy": "other", "interface-name": "en0",
        })
    }

    #[test]
    fn a_node_rides_in_the_url_and_comes_back_the_same() {
        let node = Node::from_value(vless()).unwrap();
        assert_eq!(node.kind(), "vless");
        assert_eq!(node.port(), 443);
        let url = node.url();
        assert!(url.starts_with("mihomo://node:") && url.ends_with("@de.example.net:443"), "{url}");
        let (_, rest) = url.split_once("node:").unwrap();
        let secret = rest.rsplit_once('@').unwrap().0;
        assert_eq!(from_url_secret(secret).unwrap(), node);
    }

    /// The string the desktop builds for the same node: `proxyUrl("mihomo",
    /// "h", 1, null, "abc")` in proxyUrl.ts and `proxy_url` in commands.rs.
    #[test]
    fn the_desktop_builds_the_same_url() {
        assert_eq!(url("abc", "h", 1), "mihomo://node:YWJj@h:1");
    }

    #[test]
    fn what_a_node_may_not_choose_is_dropped() {
        let node = Node::from_value(vless()).unwrap();
        assert!(!node.0.contains_key("dialer-proxy"));
        assert!(!node.0.contains_key("interface-name"));
    }

    #[test]
    fn not_a_node_is_refused() {
        for v in [
            serde_json::json!({"type": "direct", "server": "x", "port": 1}),
            serde_json::json!({"type": "select", "proxies": ["a"]}),
            serde_json::json!({"type": "vless", "port": 443}),
            serde_json::json!({"type": "vless", "server": "x", "port": 0}),
            serde_json::json!(["vless"]),
        ] {
            assert!(Node::from_value(v.clone()).is_err(), "{v}");
        }
    }

    #[test]
    fn the_config_sends_everything_to_the_one_node_behind_a_login() {
        let node = Node::from_value(vless()).unwrap();
        let c = config(&node, 40000, "u", "p");
        assert_eq!(c["socks-port"], 40000);
        assert_eq!(c["bind-address"], "127.0.0.1");
        assert_eq!(c["allow-lan"], false);
        assert_eq!(c["authentication"][0], "u:p");
        assert_eq!(c["skip-auth-prefixes"], serde_json::json!([]));
        assert_eq!(c["rules"], serde_json::json!(["MATCH,fury-node"]));
        assert_eq!(c["proxies"][0]["name"], "fury-node");
        assert_eq!(c["proxies"].as_array().unwrap().len(), 1);
        assert!(c.get("external-controller").is_none());
        assert!(c.get("dns").is_none() && c.get("tun").is_none());
    }

    #[test]
    fn debug_shows_no_secret() {
        let node = Node::from_value(vless()).unwrap();
        let s = format!("{node:?}");
        assert!(!s.contains("b831381d"), "{s}");
    }

    /// The whole path against a real Mihomo: the download and its check, then
    /// a second Mihomo as a Shadowsocks, VMess, VLESS, Trojan, Hysteria2 and
    /// TUIC server on loopback (all but the first two over TLS with a
    /// throwaway certificate; the last two over UDP),
    /// and a request through Fury's relay, the node's Mihomo and that server to
    /// a local HTTP server. Also: the loopback listener wants its login, and a
    /// node that stops answering is a failed request, not a direct one.
    ///
    /// `FURY_HOME=<dir> cargo test -p fury-agent mihomo_live -- --ignored`
    #[tokio::test]
    #[ignore = "downloads Mihomo from GitHub and runs it"]
    async fn mihomo_live() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        assert!(std::env::var_os("FURY_HOME").is_some(), "set FURY_HOME to a scratch directory");
        let bin = binary().await.expect("download and install Mihomo");
        assert!(bin.is_file());

        // The site: answers anything with a fixed body.
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_port = site.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = site.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = c.read(&mut buf).await;
                    let _ = c
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nfury-mihomo-ok")
                        .await;
                });
            }
        });

        // The "provider": Mihomo as a server.
        let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (ss_port, vmess_port, vless_port, trojan_port) = (free(), free(), free(), free());
        let free_udp = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (hy2_port, tuic_port) = (free_udp(), free_udp());
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let server_dir = std::env::temp_dir().join(format!("fury-mihomo-server-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&server_dir).unwrap();
        // Mihomo serves VLESS and Trojan only over TLS.
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=node.test"])
            .arg("-keyout").arg(server_dir.join("key.pem"))
            .arg("-out").arg(server_dir.join("cert.pem"))
            .output()
            .expect("openssl");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let cert = server_dir.join("cert.pem").display().to_string();
        let key = server_dir.join("key.pem").display().to_string();
        let server_conf = serde_json::json!({
            "log-level": "warning", "allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule",
            "listeners": [
                {"name": "ss-in", "type": "shadowsocks", "listen": "127.0.0.1", "port": ss_port, "cipher": "aes-128-gcm", "password": "testpass"},
                {"name": "vmess-in", "type": "vmess", "listen": "127.0.0.1", "port": vmess_port, "users": [{"username": "u", "uuid": uuid, "alterId": 0}]},
                {"name": "vless-in", "type": "vless", "listen": "127.0.0.1", "port": vless_port, "users": [{"username": "u", "uuid": uuid, "flow": ""}], "certificate": cert, "private-key": key},
                {"name": "trojan-in", "type": "trojan", "listen": "127.0.0.1", "port": trojan_port, "users": [{"username": "u", "password": "trojanpass"}], "certificate": cert, "private-key": key},
                {"name": "hy2-in", "type": "hysteria2", "listen": "127.0.0.1", "port": hy2_port, "users": {"u": "hypass"}, "certificate": cert, "private-key": key},
                {"name": "tuic-in", "type": "tuic", "listen": "127.0.0.1", "port": tuic_port, "users": {uuid: "tuicpass"}, "certificate": cert, "private-key": key, "congestion-controller": "bbr", "alpn": ["h3"]},
            ],
            "rules": ["MATCH,DIRECT"],
            // A name only the "provider" knows. If anything on this machine
            // resolved it (the relay, the node's Mihomo), the request below
            // would fail: it must reach the node as a name.
            "hosts": {"fury-dns-probe.test": "127.0.0.1"},
            "dns": {"enable": true, "listen": "", "use-hosts": true, "nameserver": ["system"]},
        });
        std::fs::write(server_dir.join("config.yaml"), server_conf.to_string()).unwrap();
        let mut server = tokio::process::Command::new(&bin)
            .arg("-d").arg(&server_dir).arg("-f").arg(server_dir.join("config.yaml"))
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for p in [ss_port, vmess_port, vless_port, trojan_port] {
            let mut ok = false;
            for _ in 0..100 {
                if tokio::net::TcpStream::connect(("127.0.0.1", p)).await.is_ok() { ok = true; break; }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(ok, "the server Mihomo never listened on {p}");
        }
        // The UDP listeners cannot be knocked on; they start with the rest.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // The nodes, from share links, the way an import reads them.
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let vmess = serde_json::json!({"v": "2", "ps": "vmess", "add": "127.0.0.1", "port": vmess_port.to_string(), "id": uuid, "aid": "0", "scy": "auto", "net": "tcp", "tls": ""});
        let links = format!(
            "ss://{}@127.0.0.1:{ss_port}#ss\nvmess://{}\nvless://{uuid}@127.0.0.1:{vless_port}?security=tls&sni=node.test&allowInsecure=1&type=tcp#vless\ntrojan://trojanpass@127.0.0.1:{trojan_port}?sni=node.test&allowInsecure=1#trojan\nhysteria2://hypass@127.0.0.1:{hy2_port}?sni=node.test&insecure=1#hy2\ntuic://{uuid}:tuicpass@127.0.0.1:{tuic_port}?sni=node.test&alpn=h3&congestion_control=bbr&allow_insecure=1#tuic\n",
            b64("aes-128-gcm:testpass"),
            b64(&vmess.to_string()),
        );
        let parsed = crate::mihomo_nodes::parse(&links);
        assert_eq!(parsed.nodes.len(), 6, "{:?}", parsed.skipped);

        let target = format!("http://127.0.0.1:{site_port}/");
        let mut ss_shared = None;
        for node in parsed.nodes {
            let kind = node.kind().to_string();
            // Through the stored URL, as a launch takes it.
            let url = node.url();
            let upstream = crate::parse_upstream(&url).unwrap();
            let crate::relay::Upstream::Mihomo(shared) = &upstream else { panic!("not a Mihomo upstream") };
            let shared = shared.clone();
            let via = crate::relay::via(upstream, std::time::Duration::from_secs(20)).await.unwrap();
            let body = via.client().get(&target).send().await.unwrap_or_else(|e| panic!("{kind}: {e}")).text().await.unwrap();
            assert_eq!(body, "fury-mihomo-ok", "{kind}");
            let by_name = format!("http://fury-dns-probe.test:{site_port}/");
            let res = via.client().get(&by_name).send().await.unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_eq!(res.status().as_u16(), 200, "{kind}: the name was resolved on this machine, not at the node");

            // The listener refuses a client without the login.
            let socks = shared.socks().await.unwrap();
            let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", socks.port)).await.unwrap();
            raw.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0u8; 2];
            raw.read_exact(&mut reply).await.unwrap();
            // Mihomo answers "username/password" (2) even to a client that
            // offered only "none", which is not what RFC 1928 says but is not
            // a way in either. What matters: "none" (0) is never chosen, and
            // a wrong password is refused.
            assert_ne!(reply[1], 0, "{kind}: Mihomo let a client in without the login");
            let mut bad = raw;
            if reply[1] != 2 {
                bad = tokio::net::TcpStream::connect(("127.0.0.1", socks.port)).await.unwrap();
                bad.write_all(&[5, 1, 2]).await.unwrap();
                bad.read_exact(&mut reply).await.unwrap();
            }
            bad.write_all(&[1, 1, b'x', 1, b'y']).await.unwrap();
            let mut status = [0u8; 2];
            let refused = match bad.read_exact(&mut status).await {
                Ok(_) => status[1] != 0,
                Err(_) => true,
            };
            assert!(refused, "{kind}: Mihomo took a wrong password");
            eprintln!("{kind}: through the node, and the listener wants its login");
            if kind == "ss" {
                ss_shared = Some(shared);
            }
        }

        // The provider goes away: the request fails, it does not go direct.
        server.kill().await.unwrap();
        let shared = ss_shared.unwrap();
        let via = crate::relay::via(crate::relay::Upstream::Mihomo(shared), std::time::Duration::from_secs(20)).await.unwrap();
        match via.client().get(&target).send().await {
            Ok(r) => assert_eq!(r.status().as_u16(), 502, "with the node gone, the relay must answer 502"),
            Err(_) => {}
        }
        let _ = std::fs::remove_dir_all(&server_dir);
    }

    #[test]
    fn a_file_that_is_not_the_published_one_is_never_installed() {
        let dir = std::env::temp_dir().join(format!("fury-mihomo-test-{}", uuid::Uuid::now_v7()));
        let target = dir.join("mihomo");
        let asset = Asset { name: "mihomo-test.gz", sha256: "00" };
        assert!(install(b"not mihomo", &asset, &target).is_err());
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
