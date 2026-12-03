// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Reading Mihomo nodes from what providers hand out.
//!
//! Three shapes arrive in practice, and a subscription URL can answer with any
//! of them depending on the User-Agent it sees:
//!
//!   - Clash / Mihomo YAML: a map with a `proxies:` list, each entry already
//!     the map `mihomo::Node` holds. Asked for with the User-Agent
//!     `clash.meta`, which is what providers key the format on.
//!   - A list of share links (`vless://`, `trojan://`, `ss://`, `vmess://`,
//!     `hysteria2://`, `tuic://`), one per line, usually base64 encoded as a
//!     whole.
//!   - The same links pasted by hand.
//!
//! Links become the same map the YAML has, so `mihomo` sees one shape. A line
//! that cannot be read is reported by number with its scheme, never with its
//! contents: a share link is a password.

use crate::mihomo::Node;
use serde_json::{json, Map, Value};

#[derive(Debug, Default)]
pub struct Parsed {
    pub nodes: Vec<Node>,
    /// "line 3: hysteria (not a share link Fury reads)" and the like.
    pub skipped: Vec<String>,
}

/// Whatever was pasted or downloaded.
pub fn parse(text: &str) -> Parsed {
    parse_inner(text, true)
}

fn parse_inner(text: &str, may_decode: bool) -> Parsed {
    let text = text.trim_start_matches('\u{feff}').trim();
    if let Some(p) = parse_yaml(text) {
        return p;
    }
    if text.contains("://") {
        return parse_links(text);
    }
    if may_decode {
        let compact: String = text.split_whitespace().collect();
        if let Some(decoded) = b64(&compact).and_then(|b| String::from_utf8(b).ok()) {
            return parse_inner(&decoded, false);
        }
    }
    Parsed { nodes: vec![], skipped: vec!["this is not a subscription, a share link or a Clash config".into()] }
}

/// A Clash config (`proxies:`), or one proxy entry on its own.
fn parse_yaml(text: &str) -> Option<Parsed> {
    let v: Value = serde_yaml_ng::from_str(text).ok()?;
    let entries = match &v {
        Value::Object(m) if m.get("proxies").is_some_and(Value::is_array) => m["proxies"].as_array().cloned()?,
        Value::Object(m) if m.contains_key("type") && m.contains_key("server") => vec![v.clone()],
        Value::Array(items) if items.iter().all(|i| i.get("type").is_some()) && !items.is_empty() => items.clone(),
        _ => return None,
    };
    let mut out = Parsed::default();
    for (i, e) in entries.into_iter().enumerate() {
        let kind = e.get("type").and_then(Value::as_str).unwrap_or("?").to_string();
        match Node::from_value(e) {
            Ok(n) => out.nodes.push(n),
            Err(err) => out.skipped.push(format!("proxy {}: {kind} ({err})", i + 1)),
        }
    }
    Some(out)
}

fn parse_links(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let scheme = line.split_once("://").map(|(s, _)| s.to_ascii_lowercase()).unwrap_or_default();
        match link(line).and_then(Node::from_value) {
            Ok(n) => out.nodes.push(n),
            Err(e) => out.skipped.push(format!("line {}: {} ({e})", i + 1, if scheme.is_empty() { "?" } else { &scheme })),
        }
    }
    out
}

/// One share link as a Clash proxy map.
pub fn link(line: &str) -> anyhow::Result<Value> {
    let (scheme, _) = line.split_once("://").ok_or_else(|| anyhow::anyhow!("not a link"))?;
    match scheme.to_ascii_lowercase().as_str() {
        "ss" => ss(line),
        "vmess" => vmess(line),
        "vless" => vless_or_trojan(line, "vless"),
        "trojan" => vless_or_trojan(line, "trojan"),
        "hysteria2" | "hy2" => hysteria2(line),
        "tuic" => tuic(line),
        "http" | "https" | "socks5" | "socks" => {
            anyhow::bail!("an ordinary proxy: add it as one, not as a Mihomo node")
        }
        _ => anyhow::bail!("not a share link Fury reads"),
    }
}

// ---------------------------------------------------------------------------
// Each scheme

/// `ss://BASE64(method:password)@host:port?plugin=...#name` (SIP002), or the
/// older `ss://BASE64(method:password@host:port)#name`.
fn ss(line: &str) -> anyhow::Result<Value> {
    let rest = &line[5..];
    let (rest, name) = split_name(rest);
    let (body, query) = rest.split_once('?').unwrap_or((rest, ""));
    let body = body.trim_end_matches('/');
    let (userinfo, hostport) = match body.rsplit_once('@') {
        Some((u, hp)) => {
            let u = pct(u);
            let plain = b64(&u).and_then(|b| String::from_utf8(b).ok()).unwrap_or(u);
            (plain, hp.to_string())
        }
        None => {
            let decoded = b64(body)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| anyhow::anyhow!("the link is not base64"))?;
            let (u, hp) = decoded.rsplit_once('@').ok_or_else(|| anyhow::anyhow!("no server in the link"))?;
            (u.to_string(), hp.to_string())
        }
    };
    let (cipher, password) = userinfo.split_once(':').ok_or_else(|| anyhow::anyhow!("no cipher and password"))?;
    let (server, port) = host_port(&hostport)?;
    let mut m = base("ss", &name, &server, port);
    m.insert("cipher".into(), json!(cipher));
    m.insert("password".into(), json!(password));
    m.insert("udp".into(), json!(true));
    let q = query_map(query);
    if let Some(plugin) = q.get("plugin") {
        let mut parts = plugin.split(';');
        let kind = parts.next().unwrap_or("");
        let opts: Map<String, Value> = parts
            .filter_map(|kv| kv.split_once('=').or(Some((kv, "true"))))
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        match kind {
            "obfs-local" | "simple-obfs" => {
                m.insert("plugin".into(), json!("obfs"));
                m.insert("plugin-opts".into(), json!({
                    "mode": opts.get("obfs").cloned().unwrap_or(json!("http")),
                    "host": opts.get("obfs-host").cloned().unwrap_or(json!("")),
                }));
            }
            "v2ray-plugin" => {
                m.insert("plugin".into(), json!("v2ray-plugin"));
                m.insert("plugin-opts".into(), json!({
                    "mode": "websocket",
                    "tls": opts.contains_key("tls"),
                    "host": opts.get("host").cloned().unwrap_or(json!("")),
                    "path": opts.get("path").cloned().unwrap_or(json!("/")),
                }));
            }
            other => anyhow::bail!("Shadowsocks plugin {other:?} is not one Fury reads from a link"),
        }
    }
    Ok(Value::Object(m))
}

/// `vmess://BASE64(JSON)` as v2rayN writes it.
fn vmess(line: &str) -> anyhow::Result<Value> {
    let raw = b64(line[8..].trim()).ok_or_else(|| anyhow::anyhow!("the link is not base64"))?;
    let j: Value = serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("the link is not v2rayN JSON"))?;
    let s = |k: &str| match j.get(k) {
        Some(Value::String(v)) => v.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let port: u16 = s("port").parse().map_err(|_| anyhow::anyhow!("no port"))?;
    let mut m = base("vmess", &s("ps"), &s("add"), port);
    m.insert("uuid".into(), json!(s("id")));
    m.insert("alterId".into(), json!(s("aid").parse::<u32>().unwrap_or(0)));
    m.insert("cipher".into(), json!(if s("scy").is_empty() { "auto".into() } else { s("scy") }));
    m.insert("udp".into(), json!(true));
    if s("tls") == "tls" {
        m.insert("tls".into(), json!(true));
        let sni = if s("sni").is_empty() { s("host") } else { s("sni") };
        if !sni.is_empty() {
            m.insert("servername".into(), json!(sni));
        }
    }
    if !s("fp").is_empty() {
        m.insert("client-fingerprint".into(), json!(s("fp")));
    }
    if !s("alpn").is_empty() {
        m.insert("alpn".into(), json!(s("alpn").split(',').collect::<Vec<_>>()));
    }
    let net = if s("net").is_empty() { "tcp".to_string() } else { s("net") };
    transport(&mut m, &net, &s("path"), &s("host"), &s("path"));
    Ok(Value::Object(m))
}

/// `vless://uuid@host:port?security=reality&sni=..&pbk=..#name` and
/// `trojan://password@host:port?sni=..#name`: the same query keys.
fn vless_or_trojan(line: &str, kind: &str) -> anyhow::Result<Value> {
    let u = url(line)?;
    let secret = pct(u.username());
    anyhow::ensure!(!secret.is_empty(), "no {} in the link", if kind == "vless" { "UUID" } else { "password" });
    let q = query_map(u.query().unwrap_or(""));
    let mut m = base(kind, &name_of(&u), &host_of(&u)?, u.port().ok_or_else(|| anyhow::anyhow!("no port"))?);
    m.insert(if kind == "vless" { "uuid" } else { "password" }.into(), json!(secret));
    m.insert("udp".into(), json!(true));
    let security = q.get("security").map(String::as_str).unwrap_or(if kind == "trojan" { "tls" } else { "none" });
    if security == "tls" || security == "reality" {
        if kind == "vless" {
            m.insert("tls".into(), json!(true));
        }
        if let Some(sni) = q.get("sni").or(q.get("peer")) {
            m.insert(if kind == "vless" { "servername" } else { "sni" }.into(), json!(sni));
        }
    }
    if security == "reality" {
        let mut r = Map::new();
        if let Some(pbk) = q.get("pbk") {
            r.insert("public-key".into(), json!(pbk));
        }
        if let Some(sid) = q.get("sid") {
            r.insert("short-id".into(), json!(sid));
        }
        m.insert("reality-opts".into(), Value::Object(r));
    }
    if let Some(fp) = q.get("fp") {
        m.insert("client-fingerprint".into(), json!(fp));
    }
    if let Some(flow) = q.get("flow").filter(|f| !f.is_empty()) {
        m.insert("flow".into(), json!(flow));
    }
    if let Some(alpn) = q.get("alpn").filter(|a| !a.is_empty()) {
        m.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    if q.get("allowInsecure").or(q.get("insecure")).is_some_and(|v| v == "1" || v == "true") {
        m.insert("skip-cert-verify".into(), json!(true));
    }
    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    let empty = String::new();
    transport(
        &mut m,
        net,
        q.get("path").unwrap_or(&empty),
        q.get("host").unwrap_or(&empty),
        q.get("serviceName").unwrap_or(&empty),
    );
    Ok(Value::Object(m))
}

/// `hysteria2://password@host:port?sni=..&obfs=salamander&obfs-password=..#name`.
fn hysteria2(line: &str) -> anyhow::Result<Value> {
    let u = url(line)?;
    let q = query_map(u.query().unwrap_or(""));
    // The password is the whole userinfo; some panels write user:pass.
    let mut auth = pct(u.username());
    if let Some(p) = u.password() {
        auth = format!("{auth}:{}", pct(p));
    }
    let mut m = base("hysteria2", &name_of(&u), &host_of(&u)?, u.port().unwrap_or(443));
    m.insert("password".into(), json!(auth));
    if let Some(sni) = q.get("sni") {
        m.insert("sni".into(), json!(sni));
    }
    if let Some(o) = q.get("obfs").filter(|o| !o.is_empty() && *o != "none") {
        m.insert("obfs".into(), json!(o));
        if let Some(p) = q.get("obfs-password") {
            m.insert("obfs-password".into(), json!(p));
        }
    }
    if q.get("insecure").is_some_and(|v| v == "1" || v == "true") {
        m.insert("skip-cert-verify".into(), json!(true));
    }
    if let Some(ports) = q.get("mport").filter(|p| !p.is_empty()) {
        m.insert("ports".into(), json!(ports));
    }
    Ok(Value::Object(m))
}

/// `tuic://uuid:password@host:port?sni=..&congestion_control=bbr&alpn=h3#name`.
fn tuic(line: &str) -> anyhow::Result<Value> {
    let u = url(line)?;
    let q = query_map(u.query().unwrap_or(""));
    let mut m = base("tuic", &name_of(&u), &host_of(&u)?, u.port().ok_or_else(|| anyhow::anyhow!("no port"))?);
    m.insert("uuid".into(), json!(pct(u.username())));
    m.insert("password".into(), json!(pct(u.password().unwrap_or(""))));
    if let Some(sni) = q.get("sni") {
        m.insert("sni".into(), json!(sni));
    }
    if let Some(cc) = q.get("congestion_control") {
        m.insert("congestion-controller".into(), json!(cc));
    }
    if let Some(mode) = q.get("udp_relay_mode") {
        m.insert("udp-relay-mode".into(), json!(mode));
    }
    if let Some(alpn) = q.get("alpn") {
        m.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    if q.get("allow_insecure").or(q.get("insecure")).is_some_and(|v| v == "1" || v == "true") {
        m.insert("skip-cert-verify".into(), json!(true));
    }
    Ok(Value::Object(m))
}

// ---------------------------------------------------------------------------
// Pieces

fn base(kind: &str, name: &str, server: &str, port: u16) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), json!(kind));
    if !name.is_empty() {
        m.insert("name".into(), json!(name));
    }
    m.insert("server".into(), json!(server));
    m.insert("port".into(), json!(port));
    m
}

/// ws / grpc / h2 / httpupgrade settings, the keys Clash gives them.
fn transport(m: &mut Map<String, Value>, net: &str, path: &str, host: &str, service: &str) {
    match net {
        "ws" | "httpupgrade" => {
            m.insert("network".into(), json!("ws"));
            let mut o = Map::new();
            o.insert("path".into(), json!(if path.is_empty() { "/" } else { path }));
            if !host.is_empty() {
                o.insert("headers".into(), json!({ "Host": host }));
            }
            if net == "httpupgrade" {
                o.insert("v2ray-http-upgrade".into(), json!(true));
            }
            m.insert("ws-opts".into(), Value::Object(o));
        }
        "grpc" => {
            m.insert("network".into(), json!("grpc"));
            m.insert("grpc-opts".into(), json!({ "grpc-service-name": service }));
        }
        "h2" | "http" => {
            m.insert("network".into(), json!("h2"));
            let mut o = Map::new();
            o.insert("path".into(), json!(if path.is_empty() { "/" } else { path }));
            if !host.is_empty() {
                o.insert("host".into(), json!([host]));
            }
            m.insert("h2-opts".into(), Value::Object(o));
        }
        _ => {}
    }
}

fn url(line: &str) -> anyhow::Result<reqwest::Url> {
    reqwest::Url::parse(line.trim()).map_err(|_| anyhow::anyhow!("not a valid link"))
}

fn host_of(u: &reqwest::Url) -> anyhow::Result<String> {
    let h = u.host_str().filter(|h| !h.is_empty()).ok_or_else(|| anyhow::anyhow!("no server in the link"))?;
    Ok(h.trim_start_matches('[').trim_end_matches(']').to_string())
}

fn name_of(u: &reqwest::Url) -> String {
    u.fragment().map(pct).unwrap_or_default()
}

fn split_name(s: &str) -> (&str, String) {
    match s.split_once('#') {
        Some((a, n)) => (a, pct(n)),
        None => (s, String::new()),
    }
}

fn host_port(hp: &str) -> anyhow::Result<(String, u16)> {
    let (h, p) = hp.rsplit_once(':').ok_or_else(|| anyhow::anyhow!("no port"))?;
    let port = p.trim_end_matches('/').parse().map_err(|_| anyhow::anyhow!("no port"))?;
    Ok((h.trim_start_matches('[').trim_end_matches(']').to_string(), port))
}

fn query_map(q: &str) -> std::collections::HashMap<String, String> {
    q.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct(k), pct(&v.replace('+', " ")))
        })
        .collect()
}

/// Percent-decoding, by hand: the shapes here are few and a stray `%` is kept
/// rather than refused.
fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Any of the four base64 spellings providers use.
fn b64(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let s = s.trim();
    [STANDARD, URL_SAFE].iter().find_map(|e| e.decode(s).ok()).or_else(|| {
        let bare = s.trim_end_matches('=');
        [STANDARD_NO_PAD, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(bare).ok())
    })
}

/// A subscription, fetched directly from this machine (the operator's own
/// client would fetch it the same way), asking for the Clash format.
pub async fn fetch(url: &str) -> anyhow::Result<String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| anyhow::anyhow!("not a subscription address"))?;
    anyhow::ensure!(matches!(parsed.scheme(), "https" | "http"), "a subscription address starts with https://");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent("clash.meta")
        .build()?;
    let mut res = client.get(parsed).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        body.extend_from_slice(&chunk);
        anyhow::ensure!(body.len() <= 8 * 1024 * 1024, "the subscription is larger than 8 MB");
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(link_text: &str) -> Value {
        link(link_text).unwrap()
    }

    #[test]
    fn vless_reality() {
        let v = one("vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Frankfurt");
        assert_eq!(v["type"], "vless");
        assert_eq!(v["name"], "🇩🇪 Frankfurt");
        assert_eq!(v["server"], "1.2.3.4");
        assert_eq!(v["port"], 443);
        assert_eq!(v["uuid"], "b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(v["tls"], true);
        assert_eq!(v["servername"], "www.microsoft.com");
        assert_eq!(v["flow"], "xtls-rprx-vision");
        assert_eq!(v["client-fingerprint"], "chrome");
        assert_eq!(v["reality-opts"]["public-key"], "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc");
        assert_eq!(v["reality-opts"]["short-id"], "6ba85179e30d4fc2");
        assert!(v.get("network").is_none());
    }

    #[test]
    fn vless_over_websocket() {
        let v = one("vless://id@cdn.example.com:443?security=tls&type=ws&path=%2Fray%3Fed%3D2048&host=edge.example.com&sni=edge.example.com#ws");
        assert_eq!(v["network"], "ws");
        assert_eq!(v["ws-opts"]["path"], "/ray?ed=2048");
        assert_eq!(v["ws-opts"]["headers"]["Host"], "edge.example.com");
    }

    #[test]
    fn trojan() {
        let v = one("trojan://p%40ss@t.example.com:443?sni=t.example.com&allowInsecure=1#Trojan%201");
        assert_eq!(v["type"], "trojan");
        assert_eq!(v["password"], "p@ss");
        assert_eq!(v["sni"], "t.example.com");
        assert_eq!(v["skip-cert-verify"], true);
        assert_eq!(v["name"], "Trojan 1");
    }

    #[test]
    fn shadowsocks_both_spellings() {
        // SIP002: base64 userinfo.
        let v = one("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388#SS");
        assert_eq!((v["cipher"].as_str(), v["password"].as_str(), v["port"].as_u64()), (Some("aes-256-gcm"), Some("pass"), Some(8388)));
        // SIP002 with plain userinfo (2022 ciphers are written this way).
        let v = one("ss://2022-blake3-aes-128-gcm:a2V5@ss.example.com:443#x");
        assert_eq!(v["cipher"], "2022-blake3-aes-128-gcm");
        assert_eq!(v["password"], "a2V5");
        // Legacy: the whole thing base64.
        let v = one("ss://YWVzLTI1Ni1nY206cGFzc0Bzcy5leGFtcGxlLmNvbTo4Mzg4#old");
        assert_eq!((v["server"].as_str(), v["password"].as_str()), (Some("ss.example.com"), Some("pass")));
        // obfs plugin.
        let v = one("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dbing.com#o");
        assert_eq!(v["plugin"], "obfs");
        assert_eq!(v["plugin-opts"]["mode"], "tls");
        assert_eq!(v["plugin-opts"]["host"], "bing.com");
    }

    #[test]
    fn vmess_v2rayn() {
        use base64::Engine;
        let j = r#"{"v":"2","ps":"VM","add":"vm.example.com","port":"443","id":"uuid-1","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/ws","tls":"tls","sni":"vm.example.com"}"#;
        let v = one(&format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(j)));
        assert_eq!(v["type"], "vmess");
        assert_eq!(v["uuid"], "uuid-1");
        assert_eq!(v["port"], 443);
        assert_eq!(v["tls"], true);
        assert_eq!(v["network"], "ws");
        assert_eq!(v["ws-opts"]["path"], "/ws");
    }

    #[test]
    fn hysteria2_and_tuic() {
        let v = one("hysteria2://secret@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=x&insecure=1#HY");
        assert_eq!((v["type"].as_str(), v["password"].as_str(), v["obfs"].as_str()), (Some("hysteria2"), Some("secret"), Some("salamander")));
        assert_eq!(v["skip-cert-verify"], true);
        let v = one("hy2://secret@hy.example.com#short");
        assert_eq!(v["port"], 443);
        let v = one("tuic://uuid-2:pw@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com#T");
        assert_eq!((v["uuid"].as_str(), v["password"].as_str()), (Some("uuid-2"), Some("pw")));
        assert_eq!(v["congestion-controller"], "bbr");
        assert_eq!(v["alpn"], json!(["h3"]));
    }

    #[test]
    fn a_base64_subscription_of_links() {
        use base64::Engine;
        let list = "trojan://a@t.example.com:443#A\nvless://id@v.example.com:443?security=tls#B\nhysteria://old@h.example.com:1#C\n";
        let p = parse(&base64::engine::general_purpose::STANDARD.encode(list));
        assert_eq!(p.nodes.len(), 2);
        assert_eq!(p.skipped.len(), 1);
        assert!(p.skipped[0].starts_with("line 3: hysteria"), "{:?}", p.skipped);
        assert!(!p.skipped[0].contains("old@"), "a skipped line never repeats its secret");
    }

    #[test]
    fn a_clash_config() {
        let yaml = r#"
port: 7890
proxies:
  - { name: "🇯🇵 Tokyo", type: vless, server: jp.example.com, port: 443, uuid: u1, tls: true }
  - name: HK
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-128-gcm
    password: p
  - { name: grp, type: select, proxies: [HK] }
rules:
  - MATCH,HK
"#;
        let p = parse(yaml);
        assert_eq!(p.nodes.len(), 2, "{:?}", p.skipped);
        assert_eq!(p.nodes[0].name(), "🇯🇵 Tokyo");
        assert_eq!(p.skipped.len(), 1);
    }

    #[test]
    fn ordinary_proxies_and_noise_are_not_nodes() {
        let p = parse("socks5://u:p@1.2.3.4:1080\nhello");
        assert!(p.nodes.is_empty());
        assert_eq!(p.skipped.len(), 2);
        assert!(parse("just some words").nodes.is_empty());
    }

    #[test]
    fn percent_decoding_keeps_a_stray_percent() {
        assert_eq!(pct("a%20b"), "a b");
        assert_eq!(pct("100%"), "100%");
        assert_eq!(pct("%zz"), "%zz");
    }
}
