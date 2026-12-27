// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Which of the agent's own requests follow the proxy set in the system.
//!
//! The `system-proxy` feature of reqwest is on for one of them: moving a team
//! profile to and from its server (`sync`). The window has always followed the
//! system proxy, so with a VPN client in its "system proxy" mode the list came
//! through the VPN while the profile itself went out directly, and froze on a
//! network that cuts long transfers (measured on the server's access log,
//! 22.12.2026: one launch, two addresses).
//!
//! The feature is a default for every client in the crate, though, and the
//! rest must stay as they were: a system proxy left behind by a VPN client that
//! was closed badly points at a dead port, and an import talks to an app on
//! this very machine. Those builders go through [`environment_only`].

/// Keep a client off the system's proxy, as it was before the feature: only
/// `HTTP_PROXY` and its relatives still count.
pub(crate) fn environment_only(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    if proxy_in_environment(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) {
        b
    } else {
        b.no_proxy()
    }
}

fn proxy_in_environment(set: impl Fn(&str) -> bool) -> bool {
    ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]
        .iter()
        .any(|k| set(k))
}

/// A proxy taken from the environment that does not get us to the site.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct DeadProxy {
    /// The variable it came from, as the person has to look for it.
    pub variable: &'static str,
    /// Host and port only: the variable can carry a login.
    pub address: String,
}

/// Whether a request to an https address failed at the proxy named in the
/// environment: nobody there, a connection dropped, a refusal, a login wanted.
///
/// A VPN client can leave `HTTPS_PROXY` behind, and then the failure reads
/// "tunnel error: failed to create underlying connection" under a GitHub URL:
/// a user took it for Fury not working with a TUN VPN (25.12.2026). Two days
/// later the same proxy took the connection and closed it, "unexpected end of
/// file", which 0.10.12 did not recognise: hence every failure, not one. Only for
/// clients built with [`environment_only`]; the others may follow the system.
pub(crate) fn dead_environment_proxy(e: &anyhow::Error) -> Option<DeadProxy> {
    if !failed_at_a_proxy(e) {
        return None;
    }
    https_proxy_in(|k| std::env::var(k).ok())
}

/// hyper-util's prefixes for anything that went wrong between us and an HTTP or
/// a SOCKS proxy. Its error types are not exported by reqwest, so the words are
/// all there is; the tests below hold them to what the library really says.
fn failed_at_a_proxy(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        let c = c.to_string();
        c.starts_with("tunnel error: ") || c.starts_with("SOCKS error: ")
    })
}

/// The variable reqwest takes for an https address, in the order it looks.
fn https_proxy_in(get: impl Fn(&str) -> Option<String>) -> Option<DeadProxy> {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"].into_iter().find_map(|variable| {
        let address = host_and_port(&get(variable)?);
        (!address.is_empty()).then_some(DeadProxy { variable, address })
    })
}

/// `http://user:pass@host:1/` -> `host:1`. The login goes first, by the last
/// `@`, so a password with a slash in it is not cut in half and shown.
fn host_and_port(proxy: &str) -> String {
    let rest = proxy.trim().rsplit('@').next().unwrap_or_default();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_is_named_without_its_login() {
        assert_eq!(host_and_port("http://127.0.0.1:7890/"), "127.0.0.1:7890");
        assert_eq!(host_and_port("127.0.0.1:7890"), "127.0.0.1:7890");
        assert_eq!(host_and_port("http://u:p@h.example:1"), "h.example:1");
        assert_eq!(host_and_port("u:p/a@ss@h.example:1"), "h.example:1");
        assert_eq!(host_and_port("socks5://[::1]:9"), "[::1]:9");
    }

    #[test]
    fn https_wins_over_all_and_plain_http_is_not_asked() {
        let named = |vars: &'static [(&str, &str)]| {
            https_proxy_in(|k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())).map(|d| d.variable)
        };
        assert_eq!(named(&[("ALL_PROXY", "a:1"), ("HTTPS_PROXY", "b:2")]), Some("HTTPS_PROXY"));
        assert_eq!(named(&[("ALL_PROXY", "a:1")]), Some("ALL_PROXY"));
        assert_eq!(named(&[("HTTP_PROXY", "a:1")]), None);
    }

    /// Real clients against real sockets, so a new hyper-util that words it
    /// differently fails here rather than on somebody's screen.
    #[tokio::test]
    async fn a_failing_proxy_is_told_from_a_failing_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let nobody = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        // Takes the request, says `answer` and hangs up.
        async fn proxy(answer: &'static [u8]) -> u16 {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let _ = s.read(&mut [0; 1024]).await;
                    let _ = s.write_all(answer).await;
                }
            });
            port
        }
        let hangs_up = proxy(b"").await;
        let cases = [
            ("http", nobody),
            ("socks5h", nobody),
            ("http", hangs_up),
            ("socks5h", hangs_up),
            ("http", proxy(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await),
            ("http", proxy(b"HTTP/1.1 403 Forbidden\r\n\r\n").await),
        ];
        for (scheme, port) in cases {
            let c = reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(format!("{scheme}://127.0.0.1:{port}")).unwrap())
                .build()
                .unwrap();
            let e = c.get("https://fury.invalid/").send().await.unwrap_err();
            let e = anyhow::Error::new(e).context("asking");
            assert!(failed_at_a_proxy(&e), "{scheme}: {e:#}");
        }
        for port in [nobody, hangs_up] {
            let direct = reqwest::Client::builder().no_proxy().build().unwrap();
            let e = direct.get(format!("https://127.0.0.1:{port}/")).send().await.unwrap_err();
            assert!(!failed_at_a_proxy(&anyhow::Error::new(e)));
        }
    }

    #[test]
    fn a_proxy_in_the_environment_still_counts() {
        assert!(super::proxy_in_environment(|k| k == "https_proxy"));
        assert!(!super::proxy_in_environment(|k| k == "NO_PROXY"));
        assert!(!super::proxy_in_environment(|_| false));
    }
}
