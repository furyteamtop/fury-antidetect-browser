// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The window's way to the network, kept up to date with the machine's.
//!
//! reqwest reads the system's proxy when a client is built, and the window
//! built one at the start and kept it. A VPN switched on afterwards did not
//! count until Fury was restarted: the list kept going out directly, on a
//! network that freezes such connections (22.12.2026, seen on the server as
//! the operator's own address while their VPN was on).
//!
//! Two things make a client out of date:
//!
//! - the system's proxy changed (a VPN client in its "system proxy" mode).
//!   Compared before every request; reading it is a few registry values;
//! - a request hung. A VPN in TUN mode changes no setting, and HTTP/2 keeps
//!   sending new requests down the connection opened before it, so that one has
//!   to be let go for the next request to take the new route.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A new client reads the certificate store, so a server that is simply gone
/// must not cost one per poll.
const REPLACE_AT_MOST_EVERY: Duration = Duration::from_secs(5);

struct Current {
    client: reqwest::Client,
    proxy: String,
    built: Instant,
}

pub struct Http {
    current: Mutex<Current>,
    system_proxy: fn() -> String,
}

fn build() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        // Long enough for a loaded self-hosted box, short enough that a
        // black-holed address reports itself rather than hanging the UI.
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("fury-desktop/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Where the system sends plain and TLS requests now, read by the same code
/// reqwest itself uses. Never logged: a proxy address can carry a password.
fn system_proxy() -> String {
    let m = hyper_util::client::proxy::matcher::Matcher::from_system();
    ["https://fury.invalid/", "http://fury.invalid/"]
        .map(|dst| {
            let dst = dst.parse().expect("a constant address");
            m.intercept(&dst).map(|p| format!("{} {:?}", p.uri(), p.raw_auth())).unwrap_or_default()
        })
        .join("|")
}

impl Http {
    pub fn new() -> reqwest::Result<Self> {
        Self::following(system_proxy)
    }

    fn following(system_proxy: fn() -> String) -> reqwest::Result<Self> {
        let proxy = system_proxy();
        Ok(Self { current: Mutex::new(Current { client: build()?, proxy, built: Instant::now() }), system_proxy })
    }

    /// The client for the next request. Ask for it each time, never keep it.
    pub fn client(&self) -> reqwest::Client {
        let proxy = (self.system_proxy)();
        let mut cur = self.current.lock().unwrap();
        if cur.proxy != proxy {
            tracing::info!("the system proxy changed; the window follows it");
            Self::replace(&mut cur, proxy);
        }
        cur.client.clone()
    }

    /// A request failed. If it was on a connection that had been made, that
    /// connection is not used again. One that was never made leaves nothing
    /// behind, and the next request dials afresh anyway.
    pub fn failed(&self, e: &reqwest::Error) {
        if !e.is_connect() {
            self.let_go();
        }
    }

    fn let_go(&self) {
        let mut cur = self.current.lock().unwrap();
        if cur.built.elapsed() >= REPLACE_AT_MOST_EVERY {
            let proxy = cur.proxy.clone();
            Self::replace(&mut cur, proxy);
        }
    }

    /// Requests in flight keep the old client until they finish.
    fn replace(cur: &mut Current, proxy: String) {
        match build() {
            Ok(client) => *cur = Current { client, proxy, built: Instant::now() },
            Err(e) => tracing::warn!(error = %e, "could not rebuild the network client; keeping the old one"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NOW: AtomicU32 = AtomicU32::new(0);

    fn built(h: &Http) -> Instant {
        h.current.lock().unwrap().built
    }

    #[test]
    fn a_changed_proxy_or_a_hung_request_means_a_new_client() {
        let h = Http::following(|| NOW.load(Ordering::SeqCst).to_string()).unwrap();
        let first = built(&h);
        h.client();
        assert_eq!(built(&h), first, "nothing changed, so connections are kept");

        NOW.store(1, Ordering::SeqCst);
        h.client();
        let second = built(&h);
        assert_ne!(second, first, "the proxy changed");
        h.client();
        assert_eq!(built(&h), second, "and is followed once, not on every request");

        h.let_go();
        assert_eq!(built(&h), second, "a server that is gone does not rebuild on every poll");
        h.current.lock().unwrap().built = Instant::now().checked_sub(REPLACE_AT_MOST_EVERY).unwrap();
        let aged = built(&h);
        h.let_go();
        assert_ne!(built(&h), aged, "a hung connection is let go");
    }

    /// The real thing on Windows: one running window, the system's proxy
    /// switched on and off around it. Changes this user's proxy setting for a
    /// second and puts it back, so not in the normal run; refuses to start
    /// where a proxy is already set.
    #[cfg(windows)]
    #[tokio::test]
    #[ignore]
    async fn a_running_window_follows_the_windows_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        fn reg(args: &[&str]) {
            assert!(std::process::Command::new("reg").args(args).output().unwrap().status.success(), "{args:?}");
        }
        fn enable(on: &str) {
            reg(&["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", on, "/f"]);
        }
        struct PutBack;
        impl Drop for PutBack {
            fn drop(&mut self) {
                enable("0");
                reg(&["delete", KEY, "/v", "ProxyServer", "/f"]);
            }
        }
        assert_eq!(system_proxy(), "|", "a proxy is set on this computer; not touching it");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n").await;
            }
        });
        // The name does not resolve: only the proxy can answer for it.
        let ask = |c: reqwest::Client| async move { c.get("http://team.fury.invalid/v1/me").send().await.is_ok() };

        let h = Http::new().unwrap();
        let kept = h.client();
        assert!(!ask(h.client()).await, "no proxy yet");
        reg(&["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &at, "/f"]);
        let _back = PutBack;
        enable("1");
        assert!(ask(h.client()).await, "switched on under a running window");
        assert!(!ask(kept).await, "the control: a client kept from the start, as before");
        enable("0");
        assert!(!ask(h.client()).await, "and switched off again");
    }
}
