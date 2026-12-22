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

#[cfg(test)]
mod tests {
    #[test]
    fn a_proxy_in_the_environment_still_counts() {
        assert!(super::proxy_in_environment(|k| k == "https_proxy"));
        assert!(!super::proxy_in_environment(|k| k == "NO_PROXY"));
        assert!(!super::proxy_in_environment(|_| false));
    }
}
