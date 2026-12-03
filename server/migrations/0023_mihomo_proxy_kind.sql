-- Mihomo nodes as a kind of proxy (agent/src/mihomo.rs, issue #60):
-- VLESS, Trojan, Shadowsocks, VMess, Hysteria2, TUIC.
--
-- The node's settings are the secret, and they travel where a password does,
-- the way a WireGuard config does since 0019: inside credentials_enc, sealed
-- on the client under the proxy's data key. This server stores nothing new
-- and can read nothing new; host and port are the node's server, for display
-- and matching like any proxy's.
--
-- ADD VALUE commits with the migration's transaction and is not used inside
-- it, which is the one restriction Postgres puts on it.

ALTER TYPE proxy_kind ADD VALUE IF NOT EXISTS 'mihomo';
