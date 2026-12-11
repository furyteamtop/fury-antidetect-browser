-- Wrong passwords at /v1/auth/login, kept so the next attempt can be refused.
--
-- Until now a burst of them only wrote "login.failed_burst" into the audit:
-- the audit of 11.12.2026 saw a stranger send six in two seconds and every
-- one reached Argon2. Not login_events: that journal is under FORCE ROW LEVEL
-- SECURITY and an unbound connection counts nothing there (the trap
-- recovery_failures in 0022 already describes). Unknown addresses are counted
-- like known ones, so the refusal does not tell who has an account.
--
-- Rows older than a day are deleted on the next failure; the table only ever
-- answers "how many in the last quarter hour".
CREATE TABLE login_failures (
    email   CITEXT      NOT NULL,
    ip      INET,
    at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON login_failures (email, at);
CREATE INDEX ON login_failures (ip, at);
