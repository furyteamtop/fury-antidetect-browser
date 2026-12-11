-- Open sign-up and account recovery, limited per machine (audit of 11.12.2026).
--
-- Sign-up had no limit: one client made three organisations in twenty minutes,
-- each a step towards FURY_MAX_ORGS for everybody, and each attempt an Argon2
-- hash on the server. A sign-up that reaches the hash is counted here, by the
-- address it came from; colleagues join by invitation, so one machine has no
-- reason to found more than a few organisations a day.
CREATE TABLE signup_attempts (
    ip  INET        NOT NULL,
    at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON signup_attempts (ip, at);

-- Recovery was limited per address only (0022), so one machine could walk a
-- list of addresses at an Argon2 verification each. The failures it already
-- keeps are now also counted by where they came from.
CREATE INDEX ON recovery_failures (ip, at);
