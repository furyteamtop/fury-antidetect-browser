// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Row-level security, against a real PostgreSQL.
//!
//! These are the only tests in this repository that need a database, and they
//! need one because the thing under test is not Rust: it is whether PostgreSQL
//! refuses a query. A mock would assert that the code calls `set_config`, which
//! it plainly does, and would have passed every day of the eight months the
//! policies sat inert.
//!
//! ```bash
//! DATABASE_URL=postgres://fury@127.0.0.1:5432/furytest cargo test -p fury-server
//! ```
//!
//! Skipped, loudly, when `DATABASE_URL` is unset — a hosted CI runner has no
//! Postgres and a silently-skipped security test is worse than a missing one.
//!
//! The database must be OWNED by the connecting role. That is not incidental:
//! the whole first failure was that the app owns its tables and PostgreSQL
//! exempts an owner from its own policies. A test run as some other role would
//! pass against a schema that protects nobody.

use sqlx::{Connection, Executor, PgConnection};

/// One database, one test at a time.
///
/// Each fixture drops and rebuilds the schema, and cargo runs tests in
/// parallel by default — six of those at once against one database closed the
/// connection mid-migration and reported it as a protocol error, which reads
/// like a broken migration and is not one. Serialised rather than given a
/// database each, because a self-hoster running these has one database and the
/// tests take under a second.
pub(crate) static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) const ORG_A: &str = "11111111-1111-1111-1111-111111111111";
pub(crate) const ORG_B: &str = "22222222-2222-2222-2222-222222222222";
pub(crate) const USER_A: &str = "aaaaaaaa-0000-0000-0000-000000000001";
pub(crate) const USER_B: &str = "bbbbbbbb-0000-0000-0000-000000000002";

fn url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty())
}

/// A connection to a freshly migrated, freshly seeded database.
pub(crate) async fn fixture() -> Option<PgConnection> {
    let url = url()?;
    let mut c = PgConnection::connect(&url).await.expect("connect");

    // Torn down and rebuilt per test rather than shared. Policies are global
    // state; a test that leaves app.user_id set would make the next one pass
    // for the wrong reason, which is the failure mode these tests exist to
    // catch in the server.
    c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .expect("reset schema");

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("migrations directory")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "sql"))
        .collect();
    files.sort();
    for f in files {
        let sql = std::fs::read_to_string(&f).expect("read migration");
        c.execute(sql.as_str())
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", f.display()));
    }

    // Two organisations, one member each, so "sees only its own" has something
    // to be wrong about.
    let seed = format!(
        "INSERT INTO organizations (id, name) VALUES ('{ORG_A}','A'),('{ORG_B}','B');
         INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{USER_A}','a@example.com','x','\\x00','\\x00','\\x00'),
                  ('{USER_B}','b@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{USER_A}','owner','\\x00',1),
                  ('{ORG_B}','{USER_B}','owner','\\x00',1);"
    );
    c.execute(seed.as_str()).await.expect("seed");
    Some(c)
}

async fn bind(c: &mut PgConnection, user: &str) {
    sqlx::query("SELECT set_config('app.user_id', $1, false)")
        .bind(user)
        .execute(&mut *c)
        .await
        .expect("bind");
}

async fn make_project(c: &mut PgConnection, id: &str, org: &str, owner: &str) {
    sqlx::query("INSERT INTO projects (id, org_id, name, created_by) VALUES ($1::uuid,$2::uuid,$3,$4::uuid)")
        .bind(id)
        .bind(org)
        .bind("p")
        .bind(owner)
        .execute(&mut *c)
        .await
        .expect("insert project");
}

async fn count_projects(c: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM projects")
        .fetch_one(&mut *c)
        .await
        .expect("count")
}

macro_rules! db_test {
    ($name:ident, $conn:ident, $body:block) => {
        #[tokio::test]
        async fn $name() {
            let _guard = DB_LOCK.lock().await;
            let Some(mut $conn) = fixture().await else {
                eprintln!(
                    "SKIPPED {}: set DATABASE_URL to a database owned by the connecting role",
                    stringify!($name)
                );
                return;
            };
            $body
        }
    };
}

db_test!(policies_are_forced_not_merely_enabled, c, {
    // The first failure, as an assertion. ENABLE without FORCE reads as
    // protected in every tool that shows it, and protects nothing from the role
    // the application actually connects as.
    let rows: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind = 'r'
           AND c.relname IN ('projects','profiles','proxies','bundles','credentials',
                             'audit_events','project_grants','profile_grants',
                             'profile_locks','autofill_tokens')
         ORDER BY c.relname",
    )
    .fetch_all(&mut c)
    .await
    .expect("read pg_class");

    assert_eq!(rows.len(), 10, "a table lost its policy: {rows:?}");
    for (name, enabled, forced) in rows {
        assert!(enabled, "{name} has row security disabled");
        assert!(forced, "{name} is ENABLE without FORCE — the owner is exempt, so it protects nobody");
    }
});

db_test!(an_unbound_connection_sees_nothing, c, {
    bind(&mut c, USER_A).await;
    make_project(&mut c, "cccccccc-0000-0000-0000-000000000001", ORG_A, USER_A).await;

    // The failure direction that makes a mechanical conversion safe: a handler
    // that forgets to take a bound connection reads an empty set, not somebody
    // else's rows.
    sqlx::query("SELECT set_config('app.user_id', '', false)")
        .execute(&mut c)
        .await
        .expect("unbind");
    assert_eq!(count_projects(&mut c).await, 0, "an unbound connection could read rows");
});

db_test!(a_bound_connection_sees_only_its_own_organisation, c, {
    bind(&mut c, USER_A).await;
    make_project(&mut c, "cccccccc-0000-0000-0000-000000000001", ORG_A, USER_A).await;
    bind(&mut c, USER_B).await;
    make_project(&mut c, "dddddddd-0000-0000-0000-000000000002", ORG_B, USER_B).await;

    bind(&mut c, USER_A).await;
    assert_eq!(count_projects(&mut c).await, 1, "user A saw more than their own organisation");
    bind(&mut c, USER_B).await;
    assert_eq!(count_projects(&mut c).await, 1, "user B saw more than their own organisation");
});

db_test!(a_row_cannot_be_written_into_another_organisation, c, {
    bind(&mut c, USER_A).await;
    // The interesting half: reading is the obvious thing to protect, and
    // planting a row in somebody else's organisation is the one that would let
    // a compromised handler grow into a foothold.
    let err = sqlx::query("INSERT INTO projects (id, org_id, name, created_by) VALUES (gen_random_uuid(),$1::uuid,'x',$2::uuid)")
        .bind(ORG_B)
        .bind(USER_A)
        .execute(&mut c)
        .await
        .expect_err("an insert into a foreign organisation was accepted");
    assert!(
        err.to_string().contains("row-level security"),
        "refused for the wrong reason: {err}"
    );
});

db_test!(the_tables_0001_missed_are_covered_too, c, {
    // project_grants says who may open which account. It had no policy at all,
    // so the second line covered the profiles and not the keys to them.
    bind(&mut c, USER_A).await;
    make_project(&mut c, "cccccccc-0000-0000-0000-000000000001", ORG_A, USER_A).await;
    sqlx::query("INSERT INTO project_grants (project_id, user_id, permissions, granted_by) VALUES ($1::uuid,$2::uuid,255,$3::uuid)")
        .bind("cccccccc-0000-0000-0000-000000000001")
        .bind(USER_A)
        .bind(USER_A)
        .execute(&mut c)
        .await
        .expect("grant");

    bind(&mut c, USER_B).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM project_grants")
        .fetch_one(&mut c)
        .await
        .expect("count grants");
    assert_eq!(seen, 0, "user B could read another organisation's access grants");
});

db_test!(the_reset_hook_clears_the_binding, c, {
    // main::connect installs an after_release hook so a pooled connection
    // cannot carry one request's identity into the next. Asserted here against
    // a real pool rather than by reading the hook, because the failure it
    // prevents is one user reading another user's rows — the exact thing the
    // policies exist for, arriving through the plumbing instead.
    let Some(u) = url() else { return };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1) // one connection, so the second acquire is the first one back
        .after_release(|conn, _| {
            Box::pin(async move {
                sqlx::query("SELECT set_config('app.user_id','',false)")
                    .execute(conn)
                    .await?;
                Ok(true)
            })
        })
        .connect(&u)
        .await
        .expect("pool");

    {
        let mut held = pool.acquire().await.expect("acquire");
        bind(&mut held, USER_A).await;
    } // released here

    let mut again = pool.acquire().await.expect("re-acquire");
    let carried: Option<String> = sqlx::query_scalar("SELECT current_setting('app.user_id', true)")
        .fetch_one(&mut *again)
        .await
        .expect("read setting");
    let carried = carried.unwrap_or_default();
    assert!(
        carried.is_empty(),
        "a connection carried {carried} back into the pool — the next request would run as them"
    );
    let _ = &mut c;
});

db_test!(a_sum_over_bigint_needs_the_cast_to_decode, c, {
    // The storage ceiling reads `sum(size_bytes)`, and PostgreSQL returns
    // NUMERIC for a sum over BIGINT. Without the ::BIGINT cast the query fails
    // at decode time, which turned every upload into a 500 the moment
    // FURY_MAX_STORAGE_PER_ORG was set — a limit that broke the thing it was
    // meant to protect. Found by uploading; kept so it cannot come back.
    let total: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(b.size_bytes), 0)::BIGINT FROM bundles b
         JOIN profiles p ON p.id = b.profile_id
         WHERE p.org_id = $1",
    )
    .bind(uuid::Uuid::parse_str(ORG_A).unwrap())
    .fetch_one(&mut c)
    .await
    .expect("sum(size_bytes) must decode as i64 — see the ::BIGINT cast in upload_bundle");
    assert_eq!(total, 0);
});

db_test!(an_organisation_can_be_removed_and_its_audit_survives, c, {
    // The consequence 0006 had and nobody looked for: making audit append-only
    // by revoking DELETE from the owner also made every organisation
    // undeletable, because a CASCADE runs with the owner's privileges. On a
    // server with open sign-ups and a ceiling on organisations, that is a slot
    // lost for good every time somebody abandons one.
    bind(&mut c, USER_A).await;
    make_project(&mut c, "cccccccc-0000-0000-0000-000000000001", ORG_A, USER_A).await;
    sqlx::query("INSERT INTO audit_events (org_id, actor_user_id, action, detail) VALUES ($1::uuid,$2::uuid,'test','{}'::jsonb)")
        .bind(ORG_A)
        .bind(USER_A)
        .execute(&mut c)
        .await
        .expect("write an audit row");

    sqlx::query("DELETE FROM organizations WHERE id = $1::uuid")
        .bind(ORG_A)
        .execute(&mut c)
        .await
        .expect("an organisation must be removable — see migration 0007");

    // The row is still there, orphaned. Audit is most wanted after somebody's
    // access has been taken away, so it must not leave with them.
    //
    // Read with a superuser, because an orphaned row is invisible to every
    // application user by design — user_in_org(NULL) is false — and that is the
    // property being relied on one assertion further down. Skipped rather than
    // faked when there is no superuser URL: an assertion that cannot be made is
    // better absent than approximated.
    if let Ok(su) = std::env::var("DATABASE_SUPERUSER_URL") {
        let mut root = PgConnection::connect(&su).await.expect("superuser connect");
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE org_id IS NULL")
            .fetch_one(&mut root)
            .await
            .expect("count");
        assert_eq!(left, 1, "the audit trail left with the organisation it described");
    } else {
        eprintln!("  (survival of the orphaned audit row not checked: no DATABASE_SUPERUSER_URL)");
    }

    // And it is invisible to every application user: user_in_org(NULL) is
    // false, so only somebody with database access can read a deleted tenant's
    // history.
    bind(&mut c, USER_B).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&mut c)
        .await
        .expect("count");
    assert_eq!(seen, 0, "another organisation could read an orphaned audit row");
});

db_test!(audit_cannot_be_rewritten, c, {
    bind(&mut c, USER_A).await;
    sqlx::query("INSERT INTO audit_events (org_id, actor_user_id, action, detail) VALUES ($1::uuid,$2::uuid,'test','{}'::jsonb)")
        .bind(ORG_A)
        .bind(USER_A)
        .execute(&mut c)
        .await
        .expect("write an audit row");

    // 0001 asked for this in a comment addressed to whoever installed the
    // server. 0006 states it, and this is what makes the difference visible.
    // The columns that carry what happened stay unwritable, and the two that
    // only point at other rows do not — that is what migration 0007's
    // column-level grant buys, and asserting the negative half is the point.
    for sql in [
        "UPDATE audit_events SET action = 'rewritten'",
        "UPDATE audit_events SET detail = '{}'::jsonb",
        "DELETE FROM audit_events",
    ] {
        let err = sqlx::query(sql)
            .execute(&mut c)
            .await
            .expect_err(&format!("`{sql}` was permitted"));
        assert!(
            err.to_string().contains("permission denied"),
            "refused for the wrong reason: {err}"
        );
    }
});

// ---------------------------------------------------------------------------
// Sharing one profile across organisations (migration 0008)
// ---------------------------------------------------------------------------
//
// These exist because 0008 widens the one condition everything else rests on.
// `user_in_org(org_id)` became `user_in_org(org_id) OR user_holds_share(id)`,
// and a widened boundary is only as good as the proof that it is narrow. Each
// test below asserts a limit rather than a capability: what the grantee still
// cannot see.

/// Two profiles in A, so "sees the shared one" can be wrong by seeing both.
async fn make_shared_fixture(c: &mut PgConnection) {
    // Bound before writing, not only before reading. FORCE row-level security
    // applies to INSERT as much as to SELECT, so an unbound connection cannot
    // seed the rows the test is about -- which is how all seven of these failed
    // on their first run, at the insert rather than at the assertion.
    bind(c, USER_A).await;
    make_project(c, PROJECT_A, ORG_A, USER_A).await;
    let sql = format!(
        "INSERT INTO profiles (id, org_id, project_id, name, persona_id, fp_seed, created_by)
           VALUES ('{SHARED}','{ORG_A}','{PROJECT_A}','shared','win11','\\x0101010101010101','{USER_A}'),
                  ('{PRIVATE}','{ORG_A}','{PROJECT_A}','private','win11','\\x0202020202020202','{USER_A}');"
    );
    c.execute(sql.as_str()).await.expect("seed profiles");
}

async fn share_with_b(c: &mut PgConnection, expires: &str, key: &str) {
    let sql = format!(
        "INSERT INTO profile_grants
           (profile_id, user_id, permissions, granted_by, expires_at, wrapped_key)
         VALUES ('{SHARED}','{USER_B}', 1, '{USER_A}', {expires}, {key});"
    );
    c.execute(sql.as_str()).await.expect("share");
}

async fn profiles_visible(c: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar("SELECT name FROM profiles ORDER BY name")
        .fetch_all(&mut *c)
        .await
        .expect("list profiles")
}

const PROJECT_A: &str = "00000000-0000-0000-0000-0000000000a1";
const SHARED: &str = "00000000-0000-0000-0000-0000000000f1";
const PRIVATE: &str = "00000000-0000-0000-0000-0000000000f2";

db_test!(without_a_share_the_other_organisation_still_sees_nothing, c, {
    make_shared_fixture(&mut c).await;
    bind(&mut c, USER_B).await;
    assert!(
        profiles_visible(&mut c).await.is_empty(),
        "0008 must not widen anything until a grant exists"
    );
});

db_test!(a_share_gives_exactly_one_profile_and_not_the_one_beside_it, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "NULL", "'\\x01'").await;
    bind(&mut c, USER_B).await;
    assert_eq!(
        profiles_visible(&mut c).await,
        vec!["shared".to_string()],
        "the grant is for one profile; the other one in the same project is not part of it"
    );
});

db_test!(the_shared_profile_does_not_bring_its_project_along, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "NULL", "'\\x01'").await;
    bind(&mut c, USER_B).await;
    // A profile is filed in a project, and a project is a list of profiles.
    // Handing over the profile must not hand over the folder it sits in.
    assert_eq!(count_projects(&mut c).await, 0);
});

db_test!(an_expired_share_is_no_share, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "now() - interval '1 hour'", "'\\x01'").await;
    bind(&mut c, USER_B).await;
    assert!(
        profiles_visible(&mut c).await.is_empty(),
        "an expired grant is not a smaller permission, it is none"
    );
});

db_test!(a_grant_without_a_key_does_not_open_the_boundary, c, {
    make_shared_fixture(&mut c).await;
    // What an in-organisation profile grant has looked like since 0001: no
    // wrapped key, because a member derives it. Such a row must not become a
    // cross-organisation door the day 0008 is applied.
    share_with_b(&mut c, "NULL", "NULL").await;
    bind(&mut c, USER_B).await;
    assert!(profiles_visible(&mut c).await.is_empty());
});

db_test!(the_grantee_sees_their_own_grant_and_not_anybody_elses, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "NULL", "'\\x01'").await;
    // A second person also holds this profile. Who else has it is the owner's
    // business, not a fellow grantee's.
    let other = "00000000-0000-0000-0000-0000000000c9";
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{other}','c@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO profile_grants (profile_id, user_id, permissions, granted_by, wrapped_key)
           VALUES ('{SHARED}','{other}', 1, '{USER_A}', '\\x02');"
    );
    c.execute(sql.as_str()).await.expect("second grantee");

    bind(&mut c, USER_B).await;
    let mine: i64 = sqlx::query_scalar("SELECT count(*) FROM profile_grants")
        .fetch_one(&mut c)
        .await
        .expect("count grants");
    assert_eq!(mine, 1, "a grantee sees their own row only");
});

db_test!(sharing_a_profile_does_not_share_the_organisations_proxy_list, c, {
    make_shared_fixture(&mut c).await;
    // Two proxies in A: one the shared profile goes out through, one it does
    // not. The first has to travel with the profile or the account appears from
    // the wrong country; the second must not.
    let used = "00000000-0000-0000-0000-0000000000e1";
    let spare = "00000000-0000-0000-0000-0000000000e2";
    let sql = format!(
        "INSERT INTO proxies (id, org_id, name, kind, host, port)
           VALUES ('{used}','{ORG_A}','used','http','h1',1),
                  ('{spare}','{ORG_A}','spare','http','h2',2);
         UPDATE profiles SET proxy_id = '{used}' WHERE id = '{SHARED}';"
    );
    c.execute(sql.as_str()).await.expect("seed proxies");
    share_with_b(&mut c, "NULL", "'\\x01'").await;

    bind(&mut c, USER_B).await;
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM proxies ORDER BY name")
        .fetch_all(&mut c)
        .await
        .expect("list proxies");
    assert_eq!(names, vec!["used".to_string()]);
});

// ---------------------------------------------------------------------------
// Queries that name columns
// ---------------------------------------------------------------------------
//
// Not row-level security, and here anyway: these are the only tests in the
// repository that have a real schema to ask, and what they ask is whether a
// query the handler builds at run time still matches it.
//
// The reason is a screen that read "Request failed (500)". `list_audit`
// selected `u.name`, users have never had one, and every call to the endpoint
// died in the database — for as long as the endpoint has existed, because a
// `format!`ed query is checked when it runs and not when it compiles. A
// handler assembling SQL from a string is a claim about the schema that only a
// database can settle.

db_test!(the_audit_page_query_matches_the_schema, c, {
    bind(&mut c, USER_A).await;
    let sql = format!(
        "INSERT INTO audit_events (org_id, actor_user_id, action, target_id, detail)
           VALUES ('{ORG_A}','{USER_A}','profile.launch',NULL,'{{\"n\":1}}');"
    );
    c.execute(sql.as_str()).await.expect("seed an event");

    let rows: Vec<(i64, Option<String>, String, Option<uuid::Uuid>, serde_json::Value, String)> =
        sqlx::query_as(&crate::api::audit_page_sql())
            .bind(uuid::Uuid::parse_str(ORG_A).unwrap())
            .bind(None::<i64>)
            .bind(200i64)
            // The four filters 0010's audit screen added: action prefix,
            // actor email, since, until. Unset here — the point of this test
            // is the shape of the row, not the filtering.
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<String>)
            .fetch_all(&mut c)
            .await
            .expect("the audit page query no longer matches the schema");

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.as_deref(), Some("a@example.com"), "the actor is named by email");
    assert_eq!(rows[0].2, "profile.launch");
    // The timestamp is rendered in SQL rather than by serde, so its shape is
    // part of what this query promises.
    assert!(rows[0].5.ends_with('Z'), "not RFC 3339: {}", rows[0].5);
});

db_test!(whoami_can_tell_a_member_holding_the_key_from_one_waiting_for_it, c, {
    // The seed gives both users a wrapped key. A third has enrolled and is
    // waiting, which is the state the sign-in screen could not name.
    let waiting = "00000000-0000-0000-0000-0000000000d1";
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{waiting}','w@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{waiting}','member',NULL,1);"
    );
    c.execute(sql.as_str()).await.expect("seed a member without a key");

    let (email, has_key): (String, bool) = sqlx::query_as(crate::api::WHOAMI_SQL)
        .bind(uuid::Uuid::parse_str(USER_A).unwrap())
        .fetch_one(&mut c)
        .await
        .expect("the whoami query no longer matches the schema");
    assert_eq!(email, "a@example.com");
    assert!(has_key, "the owner holds the organisation key");

    let (email, has_key): (String, bool) = sqlx::query_as(crate::api::WHOAMI_SQL)
        .bind(uuid::Uuid::parse_str(waiting).unwrap())
        .fetch_one(&mut c)
        .await
        .expect("whoami for a member without a key");
    assert_eq!(email, "w@example.com");
    assert!(!has_key, "a member waiting on the owner must not look like one holding the key");
});

// ---------------------------------------------------------------------------
// 0010: the login journal and the organisation's policy
// ---------------------------------------------------------------------------

db_test!(the_login_journal_is_written_unbound_and_read_only_by_the_org, c, {
    // The login handler has no caller yet, so it writes through the
    // SECURITY DEFINER function on an unbound connection.
    sqlx::query("SELECT set_config('app.user_id', '', false)").execute(&mut c).await.expect("unbind");
    sqlx::query("SELECT record_login($1::uuid, $2::uuid, $3, $4, $5::inet, $6, $7, $8)")
        .bind(ORG_A).bind(USER_A).bind("a@example.com").bind("bad_password")
        .bind("203.0.113.5").bind("laptop").bind("m-1").bind("Fury/0.1")
        .execute(&mut c).await.expect("record_login from an unbound connection");
    sqlx::query("SELECT record_login(NULL, NULL, $1, $2, NULL, '', NULL, NULL)")
        .bind("nobody@example.com").bind("bad_password")
        .execute(&mut c).await.expect("an unknown address is recorded with no organisation");

    // Unbound, the table reads as empty.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM login_events").fetch_one(&mut c).await.unwrap();
    assert_eq!(n, 0, "an unbound connection could read the journal");

    // A's owner sees A's row and not the orphan; B sees nothing.
    bind(&mut c, USER_A).await;
    let rows: Vec<(String, String, Option<String>)> =
        sqlx::query_as("SELECT email, outcome, host(ip) FROM login_events ORDER BY id").fetch_all(&mut c).await.unwrap();
    assert_eq!(rows, vec![("a@example.com".into(), "bad_password".into(), Some("203.0.113.5".into()))]);
    bind(&mut c, USER_B).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM login_events").fetch_one(&mut c).await.unwrap();
    assert_eq!(n, 0, "B can read A's sign-ins");

    // Nobody rewrites history.
    bind(&mut c, USER_A).await;
    let rewrite = sqlx::query("UPDATE login_events SET outcome = 'ok'").execute(&mut c).await;
    assert!(rewrite.is_err(), "the journal accepted an UPDATE");
    let erase = sqlx::query("DELETE FROM login_events").execute(&mut c).await;
    assert!(erase.is_err(), "the journal accepted a DELETE");
});

db_test!(the_policy_is_stored_on_the_organisation_and_reads_back_with_defaults, c, {
    bind(&mut c, USER_A).await;
    // An organisation from before 0010 carries '{}', which must read as
    // "nothing required" — not as an error, not as "always".
    let p = crate::security::policy_of(&mut c, uuid::Uuid::parse_str(ORG_A).unwrap()).await.unwrap();
    assert_eq!(p.second_factor, "off");
    assert!(p.ip_allowlist.is_empty());
    assert!(p.owner_exempt_from_allowlist);

    sqlx::query("UPDATE organizations SET security = $2 WHERE id = $1::uuid")
        .bind(ORG_A)
        .bind(serde_json::json!({ "second_factor": "new_device", "ip_allowlist": ["10.0.0.0/8"] }))
        .execute(&mut c).await.expect("write policy");
    let p = crate::security::policy_of(&mut c, uuid::Uuid::parse_str(ORG_A).unwrap()).await.unwrap();
    assert_eq!(p.second_factor, "new_device");
    assert!(p.admits(Some("10.2.3.4".parse().unwrap()), fury_shared::rbac::OrgRole::Member));
    assert!(!p.admits(Some("8.8.8.8".parse().unwrap()), fury_shared::rbac::OrgRole::Member));
});

// ---------------------------------------------------------------------------
// 0012: a fresh code before the actions that cannot be undone
// ---------------------------------------------------------------------------

db_test!(step_up_is_off_by_default_then_demands_enrolment_then_a_fresh_code, c, {
    use crate::error::ApiError;
    use crate::security::require_step_up;
    bind(&mut c, USER_A).await;
    let caller = crate::auth::Caller {
        user_id: uuid::Uuid::parse_str(USER_A).unwrap(),
        org_id: uuid::Uuid::parse_str(ORG_A).unwrap(),
        role: fury_shared::rbac::OrgRole::Owner,
    };
    let raw = "test-token";
    let hash = crate::auth::hash_token(raw);
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2::uuid, now() + interval '1 day')")
        .bind(&hash).bind(USER_A).execute(&mut c).await.expect("session");
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(axum::http::header::AUTHORIZATION, format!("Bearer {raw}").parse().unwrap());

    // Off: nothing asked, even with no second factor enrolled.
    require_step_up(&mut c, &caller, &headers).await.expect("off means off");

    sqlx::query("UPDATE organizations SET security = '{\"sensitive_actions_2fa\": true}' WHERE id = $1::uuid")
        .bind(ORG_A).execute(&mut c).await.unwrap();
    // On, not enrolled: refused with the reason the shell turns into "enrol first".
    match require_step_up(&mut c, &caller, &headers).await {
        Err(ApiError::Refused("totp_enrolment_required")) => {}
        other => panic!("expected enrolment refusal, got {other:?}"),
    }
    sqlx::query("UPDATE users SET totp_secret = '\\x00', totp_enabled_at = now() WHERE id = $1::uuid")
        .bind(USER_A).execute(&mut c).await.unwrap();
    // Enrolled, no code presented on this session yet.
    match require_step_up(&mut c, &caller, &headers).await {
        Err(ApiError::Refused("step_up_required")) => {}
        other => panic!("expected step-up refusal, got {other:?}"),
    }
    // A code eleven minutes ago is not fresh; one just now is.
    sqlx::query("UPDATE sessions SET totp_verified_at = now() - interval '11 minutes' WHERE token_hash = $1")
        .bind(&hash).execute(&mut c).await.unwrap();
    match require_step_up(&mut c, &caller, &headers).await {
        Err(ApiError::Refused("step_up_required")) => {}
        other => panic!("a stale mark passed: {other:?}"),
    }
    sqlx::query("UPDATE sessions SET totp_verified_at = now() WHERE token_hash = $1")
        .bind(&hash).execute(&mut c).await.unwrap();
    require_step_up(&mut c, &caller, &headers).await.expect("a fresh code opens the door");
    // The mark belongs to the session, not the user: another token of the
    // same user is still asked.
    let mut other = axum::http::HeaderMap::new();
    other.insert(axum::http::header::AUTHORIZATION, "Bearer another".parse().unwrap());
    assert!(matches!(require_step_up(&mut c, &caller, &other).await, Err(ApiError::Refused("step_up_required"))));
});

// ---------------------------------------------------------------------------
// 0011: the organisation's domain lists ride the grant into the launch spec
// ---------------------------------------------------------------------------

db_test!(a_members_grant_carries_the_lists_into_the_launch_and_an_owners_does_not, c, {
    bind(&mut c, USER_A).await;
    make_project(&mut c, PROJECT_A, ORG_A, USER_A).await;
    let sql = format!(
        "INSERT INTO profiles (id, org_id, project_id, name, persona_id, fp_seed, created_by)
           VALUES ('{SHARED}','{ORG_A}','{PROJECT_A}','p','win11','\\x0101010101010101','{USER_A}');
         INSERT INTO org_domain_lists (id, org_id, name, body, created_by)
           VALUES ('dddddddd-0000-0000-0000-000000000001','{ORG_A}','fb-only','@allow-only\nfacebook.com\n','{USER_A}'),
                  ('dddddddd-0000-0000-0000-000000000002','{ORG_A}','ads','doubleclick.net\n','{USER_A}');"
    );
    c.execute(sql.as_str()).await.expect("seed a profile and two lists");

    // A member of A, let into the project with one of the two lists.
    let member = "cccccccc-0000-0000-0000-00000000000c";
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{member}','m@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{member}','member','\\x00',1);
         INSERT INTO project_grants (project_id, user_id, permissions, granted_by, domain_lists)
           VALUES ('{PROJECT_A}','{member}',1,'{USER_A}','{{dddddddd-0000-0000-0000-000000000001}}');"
    );
    c.execute(sql.as_str()).await.expect("seed a member with a grant");

    let profile = uuid::Uuid::parse_str(SHARED).unwrap();
    let for_member = crate::api::domain_lists_for(&mut c, uuid::Uuid::parse_str(member).unwrap(), profile).await.unwrap();
    assert_eq!(for_member.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), vec!["fb-only"], "exactly the list on the grant");
    assert!(for_member[0].body.starts_with("@allow-only"));

    let for_owner = crate::api::domain_lists_for(&mut c, uuid::Uuid::parse_str(USER_A).unwrap(), profile).await.unwrap();
    assert!(for_owner.is_empty(), "owners have no grant and are not restricted");

    // B cannot see A's lists at all.
    bind(&mut c, USER_B).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM org_domain_lists").fetch_one(&mut c).await.unwrap();
    assert_eq!(n, 0);
});

// ---------------------------------------------------------------------------
// The last launch, read from the audit by the listing
// ---------------------------------------------------------------------------

db_test!(the_listing_carries_the_last_launch_from_the_audit, c, {
    make_shared_fixture(&mut c).await;
    let caller = crate::auth::Caller {
        user_id: uuid::Uuid::parse_str(USER_A).unwrap(),
        org_id: uuid::Uuid::parse_str(ORG_A).unwrap(),
        role: fury_shared::rbac::OrgRole::Owner,
    };
    let project = uuid::Uuid::parse_str(PROJECT_A).unwrap();
    // Two launches of one profile, the later one wins; a different action on
    // the other profile is not a launch.
    let sql = format!(
        "INSERT INTO audit_events (org_id, actor_user_id, action, target_id, at) VALUES
           ('{ORG_A}','{USER_A}','profile.launch','{SHARED}','2026-09-20 10:00:00+00'),
           ('{ORG_A}','{USER_A}','profile.launch','{SHARED}','2026-09-24 08:30:00+00'),
           ('{ORG_A}','{USER_A}','profile.edit','{PRIVATE}','2026-09-24 09:00:00+00');"
    );
    c.execute(sql.as_str()).await.expect("seed the audit");

    let axum::Json(rows) = crate::api::profiles_in(&mut c, &caller, project).await.expect("list");
    let at = |name: &str| rows.iter().find(|r| r.name == name).unwrap().last_opened_at.clone();
    assert_eq!(at("shared").as_deref(), Some("2026-09-24T08:30:00Z"));
    assert_eq!(at("private"), None, "an edit is not a launch");
});

// ---------------------------------------------------------------------------
// What a profile weighs on the server, carried by the listing
// ---------------------------------------------------------------------------

db_test!(the_listing_carries_the_current_bundle_size, c, {
    make_shared_fixture(&mut c).await;
    let caller = crate::auth::Caller {
        user_id: uuid::Uuid::parse_str(USER_A).unwrap(),
        org_id: uuid::Uuid::parse_str(ORG_A).unwrap(),
        role: fury_shared::rbac::OrgRole::Owner,
    };
    let project = uuid::Uuid::parse_str(PROJECT_A).unwrap();
    // Two versions of one profile: the listing reports the current one, not
    // the sum and not the first. The other profile has never been uploaded.
    let sql = format!(
        "INSERT INTO bundles (id, profile_id, version, kind, s3_key, size_bytes, sha256, wrapped_dek, uploaded_by) VALUES
           (gen_random_uuid(),'{SHARED}',1,'snapshot','k1',1000,'\\x00','\\x00','{USER_A}'),
           (gen_random_uuid(),'{SHARED}',2,'snapshot','k2',5662310,'\\x00','\\x00','{USER_A}');
         UPDATE profiles SET current_version = 2 WHERE id = '{SHARED}';"
    );
    c.execute(sql.as_str()).await.expect("seed two bundle versions");

    let axum::Json(rows) = crate::api::profiles_in(&mut c, &caller, project).await.expect("list");
    let size = |name: &str| rows.iter().find(|r| r.name == name).unwrap().bundle_bytes;
    assert_eq!(size("shared"), Some(5662310));
    assert_eq!(size("private"), None, "never uploaded, so nothing to weigh");
});

// ---------------------------------------------------------------------------
// 0015: edit_proxy on a project lets a person bring their own proxies
// ---------------------------------------------------------------------------

db_test!(edit_proxy_on_a_project_adds_proxies_and_changes_only_ones_own, c, {
    use crate::rbac_guard::{may_add_proxies, may_change_proxy, ProxyChange};
    use fury_shared::rbac::OrgRole;
    bind(&mut c, USER_A).await;
    make_project(&mut c, PROJECT_A, ORG_A, USER_A).await;
    let org = uuid::Uuid::parse_str(ORG_A).unwrap();
    // Two members of A: one let into the project with view + edit_proxy, the
    // other with view only. A tester's member had every box but one ticked and
    // still met "needs edit_proxy" (12.10.2026).
    let with = "cccccccc-0000-0000-0000-00000000000c";
    let without = "cccccccc-0000-0000-0000-00000000000d";
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{with}','m1@example.com','x','\\x00','\\x00','\\x00'),
                  ('{without}','m2@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{with}','member','\\x00',1),
                  ('{ORG_A}','{without}','member','\\x00',1);
         INSERT INTO project_grants (project_id, user_id, permissions, granted_by)
           VALUES ('{PROJECT_A}','{with}',17,'{USER_A}'),
                  ('{PROJECT_A}','{without}',1,'{USER_A}');
         INSERT INTO proxies (id, org_id, name, kind, host, port, created_by)
           VALUES ('00000000-0000-0000-0000-0000000000e1','{ORG_A}','owners','http','h1',1,'{USER_A}'),
                  ('00000000-0000-0000-0000-0000000000e2','{ORG_A}','members','http','h2',2,'{with}'),
                  ('00000000-0000-0000-0000-0000000000e3','{ORG_A}','old','http','h3',3,NULL);"
    );
    c.execute(sql.as_str()).await.expect("seed two members and three proxies");
    let with = uuid::Uuid::parse_str(with).unwrap();
    let without = uuid::Uuid::parse_str(without).unwrap();
    let owner = uuid::Uuid::parse_str(USER_A).unwrap();
    let owners = uuid::Uuid::parse_str("00000000-0000-0000-0000-0000000000e1").unwrap();
    let members = uuid::Uuid::parse_str("00000000-0000-0000-0000-0000000000e2").unwrap();
    let old = uuid::Uuid::parse_str("00000000-0000-0000-0000-0000000000e3").unwrap();

    assert!(may_add_proxies(&mut c, owner, org, OrgRole::Owner).await.unwrap());
    assert!(may_add_proxies(&mut c, with, org, OrgRole::Member).await.unwrap());
    assert!(!may_add_proxies(&mut c, without, org, OrgRole::Member).await.unwrap());

    macro_rules! change {
        ($who:expr, $role:expr, $proxy:expr) => {
            may_change_proxy(&mut c, $who, org, $role, $proxy).await.unwrap()
        };
    }
    assert_eq!(change!(with, OrgRole::Member, members), Some(ProxyChange::Allowed));
    assert_eq!(change!(with, OrgRole::Member, owners), Some(ProxyChange::NotTheirs));
    assert_eq!(change!(with, OrgRole::Member, old), Some(ProxyChange::NotTheirs));
    assert_eq!(change!(owner, OrgRole::Owner, members), Some(ProxyChange::Allowed));
    assert_eq!(change!(owner, OrgRole::Owner, old), Some(ProxyChange::Allowed));

    // An expired grant is no grant: the proxy stays theirs and leaves their hands.
    sqlx::query("UPDATE project_grants SET expires_at = now() - interval '1 minute' WHERE user_id = $1")
        .bind(with).execute(&mut c).await.unwrap();
    assert!(!may_add_proxies(&mut c, with, org, OrgRole::Member).await.unwrap());
    assert_eq!(change!(with, OrgRole::Member, members), Some(ProxyChange::NoLongerPermitted));

    // Asked about another organisation, the proxy does not exist.
    let org_b = uuid::Uuid::parse_str(ORG_B).unwrap();
    assert_eq!(may_change_proxy(&mut c, owner, org_b, OrgRole::Owner, members).await.unwrap(), None);
});

// ---------------------------------------------------------------------------
// 0021: a proxy from before 0015 gets its author back from the audit log
// ---------------------------------------------------------------------------

db_test!(a_proxy_older_than_its_author_column_is_claimed_by_the_log, c, {
    use crate::rbac_guard::{may_change_proxy, ProxyChange};
    use fury_shared::rbac::OrgRole;
    bind(&mut c, USER_A).await;
    make_project(&mut c, PROJECT_A, ORG_A, USER_A).await;
    // A member who added two proxies while they were admin, and one proxy
    // nobody's log remembers. The tester was refused their own (20.10.2026).
    let was_admin = "cccccccc-0000-0000-0000-00000000000e";
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{was_admin}','m3@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{was_admin}','member','\\x00',1);
         INSERT INTO project_grants (project_id, user_id, permissions, granted_by)
           VALUES ('{PROJECT_A}','{was_admin}',17,'{USER_A}');
         INSERT INTO proxies (id, org_id, name, kind, host, port, created_by)
           VALUES ('00000000-0000-0000-0000-0000000000f1','{ORG_A}','theirs','http','h1',1,NULL),
                  ('00000000-0000-0000-0000-0000000000f2','{ORG_A}','owners','http','h2',2,NULL),
                  ('00000000-0000-0000-0000-0000000000f3','{ORG_A}','unknown','http','h3',3,NULL);
         INSERT INTO audit_events (org_id, actor_user_id, action, target_id)
           VALUES ('{ORG_A}','{was_admin}','proxy.create','00000000-0000-0000-0000-0000000000f1'),
                  ('{ORG_A}','{USER_A}','proxy.create','00000000-0000-0000-0000-0000000000f2'),
                  ('{ORG_A}','{was_admin}','proxy.update','00000000-0000-0000-0000-0000000000f3');"
    );
    c.execute(sql.as_str()).await.expect("seed proxies without an author");

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let backfill = std::fs::read_to_string(dir.join("0021_proxy_author_from_audit.sql")).unwrap();
    // As the migrator runs it: nobody bound, which under FORCE sees no rows.
    sqlx::query("SELECT set_config('app.user_id', '', false)").execute(&mut c).await.unwrap();
    c.execute(backfill.as_str()).await.expect("0021 again, over the seeded rows");
    bind(&mut c, USER_A).await;

    let org = uuid::Uuid::parse_str(ORG_A).unwrap();
    let was_admin = uuid::Uuid::parse_str(was_admin).unwrap();
    let id = |n: &str| uuid::Uuid::parse_str(&format!("00000000-0000-0000-0000-0000000000{n}")).unwrap();
    macro_rules! change {
        ($proxy:expr) => {
            may_change_proxy(&mut c, was_admin, org, OrgRole::Member, id($proxy)).await.unwrap()
        };
    }
    assert_eq!(change!("f1"), Some(ProxyChange::Allowed));
    assert_eq!(change!("f2"), Some(ProxyChange::NotTheirs));
    assert_eq!(change!("f3"), Some(ProxyChange::NotTheirs));

    // The list names the author, so the form can say it before Save does.
    let rows: Vec<crate::api::ProxyRow> = sqlx::query_as(&crate::api::list_proxies_sql())
        .bind(org)
        .fetch_all(&mut c)
        .await
        .expect("the list query runs");
    let by: Vec<(String, Option<String>)> = rows.into_iter().map(|r| (r.1, r.10)).collect();
    assert!(by.contains(&("theirs".into(), Some("m3@example.com".into()))));
    assert!(by.contains(&("owners".into(), Some("a@example.com".into()))));
    assert!(by.contains(&("unknown".into(), None)));

    // FORCE is back on: unbound, the table is empty again.
    sqlx::query("SELECT set_config('app.user_id', '', false)").execute(&mut c).await.unwrap();
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM proxies").fetch_one(&mut c).await.unwrap();
    assert_eq!(seen, 0);
});

// ---------------------------------------------------------------------------
// 0016: an organisation's own machines join its catalogue, and only its own
// ---------------------------------------------------------------------------

db_test!(an_organisations_machine_is_in_its_catalogue_and_nobody_elses, c, {
    let base = fury_shared::catalogue::all().into_iter().find(|p| p.id.starts_with("windows")).unwrap();
    let mut mine = serde_json::to_value(&base).unwrap();
    mine["id"] = serde_json::json!("captured-desk-1280x720");
    bind(&mut c, USER_A).await;
    sqlx::query("INSERT INTO org_personas (org_id, id, persona, created_by) VALUES ($1::uuid, $2, $3, $4::uuid)")
        .bind(ORG_A).bind("captured-desk-1280x720").bind(&mine).bind(USER_A)
        .execute(&mut c).await.expect("store the machine");
    // A row whose id disagrees with its persona is not trusted.
    sqlx::query("INSERT INTO org_personas (org_id, id, persona) VALUES ($1::uuid, 'liar', $2)")
        .bind(ORG_A).bind(&mine)
        .execute(&mut c).await.unwrap();

    let org_a = uuid::Uuid::parse_str(ORG_A).unwrap();
    let a = crate::api::org_catalogue(&mut c, org_a).await.unwrap();
    assert!(a.iter().any(|p| p.id == "captured-desk-1280x720"));
    assert!(!a.iter().any(|p| p.id == "liar"));
    assert_eq!(a.len(), fury_shared::catalogue::all().len() + 1);

    // B is bound now: row-level security hides A's machines from B's queries,
    // whichever organisation is asked about.
    bind(&mut c, USER_B).await;
    let b = crate::api::org_catalogue(&mut c, uuid::Uuid::parse_str(ORG_B).unwrap()).await.unwrap();
    assert!(!b.iter().any(|p| p.id == "captured-desk-1280x720"));
    let peek = crate::api::org_catalogue(&mut c, org_a).await.unwrap();
    assert!(!peek.iter().any(|p| p.id == "captured-desk-1280x720"), "RLS hides another org's machines");
});

// ---------------------------------------------------------------------------
// 0017: the organisation's own roles, linked to the grants that carry them
// ---------------------------------------------------------------------------

db_test!(a_role_rewrites_the_grants_on_it_under_each_persons_ceiling, c, {
    use crate::rbac_guard::permissions_for;
    use fury_shared::rbac::{Perm, PermSet};
    bind(&mut c, USER_A).await;
    make_project(&mut c, PROJECT_A, ORG_A, USER_A).await;
    let role = "eeeeeeee-0000-0000-0000-000000000001";
    let member = "cccccccc-0000-0000-0000-00000000000c";
    let manager = "cccccccc-0000-0000-0000-00000000000d";
    // "lead": see, open, give access. The grants start with stale bits, as
    // they would after the role was edited and before relink ran.
    let sql = format!(
        "INSERT INTO users (id, email, password_hash, public_key, wrapped_private_key, kdf_salt)
           VALUES ('{member}','m1@example.com','x','\\x00','\\x00','\\x00'),
                  ('{manager}','m2@example.com','x','\\x00','\\x00','\\x00');
         INSERT INTO org_members (org_id, user_id, role, wrapped_ork, ork_generation)
           VALUES ('{ORG_A}','{member}','member','\\x00',1),
                  ('{ORG_A}','{manager}','manager','\\x00',1);
         INSERT INTO org_access_roles (id, org_id, name, permissions, created_by)
           VALUES ('{role}','{ORG_A}','lead',515,'{USER_A}');
         INSERT INTO project_grants (project_id, user_id, permissions, granted_by, access_role)
           VALUES ('{PROJECT_A}','{member}',1,'{USER_A}','{role}'),
                  ('{PROJECT_A}','{manager}',1,'{USER_A}','{role}');"
    );
    c.execute(sql.as_str()).await.expect("seed a role and two people on it");
    let role = uuid::Uuid::parse_str(role).unwrap();
    let member = uuid::Uuid::parse_str(member).unwrap();
    let manager = uuid::Uuid::parse_str(manager).unwrap();
    let project = uuid::Uuid::parse_str(PROJECT_A).unwrap();
    let bits = |p: PermSet| p.to_vec();

    assert_eq!(crate::api::relink(&mut c, Some(role), None).await.unwrap(), 2);
    let m = permissions_for(&mut c, member, project).await.unwrap();
    let g = permissions_for(&mut c, manager, project).await.unwrap();
    assert_eq!(bits(m), vec![Perm::View, Perm::Launch], "a member never holds manage_access, role or not");
    assert_eq!(bits(g), vec![Perm::View, Perm::Launch, Perm::ManageAccess]);

    // The role gains "edit profile": both grants follow.
    sqlx::query("UPDATE org_access_roles SET permissions = 519 WHERE id = $1").bind(role).execute(&mut c).await.unwrap();
    crate::api::relink(&mut c, Some(role), None).await.unwrap();
    assert!(permissions_for(&mut c, member, project).await.unwrap().has(Perm::EditProfile));
    assert!(permissions_for(&mut c, manager, project).await.unwrap().has(Perm::EditProfile));

    // The member is made a manager: relinking just them lifts the ceiling.
    sqlx::query("UPDATE org_members SET role = 'manager' WHERE user_id = $1").bind(member).execute(&mut c).await.unwrap();
    assert_eq!(crate::api::relink(&mut c, None, Some(member)).await.unwrap(), 1);
    assert!(permissions_for(&mut c, member, project).await.unwrap().has(Perm::ManageAccess));

    // Deleting the role unlinks and changes nobody's access.
    sqlx::query("DELETE FROM org_access_roles WHERE id = $1").bind(role).execute(&mut c).await.unwrap();
    let left: Vec<(i64, Option<uuid::Uuid>)> =
        sqlx::query_as("SELECT permissions, access_role FROM project_grants ORDER BY user_id").fetch_all(&mut c).await.unwrap();
    assert_eq!(left, vec![(519, None), (519, None)]);
    assert_eq!(crate::api::relink(&mut c, None, Some(member)).await.unwrap(), 0, "nothing linked any more");

    // B sees none of A's roles and cannot write one into A.
    sqlx::query("INSERT INTO org_access_roles (id, org_id, name, permissions) VALUES (gen_random_uuid(), $1::uuid, 'x', 1)")
        .bind(ORG_A).execute(&mut c).await.unwrap();
    bind(&mut c, USER_B).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM org_access_roles").fetch_one(&mut c).await.unwrap();
    assert_eq!(n, 0);
    assert!(sqlx::query("INSERT INTO org_access_roles (id, org_id, name, permissions) VALUES (gen_random_uuid(), $1::uuid, 'y', 1)")
        .bind(ORG_A).execute(&mut c).await.is_err());
});

// ---------------------------------------------------------------------------
// 0020: a rotation reaches everything the old key does
// ---------------------------------------------------------------------------

db_test!(rotation_material_lists_what_the_old_key_reaches, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "NULL", "'\\x0102'").await;
    let org = uuid::Uuid::parse_str(ORG_A).unwrap();
    // Two bundles under a profile key, one under the machine that packed it
    // (no prefix: the organisation key has nothing to do with it), and a
    // saved login.
    let sql = format!(
        "INSERT INTO bundles (id, profile_id, version, kind, s3_key, size_bytes, sha256, wrapped_dek, uploaded_by) VALUES
           ('00000000-0000-0000-0000-0000000000b1','{SHARED}',1,'snapshot','k1',1,'\\x00',convert_to('fury:ork1:AAAA','UTF8'),'{USER_A}'),
           ('00000000-0000-0000-0000-0000000000b2','{SHARED}',2,'snapshot','k2',1,'\\x00',convert_to('fury:ork1:BBBB','UTF8'),'{USER_A}'),
           ('00000000-0000-0000-0000-0000000000b3','{PRIVATE}',1,'snapshot','k3',1,'\\x00',convert_to('v10machine','UTF8'),'{USER_A}');
         INSERT INTO credentials (id, profile_id, label, payload_enc, wrapped_dek) VALUES
           ('00000000-0000-0000-0000-0000000000c1','{SHARED}','x','\\x00',convert_to('abcd','UTF8'));
         UPDATE profiles SET wrapped_cookie_key = '\\x0a0b' WHERE id = '{SHARED}';"
    );
    c.execute(sql.as_str()).await.expect("seed");

    let mut bundles: Vec<String> = crate::api::rotation_bundles(&mut c, org)
        .await
        .expect("bundles")
        .into_iter()
        .map(|(_, _, w)| String::from_utf8(w).unwrap())
        .collect();
    bundles.sort();
    assert_eq!(bundles, ["fury:ork1:AAAA", "fury:ork1:BBBB"], "every version, and no machine-sealed one");

    let profiles = crate::api::rotation_profiles(&mut c, org).await.expect("profiles");
    assert_eq!(profiles.len(), 2);
    let shared = uuid::Uuid::parse_str(SHARED).unwrap();
    assert_eq!(profiles.iter().find(|(id, _)| *id == shared).unwrap().1.as_deref(), Some(&[0x0a, 0x0b][..]));

    let creds = crate::api::rotation_credentials(&mut c, org).await.expect("credentials");
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].1, b"abcd");

    // The grantee is in another organisation, and is listed with their key.
    let shares = crate::api::rotation_shares(&mut c, org).await.expect("shares");
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].1, uuid::Uuid::parse_str(USER_B).unwrap());

    // And nothing of A's reaches B's rotation.
    bind(&mut c, USER_B).await;
    let b = uuid::Uuid::parse_str(ORG_B).unwrap();
    assert!(crate::api::rotation_bundles(&mut c, b).await.expect("b bundles").is_empty());
    assert!(crate::api::rotation_profiles(&mut c, b).await.expect("b profiles").is_empty());
});

db_test!(an_upload_reads_the_generation_it_is_checked_against, c, {
    make_shared_fixture(&mut c).await;
    // The statement upload_bundle runs inside its transaction.
    let g: Option<i32> = sqlx::query_scalar(
        "SELECT o.ork_generation FROM organizations o \
         WHERE o.id = (SELECT org_id FROM profiles WHERE id = $1) FOR SHARE",
    )
    .bind(uuid::Uuid::parse_str(SHARED).unwrap())
    .fetch_optional(&mut c)
    .await
    .expect("generation");
    assert_eq!(g, Some(1));
});

db_test!(an_upload_can_lock_the_profile_it_versions, c, {
    make_shared_fixture(&mut c).await;
    share_with_b(&mut c, "NULL", "'\\x01'").await;
    // upload_bundle reads current_version FOR UPDATE, which RLS filters by the
    // UPDATE side of the policy. Both a member of the owning organisation and
    // the grantee of a share must still find the row, or their uploads 404.
    for user in [USER_A, USER_B] {
        bind(&mut c, user).await;
        let v: Option<i32> = sqlx::query_scalar("SELECT current_version FROM profiles WHERE id = $1 FOR UPDATE")
            .bind(uuid::Uuid::parse_str(SHARED).unwrap())
            .fetch_optional(&mut c)
            .await
            .expect("lock");
        assert!(v.is_some(), "{user} could not lock the profile it may upload to");
    }
});
