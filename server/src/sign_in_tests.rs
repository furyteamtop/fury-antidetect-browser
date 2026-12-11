// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! What the audit of 11.12.2026 found open, through the router, against a real
//! PostgreSQL. Same database, lock and skip rule as rls_tests:
//!
//! ```bash
//! DATABASE_URL=postgres://app@127.0.0.1:55432/apptest cargo test -p fury-server sign_in
//! ```
//!
//! - wrong passwords are counted and the next sign-in refused (0024);
//! - somebody a profile was shared with from another organisation is refused
//!   by the application, not by RLS as a 500, when they try to pass it on,
//!   write its saved logins, or overwrite a domain list by naming its id.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::Executor;
use tower::ServiceExt;

use crate::rls_tests::{fixture, DB_LOCK, ORG_A, USER_A, USER_B};

const PASSWORD: &str = "the right password";
const PROJECT_A: &str = "00000000-0000-0000-0000-0000000000a1";
const PROFILE_A: &str = "00000000-0000-0000-0000-0000000000f1";
const LIST_A: &str = "dddddddd-0000-0000-0000-000000000001";
const THIRD: &str = "eeeeeeee-0000-0000-0000-000000000005";

struct World {
    app: axum::Router,
}

async fn world() -> Option<World> {
    world_with(false).await
}

async fn world_with(open_signup: bool) -> Option<World> {
    let mut c = fixture().await?;
    let hash = crate::auth::hash_password(PASSWORD).unwrap();
    for id in [USER_A, USER_B] {
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1::uuid")
            .bind(id)
            .bind(&hash)
            .execute(&mut c)
            .await
            .unwrap();
    }
    let pool = crate::connect().await.unwrap();
    let state = Arc::new(crate::AppState { db: pool, open_signup, limits: Default::default(), mailer: None });
    let app = axum::Router::new().merge(crate::api::routes()).with_state(state);
    Some(World { app })
}

async fn call(w: &World, path: &str, token: Option<&str>, ip: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().uri(path).method(if body.is_some() { "POST" } else { "GET" });
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    if let Some(ip) = ip {
        req = req.header("x-forwarded-for", ip);
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = w.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn sign_in(w: &World, email: &str, password: &str, ip: &str) -> (StatusCode, Value) {
    call(w, "/v1/auth/login", None, Some(ip), Some(json!({ "email": email, "password": password, "machine_name": "t" }))).await
}

fn reason(v: &Value) -> &str {
    v["reason"].as_str().unwrap_or("")
}

macro_rules! web_test {
    ($name:ident, $w:ident, $body:block) => {
        #[tokio::test]
        async fn $name() {
            let _guard = DB_LOCK.lock().await;
            let Some($w) = world().await else {
                eprintln!("SKIPPED {}: set DATABASE_URL to a database owned by the connecting role", stringify!($name));
                return;
            };
            $body
        }
    };
}

web_test!(sign_in_five_wrong_passwords_refuse_the_sixth_even_when_right, w, {
    for _ in 0..crate::security::SIGN_IN_FAILURES_ADDRESS_AND_IP {
        let (s, _) = sign_in(&w, "a@example.com", "wrong", "203.0.113.1").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v) = sign_in(&w, "a@example.com", PASSWORD, "203.0.113.1").await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "too_many_sign_ins"));

    // The owner on another machine is not locked out by somebody else's guesses.
    let (s, v) = sign_in(&w, "a@example.com", PASSWORD, "198.51.100.2").await;
    assert_eq!(s, StatusCode::OK, "{v}");
});

web_test!(sign_in_refusal_is_the_same_for_an_address_with_no_account, w, {
    for _ in 0..crate::security::SIGN_IN_FAILURES_ADDRESS_AND_IP {
        sign_in(&w, "nobody@example.com", "wrong", "203.0.113.1").await;
    }
    let (s, v) = sign_in(&w, "nobody@example.com", "wrong", "203.0.113.1").await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "too_many_sign_ins"));
});

web_test!(sign_in_one_machine_walking_a_list_of_addresses_is_stopped, w, {
    for i in 0..crate::security::SIGN_IN_FAILURES_IP {
        let (s, _) = sign_in(&w, &format!("guess{i}@example.com"), "wrong", "203.0.113.9").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let (s, v) = sign_in(&w, "a@example.com", PASSWORD, "203.0.113.9").await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "too_many_sign_ins"));
    let (s, _) = sign_in(&w, "a@example.com", PASSWORD, "203.0.113.10").await;
    assert_eq!(s, StatusCode::OK);
});

/// A's profile, shared with B (another organisation) with every right a grant
/// can carry, and one domain list in A.
async fn shared_across(w: &World) -> String {
    let mut c = fixture_conn().await;
    sqlx::query("SELECT set_config('app.user_id', $1, false)").bind(USER_A).execute(&mut c).await.unwrap();
    let sql = format!(
        "INSERT INTO projects (id, org_id, name, created_by) VALUES ('{PROJECT_A}','{ORG_A}','p','{USER_A}');
         INSERT INTO profiles (id, org_id, project_id, name, persona_id, fp_seed, created_by)
           VALUES ('{PROFILE_A}','{ORG_A}','{PROJECT_A}','p','win11','\\x0101010101010101','{USER_A}');
         INSERT INTO profile_grants (profile_id, user_id, permissions, granted_by, wrapped_key)
           VALUES ('{PROFILE_A}','{USER_B}', 1023, '{USER_A}', '\\x01');
         INSERT INTO org_domain_lists (id, org_id, name, body, created_by)
           VALUES ('{LIST_A}','{ORG_A}','a-list','facebook.com\n','{USER_A}');"
    );
    c.execute(sql.as_str()).await.expect("seed the share");
    let (s, v) = sign_in(w, "b@example.com", PASSWORD, "198.51.100.7").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["token"].as_str().unwrap().to_string()
}

/// The fixture's database again, without rebuilding it.
async fn fixture_conn() -> sqlx::PgConnection {
    use sqlx::Connection;
    sqlx::PgConnection::connect(&std::env::var("DATABASE_URL").unwrap()).await.unwrap()
}

web_test!(sign_in_outside_grantee_cannot_pass_the_profile_on, w, {
    let b = shared_across(&w).await;
    let sealed = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    let (s, v) = call(&w, &format!("/v1/profiles/{PROFILE_A}/shares"), Some(&b), None,
        Some(json!({ "user_id": THIRD, "permissions": ["view"], "wrapped_key": sealed }))).await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "outside_organisation"), "{v}");
});

web_test!(sign_in_outside_grantee_cannot_write_saved_logins, w, {
    let b = shared_across(&w).await;
    let hex = "ab".repeat(40);
    let (s, v) = call(&w, &format!("/v1/profiles/{PROFILE_A}/credentials"), Some(&b), None,
        Some(json!({ "label": "x", "payload_enc": hex, "wrapped_dek": hex }))).await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "outside_organisation"), "{v}");
});

web_test!(sign_in_a_domain_list_id_from_another_organisation_is_not_found, w, {
    let b = shared_across(&w).await;
    let (s, v) = call(&w, "/v1/org/domain-lists", Some(&b), None,
        Some(json!({ "id": LIST_A, "name": "mine now", "body": "evil.example\n" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");

    // A's list is as A left it.
    let mut c = fixture_conn().await;
    sqlx::query("SELECT set_config('app.user_id', $1, false)").bind(USER_A).execute(&mut c).await.unwrap();
    let (name,): (String,) = sqlx::query_as("SELECT name FROM org_domain_lists WHERE id = $1::uuid")
        .bind(LIST_A).fetch_one(&mut c).await.unwrap();
    assert_eq!(name, "a-list");

    // And a list of B's own still saves.
    let (s, v) = call(&w, "/v1/org/domain-lists", Some(&b), None,
        Some(json!({ "id": null, "name": "b-list", "body": "example.com\n" }))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
});

#[tokio::test]
async fn sign_up_three_a_day_from_one_machine() {
    let _guard = DB_LOCK.lock().await;
    let Some(w) = world_with(true).await else {
        eprintln!("SKIPPED sign_up_three_a_day_from_one_machine: set DATABASE_URL");
        return;
    };
    use base64::Engine;
    let b = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
    let body = |i: usize| json!({
        "email": format!("founder{i}@example.com"), "password": "long enough password",
        "org_name": format!("Org {i}"), "public_key": b(32), "wrapped_private_key": b(72),
        "kdf_salt": b(16), "wrapped_ork": b(72), "machine_name": "t",
    });
    for i in 0..crate::security::SIGN_UPS_PER_IP_PER_DAY as usize {
        let (s, v) = call(&w, "/v1/auth/signup", None, Some("203.0.113.4"), Some(body(i))).await;
        assert_eq!(s, StatusCode::OK, "sign-up {i}: {v}");
    }
    let (s, v) = call(&w, "/v1/auth/signup", None, Some("203.0.113.4"), Some(body(10))).await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "too_many_sign_ups"));
    let (s, v) = call(&w, "/v1/auth/signup", None, Some("198.51.100.4"), Some(body(11))).await;
    assert_eq!(s, StatusCode::OK, "another machine still signs up: {v}");
}

web_test!(sign_in_recovery_from_one_machine_walking_addresses_is_stopped, w, {
    use base64::Engine;
    let auth = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    let start = |email: String| json!({ "email": email, "auth": auth, "machine_name": "t" });
    for i in 0..crate::recovery::MAX_KEY_FAILURES_PER_IP {
        let (s, _) = call(&w, "/v1/auth/recover/start", None, Some("203.0.113.5"), Some(start(format!("r{i}@example.com")))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let (s, v) = call(&w, "/v1/auth/recover/start", None, Some("203.0.113.5"), Some(start("fresh@example.com".into()))).await;
    assert_eq!((s, reason(&v)), (StatusCode::FORBIDDEN, "too_many_attempts"));
    let (s, _) = call(&w, "/v1/auth/recover/start", None, Some("198.51.100.5"), Some(start("fresh@example.com".into()))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "another machine is still only told the key is wrong");
});
