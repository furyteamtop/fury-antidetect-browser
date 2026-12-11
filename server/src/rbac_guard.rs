// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Resolving what a user may do, against the database.
//!
//! Two rules that the rest of the server relies on:
//!
//! 1. Permissions are resolved here and nowhere else. A handler asks
//!    `require(&db, user, project, Perm::X)` and either proceeds or returns 403.
//! 2. The answer is also sent to the client (`ProjectSummary::permissions`) so
//!    the UI can hide what is unavailable — but the UI hiding a button is
//!    presentation, never enforcement.

use fury_shared::rbac::{effective, OrgRole, Perm, PermSet};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("not a member of this organisation")]
    NotAMember,
    #[error("project not found")]
    NoSuchProject,
    #[error("missing permission: {0:?}")]
    Denied(Perm),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Effective permissions for `user` on `project`.
///
/// Returns `PermSet::NONE` rather than an error when the user is simply not
/// granted anything — callers turn that into 404, not 403, so the existence of
/// a project is not leaked to someone who cannot see it.
pub async fn permissions_for(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    project_id: Uuid,
) -> Result<PermSet, GuardError> {
    let row: Option<(String, Option<i64>)> = sqlx::query_as(
        r#"
        SELECT m.role::text, g.permissions
        FROM projects p
        JOIN org_members m
          ON m.org_id = p.org_id AND m.user_id = $1
        LEFT JOIN project_grants g
          ON g.project_id = p.id
         AND g.user_id = $1
         AND (g.expires_at IS NULL OR g.expires_at > now())
        WHERE p.id = $2 AND p.deleted_at IS NULL
        "#,
    )
    .bind(user_id)
    .bind(project_id)
    .fetch_optional(&mut *db)
    .await?;

    let Some((role, grant)) = row else {
        // Either no such project, or the user is not in its org. Same answer
        // either way — do not distinguish, it is an enumeration oracle.
        return Ok(PermSet::NONE);
    };

    let role = parse_role(&role).ok_or(GuardError::NotAMember)?;
    Ok(effective(role, grant.map(PermSet)))
}

/// Does the profile belong to the caller's own organisation?
///
/// A share can reach somebody in another organisation (shares.rs), and their
/// permissions on the profile then come from the grant alone. Rows kept under
/// the owning organisation's policy — further grants, saved logins — are
/// refused to them by RLS, which a probe on 11.12.2026 turned into 500s by
/// asking anyway. Asked here first, the answer is a refusal that says why, and
/// the database is no longer the only thing between the request and the row.
pub async fn profile_in_org(
    db: &mut sqlx::PgConnection,
    org_id: Uuid,
    profile_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let (yes,): (bool,) = sqlx::query_as("SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1 AND org_id = $2)")
        .bind(profile_id)
        .bind(org_id)
        .fetch_one(&mut *db)
        .await?;
    Ok(yes)
}

/// Same, resolved through the profile's project.
pub async fn permissions_for_profile(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    profile_id: Uuid,
) -> Result<PermSet, GuardError> {
    let project: Option<(Uuid,)> =
        sqlx::query_as("SELECT project_id FROM profiles WHERE id = $1 AND deleted_at IS NULL")
            .bind(profile_id)
            .fetch_optional(&mut *db)
            .await?;

    let Some((project_id,)) = project else {
        return Ok(PermSet::NONE);
    };

    let from_project = permissions_for(db, user_id, project_id).await?;

    // A direct profile grant can only add to what the project already allows,
    // and is still capped by the org role ceiling inside `effective`.
    let direct: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT permissions FROM profile_grants
        WHERE profile_id = $1 AND user_id = $2
          AND (expires_at IS NULL OR expires_at > now())
        "#,
    )
    .bind(profile_id)
    .bind(user_id)
    .fetch_optional(&mut *db)
    .await?;

    Ok(match direct {
        Some((bits,)) => PermSet(from_project.0 | bits),
        None => from_project,
    })
}

pub async fn require(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    project_id: Uuid,
    perm: Perm,
) -> Result<PermSet, GuardError> {
    let perms = permissions_for(db, user_id, project_id).await?;
    if perms == PermSet::NONE {
        return Err(GuardError::NoSuchProject);
    }
    if !perms.has(perm) {
        return Err(GuardError::Denied(perm));
    }
    Ok(perms)
}

/// Whether `caller` may add proxies to the organisation's list.
///
/// The list is one per organisation, so there is no project to ask. Owners and
/// admins may; anybody else may when some project gives them `edit_proxy`,
/// because a person trusted to put a proxy on a profile, and sent off to set up
/// profiles, has to be able to bring the proxy too. Asking an admin to type in
/// every exit was the alternative, and it is the one a tester ran into.
///
/// Changing or retiring a proxy is narrower, see `may_change_proxy`.
pub async fn may_add_proxies(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    org_id: Uuid,
    role: OrgRole,
) -> Result<bool, GuardError> {
    holds_somewhere(db, user_id, org_id, role, Perm::EditProxy).await
}

/// Whether some live project grant gives `perm`, or the role reaches every
/// project. For the organisation's own lists, which belong to no project.
pub async fn holds_somewhere(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    org_id: Uuid,
    role: OrgRole,
    perm: Perm,
) -> Result<bool, GuardError> {
    if fury_shared::rbac::has_implicit_project_access(role) {
        return Ok(true);
    }
    let grants: Vec<i64> = sqlx::query_scalar(
        r#"
        SELECT g.permissions
        FROM project_grants g
        JOIN projects p ON p.id = g.project_id
        WHERE g.user_id = $1 AND p.org_id = $2 AND p.deleted_at IS NULL
          AND (g.expires_at IS NULL OR g.expires_at > now())
        "#,
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_all(&mut *db)
    .await?;
    Ok(grants
        .into_iter()
        .any(|bits| effective(role, Some(PermSet(bits))).has(perm)))
}

/// What `may_change_proxy` found.
#[derive(Debug, PartialEq, Eq)]
pub enum ProxyChange {
    Allowed,
    /// Somebody else added it.
    NotTheirs,
    /// Theirs, but no project gives them `edit_proxy` any more.
    NoLongerPermitted,
}

/// Whether `caller` may change or retire this proxy.
///
/// Owners and admins, any proxy. Everybody else, only one they added and only
/// while they may still add proxies: a colleague's proxy may be what other
/// people's profiles go out through, and losing `edit_proxy` everywhere should
/// take the proxies one added out of one's hands too.
///
/// `None` when there is no such proxy in the organisation, so the handler
/// answers 404 for it rather than a refusal that admits it exists.
pub async fn may_change_proxy(
    db: &mut sqlx::PgConnection,
    user_id: Uuid,
    org_id: Uuid,
    role: OrgRole,
    proxy_id: Uuid,
) -> Result<Option<ProxyChange>, GuardError> {
    let created_by: Option<Option<Uuid>> = sqlx::query_scalar(
        "SELECT created_by FROM proxies WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL",
    )
    .bind(proxy_id)
    .bind(org_id)
    .fetch_optional(&mut *db)
    .await?;
    let Some(created_by) = created_by else {
        return Ok(None);
    };
    let implicit = fury_shared::rbac::has_implicit_project_access(role);
    let mine = created_by == Some(user_id);
    // Asked only when it decides something: it is a query.
    let may_add = !implicit && mine && may_add_proxies(db, user_id, org_id, role).await?;
    Ok(Some(proxy_change(implicit, mine, may_add)))
}

/// The rule `may_change_proxy` applies, without the database, so the proxy
/// list can answer it for every row from one `may_add_proxies` and say so
/// before anybody opens a form the server would refuse.
pub fn proxy_change(implicit: bool, mine: bool, may_add: bool) -> ProxyChange {
    if implicit {
        ProxyChange::Allowed
    } else if !mine {
        ProxyChange::NotTheirs
    } else if may_add {
        ProxyChange::Allowed
    } else {
        ProxyChange::NoLongerPermitted
    }
}

fn parse_role(s: &str) -> Option<OrgRole> {
    Some(match s {
        "owner" => OrgRole::Owner,
        "admin" => OrgRole::Admin,
        "manager" => OrgRole::Manager,
        "member" => OrgRole::Member,
        _ => return None,
    })
}

/// Row-level security, and where it now lives.
///
/// This module used to carry a `bind_rls_user` that nothing called, under a
/// long note explaining why wiring it in would break the server. Both halves of
/// that note were true and both have been dealt with:
///
///   - the app connects as the OWNER of every table, and PostgreSQL exempts an
///     owner from its own policies. Migration 0006 adds FORCE ROW LEVEL
///     SECURITY, which removes the exemption. Measured before and after on a
///     real PostgreSQL 16: before, a connection bound to a user of one
///     organisation returned BOTH organisations' projects, and returned them
///     with the binding absent entirely; after, it returns only its own, and an
///     unbound connection returns nothing.
///
///   - nothing set `app.user_id`. [`crate::auth::Db`] is an extractor that
///     acquires a connection and binds the caller to it before a handler sees
///     it, and `main::connect` clears the setting when the connection returns
///     to the pool.
///
/// The old function took a transaction, which is precisely why it stayed
/// uncalled: six handlers of forty open one and the rest do not. A session-level
/// setting on a pooled connection needs no transaction, and the reset hook makes
/// it safe.
///
/// What this module still does is the FIRST line: every handler resolves what
/// the caller may do before it touches anything. RLS is underneath it, and a
/// handler that forgets to use `Db` now returns nothing rather than everything.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_strings_match_the_pg_enum() {
        for s in ["owner", "admin", "manager", "member"] {
            assert!(parse_role(s).is_some(), "{s} must match org_role in 0001_init.sql");
        }
        assert!(parse_role("superuser").is_none());
    }
}
