//! Nodes and setup keys over HTTP (`/accounts/{account}/nodes`,
//! `/setup-keys`), and the registry of the nodes' open Sync streams.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use miggidns_api::types::{
    CreatedSetupKey, Node, SetupKey,
    TokenScope::{Read, Write},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, NotSet, QueryFilter, QueryOrder,
    QuerySelect, Set, prelude::Uuid,
};
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody},
    auth::{Principal, now_micros},
    changelog::{self, statement},
    db::entity::{node, pool, setup_key},
    usage::{self, Cause},
};

/// Why a node's stream was ended from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The node opened a newer stream.
    Superseded,
    /// The node was deleted.
    Revoked,
}

/// One Sync stream of a node: ends when the node opens a newer one or is
/// deleted.
pub struct Session {
    ended: watch::Sender<Option<Ended>>,
}

impl Session {
    /// Resolves once the stream must stop, with why.
    pub async fn ended(&self) -> Ended {
        let mut rx = self.ended.subscribe();
        loop {
            if let Some(why) = *rx.borrow_and_update() {
                return why;
            }
            if rx.changed().await.is_err() {
                // The sender lives as long as self.
                std::future::pending::<()>().await;
            }
        }
    }

    fn end(&self, why: Ended) {
        self.ended.send_replace(Some(why));
    }
}

/// The open Sync streams, one per node. A node that reconnects has given up
/// on its old connection, which may not even be dead yet: its new stream
/// ends the old one.
#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<String, Arc<Session>>>>);

/// Removes its session when the stream ends, if it is still the node's.
pub struct SessionGuard {
    sessions: Sessions,
    node: String,
    pub session: Arc<Session>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut map = self.sessions.lock();
        // A stale stream that ends after its node reconnected must not end
        // the newer one's entry.
        if map
            .get(&self.node)
            .is_some_and(|s| Arc::ptr_eq(s, &self.session))
        {
            map.remove(&self.node);
        }
    }
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registers a stream of `node` and ends its previous one.
    pub fn open(&self, node: &str) -> SessionGuard {
        let session = Arc::new(Session {
            ended: watch::channel(None).0,
        });
        if let Some(old) = self.lock().insert(node.to_string(), session.clone()) {
            old.end(Ended::Superseded);
            tracing::warn!(node, "superseded the node's previous stream");
        }
        SessionGuard {
            sessions: self.clone(),
            node: node.to_string(),
            session,
        }
    }

    /// Ends the open stream of a node that was just deleted: its
    /// certificate is refused from the next call on, but an open stream
    /// would otherwise run until the connection's maximum age.
    pub fn revoke(&self, node: &str) {
        if let Some(s) = self.lock().remove(node) {
            s.end(Ended::Revoked);
        }
    }
}

/// When a node never called: the zero time 0001-01-01T00:00:00Z, as nodes
/// of earlier versions have it stored.
fn never() -> OffsetDateTime {
    time::macros::datetime!(0001-01-01 00:00 UTC)
}

pub fn node_json(n: node::Model) -> Node {
    Node {
        id: n.id,
        name: n.name,
        location: n.location,
        last_seen: n.last_seen.unwrap_or_else(never),
        synced_seq: n.synced_seq.max(0) as u64,
        created_at: n.created_at,
        updated_at: n.updated_at,
    }
}

/// A subquery-free list of the pools `account` owns.
async fn own_pools(db: &impl ConnectionTrait, account: &str) -> Result<Vec<String>, ApiError> {
    Ok(pool::Entity::find()
        .select_only()
        .column(pool::Column::Id)
        .filter(pool::Column::OwnerAccountId.eq(account))
        .order_by_asc(pool::Column::CreatedAt)
        .order_by_asc(pool::Column::Id)
        .into_tuple()
        .all(db)
        .await?)
}

/// `GET /accounts/{account}/nodes`: the nodes of the account's own pools.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<Node>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let pools = own_pools(&state.db, &account).await?;
    let rows = node::Entity::find()
        .filter(node::Column::PoolId.is_in(pools))
        .order_by_asc(node::Column::CreatedAt)
        .order_by_asc(node::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(node_json).collect()))
}

#[derive(Deserialize)]
pub struct UpdateNode {
    location: Option<String>,
}

/// `PATCH /accounts/{account}/nodes/{node}`: where it answers from.
pub async fn update(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
    JsonBody(body): JsonBody<UpdateNode>,
) -> Result<Json<Node>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let Some(location) = body.location else {
        return Err(ApiError::bad_request("location is required"));
    };
    let pools = own_pools(&state.db, &account).await?;
    Ok(Json(set_location(&state.db, &id, &pools, &location).await?))
}

/// Sets the location of node `id` if it is in one of `pools`.
pub async fn set_location(
    db: &impl ConnectionTrait,
    id: &str,
    pools: &[String],
    location: &str,
) -> Result<Node, ApiError> {
    let location = location.trim();
    if location.len() > 100 {
        return Err(ApiError::bad_request(
            "location is longer than 100 characters",
        ));
    }
    let updated = node::Entity::update_many()
        .col_expr(node::Column::Location, location.into())
        .col_expr(node::Column::UpdatedAt, now_micros().into())
        .filter(node::Column::Id.eq(id))
        .filter(node::Column::PoolId.is_in(pools.to_vec()))
        .exec(db)
        .await?;
    if updated.rows_affected == 0 {
        return Err(ApiError::not_found("Node not found"));
    }
    let row = node::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Node not found"))?;
    Ok(node_json(row))
}

/// `DELETE /accounts/{account}/nodes/{node}`: revokes it. Its certificate
/// is refused from the next call on, and its open Sync stream ends now. A
/// node of another account is not found.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let (owner, sessions) = (account.clone(), state.sessions.clone());
    changelog::locked(
        &state.db,
        &state.wakes,
        &account,
        move |tx| {
            Box::pin(async move {
                let pools = own_pools(tx, &owner).await?;
                let deleted = node::Entity::delete_many()
                    .filter(node::Column::Id.eq(id.as_str()))
                    .filter(node::Column::PoolId.is_in(pools))
                    .exec(tx)
                    .await?;
                if deleted.rows_affected == 0 {
                    return Err(ApiError::not_found("Node not found"));
                }
                usage::log_change(tx, &owner, Cause::NodeDelete).await?;
                Ok((id, Vec::new()))
            })
        },
        // After the commit, even if the client is gone by then.
        move |id: &String| sessions.revoke(id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct CreateSetupKey {
    #[serde(default)]
    name: String,
    /// Seconds until it expires; 0: one day.
    #[serde(default)]
    expires: u64,
    /// Nodes that may register with it; 0: any number.
    #[serde(default)]
    limit: u32,
}

/// A setup key as lists show it: the key cut to its first 8 characters.
pub fn setup_key_json(k: setup_key::Model) -> SetupKey {
    let key = k.key.hyphenated().to_string();
    SetupKey {
        id: k.id.hyphenated().to_string(),
        key: key[..8].to_string(),
        name: k.name,
        expires_at: k.expires_at,
        limit: k.limit.unwrap_or(0).clamp(0, i64::from(u32::MAX)) as u32,
        usage: k.usage.clamp(0, i64::from(u32::MAX)) as u32,
        last_used: k.last_used,
        created_at: k.created_at,
        updated_at: k.updated_at,
    }
}

/// `GET /accounts/{account}/setup-keys`.
pub async fn list_setup_keys(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<SetupKey>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let rows = setup_key::Entity::find()
        .filter(setup_key::Column::AccountId.eq(account))
        .order_by_asc(setup_key::Column::CreatedAt)
        .order_by_asc(setup_key::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(setup_key_json).collect()))
}

/// `POST /accounts/{account}/setup-keys`: a key for the account's own
/// pool, with the join token `miggidns register` takes. Both are shown
/// only now.
pub async fn create_setup_key(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    JsonBody(body): JsonBody<CreateSetupKey>,
) -> Result<(StatusCode, Json<CreatedSetupKey>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    // As a change of the account, which a promotion of its pool is too: the
    // pool looked up is still the account's when the key is stored.
    let owner = account.clone();
    let made = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let pool = own_pools(tx, &owner)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    tracing::error!(account = owner, "account without a pool");
                    ApiError::internal()
                })?;
            Ok((insert_setup_key(tx, Some(owner), pool, body).await?, None))
        })
    })
    .await?;
    let key = made.key.hyphenated().to_string();
    Ok((
        StatusCode::CREATED,
        Json(CreatedSetupKey {
            join_token: state.join_token(&key),
            setup_key: key,
        }),
    ))
}

/// Stores a setup key for `pool`; the database makes the key and its id.
pub async fn insert_setup_key(
    db: &impl ConnectionTrait,
    account: Option<String>,
    pool: String,
    body: CreateSetupKey,
) -> Result<setup_key::Model, ApiError> {
    let seconds = if body.expires == 0 {
        86_400
    } else {
        body.expires.min(100 * 365 * 86_400)
    };
    let now = now_micros();
    Ok(setup_key::ActiveModel {
        key: NotSet,
        id: NotSet,
        name: Set(body.name),
        account_id: Set(account),
        pool_id: Set(pool),
        expires_at: Set(now + Duration::seconds(seconds as i64)),
        limit: Set(Some(i64::from(body.limit))),
        usage: Set(0),
        last_used: Set(None),
        created_at: Set(now),
        updated_at: Set(Some(now)),
    }
    .insert(db)
    .await?)
}

/// `GET /accounts/{account}/setup-keys/{id}`.
pub async fn get_setup_key(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<Json<SetupKey>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let not_found = || ApiError::not_found("Setup key not found");
    let id = Uuid::parse_str(&id).map_err(|_| not_found())?;
    let row = setup_key::Entity::find()
        .filter(setup_key::Column::AccountId.eq(account))
        .filter(setup_key::Column::Id.eq(id))
        .one(&state.db)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(setup_key_json(row)))
}

/// `DELETE /accounts/{account}/setup-keys/{id}`.
pub async fn delete_setup_key(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let not_found = || ApiError::not_found("Setup key not found");
    let id = Uuid::parse_str(&id).map_err(|_| not_found())?;
    let deleted = setup_key::Entity::delete_many()
        .filter(setup_key::Column::AccountId.eq(account))
        .filter(setup_key::Column::Id.eq(id))
        .exec(&state.db)
        .await?;
    if deleted.rows_affected == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// What `miggidns register` takes: `mgd1_` and, base64url without padding,
/// the gRPC URL, the CA's fingerprint and the setup key, as JSON in that
/// order.
pub fn join_token(url: &str, ca_fingerprint: &str, key: &str) -> String {
    #[derive(serde::Serialize)]
    struct Token<'a> {
        url: &'a str,
        ca: &'a str,
        key: &'a str,
    }
    let json = serde_json::to_vec(&Token {
        url,
        ca: ca_fingerprint,
        key,
    })
    .expect("strings serialize");
    format!("mgd1_{}", URL_SAFE_NO_PAD.encode(json))
}

/// The setup key in what `Register` got: a join token or the bare key.
pub fn setup_key_of(given: &str) -> Result<String, String> {
    let Some(rest) = given.trim().strip_prefix("mgd1_") else {
        return Ok(given.to_string());
    };
    #[derive(Deserialize)]
    struct Token {
        #[serde(default)]
        key: String,
    }
    let json = URL_SAFE_NO_PAD
        .decode(rest)
        .map_err(|e| format!("join token: {e}"))?;
    let token: Token = serde_json::from_slice(&json).map_err(|e| format!("join token: {e}"))?;
    if token.key.is_empty() {
        return Err("join token: no setup key".into());
    }
    Ok(token.key)
}

/// Makes `node` in the pool of setup key `key`, if the key is valid (not
/// expired, its limit not reached), and counts the use. The caller fills
/// in the node's id, name and certificate serial, and runs it in a
/// transaction. A node of an account's pool counts for the account: its row
/// is locked first, as for every change of the account, then the key.
pub async fn register(
    db: &impl ConnectionTrait,
    key: &str,
    id: &str,
    name: &str,
    cert_serial: &str,
) -> Result<(), String> {
    let owner_sql = "SELECT p.owner_account_id FROM setup_keys k
         LEFT JOIN pools p ON p.id = k.pool_id WHERE k.key::text = $1";
    let owner: Option<String> = match db
        .query_one_raw(statement(owner_sql, [key.to_lowercase().into()]))
        .await
        .map_err(|e| e.to_string())?
    {
        Some(row) => row
            .try_get("", "owner_account_id")
            .map_err(|e| e.to_string())?,
        None => None,
    };
    if let Some(account) = &owner {
        usage::lock_account(db, account)
            .await
            .map_err(|e| e.to_string())?;
    }
    let row = db
        .query_one_raw(statement(
            "SELECT k.pool_id, k.expires_at, k.\"limit\", k.usage, k.account_id,
                 p.owner_account_id
             FROM setup_keys k LEFT JOIN pools p ON p.id = k.pool_id
             WHERE k.key::text = $1 FOR UPDATE OF k",
            [key.to_lowercase().into()],
        ))
        .await
        .map_err(|e| e.to_string())?
        .ok_or("unknown setup key")?;
    let pool: String = row.try_get("", "pool_id").map_err(|e| e.to_string())?;
    let counted: Option<String> = row
        .try_get("", "owner_account_id")
        .map_err(|e| e.to_string())?;
    let key_account: Option<String> = row.try_get("", "account_id").map_err(|e| e.to_string())?;
    // Another account's now (its pool changed hands meanwhile): that
    // account's row is not locked. And a key registers only into a pool of
    // whoever made it: an account's key never into the instance's pools
    // (one left behind by a promotion, say), nor the instance's into an
    // account's.
    if (counted.is_some() && counted != owner) || key_account != counted {
        return Err("the setup key's pool changed hands meanwhile".into());
    }
    let expires: OffsetDateTime = row.try_get("", "expires_at").map_err(|e| e.to_string())?;
    let limit: Option<i64> = row.try_get("", "limit").map_err(|e| e.to_string())?;
    let usage: i64 = row.try_get("", "usage").map_err(|e| e.to_string())?;
    let now = now_micros();
    if now > expires || limit.is_some_and(|l| l > 0 && usage >= l) {
        return Err("setup key not valid".into());
    }
    // The account's standing (billing): no new node while paused or beyond
    // its own-node limit. Counted under the account's row lock.
    if let Some(account) = &counted {
        let nodes: i64 = db
            .query_one_raw(statement(
                "SELECT count(*) AS n FROM nodes n JOIN pools p ON p.id = n.pool_id
                 WHERE p.owner_account_id = $1",
                [account.as_str().into()],
            ))
            .await
            .map_err(|e| e.to_string())?
            .map(|row| row.try_get::<i64>("", "n"))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or(0);
        crate::standing::check_nodes(db, account, u64::try_from(nodes).unwrap_or(0) + 1).await?;
    }
    for (sql, values) in [
        (
            "UPDATE setup_keys SET usage = usage + 1, last_used = $2, updated_at = $2
             WHERE key::text = $1",
            vec![key.to_lowercase().into(), now.into()],
        ),
        (
            "INSERT INTO nodes (id, name, pool_id, cert_serial, prev_cert_serial, last_seen,
                 synced_seq, location, stats_minute, created_at, updated_at)
             VALUES ($1, $2, $3, $4, '', $5, 0, '', 0, $6, $6)",
            vec![
                id.into(),
                name.into(),
                pool.into(),
                cert_serial.into(),
                never().into(),
                now.into(),
            ],
        ),
    ] {
        db.execute_raw(sea_orm::Statement::from_sql_and_values(
            sea_orm::DbBackend::Postgres,
            sql,
            values,
        ))
        .await
        .map_err(|e| e.to_string())?;
    }
    if let Some(account) = &counted {
        usage::log_change(db, account, Cause::NodeRegister)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_tokens_round_trip() {
        let token = join_token("https://cp.example:50051", &"ab".repeat(32), "the-key");
        assert!(token.starts_with("mgd1_"));
        let json = URL_SAFE_NO_PAD.decode(&token[5..]).unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            format!(
                r#"{{"url":"https://cp.example:50051","ca":"{}","key":"the-key"}}"#,
                "ab".repeat(32)
            )
        );
        assert_eq!(setup_key_of(&token).unwrap(), "the-key");
        assert_eq!(setup_key_of("bare-key").unwrap(), "bare-key");
        assert!(setup_key_of("mgd1_!!").is_err());
    }
}
