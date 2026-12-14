//! `/accounts/{account}/tsig-keys`: the keys DNS clients (Stalwart, certbot,
//! lego, nsupdate) sign RFC 2136 dynamic updates with ([`crate::dnsupdate`]).
//!
//! A key's DNS name is generated and unique across accounts: an update
//! names a zone, and zone names are unique only within an account, so the
//! key decides whose zone it is. Its secret is shown once, when it is made;
//! checking a signature needs it in the clear, so it cannot be stored
//! hashed.
//!
//! Keys also sign zone transfers: a secondary zone's requests to its
//! primaries, and transfers others take from the nodes. A key in use there
//! cannot be deleted (409) until those settings name another. A key made
//! with `zones: []` is transfer-only: it may update no zone (an update
//! signed with it is NOTAUTH, as for any zone a key does not cover), so it
//! can be handed to a third party's secondary without granting more.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::Engine;
use miggidns_api::types::{CreatedTsigKey, TsigKey};
use sea_orm::{ConnectionTrait, QueryResult};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, statement},
    ids,
    zones::zone_by_name,
};
use miggidns_api::types::TokenScope::{Read, Write};

/// The HMACs a key can use, by their DNS names. SHA-1 and MD5 are left out
/// (RFC 8945 6); hmac-sha256 is what Stalwart, certbot and lego use.
pub const ALGORITHMS: [&str; 3] = ["hmac-sha256.", "hmac-sha384.", "hmac-sha512."];

/// The algorithm of a key made without one.
const DEFAULT_ALGORITHM: &str = "hmac-sha256.";

/// The domain generated key names live under. It is never resolved: a key
/// name only has to be a DNS name that is unique.
const KEY_DOMAIN: &str = ".tsig.miggidns.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewKey {
    #[serde(default)]
    name: String,
    /// With or without the trailing dot, in any case; empty: the default.
    #[serde(default)]
    algorithm: String,
    /// Names of the account's zones the key may change; `[]`: none, a key
    /// that only signs zone transfers. Required.
    #[serde(default)]
    zones: Option<Vec<String>>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

/// `GET /accounts/{account}/tsig-keys`, oldest first, without secrets.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<TsigKey>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let rows = state
        .db
        .query_all_raw(statement(
            &format!("{SELECT} WHERE account_id = $1 ORDER BY created_at, id"),
            [account.into()],
        ))
        .await?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        keys.push(key_json(&state.db, &row).await?);
    }
    Ok(Json(keys))
}

/// `POST /accounts/{account}/tsig-keys`: the key with its secret, which is
/// not shown again.
pub async fn create(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    origin: Origin,
    JsonBody(body): JsonBody<NewKey>,
) -> Result<(StatusCode, Json<CreatedTsigKey>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    if body.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }
    let algorithm = if body.algorithm.is_empty() {
        DEFAULT_ALGORITHM.to_string()
    } else {
        format!(
            "{}.",
            body.algorithm
                .strip_suffix('.')
                .unwrap_or(&body.algorithm)
                .to_lowercase()
        )
    };
    if !ALGORITHMS.contains(&algorithm.as_str()) {
        return Err(ApiError::bad_request(format!(
            "algorithm {} is not supported; use hmac-sha256, hmac-sha384 or hmac-sha512",
            body.algorithm
        )));
    }
    // `[]`: a key that only signs zone transfers. Left out is a mistake
    // more likely than a wish (and was a 400 before such keys).
    let Some(wanted) = body.zones else {
        return Err(ApiError::bad_request(
            "zones is required: the zones the key may update, or [] for a key that only \
             signs zone transfers",
        ));
    };
    if body
        .expires_at
        .is_some_and(|at| at <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::bad_request("expiresAt is in the past"));
    }

    let id = new_uuid();
    let key_name = format!("k-{}{KEY_DOMAIN}", &id.replace('-', "")[..16]);
    let secret = base64::engine::general_purpose::STANDARD.encode(ids::random_bytes::<32>());
    let expires_at = body.expires_at.map(micros);
    let created_at = now_micros();

    // As a change of the account: its zones (or the account) cannot go
    // between their lookup and the insert.
    let zones = {
        let (account, id, name) = (account.clone(), id.clone(), body.name.clone());
        let (key_name, algorithm, secret) = (key_name.clone(), algorithm.clone(), secret.clone());
        changelog::change(&state.db, &state.wakes, &account.clone(), move |tx| {
            Box::pin(async move {
                let mut zones: Vec<(String, String)> = Vec::new();
                for given in &wanted {
                    let name = given.strip_suffix('.').unwrap_or(given).to_lowercase();
                    let zone =
                        zone_by_name(tx, &account, &name)
                            .await
                            .map_err(|e| match e.status {
                                StatusCode::NOT_FOUND => {
                                    ApiError::bad_request(format!("zone {given} not found"))
                                }
                                _ => e,
                            })?;
                    if !zones.iter().any(|(id, _)| *id == zone.id) {
                        zones.push((zone.id, zone.name));
                    }
                }
                tx.execute_raw(statement(
                    "INSERT INTO tsig_keys (id, name, key_name, algorithm, secret, account_id,
                         expires_at, created_at, updated_at)
                     VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $8)",
                    [
                        id.clone().into(),
                        name.clone().into(),
                        key_name.clone().into(),
                        algorithm.clone().into(),
                        secret.into(),
                        account.clone().into(),
                        expires_at.into(),
                        created_at.into(),
                    ],
                ))
                .await?;
                for (zone, _) in &zones {
                    tx.execute_raw(statement(
                        "INSERT INTO tsig_key_zones (tsig_key_id, zone_id) VALUES ($1::uuid, $2)",
                        [id.clone().into(), zone.clone().into()],
                    ))
                    .await?;
                }
                let names: Vec<&str> = zones.iter().map(|(_, name)| name.as_str()).collect();
                let changes = serde_json::json!({
                    "id": id,
                    "name": name,
                    "keyName": shown(&key_name),
                    "algorithm": shown(&algorithm),
                    "zones": names,
                    "expiresAt": expires_at.and_then(|at| at.format(&Rfc3339).ok()),
                });
                let entry = audit::Entry {
                    account: &account,
                    zone: None,
                    origin: &origin,
                    action: action::TSIG_KEY_CREATE,
                    changes,
                };
                audit::record(tx, &entry).await?;
                Ok((zones, None))
            })
        })
        .await?
    };

    Ok((
        StatusCode::CREATED,
        Json(CreatedTsigKey {
            key: TsigKey {
                id,
                name: body.name,
                key_name: shown(&key_name),
                algorithm: shown(&algorithm),
                zones: zones.into_iter().map(|(_, name)| name).collect(),
                expires_at,
                last_used: None,
                created_at,
            },
            secret,
        }),
    ))
}

/// `GET /accounts/{account}/tsig-keys/{id}`, without its secret.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<Json<TsigKey>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let id = uuid_text(&id).ok_or_else(not_found)?;
    let row = state
        .db
        .query_one_raw(statement(
            &format!("{SELECT} WHERE account_id = $1 AND id = $2::uuid"),
            [account.into(), id.into()],
        ))
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(key_json(&state.db, &row).await?))
}

/// `DELETE /accounts/{account}/tsig-keys/{id}`: updates signed with it are
/// refused from then on.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let id = uuid_text(&id).ok_or_else(not_found)?;
    let owner = account.clone();
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            // A key zone transfers use is not deleted from under them: the
            // settings name the key, and a transfer without it would fail
            // (or, outbound, go unsigned). Change those settings first.
            if let Some(zone) = used_for_transfers(tx, &owner, &id).await? {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "TSIG key is in use for zone transfers of zone {zone}; \
                         change the zone's transfer or secondary settings first"
                    ),
                ));
            }
            // The zone links first: they reference the key.
            tx.execute_raw(statement(
                "DELETE FROM tsig_key_zones WHERE tsig_key_id IN
                     (SELECT id FROM tsig_keys WHERE account_id = $1 AND id = $2::uuid)",
                [owner.clone().into(), id.clone().into()],
            ))
            .await?;
            let deleted = tx
                .query_one_raw(statement(
                    "DELETE FROM tsig_keys WHERE account_id = $1 AND id = $2::uuid
                     RETURNING key_name",
                    [owner.clone().into(), id.clone().into()],
                ))
                .await?
                .ok_or_else(not_found)?;
            let key_name: String = deleted.try_get("", "key_name")?;
            let entry = audit::Entry {
                account: &owner,
                zone: None,
                origin: &origin,
                action: action::TSIG_KEY_DELETE,
                changes: serde_json::json!({ "id": id, "keyName": shown(&key_name) }),
            };
            audit::record(tx, &entry).await?;
            Ok(((), None))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn not_found() -> ApiError {
    ApiError::not_found("TSIG key not found")
}

/// The name of a zone whose transfer settings (outbound, or a secondary
/// zone's primaries) use the account's key `id`, if any.
async fn used_for_transfers(
    db: &impl ConnectionTrait,
    account: &str,
    id: &str,
) -> Result<Option<String>, ApiError> {
    let row = db
        .query_one_raw(statement(
            "SELECT z.name FROM zones z WHERE z.account_id = $1 AND z.id IN (
                 SELECT zone_id FROM zone_transfers WHERE tsig_key_id = $2::uuid
                 UNION SELECT zone_id FROM zone_secondaries WHERE tsig_key_id = $2::uuid)
             ORDER BY z.name LIMIT 1",
            [account.into(), id.into()],
        ))
        .await?;
    Ok(row.map(|r| r.try_get("", "name")).transpose()?)
}

/// A key as zone transfers use it: to sign requests to a secondary zone's
/// primaries, or the key transfers from the nodes must be signed with.
#[derive(Clone)]
pub struct TransferKey {
    pub id: String,
    /// As stored: lower case, trailing dot.
    pub key_name: String,
    /// As stored, e.g. "hmac-sha256.".
    pub algorithm: String,
    /// The raw secret.
    pub secret: Vec<u8>,
    pub expires_at: Option<OffsetDateTime>,
}

impl TransferKey {
    /// Whether it may be used at `now`.
    pub fn valid_at(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_none_or(|at| at > now)
    }

    /// The key as the DNS code signs with it.
    pub fn tsig(&self) -> Result<miggidns_dns::tsig::Key, String> {
        miggidns_dns::tsig::Key::new(&self.key_name, &self.algorithm, self.secret.clone())
    }
}

/// The account's key `id` (a UUID in any spelling [`uuid_text`] takes),
/// with its secret; `None` if the account has none such.
pub async fn transfer_key(
    db: &impl ConnectionTrait,
    account: &str,
    id: &str,
) -> Result<Option<TransferKey>, ApiError> {
    let Some(id) = uuid_text(id) else {
        return Ok(None);
    };
    let row = db
        .query_one_raw(statement(
            "SELECT id::text AS id, key_name, algorithm, secret, expires_at FROM tsig_keys
             WHERE account_id = $1 AND id = $2::uuid",
            [account.into(), id.clone().into()],
        ))
        .await?;
    let Some(row) = row else { return Ok(None) };
    let secret: String = row.try_get("", "secret")?;
    let secret = base64::engine::general_purpose::STANDARD
        .decode(secret.as_bytes())
        .map_err(|e| {
            tracing::error!(key = %id, "stored TSIG secret is not base64: {e}");
            ApiError::internal()
        })?;
    Ok(Some(TransferKey {
        id: row.try_get("", "id")?,
        key_name: row.try_get("", "key_name")?,
        algorithm: row.try_get("", "algorithm")?,
        secret,
        expires_at: row.try_get("", "expires_at")?,
    }))
}

/// [`transfer_key`] for a setting `what` names: a 400 if the account has
/// no such key or it expired.
pub async fn setting_key(
    db: &impl ConnectionTrait,
    account: &str,
    id: &str,
    what: &str,
) -> Result<TransferKey, ApiError> {
    let key = transfer_key(db, account, id)
        .await?
        .ok_or_else(|| ApiError::bad_request(format!("{what}: TSIG key {id:?} not found")))?;
    if !key.valid_at(OffsetDateTime::now_utc()) {
        return Err(ApiError::bad_request(format!(
            "{what}: TSIG key {id:?} has expired"
        )));
    }
    Ok(key)
}

const SELECT: &str = "SELECT id::text AS id, name, key_name, algorithm, expires_at, last_used,
    created_at FROM tsig_keys";

async fn key_json(db: &impl ConnectionTrait, row: &QueryResult) -> Result<TsigKey, ApiError> {
    let id: String = row.try_get("", "id")?;
    let zones = db
        .query_all_raw(statement(
            "SELECT z.name FROM tsig_key_zones k JOIN zones z ON z.id = k.zone_id
             WHERE k.tsig_key_id = $1::uuid ORDER BY z.name",
            [id.clone().into()],
        ))
        .await?
        .iter()
        .map(|r| r.try_get("", "name"))
        .collect::<Result<_, _>>()?;
    Ok(TsigKey {
        id,
        name: row.try_get("", "name")?,
        key_name: shown(&row.try_get::<String>("", "key_name")?),
        algorithm: shown(&row.try_get::<String>("", "algorithm")?),
        zones,
        expires_at: row.try_get("", "expires_at")?,
        last_used: row.try_get("", "last_used")?,
        created_at: row.try_get("", "created_at")?,
    })
}

/// A key or algorithm name as clients' settings spell them: without the
/// trailing dot.
fn shown(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_string()
}

fn micros(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
        .expect("valid nanosecond")
}

/// A random (version 4) UUID, hyphenated in lower case.
fn new_uuid() -> String {
    let mut b: [u8; 16] = ids::random_bytes();
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h = ids::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// `s` as a hyphenated UUID, if it is one: hyphenated, plain hex, in braces
/// or as a URN.
fn uuid_text(s: &str) -> Option<String> {
    let s = s
        .strip_prefix("urn:uuid:")
        .or_else(|| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .unwrap_or(s);
    let hex: String = match s.len() {
        32 => s.to_string(),
        36 if [8, 13, 18, 23].iter().all(|&i| s.as_bytes()[i] == b'-') => s.replace('-', ""),
        _ => return None,
    };
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let h = hex.to_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids() {
        let u = new_uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"), "{u}");
        assert_eq!(uuid_text(&u).as_deref(), Some(u.as_str()));
        let plain = u.replace('-', "").to_uppercase();
        assert_eq!(uuid_text(&plain).as_deref(), Some(u.as_str()));
        assert_eq!(uuid_text(&format!("{{{u}}}")).as_deref(), Some(u.as_str()));
        assert_eq!(
            uuid_text(&format!("urn:uuid:{u}")).as_deref(),
            Some(u.as_str())
        );
        assert_eq!(uuid_text("not-a-uuid"), None);
        assert_eq!(uuid_text(&u.replace('a', "g")).is_none(), u.contains('a'));
    }
}
