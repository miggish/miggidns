//! Who calls: an API token. The control plane knows no users.
//!
//! `Authorization: Bearer miggidns_<id>_<secret>`: an account's token with its
//! scope, or an instance admin token (a platform's gateway has one).

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, request::Parts},
};
use miggidns_api::types::{ApiToken, CreatedApiToken, TokenScope};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set, prelude::Expr,
};
use time::{Duration, OffsetDateTime};

use crate::{
    api::{ApiError, AppState},
    db::entity::api_token,
    ids,
};

/// Prefix of every API token.
pub const TOKEN_PREFIX: &str = "miggidns_";
/// How stale `last_used_at` may get before a request writes it again.
const LAST_USED_PRECISION: Duration = Duration::minutes(1);

/// The caller, as far as the control plane cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    /// Everything: every account and the instance (an instance admin token).
    Instance,
    /// `scope` in one account.
    Account { id: String, scope: TokenScope },
}

impl Principal {
    /// Whether it may do what needs `need` in `account`.
    pub fn may(&self, account: &str, need: TokenScope) -> bool {
        match self {
            Principal::Instance => true,
            Principal::Account { id, scope } => id == account && *scope >= need,
        }
    }

    /// A 403 unless it is the instance's.
    pub fn instance_only(&self) -> Result<(), ApiError> {
        match self {
            Principal::Instance => Ok(()),
            Principal::Account { .. } => Err(ApiError::forbidden()),
        }
    }
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Some(token) = bearer(&parts.headers) else {
            return Err(ApiError::unauthorized());
        };
        token_principal(state, token).await
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

/// The header that names who made a change, as the caller knows them (a
/// platform's gateway sends its user or token id): an opaque string the
/// control plane stores in the audit log ([`crate::audit`]) and never reads.
pub const ACTOR_HEADER: &str = "x-miggidns-actor";

/// The longest actor, in bytes.
pub const MAX_ACTOR_BYTES: usize = 256;

/// The request's actor ([`ACTOR_HEADER`]): `None` without one or an empty
/// one; a 400 for one that is given twice, is longer than
/// [`MAX_ACTOR_BYTES`], is not UTF-8 or has a control character.
pub fn actor(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(ACTOR_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::bad_request(format!(
            "{ACTOR_HEADER} must be given at most once"
        )));
    }
    let bytes = value.as_bytes();
    if bytes.len() > MAX_ACTOR_BYTES {
        return Err(ApiError::bad_request(format!(
            "{ACTOR_HEADER} must have at most {MAX_ACTOR_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ApiError::bad_request(format!("{ACTOR_HEADER} must be UTF-8")))?;
    if text.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "{ACTOR_HEADER} must not contain control characters"
        )));
    }
    Ok((!text.is_empty()).then(|| text.to_string()))
}

/// The id of the API token the request carries, if it has a token's
/// shape. Only checked once [`Principal`] took the request: then it is the
/// token's that made the call.
pub fn token_id(headers: &HeaderMap) -> Option<String> {
    split_token(bearer(headers)?).map(|(id, _)| id.to_string())
}

/// The token's id and secret, if `token` has the shape
/// `miggidns_<16 hex>_<64 hex>`.
fn split_token(token: &str) -> Option<(&str, &str)> {
    let (id, secret) = token.strip_prefix(TOKEN_PREFIX)?.split_once('_')?;
    let hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    (hex(id, 16) && hex(secret, 64)).then_some((id, secret))
}

async fn token_principal(state: &AppState, token: &str) -> Result<Principal, ApiError> {
    let Some((id, secret)) = split_token(token) else {
        return Err(ApiError::unauthorized());
    };
    let Some(row) = api_token::Entity::find_by_id(id).one(&state.db).await? else {
        return Err(ApiError::unauthorized());
    };
    if !constant_time_eq(&sha256(secret.as_bytes()), &row.secret_sha256) {
        return Err(ApiError::unauthorized());
    }
    let now = OffsetDateTime::now_utc();
    if row
        .last_used_at
        .is_none_or(|used| now - used > LAST_USED_PRECISION)
    {
        api_token::Entity::update_many()
            .col_expr(api_token::Column::LastUsedAt, Expr::value(now))
            .filter(api_token::Column::Id.eq(id))
            .exec(&state.db)
            .await?;
    }
    let scope: TokenScope = row.scope.parse().map_err(|e: String| {
        tracing::error!(token = id, "api_tokens.scope: {e}");
        ApiError::unauthorized()
    })?;
    Ok(match row.account_id {
        None => Principal::Instance,
        Some(account) => Principal::Account { id: account, scope },
    })
}

/// Makes a token: of `account` with `scope`, or an instance admin token
/// (`account` `None`, scope admin).
pub async fn create_token(
    db: &impl ConnectionTrait,
    account: Option<String>,
    name: String,
    scope: TokenScope,
) -> Result<CreatedApiToken, sea_orm::DbErr> {
    let id = ids::hex(&ids::random_bytes::<8>());
    let secret = ids::hex(&ids::random_bytes::<32>());
    let created_at = now_micros();
    let row = api_token::ActiveModel {
        id: Set(id.clone()),
        name: Set(name),
        account_id: Set(account),
        scope: Set(scope.as_str().to_string()),
        secret_sha256: Set(sha256(secret.as_bytes()).to_vec()),
        created_at: Set(created_at),
        last_used_at: Set(None),
    }
    .insert(db)
    .await?;
    Ok(CreatedApiToken {
        token: token_json(row),
        secret: format!("{TOKEN_PREFIX}{id}_{secret}"),
    })
}

/// A token as the API shows it: never its secret.
pub fn token_json(row: api_token::Model) -> ApiToken {
    ApiToken {
        scope: row.scope.parse().unwrap_or(TokenScope::Read),
        id: row.id,
        name: row.name,
        account_id: row.account_id,
        created_at: row.created_at,
        last_used_at: row.last_used_at,
    }
}

/// Now, to the microsecond Postgres keeps: an answer and a later read of
/// the same row agree.
pub fn now_micros() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(now.nanosecond() / 1000 * 1000)
        .expect("valid nanosecond")
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    digest.as_ref().try_into().expect("32 bytes")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_shape() {
        let id = "0123456789abcdef";
        let secret = "ab".repeat(32);
        let token = format!("miggidns_{id}_{secret}");
        assert_eq!(split_token(&token), Some((id, secret.as_str())));
        for bad in [
            format!("other_{id}_{secret}"),
            format!("miggidns_{id}{secret}"),
            format!("miggidns_{}_{secret}", id.to_uppercase()),
            format!("miggidns_{id}_{secret}0"),
            format!("miggidns_{id}x_{secret}"),
        ] {
            assert_eq!(split_token(&bad), None, "{bad}");
        }
    }

    #[test]
    fn actors() {
        use axum::http::HeaderValue;
        let with = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(ACTOR_HEADER, HeaderValue::from_bytes(v).unwrap());
            }
            actor(&h)
        };
        assert_eq!(actor(&HeaderMap::new()).unwrap(), None);
        assert_eq!(with(&[b""]).unwrap(), None);
        assert_eq!(
            with(&[b"user:42 (me@example.com)"]).unwrap().as_deref(),
            Some("user:42 (me@example.com)")
        );
        assert_eq!(with(&["Zoë".as_bytes()]).unwrap().as_deref(), Some("Zoë"));
        let long = "a".repeat(MAX_ACTOR_BYTES);
        assert_eq!(with(&[long.as_bytes()]).unwrap(), Some(long.clone()));
        for bad in [
            vec![format!("{long}a").into_bytes()],
            vec![b"a\tb".to_vec()],
            // C1 controls (U+0080 to U+009F) are no text either.
            vec!["a\u{85}b".as_bytes().to_vec()],
            vec![vec![b'a', 0xff]],
            vec![b"a".to_vec(), b"b".to_vec()],
        ] {
            let values: Vec<&[u8]> = bad.iter().map(Vec::as_slice).collect();
            let err = with(&values).unwrap_err();
            assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST, "{bad:?}");
        }
    }

    #[test]
    fn token_ids() {
        let mut h = HeaderMap::new();
        assert_eq!(token_id(&h), None);
        let token = format!("Bearer miggidns_0123456789abcdef_{}", "ab".repeat(32));
        h.insert(axum::http::header::AUTHORIZATION, token.parse().unwrap());
        assert_eq!(token_id(&h).as_deref(), Some("0123456789abcdef"));
        h.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer session".parse().unwrap(),
        );
        assert_eq!(token_id(&h), None);
    }

    #[test]
    fn scopes_include_the_lower_ones() {
        let p = Principal::Account {
            id: "a".into(),
            scope: TokenScope::Write,
        };
        assert!(p.may("a", TokenScope::Read));
        assert!(p.may("a", TokenScope::Write));
        assert!(!p.may("a", TokenScope::Admin));
        assert!(!p.may("b", TokenScope::Read));
        assert!(Principal::Instance.may("b", TokenScope::Admin));
    }
}
