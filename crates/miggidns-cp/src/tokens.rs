//! API tokens: an account's (`/accounts/{account}/tokens`, admin scope)
//! and the instance's (`/instance/tokens`, instance only). A secret is
//! shown once, when its token is made.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{ApiToken, CreatedApiToken, NewApiToken, NewInstanceToken, TokenScope};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody, check_name},
    auth::{self, Principal},
    changelog,
    db::entity::api_token,
};

/// `GET /accounts/{account}/tokens`.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<ApiToken>>, ApiError> {
    accounts::find(&state.db, &principal, &account, TokenScope::Admin).await?;
    let rows = api_token::Entity::find()
        .filter(api_token::Column::AccountId.eq(account))
        .order_by_asc(api_token::Column::CreatedAt)
        .order_by_asc(api_token::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(auth::token_json).collect()))
}

/// `POST /accounts/{account}/tokens`.
pub async fn create(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    JsonBody(body): JsonBody<NewApiToken>,
) -> Result<(StatusCode, Json<CreatedApiToken>), ApiError> {
    accounts::find(&state.db, &principal, &account, TokenScope::Admin).await?;
    let name = check_name(&body.name, "The token name")?;
    // As a change of the account: one being deleted meanwhile is a 404.
    let owner = account.clone();
    let created = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let created = auth::create_token(tx, Some(owner), name, body.scope).await?;
            Ok((created, None))
        })
    })
    .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `DELETE /accounts/{account}/tokens/{id}`.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, TokenScope::Admin).await?;
    let deleted = api_token::Entity::delete_many()
        .filter(api_token::Column::Id.eq(id))
        .filter(api_token::Column::AccountId.eq(account))
        .exec(&state.db)
        .await?;
    if deleted.rows_affected == 0 {
        return Err(ApiError::not_found("Token not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /instance/tokens`.
pub async fn list_instance(
    principal: Principal,
    State(state): State<AppState>,
) -> Result<Json<Vec<ApiToken>>, ApiError> {
    principal.instance_only()?;
    let rows = api_token::Entity::find()
        .filter(api_token::Column::AccountId.is_null())
        .order_by_asc(api_token::Column::CreatedAt)
        .order_by_asc(api_token::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(auth::token_json).collect()))
}

/// `POST /instance/tokens`.
pub async fn create_instance(
    principal: Principal,
    State(state): State<AppState>,
    JsonBody(body): JsonBody<NewInstanceToken>,
) -> Result<(StatusCode, Json<CreatedApiToken>), ApiError> {
    principal.instance_only()?;
    let name = check_name(&body.name, "The token name")?;
    let created = auth::create_token(&state.db, None, name, TokenScope::Admin).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `DELETE /instance/tokens/{id}`.
pub async fn delete_instance(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    principal.instance_only()?;
    let deleted = api_token::Entity::delete_many()
        .filter(api_token::Column::Id.eq(id))
        .filter(api_token::Column::AccountId.is_null())
        .exec(&state.db)
        .await?;
    if deleted.rows_affected == 0 {
        return Err(ApiError::not_found("Token not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}
