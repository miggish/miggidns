use sea_orm::entity::prelude::*;

/// An API token: `scope` in `account_id`, or an instance admin token
/// (`account_id` NULL, scope `admin`). Only the SHA-256 of its secret is
/// kept.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "api_tokens")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub name: String,
    pub account_id: Option<String>,
    pub scope: String,
    pub secret_sha256: Vec<u8>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub last_used_at: Option<TimeDateTimeWithTimeZone>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
