use sea_orm::entity::prelude::*;

/// A setup key: lets nodes register into `pool_id`. `key` is the secret
/// (shown once), `id` names it in the API. `account_id` NULL: a key of an
/// instance pool.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "setup_keys")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: Uuid,
    pub id: Uuid,
    pub name: String,
    pub account_id: Option<String>,
    pub pool_id: String,
    pub expires_at: TimeDateTimeWithTimeZone,
    pub limit: Option<i64>,
    pub usage: i64,
    pub last_used: Option<TimeDateTimeWithTimeZone>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
