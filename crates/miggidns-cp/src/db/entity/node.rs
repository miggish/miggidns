use sea_orm::entity::prelude::*;

/// A DNS node of a pool. `cert_serial` is its client certificate's serial;
/// `prev_cert_serial` the one it renewed with, still accepted so that a
/// renewal whose answer got lost does not lock it out.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "nodes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub name: String,
    pub last_seen: Option<TimeDateTimeWithTimeZone>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
    pub cert_serial: String,
    pub prev_cert_serial: String,
    pub synced_seq: i64,
    pub pool_id: String,
    pub location: String,
    pub stats_minute: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
