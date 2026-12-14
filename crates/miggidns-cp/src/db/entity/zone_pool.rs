use sea_orm::entity::prelude::*;

/// A zone published to a pool. Only `active` rows reach the pool's nodes; a
/// shared pool serves each name for one zone only (idx_zone_pools_active).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "zone_pools")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub zone_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub pool_id: String,
    pub zone_name: String,
    pub state: String,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
}

/// The state of a zone that its pool's nodes serve.
pub const ACTIVE: &str = "active";
/// Taken off the pool's nodes for its account's standing (free tier); the
/// name stays reserved in the pool.
pub const SUSPENDED: &str = "suspended";

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
