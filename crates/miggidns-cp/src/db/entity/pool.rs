use sea_orm::entity::prelude::*;

/// A pool of nodes with its change log: an account's own
/// (`owner_account_id`) or the instance's (NULL).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pools")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub name: String,
    pub owner_account_id: Option<String>,
    pub log_seq: i64,
    pub log_hash: Option<Vec<u8>>,
    pub log_floor: i64,
    pub log_floor_hash: Option<Vec<u8>>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
    /// The name servers of the zones published to it: host names, lower
    /// case, without the trailing dot ([`crate::nameservers`]).
    pub nameservers: Vec<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
