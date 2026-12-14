use sea_orm::entity::prelude::*;

/// A record of a zone: `data` in the form the API takes and the nodes
/// serve.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "records")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub zone_id: String,
    pub name: String,
    #[sea_orm(column_name = "type")]
    pub rtype: i32,
    pub ttl: i64,
    pub data: String,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
    /// A/AAAA: the weight among the RRset's records; 0: none.
    pub weight: i32,
    /// A/AAAA: the health check that decides whether it is answered
    /// ([`crate::health`]); `None`: always.
    pub health_check_id: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
