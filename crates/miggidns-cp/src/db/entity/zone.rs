use sea_orm::entity::prelude::*;

/// A zone of an account, with its DNSSEC state and what its parent was
/// last seen to publish (see [`crate::dnssec`]).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "zones")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub serial: i64,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
    /// The algorithm the zone is signed with; 0: unsigned.
    pub dnssec_algorithm: i16,
    /// The zone's current key set: the Unix nanoseconds of its last
    /// change, 0 while the zone has no keys.
    pub keys_version: i64,
    /// Set while DNSSEC is being turned off: the zone stays signed and
    /// publishes CDS/CDNSKEY delete records until the DS has left the
    /// parent and its TTL has passed.
    pub dnssec_removing_since: Option<TimeDateTimeWithTimeZone>,
    /// `` (not looked up, or the last lookup failed: `ds_error`),
    /// `absent`, `valid` or `mismatch`.
    pub ds_state: String,
    pub ds_checked_at: Option<TimeDateTimeWithTimeZone>,
    pub ds_error: String,
    /// The largest TTL the parent was seen to give the DS; 0: no DS seen.
    pub ds_ttl: i64,
    /// When the DS was first seen gone after it was there.
    pub ds_absent_since: Option<TimeDateTimeWithTimeZone>,
    /// [`PRIMARY`] or [`SECONDARY`] (its records come by zone transfer,
    /// [`crate::secondary`]).
    pub kind: String,
}

/// The kinds of zones, as `kind` holds them.
pub const PRIMARY: &str = "primary";
pub const SECONDARY: &str = "secondary";

impl Model {
    /// Whether its records come by zone transfer: they are read-only.
    pub fn is_secondary(&self) -> bool {
        self.kind == SECONDARY
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
