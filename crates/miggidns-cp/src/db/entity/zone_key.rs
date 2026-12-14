use sea_orm::entity::prelude::*;

/// A DNSSEC key of a zone. A KSK stays in the control plane and signs the
/// apex DNSKEY, CDS and CDNSKEY RRsets; nodes get the ZSK and sign
/// everything else with it.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "zone_keys")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub zone_id: String,
    /// [`KSK`] or [`ZSK`].
    pub role: String,
    /// [`PUBLISHED`], [`ACTIVE`] or [`RETIRED`].
    pub state: String,
    pub algorithm: i16,
    pub flags: i32,
    pub tag: i32,
    /// The DNSKEY public key field.
    pub public_key: Vec<u8>,
    /// Sealed with the master key ([`crate::sealer`]), bound to
    /// [`Model::seal_context`].
    pub private_key: Vec<u8>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub updated_at: Option<TimeDateTimeWithTimeZone>,
    /// When the key entered its state.
    pub state_since: TimeDateTimeWithTimeZone,
    /// When every online node of the zone's pools was first seen with a
    /// key set that has the key in its state; rollover steps count their
    /// waits from it.
    pub propagated_at: Option<TimeDateTimeWithTimeZone>,
}

pub const KSK: &str = "ksk";
pub const ZSK: &str = "zsk";

/// In the DNSKEY RRset only, ahead of signing (RFC 7583, simplified).
pub const PUBLISHED: &str = "published";
/// In the DNSKEY RRset and signing.
pub const ACTIVE: &str = "active";
/// No longer signing, still in the DNSKEY RRset until the signatures it
/// made are out of caches.
pub const RETIRED: &str = "retired";

impl Model {
    /// What the private key is bound to when sealed.
    pub fn seal_context(&self) -> String {
        seal_context(&self.zone_id, &self.id)
    }
}

pub fn seal_context(zone: &str, key: &str) -> String {
    format!("{zone}/{key}")
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
