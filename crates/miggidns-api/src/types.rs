//! The JSON of the control plane's HTTP API.
//!
//! Each type matches what the control plane sends or reads, so that it
//! deserializes the control plane's answers and serializes back to the same
//! JSON. Times are RFC 3339 with up to nanoseconds; an `Option` time is
//! `null` while unset, never left out.
//!
//! Lists come back as JSON arrays; the client also takes `null` as an empty
//! list.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

/// A user, as `GET /user` returns it and as the owner of an [`Account`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// The user's id.
    pub id: String,
    /// The email address the user logs in with.
    pub email: String,
    /// The user's display name.
    pub name: String,
    /// Whether the user may manage the instance (shared pools, their nodes
    /// and setup keys).
    pub instance_admin: bool,
    /// When the user confirmed the email address; `None`: not yet.
    #[serde(with = "time::serde::rfc3339::option")]
    pub email_verified_at: Option<OffsetDateTime>,
    /// When the user was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the user was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// An account: the owner of zones, pools and nodes. Every member may do
/// everything in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// The account's id (an xid, e.g. `9m0000000000000000g0`).
    pub id: String,
    /// The account's name.
    pub name: String,
    /// When the account was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the account was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    /// The user who owns the account, as the gateway answers it; `None` from
    /// the control plane itself, which has no users (the gateway keeps them).
    #[serde(default)]
    pub owner: Option<User>,
    /// The head of the change log of the account's own pool, which its
    /// nodes' synced position is compared against. Always there from the
    /// control plane; `None` from a gateway that keeps the accounts itself
    /// (the head is on the account's pools there).
    #[serde(default)]
    pub log_seq: Option<u64>,
}

/// A zone of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Zone {
    /// The zone's id.
    pub id: String,
    /// The zone's name: lower case, without the trailing dot. Routes take
    /// it in any case, with or without the trailing dot.
    pub name: String,
    /// The SOA serial; every change to the zone's records raises it.
    pub serial: u32,
    /// The DNSSEC algorithm the zone is signed with (13 or 15); 0:
    /// unsigned.
    pub dnssec_algorithm: u8,
    /// When the zone was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the zone was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    /// Where its records come from. Left out for a primary zone, so that
    /// answers of control planes before secondary zones read the same.
    #[serde(default, skip_serializing_if = "ZoneKind::is_primary")]
    pub kind: ZoneKind,
    /// The name servers assigned to the zone: the names of the pools it is
    /// published to (shared pools first), lower case, without the trailing
    /// dot. These are the names to set at the registrar. Left out when empty,
    /// so that answers of control planes before pool name servers read the
    /// same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// Whether the zone is used with other DNS providers as well: its
    /// assigned name server NS records at the apex may then be changed or
    /// deleted; off (left out), they are read-only ([`Record::locked`]).
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_provider: bool,
}

/// The body of `PATCH /accounts/{account}/zones/{zone}`: the given fields
/// change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateZone {
    /// As [`Zone::multi_provider`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_provider: Option<bool>,
}

/// Where a zone's records come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZoneKind {
    /// Its records are made here: through the API, imports and RFC 2136
    /// updates.
    #[default]
    Primary,
    /// Its records are transferred (AXFR, IXFR) from the account's own
    /// primary servers ([`ZoneSecondary`]); they are read-only here.
    Secondary,
}

impl ZoneKind {
    /// The kind as the API writes it: `primary` or `secondary`.
    pub fn as_str(self) -> &'static str {
        match self {
            ZoneKind::Primary => "primary",
            ZoneKind::Secondary => "secondary",
        }
    }

    /// Whether it is [`ZoneKind::Primary`].
    pub fn is_primary(&self) -> bool {
        *self == ZoneKind::Primary
    }
}

/// The body of `POST /accounts/{account}/zones` for a secondary zone: its
/// records come from `primaries` by zone transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSecondaryZone {
    /// The zone's name, as in [`NewZone`].
    pub name: String,
    /// [`ZoneKind::Secondary`].
    pub kind: ZoneKind,
    /// The primary servers, as in [`SecondarySettings::primaries`].
    pub primaries: Vec<String>,
    /// As in [`SecondarySettings::primary_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_key: Option<String>,
}

/// The body of `PUT /accounts/{account}/zones/{zone}/secondary`: where a
/// secondary zone is transferred from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondarySettings {
    /// The primary servers, asked in this order: `192.0.2.1`,
    /// `192.0.2.1:5353`, `2001:db8::1` or `[2001:db8::1]:5353` (port 53
    /// unless given). Public unicast addresses only; 1 to 8 of them. Their
    /// addresses are also the ones the zone takes NOTIFY from.
    pub primaries: Vec<String>,
    /// The id of the account's TSIG key ([`TsigKey`]) that requests to the
    /// primaries are signed with, and their answers must be; `None`:
    /// unsigned.
    #[serde(default)]
    pub primary_key: Option<String>,
}

/// `GET /accounts/{account}/zones/{zone}/secondary`: where a secondary
/// zone is transferred from, and how its transfers go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneSecondary {
    /// As in [`SecondarySettings::primaries`], as stored (port 53 left
    /// out).
    #[serde(deserialize_with = "null_as_empty")]
    pub primaries: Vec<String>,
    /// As in [`SecondarySettings::primary_key`].
    pub primary_key: Option<String>,
    /// The serial of the primaries' zone the records are from; `None`:
    /// never transferred.
    pub primary_serial: Option<u32>,
    /// Seconds between checks of the primaries: the SOA refresh of the
    /// primaries' zone, within the control plane's bounds.
    pub refresh: u32,
    /// Seconds before a failed check is tried again (SOA retry, bounded).
    pub retry: u32,
    /// Seconds after the last successful check until the zone expires (SOA
    /// expire, bounded).
    pub expire: u32,
    /// When the primaries were last asked; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_check: Option<OffsetDateTime>,
    /// When a primary last answered with the zone (or that it is
    /// unchanged); `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success: Option<OffsetDateTime>,
    /// When the primaries are asked next.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_check: Option<OffsetDateTime>,
    /// When the zone expires unless a primary answers before; `None`: it
    /// never had data.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Whether the nodes answer SERVFAIL for the zone: it expired, or was
    /// never transferred.
    pub expired: bool,
    /// Why the last check failed; `None`: it did not.
    pub last_error: Option<String>,
}

/// The body of `PUT /accounts/{account}/zones/{zone}/transfers`: who may
/// transfer the zone from the nodes, and whom to tell about changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferSettings {
    /// The addresses and networks that may transfer the zone (AXFR, IXFR
    /// over TCP): `192.0.2.1`, `192.0.2.0/24`, `2001:db8::/48`. At most
    /// 32; networks no wider than /8 (IPv4) or /32 (IPv6).
    pub allow: Vec<String>,
    /// The id of the account's TSIG key every transfer must be signed with.
    pub key: String,
    /// Where to send NOTIFY after each change: `192.0.2.1` or
    /// `192.0.2.1:5353` (port 53 unless given), public unicast addresses
    /// only; at most 16. Empty: nobody.
    #[serde(default)]
    pub notify: Vec<String>,
}

/// `GET /accounts/{account}/zones/{zone}/transfers`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneTransfers {
    /// As in [`TransferSettings::allow`], as stored.
    #[serde(deserialize_with = "null_as_empty")]
    pub allow: Vec<String>,
    /// As in [`TransferSettings::key`].
    pub key: String,
    /// The key's DNS name ([`TsigKey::key_name`]).
    pub key_name: String,
    /// As in [`TransferSettings::notify`], as stored.
    #[serde(deserialize_with = "null_as_empty")]
    pub notify: Vec<String>,
    /// The zone serial the last NOTIFY was sent for; `None`: none yet.
    pub notified_serial: Option<u32>,
}

/// A record of a zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    /// The record's id.
    pub id: String,
    /// The owner name relative to the zone: `@` for the apex, `www`, or a
    /// fully qualified name with a trailing dot. Stored as given.
    pub name: String,
    /// The record type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// The TTL in seconds.
    pub ttl: u32,
    /// The record data in zone-file presentation format, e.g. `192.0.2.1`,
    /// `10 mail.example.com.` or `0 issue "letsencrypt.org"`.
    pub data: String,
    /// When the record was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the record was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    /// A and AAAA only: the record's weight in its RRset, 0 to 1000; 0:
    /// none (left out). When a record of the RRset has a weight, the nodes
    /// answer one of its healthy records, picked at random by weight.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub weight: u32,
    /// A and AAAA only: the id of the [`HealthCheck`] that decides whether
    /// the record is answered; `None` (left out): always. An RRset whose
    /// records all fail is answered whole (fail open). RRsets with weights
    /// or checks are answered with a TTL of at most 60 seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<String>,
    /// An NS record at the zone apex that carries one of the zone's assigned
    /// name servers ([`Zone::nameservers`]) while [`Zone::multi_provider`] is
    /// off: it cannot be changed or deleted (409). Left out when not.
    #[serde(default, skip_serializing_if = "is_false")]
    pub locked: bool,
}

/// A record type, as the API spells it (upper case).
///
/// The control plane takes only the upper-case names below and answers 400
/// for anything else; it never creates SOA records, but may list one.
/// [`RecordType::Other`] keeps a name this crate does not know, including
/// the empty name the control plane sends for a type it cannot name itself.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
    /// The A and AAAA records of another name, looked up when a query comes
    /// in (miggidns-specific, never on the wire).
    Alias,
    /// Certification authority authorization.
    Caa,
    /// Canonical name.
    Cname,
    /// HTTPS service binding.
    Https,
    /// Mail exchanger.
    Mx,
    /// Name server.
    Ns,
    /// Pointer.
    Ptr,
    /// Start of authority (built by the nodes; not accepted by the API).
    Soa,
    /// Service locator.
    Srv,
    /// SSH fingerprint.
    Sshfp,
    /// Service binding.
    Svcb,
    /// TLS association.
    Tlsa,
    /// Text.
    Txt,
    /// Any other name, kept as sent.
    Other(String),
}

impl RecordType {
    /// The type's name as the API spells it.
    pub fn as_str(&self) -> &str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Alias => "ALIAS",
            Self::Caa => "CAA",
            Self::Cname => "CNAME",
            Self::Https => "HTTPS",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Ptr => "PTR",
            Self::Soa => "SOA",
            Self::Srv => "SRV",
            Self::Sshfp => "SSHFP",
            Self::Svcb => "SVCB",
            Self::Tlsa => "TLSA",
            Self::Txt => "TXT",
            Self::Other(name) => name,
        }
    }
}

impl From<&str> for RecordType {
    /// Case-sensitive like the control plane: `"a"` is `Other("a")`.
    fn from(name: &str) -> Self {
        match name {
            "A" => Self::A,
            "AAAA" => Self::Aaaa,
            "ALIAS" => Self::Alias,
            "CAA" => Self::Caa,
            "CNAME" => Self::Cname,
            "HTTPS" => Self::Https,
            "MX" => Self::Mx,
            "NS" => Self::Ns,
            "PTR" => Self::Ptr,
            "SOA" => Self::Soa,
            "SRV" => Self::Srv,
            "SSHFP" => Self::Sshfp,
            "SVCB" => Self::Svcb,
            "TLSA" => Self::Tlsa,
            "TXT" => Self::Txt,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl From<String> for RecordType {
    fn from(name: String) -> Self {
        match Self::from(name.as_str()) {
            Self::Other(_) => Self::Other(name),
            known => known,
        }
    }
}

impl FromStr for RecordType {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for RecordType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RecordType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// The body of `POST /auth/login`.
///
/// The control plane answers 200 with no body; the session token comes in
/// the `authorization` cookie (`Set-Cookie`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    /// The user's email address.
    pub email: String,
    /// The user's password.
    pub password: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

/// What `GET /instance` tells anyone, logged in or not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceInfo {
    /// No user exists yet: the first one sets the instance up
    /// (`POST /instance/setup`).
    pub setup_required: bool,
    /// Anyone may sign up; otherwise only with an invite.
    pub registration_open: bool,
}

/// The body of `POST /instance/setup`: the first user, who becomes instance
/// admin, verified. It makes no account (`Client::create_account` does).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceSetup {
    /// The admin's email address.
    pub email: String,
    /// The admin's password.
    pub password: String,
    /// The admin's display name.
    pub name: String,
}

impl fmt::Debug for InstanceSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceSetup")
            .field("email", &self.email)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The instance's settings (`GET /instance/settings`, instance admins only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSettings {
    /// Anyone may sign up; otherwise only with an invite. A new instance is
    /// closed.
    pub registration_open: bool,
}

/// The body of `PATCH /instance/settings`: the settings to change. `None`
/// leaves one as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSettingsPatch {
    /// Open or close the sign-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_open: Option<bool>,
}

/// An invite to sign up, made by an instance admin. It works once, until it
/// expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    /// The invite's id.
    pub id: String,
    /// The only address that may use it, which then counts as verified;
    /// empty: anyone who has the link, who must then confirm the address.
    pub email: String,
    /// The admin who made it; absent once that user is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<User>,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// When someone signed up with it; `None`: still open.
    #[serde(with = "time::serde::rfc3339::option")]
    pub used_at: Option<OffsetDateTime>,
    /// Who signed up with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<User>,
}

/// The body of `POST /instance/invites`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewInvite {
    /// The address to mail the invite to, the only one that may use it;
    /// empty: a link only, for anyone who has it.
    pub email: String,
}

/// The answer to `POST /instance/invites`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedInvite {
    /// The new invite.
    pub invite: Invite,
    /// The sign-up link with the invite's token (`…/register?invite=…`);
    /// shown only now.
    pub link: String,
    /// The invite works, but mailing it failed: hand the link over another
    /// way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_error: Option<String>,
}

impl CreatedInvite {
    /// The invite's token from [`CreatedInvite::link`], as
    /// [`Register::invite`] takes it.
    pub fn token(&self) -> Option<&str> {
        let (_, query) = self.link.split_once('?')?;
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("invite="))
            .filter(|token| !token.is_empty())
    }
}

impl fmt::Debug for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInvite")
            .field("invite", &self.invite)
            .field("mail_error", &self.mail_error)
            .finish_non_exhaustive()
    }
}

/// What `POST /auth/invite` tells about an open invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCheck {
    /// The only address that may use it; empty: any.
    pub email: String,
    /// When it stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// The body of `POST /auth/register`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// The new user's email address; an invite with an address overrides
    /// it.
    pub email: String,
    /// The new user's password.
    pub password: String,
    /// The new user's display name.
    pub name: String,
    /// An invite's token ([`CreatedInvite::token`]); needed while sign-up is
    /// closed.
    pub invite: String,
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Register")
            .field("email", &self.email)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The answer to `POST /auth/register`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    /// The user may log in now (an invite mailed to the address); otherwise
    /// a confirmation link went out first.
    pub verified: bool,
}

/// The body of `POST /accounts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAccount {
    /// The account's name.
    pub name: String,
}

/// The body of `PUT /accounts/{id}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutAccount {
    /// The account's name; `None` leaves an existing account's name as it
    /// is, and a new account has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// A setup key: lets nodes register into the account's pool. The key itself
/// is a secret shown only once ([`CreatedSetupKey`]); lists show its first
/// eight characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupKey {
    /// The setup key's id (a UUID), which routes take.
    pub id: String,
    /// The key's first eight characters.
    pub key: String,
    /// The setup key's name.
    pub name: String,
    /// When it stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// How many nodes may register with it; 0: any number.
    pub limit: u32,
    /// How many nodes registered with it.
    pub usage: u32,
    /// When a node last registered with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// The body of `POST /accounts/{account}/setup-keys`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSetupKey {
    /// The setup key's name.
    pub name: String,
    /// Seconds until it expires; 0: one day.
    pub expires: u64,
    /// How many nodes may register with it; 0: any number.
    pub limit: u32,
}

/// The answer to `POST /accounts/{account}/setup-keys`, the only time the key
/// is shown.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedSetupKey {
    /// The key.
    pub setup_key: String,
    /// What `miggidns register` takes: `mgd1_` and the control plane's gRPC
    /// URL, CA fingerprint and the key.
    pub join_token: String,
}

impl fmt::Debug for CreatedSetupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSetupKey").finish_non_exhaustive()
    }
}

/// A node of the account's pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// The node's id.
    pub id: String,
    /// The name the node registered with.
    pub name: String,
    /// Where it answers from, as users see it in query stats; empty: not
    /// set.
    pub location: String,
    /// When the node last called (heartbeat or sync).
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    /// The change log position it last reported; the account's `log_seq`
    /// minus it is how far behind it is.
    pub synced_seq: u64,
    /// When it registered.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// A TSIG key of the account: RFC 2136 clients (Stalwart, certbot, lego,
/// nsupdate) sign dynamic updates of its zones with it, sent to the control
/// plane's DNS update listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TsigKey {
    /// The key's id.
    pub id: String,
    /// The name it was given.
    pub name: String,
    /// The key's DNS name, which clients sign with (generated, unique across
    /// accounts), without the trailing dot.
    pub key_name: String,
    /// `hmac-sha256`, `hmac-sha384` or `hmac-sha512`.
    pub algorithm: String,
    /// The names of the zones it may change; empty for a key that only
    /// signs zone transfers.
    pub zones: Vec<String>,
    /// When it stops working; `None`: when it is deleted.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// When an update signed with it was last applied.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The body of `POST /accounts/{account}/tsig-keys`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTsigKey {
    /// The key's name.
    pub name: String,
    /// `hmac-sha256`, `hmac-sha384` or `hmac-sha512`; empty: `hmac-sha256`.
    pub algorithm: String,
    /// Names of the account's zones it may change (RFC 2136 updates);
    /// empty: none, a key that only signs zone transfers
    /// ([`SecondarySettings::primary_key`], [`TransferSettings::key`]).
    pub zones: Vec<String>,
    /// When it stops working; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// The answer to `POST /accounts/{account}/tsig-keys`, the only time the
/// secret is shown.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedTsigKey {
    /// The key.
    #[serde(flatten)]
    pub key: TsigKey,
    /// The HMAC key in base64, as Stalwart, nsupdate and certbot take it.
    pub secret: String,
}

impl fmt::Debug for CreatedTsigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedTsigKey")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The body of `PATCH /accounts/{account}/nodes/{id}` and `PATCH
/// /instance/pools/{pool}/nodes/{id}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePatch {
    /// Where the node answers from, as users see it in query stats; at most
    /// 100 characters, empty: not set.
    pub location: String,
}

/// How a pool's nodes are doing, without naming them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolHealth {
    /// Its nodes.
    pub nodes: u32,
    /// Those seen within the last minute.
    pub online: u32,
    /// The online ones that have every change of the pool's log.
    pub in_sync: u32,
}

/// A pool an account may publish its zones to (`GET
/// /accounts/{account}/pools`): its own, then the instance's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pool {
    /// The pool's id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The head of its change log.
    pub log_seq: u64,
    /// A pool of the instance, serving the zones of many accounts.
    pub shared: bool,
    /// Its nodes, summed up.
    pub health: PoolHealth,
    /// The name servers of its zones: host names, lower case, without the
    /// trailing dot. Empty: none set.
    #[serde(default)]
    pub nameservers: Vec<String>,
}

/// A pool of the instance as its admins see it (`GET /instance/pools`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstancePool {
    /// The pool's id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The head of its change log.
    pub log_seq: u64,
    /// Its nodes, summed up.
    pub health: PoolHealth,
    /// How many zones are active in it.
    pub zones: u64,
    /// The name servers of its zones, as for [`Pool::nameservers`].
    #[serde(default)]
    pub nameservers: Vec<String>,
}

/// The answer to `POST /instance/pools`: the new pool's row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedPool {
    /// The pool's id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The head of its change log.
    pub log_seq: u64,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// The body of `POST /instance/pools/promote`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromotePool {
    /// The account's pool to hand over to the instance.
    pub pool_id: String,
    /// Its new name; empty: it keeps its name.
    pub name: String,
}

/// The body of `PATCH /instance/pools/{pool}` and `PATCH
/// /accounts/{account}/pools/{pool}`: the fields to change; those not given
/// stay. At least one is required.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolPatch {
    /// The new name; not empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The pool's name servers, replacing the list: host names (any case,
    /// a trailing dot is dropped), at most 8; empty: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameservers: Option<Vec<String>>,
}

/// A pool a zone is published to (`GET
/// /accounts/{account}/zones/{zone}/pools`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZonePool {
    /// The pool's id.
    pub pool_id: String,
    /// The pool's name.
    pub pool_name: String,
    /// A pool of the instance.
    pub shared: bool,
    /// `active` (its nodes serve the zone), `pending` or `suspended`.
    pub state: String,
    /// The pool's name servers, as for [`Pool::nameservers`].
    #[serde(default)]
    pub nameservers: Vec<String>,
}

/// The body of `POST /user/password`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChange {
    /// The password now.
    pub current_password: String,
    /// The new one.
    pub new_password: String,
}

impl fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChange").finish_non_exhaustive()
    }
}

/// The DNSSEC state of a zone (`GET /accounts/{account}/zones/{zone}/dnssec`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneDnssec {
    /// Whether the zone is signed.
    pub enabled: bool,
    /// `unsigned`, `pending-ds` (signed, the DS not at the parent yet),
    /// `secure`, `ds-mismatch` or `removing`.
    pub status: String,
    /// The signing algorithm (13 or 15); 0 while unsigned.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub algorithm: u8,
    /// The zone's keys.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub keys: Vec<ZoneKey>,
    /// The DS records to enter at the registrar, in zone file form
    /// (`<tag> <algorithm> 2 <digest>`), one per KSK.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub ds: Vec<String>,
    /// What the parent publishes, as last looked up; `None` while unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentDs>,
    /// Set while DNSSEC is being turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<DnssecRemoval>,
    /// When the ZSK is due to be replaced; `None` while a rollover runs.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_zsk_rollover: Option<OffsetDateTime>,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// A DNSSEC key of a zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneKey {
    /// The key's id.
    pub id: String,
    /// `ksk` or `zsk`.
    pub role: String,
    /// `published`, `active` or `retired`.
    pub state: String,
    /// The algorithm (13 or 15).
    pub algorithm: u8,
    /// The DNSKEY flags (257 KSK, 256 ZSK).
    pub flags: u16,
    /// The key tag.
    pub tag: u16,
    /// The DNSKEY record's data in zone file form.
    pub dnskey: String,
    /// Since when it is in its state.
    #[serde(with = "time::serde::rfc3339")]
    pub state_since: OffsetDateTime,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The DS the parent publishes for a zone, as last looked up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentDs {
    /// `` (not looked up yet), `absent`, `valid` or `mismatch`.
    pub state: String,
    /// When it was looked up; `None`: not yet.
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
    /// Why the last lookup failed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// The DS TTL at the parent.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ttl: u32,
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Turning DNSSEC off: waits for the DS to leave the parent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnssecRemoval {
    /// When turning off was asked for.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Since when the parent has no DS any more.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub ds_gone_since: Option<OffsetDateTime>,
    /// When signing stops, provided the DS stays gone.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub unsign_after: Option<OffsetDateTime>,
}

/// The body of `POST /accounts/{account}/zones`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewZone {
    /// The zone's name. The control plane stores it in lower case without
    /// the trailing dot and answers with that spelling.
    pub name: String,
}

/// The body of `POST /accounts/{account}/zones/{zone}/records`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewRecord {
    /// The owner name: `@` for the apex (required; an empty name is a 400).
    pub name: String,
    /// The record type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// The TTL in seconds; 0 means the default, 3600.
    pub ttl: u32,
    /// The record data in presentation format.
    pub data: String,
    /// A and AAAA only: as in [`Record::weight`]; 0: none.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub weight: u32,
    /// A and AAAA only: as in [`Record::health_check`], a check of the
    /// account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<String>,
}

/// The body of `PATCH /accounts/{account}/zones/{zone}/records/{record}`:
/// the fields to change. `None` leaves a field as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPatch {
    /// The new owner name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The new record type.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub record_type: Option<RecordType>,
    /// The new TTL in seconds; 0 means the default, 3600, as on create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// The new record data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// The new weight (A and AAAA); 0: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// The new health check (A and AAAA); `""`: none.
    #[serde(
        default,
        rename = "healthCheck",
        skip_serializing_if = "Option::is_none"
    )]
    pub health_check: Option<String>,
}

/// The body of every error answer: `{"error":{"message":"…","status":404}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The error.
    pub error: ApiError,
}

/// An error as the control plane reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// A short message for people, e.g. `Zone not found`.
    pub message: String,
    /// The HTTP status, repeated.
    pub status: u16,
}

/// A list the control plane may write as `null`: `null` is empty.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// The range of a stats request (Unix seconds); `None` = the control
/// plane's default. A `step` that is a multiple of 3600 reads hour
/// buckets (90 days), else minute buckets (48 hours).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsRange {
    /// Start (Unix seconds).
    pub from: Option<i64>,
    /// End, exclusive (Unix seconds).
    pub to: Option<i64>,
    /// Seconds per point.
    pub step: Option<i64>,
}

/// Query stats of a zone or an account over `[from, to)` (Unix seconds).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    /// Start of the range (Unix seconds).
    pub from: i64,
    /// End of the range, exclusive.
    pub to: i64,
    /// Seconds per point.
    pub step: i64,
    /// Only steps with queries.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub series: Vec<StatsPoint>,
    /// The whole range.
    pub totals: StatsTotals,
    /// Queries by node location, from hour buckets.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub locations: Vec<LocationStats>,
    /// Account stats only: the busiest zones first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zones: Option<Vec<ZoneQueries>>,
}

/// Queries by result in one step (or the whole range).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsCounts {
    /// Every query.
    pub queries: u64,
    /// Answers with data.
    pub answered: u64,
    /// The name exists, the type not.
    pub nodata: u64,
    /// The name does not exist.
    pub nxdomain: u64,
    /// Delegations to a child zone.
    pub referral: u64,
    /// The node could not answer.
    pub servfail: u64,
    /// Other answers.
    pub other: u64,
    /// Bytes of the answers.
    pub bytes_out: u64,
    /// How long the nodes took to answer; absent without timed answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_time: Option<Latency>,
}

/// One step of a stats series.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatsPoint {
    /// Start of the step (Unix seconds).
    pub t: i64,
    /// The step's counts.
    #[serde(flatten)]
    pub counts: StatsCounts,
}

/// A stats answer's whole range.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsTotals {
    /// The range's counts.
    #[serde(flatten)]
    pub counts: StatsCounts,
    /// Queries over TCP.
    pub tcp: u64,
    /// Queries with the DO bit.
    pub dnssec_ok: u64,
    /// Answers cut for UDP.
    pub truncated: u64,
    /// Bytes of the queries.
    pub bytes_in: u64,
    /// The most asked record types first.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub qtypes: Vec<NameCount>,
}

/// Percentiles of a time histogram, in microseconds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    /// Timed answers.
    pub count: u64,
    /// Median.
    pub p50: f64,
    /// 90th percentile.
    pub p90: f64,
    /// 99th percentile.
    pub p99: f64,
}

/// Queries of one record type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameCount {
    /// The record type.
    pub name: String,
    /// Queries for it.
    pub queries: u64,
}

/// Queries of one node location.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocationStats {
    /// "" = not set, or a deleted node.
    pub location: String,
    /// Queries answered there.
    pub queries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// How long its nodes took to answer.
    pub answer_time: Option<Latency>,
}

/// What instance admins see (`GET /instance/stats`): every zone's queries
/// together, and each node's own counters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStats {
    /// Start of the range (Unix seconds).
    pub from: i64,
    /// End of the range, exclusive.
    pub to: i64,
    /// Seconds per point.
    pub step: i64,
    /// Every zone's queries, only steps with queries.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub series: Vec<StatsPoint>,
    /// Answer times of every zone over the whole range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_time: Option<Latency>,
    /// Each node's own counters.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub nodes: Vec<NodeStats>,
}

/// One node's own counters (minute buckets only: none older than 48 hours).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStats {
    /// The node's id.
    pub id: String,
    /// The node's name.
    pub name: String,
    /// The pool it is in.
    pub pool_id: String,
    /// Where it answers from.
    pub location: String,
    /// Only steps with data.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub series: Vec<NodeStatsPoint>,
    /// The whole range; `t` is its start.
    pub totals: NodeStatsPoint,
}

/// A node's counters in one step (or the whole range).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatsPoint {
    /// Start of the step (Unix seconds).
    pub t: i64,
    /// Queries refused (not for a zone the node serves).
    pub refused: u64,
    /// Malformed queries.
    pub formerr: u64,
    /// Opcodes the node does not do.
    pub notimp: u64,
    /// Other answers outside any zone.
    pub other: u64,
    /// Queries dropped (e.g. rate limits).
    pub dropped: u64,
    /// RFC 2136 updates forwarded to the control plane.
    pub updates_forwarded: u64,
    /// Updates that could not be forwarded.
    pub updates_failed: u64,
    /// Every answer of the node, in a zone or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_time: Option<Latency>,
    /// From receiving an update to the control plane's answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_forward_time: Option<Latency>,
    /// Heartbeat round trips to the control plane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_rtt: Option<Latency>,
    /// Round trips to the node's TCP clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_rtt: Option<Latency>,
}

/// Queries of one zone (account stats).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneQueries {
    /// The zone's name.
    pub zone: String,
    /// Queries for it.
    pub queries: u64,
}

/// One change of an account's DNS data, as `GET /accounts/{account}/audit`
/// answers it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    /// The entry's place in the account's log: a later change of the
    /// account always has a higher one (no gaps promised).
    pub seq: u64,
    /// When the change was made.
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// The account's id.
    pub account: String,
    /// The zone's name; `None` for a change of the account (a TSIG key).
    pub zone: Option<String>,
    /// What made the change: `api`, `dns-update`, `import`,
    /// `secondary-transfer`, `health` or `system`.
    pub source: String,
    /// The TSIG key a `dns-update` was signed with, as
    /// [`TsigKey::key_name`] shows it.
    pub key_name: Option<String>,
    /// Who made the change, as the caller named them in the
    /// `X-Miggidns-Actor` header; the control plane never reads it.
    pub actor: Option<String>,
    /// The id of the API token that made the change.
    pub token_id: Option<String>,
    /// What changed, e.g. `records.change`, `zone.create`, `zone.delete`,
    /// `zone.publish`, `zone.unpublish`, `dnssec.enable`, `dnssec.disable`,
    /// `dnssec.rollover`, `tsig_key.create`, `tsig_key.delete`.
    pub action: String,
    /// Details of the change, an object; for `records.change`
    /// `{"rrsets": [...]}` ([`AuditEntry::rrsets`]).
    pub changes: serde_json::Value,
}

impl AuditEntry {
    /// The RRsets a `records.change` changed, with their records before
    /// and after; empty for other actions.
    pub fn rrsets(&self) -> Vec<RrsetChange> {
        self.changes
            .get("rrsets")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }
}

/// An RRset a change touched: every record of it before and after.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrsetChange {
    /// The owner name as records have it: relative to the zone, `@` for
    /// the apex.
    pub name: String,
    /// The RRset's type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// Its records before the change; empty: it did not exist.
    pub before: Vec<RrData>,
    /// Its records after the change; empty: it is gone.
    pub after: Vec<RrData>,
}

/// A record of an [`RrsetChange`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RrData {
    /// The TTL in seconds.
    pub ttl: u32,
    /// The record data in presentation format.
    pub data: String,
    /// As in [`Record::weight`]; left out when 0.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub weight: u32,
    /// As in [`Record::health_check`]; left out when none.
    #[serde(
        default,
        rename = "healthCheck",
        skip_serializing_if = "Option::is_none"
    )]
    pub health_check: Option<String>,
}

/// A page of an audit log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditPage {
    /// The entries: oldest first with [`AuditQuery::after`], else newest
    /// first.
    #[serde(deserialize_with = "null_as_empty")]
    pub entries: Vec<AuditEntry>,
    /// Where the next page starts, as `after` (ascending) or `before`
    /// (descending); `None`: there are no more entries now.
    pub next: Option<u64>,
}

/// What `GET /accounts/{account}/audit` answers; every field may be left
/// out (`Default`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// Entries after this seq, oldest first: the feed a follower reads.
    /// Without it, entries are newest first.
    pub after: Option<u64>,
    /// Entries before this seq, newest first (not with `after`).
    pub before: Option<u64>,
    /// Entries per page: 1 to 1000, default 100.
    pub limit: Option<u32>,
    /// Only this zone's (ignored by the per-zone route).
    pub zone: Option<String>,
    /// Only this source's, e.g. `dns-update`.
    pub source: Option<String>,
    /// Only this action's, e.g. `records.change`.
    pub action: Option<String>,
    /// Only entries made at or after this time.
    pub since: Option<OffsetDateTime>,
    /// Only entries made before this time.
    pub until: Option<OffsetDateTime>,
}

/// How an import treats the zone's records that the file does not have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportMode {
    /// Each RRset (name and type) of the file replaces the zone's; the
    /// zone's other RRsets stay.
    #[default]
    Merge,
    /// As `Merge`, and every RRset of the zone the file does not have goes,
    /// except the apex NS records.
    Replace,
}

impl ImportMode {
    /// The mode as the API writes it: `merge` or `replace`.
    pub fn as_str(self) -> &'static str {
        match self {
            ImportMode::Merge => "merge",
            ImportMode::Replace => "replace",
        }
    }
}

/// The body of `POST /accounts/{account}/zones/{zone}/import`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneImport {
    /// The zone file (RFC 1035 presentation format, as BIND and most DNS
    /// providers export it), at most 4 MiB.
    pub zone: String,
    /// Merge (the default) or replace.
    pub mode: ImportMode,
    /// Only work out what the import would change; change nothing.
    pub dry_run: bool,
}

/// A record as an import reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRecord {
    /// The owner name: relative to the zone, `@` for the apex.
    pub name: String,
    /// The record type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// The TTL in seconds.
    pub ttl: u32,
    /// The record data.
    pub data: String,
}

/// A record an import gives another TTL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportChange {
    /// The record as it was.
    pub before: ImportRecord,
    /// The record as it is (or would be) after the import.
    pub after: ImportRecord,
}

/// A warning or error at a line of a zone file; line 0 is the file as a
/// whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineMessage {
    /// The line, from 1.
    pub line: u32,
    /// What is wrong or was done.
    pub message: String,
}

/// What `POST /accounts/{account}/zones/{zone}/import` did, or with
/// [`ZoneImport::dry_run`] would do.
///
/// A file the control plane refuses is an error answer (400, or 409 for
/// records that clash or a zone over its quota) whose message lists every
/// error with its line; its body also has them as `"errors": [{"line",
/// "message"}]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    /// Records the zone did not have.
    #[serde(deserialize_with = "null_as_empty")]
    pub added: Vec<ImportRecord>,
    /// Records the zone had with another TTL.
    #[serde(deserialize_with = "null_as_empty")]
    pub changed: Vec<ImportChange>,
    /// Records that went: those of the file's RRsets the file does not
    /// have, and with [`ImportMode::Replace`] those of RRsets it does not
    /// have.
    #[serde(deserialize_with = "null_as_empty")]
    pub removed: Vec<ImportRecord>,
    /// How many of the zone's records stay as they are.
    pub unchanged: u64,
    /// Records skipped (the SOA, apex NS, DNSSEC records, duplicates) and
    /// values replaced (Cloudflare's TTL 1).
    #[serde(deserialize_with = "null_as_empty")]
    pub warnings: Vec<LineMessage>,
    /// Whether this was a dry run, which changed nothing.
    pub dry_run: bool,
}

/// What a [`HealthCheck`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthCheckKind {
    /// An HTTP GET of the target URL.
    Http,
    /// An HTTPS GET of the target URL; the certificate must be valid.
    Https,
    /// A TCP connection to the target `host:port`.
    Tcp,
}

impl HealthCheckKind {
    /// The kind as the API writes it: `http`, `https` or `tcp`.
    pub fn as_str(self) -> &'static str {
        match self {
            HealthCheckKind::Http => "http",
            HealthCheckKind::Https => "https",
            HealthCheckKind::Tcp => "tcp",
        }
    }
}

/// A health check of an account (`/accounts/{account}/health-checks`): every
/// node of the pools that serve the account's zones runs it, and the
/// control plane decides its state by the majority of the nodes' views. A
/// and AAAA records name it ([`Record::health_check`]) to be left out of
/// answers while it fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheck {
    /// The check's id.
    pub id: String,
    /// The name it was given.
    pub name: String,
    /// What it does.
    pub kind: HealthCheckKind,
    /// http(s): the URL, `http://host[:port]/path`; tcp: `host:port`. The
    /// host is a name or an IP address.
    pub target: String,
    /// http(s): the status that counts as healthy; 0: any 2xx or 3xx.
    pub expect_status: u16,
    /// http(s): text the body must contain; empty: any body.
    pub expect_body: String,
    /// Seconds between two checks of a node.
    pub interval: u32,
    /// Seconds one check may take.
    pub timeout: u32,
    /// Equal results in a row before a node's view of it changes.
    pub threshold: u32,
    /// What the control plane decided.
    pub state: HealthCheckState,
    /// The control plane took it off the nodes: the account has more checks
    /// than its health check limit allows, and this is one of the youngest.
    /// It is not run and has no state until it runs again (the limit goes,
    /// or older checks are deleted). Absent in older servers: `false`.
    #[serde(default)]
    pub stopped: bool,
    /// Each node's last view, on `GET …/health-checks/{id}` only; empty in
    /// lists.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub views: Vec<HealthView>,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it was last changed; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// The state the control plane decided for a [`HealthCheck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckState {
    /// Whether it passes; `None`: not decided yet (no node reported), which
    /// the nodes take as healthy.
    pub healthy: Option<bool>,
    /// When the decision last changed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub changed_at: Option<OffsetDateTime>,
    /// Nodes whose recent views saw it pass, when it was last decided.
    pub healthy_nodes: u32,
    /// Nodes whose recent views saw it fail, when it was last decided.
    pub unhealthy_nodes: u32,
}

/// A node's last view of a [`HealthCheck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthView {
    /// The node's id.
    pub node: String,
    /// Whether the check passes, as the node sees it after `threshold`
    /// equal results.
    pub healthy: bool,
    /// When the node last ran it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
    /// Why the last check failed; empty when it passed.
    pub error: String,
    /// How long the last check took, in milliseconds.
    pub latency_ms: u32,
    /// When the node reported it. Views older than three intervals (at least
    /// 90 seconds) do not count.
    #[serde(with = "time::serde::rfc3339")]
    pub reported_at: OffsetDateTime,
}

/// The body of `POST /accounts/{account}/health-checks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewHealthCheck {
    /// The check's name (1 to 100 characters).
    pub name: String,
    /// What it does.
    pub kind: HealthCheckKind,
    /// As in [`HealthCheck::target`]. An IP address must be a public one.
    pub target: String,
    /// http(s): 0 (any 2xx or 3xx) or 100 to 599.
    #[serde(default)]
    pub expect_status: u16,
    /// http(s): at most 256 bytes.
    #[serde(default)]
    pub expect_body: String,
    /// 30 to 3600 seconds; 0: 60.
    #[serde(default)]
    pub interval: u32,
    /// 1 to 30 seconds, at most the interval; 0: 10 (or the interval).
    #[serde(default)]
    pub timeout: u32,
    /// 1 to 10; 0: 3.
    #[serde(default)]
    pub threshold: u32,
}

/// The body of `PATCH /accounts/{account}/health-checks/{id}`: the fields to
/// change; `None` leaves a field as it is. A new kind, target or
/// expectation starts the check afresh: its state is undecided again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckPatch {
    /// As in [`NewHealthCheck::name`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// As in [`NewHealthCheck::kind`]; give a matching target with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<HealthCheckKind>,
    /// As in [`NewHealthCheck::target`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// As in [`NewHealthCheck::expect_status`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_status: Option<u16>,
    /// As in [`NewHealthCheck::expect_body`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_body: Option<String>,
    /// As in [`NewHealthCheck::interval`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u32>,
    /// As in [`NewHealthCheck::timeout`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// As in [`NewHealthCheck::threshold`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
}

#[cfg(test)]
mod tests;

/// What an [`ApiToken`] may do in its account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenScope {
    /// Read everything, change nothing.
    Read,
    /// Also change zones, records, pools, nodes and keys.
    Write,
    /// Also manage the account's API tokens.
    Admin,
}

impl TokenScope {
    /// The scope as the API writes it: `read`, `write` or `admin`.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenScope::Read => "read",
            TokenScope::Write => "write",
            TokenScope::Admin => "admin",
        }
    }
}

impl fmt::Display for TokenScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TokenScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" => Ok(TokenScope::Read),
            "write" => Ok(TokenScope::Write),
            "admin" => Ok(TokenScope::Admin),
            other => Err(format!(
                "unknown scope {other:?}: want read, write or admin"
            )),
        }
    }
}

/// An API token of the control plane (`Authorization: Bearer
/// miggidns_<id>_<secret>`). The secret is shown once, when the token is made
/// ([`CreatedApiToken`]); the control plane keeps only its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiToken {
    /// The token's id, the `<id>` part of the token (16 hex digits).
    pub id: String,
    /// What the token is for.
    pub name: String,
    /// The account the token works in; `None`: an instance admin token,
    /// which may do everything in every account and on the instance.
    pub account_id: Option<String>,
    /// What it may do in its account; `admin` for an instance admin token.
    pub scope: TokenScope,
    /// When the token was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the token was last used; `None`: never.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// The body of `POST /accounts/{account}/tokens`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewApiToken {
    /// What the token is for (1 to 100 characters).
    pub name: String,
    /// What it may do in the account.
    pub scope: TokenScope,
}

/// The body of `POST /instance/tokens`: an instance admin token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewInstanceToken {
    /// What the token is for (1 to 100 characters).
    pub name: String,
}

/// A token just made, with its secret: the only time it is shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedApiToken {
    /// The token, as lists show it.
    pub token: ApiToken,
    /// The whole bearer token, `miggidns_<id>_<secret>`.
    pub secret: String,
}

/// What billing counts, per account and UTC day (`GET /instance/usage`,
/// instance admins). Unlike the rest of the API its fields are snake_case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDays {
    /// By day, then account; a day without a row for an account is zero for
    /// every count.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub days: Vec<UsageDay>,
}

/// An account's highest counts of one UTC day. Deleted accounts keep theirs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDay {
    /// The account's id.
    pub account_id: String,
    /// The day, `YYYY-MM-DD` (UTC).
    pub day: String,
    /// The most zones the account had that day.
    pub zones_max: u32,
    /// The most nodes the account's own pools had that day.
    pub own_nodes_max: u32,
    /// The most health checks the account had that day. Missing (a control
    /// plane from before it was counted): 0.
    #[serde(default)]
    pub health_checks_max: u32,
    /// Whether the day is over; today's counts may still grow.
    #[serde(rename = "final")]
    pub is_final: bool,
}

/// An account's standing (`PUT /instance/accounts/{account}/standing`,
/// instance admins: the gateway's billing). Without one an account has no
/// limits of this kind. `zone_limit` / `node_limit`: the most zones / own
/// nodes it may have (new ones beyond are refused, existing ones stay);
/// `paused`: no new zones or nodes at all; `served`: only these zones are
/// served (the rest are kept but taken off the nodes; their names stay
/// reserved), none: all.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStanding {
    /// The most zones the account may have; none: no such limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_limit: Option<u32>,
    /// The most nodes the account's own pools may have; none: no such limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_limit: Option<u32>,
    /// Only this many of the account's health checks, the oldest, run; the
    /// others are stopped (kept, off the nodes: their records answer as with
    /// no check) and no more are made; none: no such limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check_limit: Option<u32>,
    /// No new zones or nodes at all.
    #[serde(default)]
    pub paused: bool,
    /// Only these zones are served (by name); none: all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<Vec<String>>,
}

/// One account's standing in `GET /instance/standings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStandingEntry {
    /// The account's id.
    pub account_id: String,
    /// Its standing.
    #[serde(flatten)]
    pub standing: AccountStanding,
}

/// `POST /instance/accounts/{account}/zones/{zone}/move` (instance admins):
/// the account the zone moves to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneMove {
    /// The id of the account that gets the zone.
    pub to: String,
}

/// What stands in the way of moving a zone to another account (`GET
/// /instance/accounts/{account}/zones/{zone}/move-check?to=`, instance
/// admins). No blockers: the move would go through now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneMoveCheck {
    /// The zone's name.
    pub zone: String,
    /// The account that has the zone.
    pub from: String,
    /// The account it would move to.
    pub to: String,
    /// Each reason the move is refused; empty when it is not.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub blockers: Vec<ZoneMoveBlocker>,
}

/// One reason a zone cannot move to another account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneMoveBlocker {
    /// What kind of reason.
    pub kind: ZoneMoveBlockerKind,
    /// The reason in a sentence, for people.
    pub detail: String,
    /// What it is about, where that has an id: the TSIG key's or health
    /// check's id, or the other zone's name.
    #[serde(default)]
    pub id: Option<String>,
}

/// The kinds of [`ZoneMoveBlocker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneMoveBlockerKind {
    /// A TSIG key of the account is linked to the zone (RFC 2136 updates),
    /// signs its transfers from its primaries, or signs transfers from the
    /// nodes. Keys stay with their account. `id`: the key's id.
    TsigKey,
    /// Records of the zone are decided by a health check of the account,
    /// which stays with it. `id`: the check's id.
    HealthCheck,
    /// The receiving account has a zone of that name already.
    NameTaken,
    /// The receiving account is at its zone limit (its standing's or the
    /// instance's).
    ZoneLimit,
    /// The receiving account is paused: it takes no new zones.
    Paused,
    /// The receiving account is on the free tier and its served zones do
    /// not include this one.
    FreeTier,
    /// A zone of a third account overlaps the zone (same name, parent or
    /// child) in a shared pool the zone is served by. `id`: that zone's
    /// name.
    PoolConflict,
    /// The sending account keeps a parent or child zone of the zone in a
    /// shared pool the zone is served by; after the move another account
    /// would serve it there. `id`: that zone's name.
    NestedZone,
}
