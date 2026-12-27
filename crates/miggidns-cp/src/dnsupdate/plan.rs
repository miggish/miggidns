//! What an RFC 2136 update does to a zone: the prerequisites are checked
//! against the zone as it is (3.2), the update section is checked (3.4.1.3)
//! and then applied in order to a working copy of the zone's records
//! (3.4.2). The result is an edit: records to add, records whose TTL
//! changes, records to remove.

use std::collections::{BTreeSet, HashMap};

use miggidns_dns::{
    message::{CLASS_ANY, CLASS_NONE, Message, Rr},
    record::{self, TYPE_ALIAS},
    stored,
    wire::{self, CLASS_IN, Name, rcode, rtype},
};

use crate::db::entity::record as record_row;

/// Response codes of updates (RFC 2136 2.2).
pub const YXDOMAIN: u16 = 6;
pub const YXRRSET: u16 = 7;
pub const NXRRSET: u16 = 8;
pub const NOTZONE: u16 = 10;

const TYPE_ANY: u16 = 255;

/// What an update changes. A record deleted and added back unchanged
/// ("update delete" then "update add" of the same data, as a client
/// re-sending a whole RRset does) keeps its row and id.
#[derive(Debug, Default)]
pub struct Edit {
    /// New records, without ids yet.
    pub add: Vec<record_row::Model>,
    /// Stored records with a new TTL.
    pub update: Vec<record_row::Model>,
    /// Ids of stored records to delete.
    pub remove: Vec<String>,
}

impl Edit {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.update.is_empty() && self.remove.is_empty()
    }
}

/// A record of the working copy.
struct Entry {
    rec: record_row::Model,
    /// Relative to the zone, lower case, "" for the apex.
    owner: String,
    stored: bool,
    removed: bool,
    /// A stored record's TTL before the update.
    orig_ttl: i64,
}

/// The zone's records as the update goes. It need only hold the records at
/// the names the update names: every rule is about one name.
struct ZoneState {
    zone: String,
    entries: Vec<Entry>,
    /// Indexes into `entries` by owner, so that a big update into a big
    /// zone does not compare every record with every other.
    by_owner: HashMap<String, Vec<usize>>,
}

impl ZoneState {
    fn new(zone: &str, rows: Vec<record_row::Model>) -> ZoneState {
        let mut s = ZoneState {
            zone: zone.to_string(),
            entries: Vec::with_capacity(rows.len()),
            by_owner: HashMap::new(),
        };
        for r in rows {
            // A row no update can name (stored before records were
            // checked) is left out.
            let Ok(owner) = record::owner(zone, &r.name) else {
                continue;
            };
            s.push(Entry {
                owner,
                stored: true,
                removed: false,
                orig_ttl: r.ttl,
                rec: r,
            });
        }
        s
    }

    fn push(&mut self, e: Entry) {
        self.by_owner
            .entry(e.owner.clone())
            .or_default()
            .push(self.entries.len());
        self.entries.push(e);
    }

    /// The live records at `owner`, of type `t` or of every type for ANY.
    fn at(&self, owner: &str, t: u16) -> Vec<usize> {
        let Some(here) = self.by_owner.get(owner) else {
            return Vec::new();
        };
        here.iter()
            .copied()
            .filter(|&i| {
                let e = &self.entries[i];
                !e.removed && (t == TYPE_ANY || e.rec.rtype as u16 == t)
            })
            .collect()
    }

    /// Whether `owner` holds data. The apex always does: the nodes build
    /// its SOA and NS themselves.
    fn name_in_use(&self, owner: &str) -> bool {
        owner.is_empty() || !self.at(owner, TYPE_ANY).is_empty()
    }

    /// Whether `owner` has records of type `t`; the apex SOA and NS exist
    /// without rows.
    fn rrset_exists(&self, owner: &str, t: u16) -> bool {
        (owner.is_empty() && (t == rtype::SOA || t == rtype::NS)) || !self.at(owner, t).is_empty()
    }

    /// Adds one record (3.4.2.2). A CNAME and other data never share a name:
    /// whichever comes second is ignored, except that a CNAME replaces a
    /// CNAME. A record already there only takes the new TTL. The RRset keeps
    /// one TTL, the newest.
    fn add(&mut self, owner: &str, t: u16, ttl: u32, data: String) {
        for i in self.at(owner, TYPE_ANY) {
            let et = self.entries[i].rec.rtype as u16;
            if t == rtype::CNAME && et == rtype::CNAME {
                if !record::same_data(t, &self.entries[i].rec.data, &data) {
                    self.entries[i].removed = true;
                }
            } else if t == rtype::CNAME || et == rtype::CNAME {
                return;
            }
        }
        let mut dup = false;
        for i in self.at(owner, t) {
            let e = &mut self.entries[i];
            if record::same_data(t, &e.rec.data, &data) {
                dup = true;
            }
            e.rec.ttl = i64::from(ttl);
        }
        if dup {
            return;
        }
        let now = crate::auth::now_micros();
        self.push(Entry {
            rec: record_row::Model {
                id: String::new(),
                zone_id: String::new(),
                // The apex is stored as "@", as the API requires it written.
                name: if owner.is_empty() { "@" } else { owner }.to_string(),
                rtype: i32::from(t),
                ttl: i64::from(ttl),
                data,
                created_at: now,
                updated_at: Some(now),
                weight: 0,
                health_check_id: None,
            },
            owner: owner.to_string(),
            stored: false,
            removed: false,
            orig_ttl: 0,
        });
    }

    fn edit(mut self) -> Edit {
        for n in 0..self.entries.len() {
            if self.entries[n].stored || self.entries[n].removed {
                continue;
            }
            let found = self.by_owner[&self.entries[n].owner]
                .iter()
                .copied()
                .find(|&o| {
                    let (old, new) = (&self.entries[o], &self.entries[n]);
                    old.stored
                        && old.removed
                        && old.owner == new.owner
                        && old.rec.rtype == new.rec.rtype
                        && record::same_data(new.rec.rtype as u16, &old.rec.data, &new.rec.data)
                });
            if let Some(o) = found {
                let ttl = self.entries[n].rec.ttl;
                self.entries[o].removed = false;
                self.entries[o].rec.ttl = ttl;
                self.entries[n].removed = true;
            }
        }
        let mut e = Edit::default();
        for x in self.entries {
            if x.stored && x.removed {
                e.remove.push(x.rec.id);
            } else if x.stored && x.rec.ttl != x.orig_ttl {
                e.update.push(x.rec);
            } else if !x.stored && !x.removed {
                e.add.push(x.rec);
            }
        }
        e
    }
}

/// `name` relative to `zone`, lower case, "" for the apex; `None` outside
/// the zone.
pub fn owner(zone: &str, name: &Name) -> Option<String> {
    let text = wire::Display(name.to_lowercase().as_bytes()).to_string();
    let n = text.strip_suffix('.').unwrap_or(&text);
    if n == zone {
        return Some(String::new());
    }
    n.strip_suffix(zone)
        .and_then(|rel| rel.strip_suffix('.'))
        .map(str::to_string)
}

/// Types only queries have (3.4.1.3).
fn meta_type(t: u16) -> bool {
    matches!(
        t,
        TYPE_ANY | 252 | 251 | 253 | 254 | rtype::OPT | rtype::TSIG
    )
}

/// Records an update leaves alone, as 3.4.2 does for the apex SOA and NS:
/// the nodes build the SOA, and the apex NS are the zone's delegation.
fn protected(owner: &str, t: u16) -> bool {
    t == rtype::SOA || (owner.is_empty() && t == rtype::NS)
}

fn data_of(m: &Message<'_>, rr: &Rr) -> Result<String, String> {
    stored::from_wire(m.bytes, rr.rtype, rr.rdata)
}

/// Evaluates the prerequisites against the zone as it is.
fn check_prereqs(s: &ZoneState, m: &Message<'_>) -> Result<(), u16> {
    let mut want: Vec<((String, u16), Vec<String>)> = Vec::new();
    for rr in &m.answers {
        if rr.ttl != 0 {
            return Err(rcode::FORMERR);
        }
        let name = owner(&s.zone, &rr.name).ok_or(NOTZONE)?;
        let t = rr.rtype;
        match rr.class {
            CLASS_ANY | CLASS_NONE if rr.rdata.1 != 0 => return Err(rcode::FORMERR),
            CLASS_ANY if t == TYPE_ANY => {
                if !s.name_in_use(&name) {
                    return Err(rcode::NXDOMAIN);
                }
            }
            CLASS_ANY => {
                if !s.rrset_exists(&name, t) {
                    return Err(NXRRSET);
                }
            }
            CLASS_NONE if t == TYPE_ANY => {
                if s.name_in_use(&name) {
                    return Err(YXDOMAIN);
                }
            }
            CLASS_NONE => {
                if s.rrset_exists(&name, t) {
                    return Err(YXRRSET);
                }
            }
            CLASS_IN => {
                // RRset exists, value dependent: compared below.
                let data = data_of(m, rr).map_err(|_| NXRRSET)?;
                let key = (name, t);
                match want.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, list)) => list.push(data),
                    None => want.push((key, vec![data])),
                }
            }
            _ => return Err(rcode::FORMERR),
        }
    }
    for ((name, t), data) in &want {
        let have: Vec<&str> = s
            .at(name, *t)
            .into_iter()
            .map(|i| s.entries[i].rec.data.as_str())
            .collect();
        let contains = |list: &[&str], d: &str| list.iter().any(|x| record::same_data(*t, x, d));
        let data: Vec<&str> = data.iter().map(String::as_str).collect();
        if !data.iter().all(|d| contains(&have, d)) || !have.iter().all(|d| contains(&data, d)) {
            return Err(NXRRSET);
        }
    }
    Ok(())
}

/// Checks the update section before anything is applied.
fn prescan(zone: &str, m: &Message<'_>) -> Result<(), u16> {
    for rr in &m.authorities {
        owner(zone, &rr.name).ok_or(NOTZONE)?;
        let t = rr.rtype;
        let bad = match rr.class {
            CLASS_IN => meta_type(t),
            CLASS_ANY => rr.ttl != 0 || rr.rdata.1 != 0 || (meta_type(t) && t != TYPE_ANY),
            CLASS_NONE => rr.ttl != 0 || meta_type(t),
            _ => true,
        };
        if bad {
            return Err(rcode::FORMERR);
        }
    }
    Ok(())
}

/// Applies the update section in order. A record type the zones cannot
/// hold refuses the whole update, and so does anything that would change an
/// ALIAS: clients cannot see one, as it has no wire format.
fn apply(s: &mut ZoneState, m: &Message<'_>) -> Result<(), u16> {
    for rr in &m.authorities {
        let name = owner(&s.zone, &rr.name).unwrap_or_default();
        let t = rr.rtype;
        if t == TYPE_ALIAS {
            return Err(rcode::REFUSED);
        }
        match rr.class {
            CLASS_IN => {
                if protected(&name, t) {
                    continue;
                }
                if !record::is_record_type(t) {
                    return Err(rcode::REFUSED);
                }
                let data = data_of(m, rr).map_err(|_| rcode::REFUSED)?;
                s.add(&name, t, rr.ttl, data);
            }
            CLASS_ANY => {
                for i in s.at(&name, t) {
                    let et = s.entries[i].rec.rtype as u16;
                    if et == TYPE_ALIAS {
                        return Err(rcode::REFUSED);
                    }
                    if !protected(&name, et) {
                        s.entries[i].removed = true;
                    }
                }
            }
            CLASS_NONE => {
                if protected(&name, t) {
                    continue;
                }
                // Not a type the zone can hold, so not in it.
                let Ok(data) = data_of(m, rr) else { continue };
                for i in s.at(&name, t) {
                    if record::same_data(t, &s.entries[i].rec.data, &data) {
                        s.entries[i].removed = true;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The names (as [`owner`] gives them) the prerequisites and updates of
/// `m` are about: the only ones [`plan`] needs the records of.
pub fn names(zone: &str, m: &Message<'_>) -> BTreeSet<String> {
    m.answers
        .iter()
        .chain(&m.authorities)
        .filter_map(|rr| owner(zone, &rr.name))
        .collect()
}

/// The edit the update `m` makes to `zone` with records `rows` (at least
/// those at the [`names`] of `m`), or the response code that says why it
/// makes none.
pub fn plan(zone: &str, rows: Vec<record_row::Model>, m: &Message<'_>) -> Result<Edit, u16> {
    let mut s = ZoneState::new(zone, rows);
    check_prereqs(&s, m)?;
    prescan(zone, m)?;
    apply(&mut s, m)?;
    Ok(s.edit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners() {
        let n = |s| Name::from_text(s).unwrap();
        assert_eq!(
            owner("example.com", &n("EXAMPLE.com.")).as_deref(),
            Some("")
        );
        assert_eq!(
            owner("example.com", &n("www.Example.com.")).as_deref(),
            Some("www")
        );
        assert_eq!(
            owner("example.com", &n("a.b.example.com")).as_deref(),
            Some("a.b")
        );
        assert_eq!(owner("example.com", &n("badexample.com.")), None);
        assert_eq!(owner("example.com", &n("com.")), None);
    }
}
