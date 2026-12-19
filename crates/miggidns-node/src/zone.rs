//! The in-memory zone index, built from the zone database.
//!
//! A zone is five flat arrays and nothing per record but its RDATA:
//!
//! ```text
//! names  [u8]     relative owner names, wire labels without the zone, back to back
//! nodes  [Node]   8 B: where its name and its RRsets start; both end where the next node's start
//! table  [u32]    open addressing over node ids, about 3/4 full
//! sets   [RrSet]  8 B: type, TTL index, where the RDATA starts (it ends where the next set's starts)
//! ttls   [u32]    the zone's distinct TTLs
//! data   [u8]     RDATA as on the wire, laid out by type (rdata::layout):
//!                 A 4 B, AAAA 16 B, NS/CNAME/PTR/MX/SRV their (prefix and) name,
//!                 everything else a u16 length and the bytes
//! ```
//!
//! Every ancestor of an owner is a node too (an empty non-terminal), so "does
//! this name exist" is one table probe.

use crate::{
    rdata::{self, Layout},
    wire::{self, Name, rtype},
};
use arc_swap::ArcSwapOption;
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hasher},
    sync::{Arc, OnceLock},
};
use tracing::warn;

/// A row of the zones table.
#[derive(Clone, Debug, Default)]
pub struct ZoneRow {
    pub name: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub min_ttl: u32,
}

/// A row of the records table.
#[derive(Clone, Debug, Default)]
pub struct RecordRow {
    pub id: String,
    pub name: String,
    pub rtype: u16,
    pub data: String,
    pub ttl: u32,
    /// dns.proto Record.weight: 0 for none.
    pub weight: u32,
    /// dns.proto Record.health_check: the check's id, empty for none.
    pub health_check: String,
}

/// A record of a pool: an A/AAAA RRset some of whose records carry a weight
/// or a health check (dns.proto Record). The engine answers such a set by
/// health and weight (health::choose).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub weight: u32,
    pub check: Option<Box<str>>,
}

/// The members of a zone's pool RRsets, in the order of each set's records.
/// Only zones that have pools have one, so other zones pay nothing.
pub struct Pools {
    /// (set, where its members start in members), by set; they end where
    /// the next set's start.
    sets: Box<[(SetId, u32)]>,
    members: Box<[Member]>,
}

pub type NodeId = u32;
pub type SetId = u32;

/// A name in the zone. Its name and its RRsets end where the next node's
/// begin (a sentinel node closes the array).
#[derive(Clone, Copy)]
struct Node {
    name_off: u32,
    sets_start: u32,
}

/// The records of one type at one name: 8 bytes. Its RDATA runs from
/// data_off to the next set's data_off (a sentinel set closes the array).
struct RrSet {
    data_off: u32,
    rtype: u16,
    /// Index into Zone::ttls; the top bit marks rows that could not be
    /// encoded. TTL_INLINE: the TTL is the first 4 bytes of the set's data
    /// (a zone with more distinct TTLs than the index holds).
    meta: u16,
}

const BROKEN: u16 = 0x8000;
const TTL_INLINE: u16 = 0x7FFF;

/// What the engine needs to know about an RRset.
#[derive(Clone, Copy, Debug)]
pub struct SetInfo {
    pub rtype: u16,
    /// The lowest TTL of its records (RFC 2181 5.2: one per RRset).
    pub ttl: u32,
    broken: bool,
    empty: bool,
}

impl SetInfo {
    /// Some rows of the set could not be encoded.
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// No record of the set can be served.
    pub fn is_empty(&self) -> bool {
        self.empty
    }
}

pub struct Zone {
    /// Lower case, wire format, root included.
    pub name: Box<[u8]>,
    /// As stored: lower case, no trailing dot.
    pub text: Box<str>,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub min_ttl: u32,

    names: Box<[u8]>,
    nodes: Box<[Node]>,
    table: Box<[u32]>,
    sets: Box<[RrSet]>,
    ttls: Box<[u32]>,
    /// RDATA of every record, laid out by type.
    pub data: Box<[u8]>,

    /// Cached signatures, one slot per RRset plus the synthesized SOA and
    /// DNSKEY. Allocated on the first signed answer, so unsigned zones pay
    /// nothing.
    pub sigs: OnceLock<Box<[ArcSwapOption<crate::dnssec::CachedSig>]>>,
    /// Cached signatures of RRsets made per query at names the zone holds
    /// (no slot in sigs), keyed by their content.
    pub content_sigs: crate::dnssec::ContentSigs,

    /// Keys from the control plane. A new key set rebuilds the zone, so
    /// sigs never holds signatures by an old key.
    pub signing: Option<Arc<crate::dnssec::Signing>>,

    /// Transfers, NOTIFY and expiry (dns.proto ZoneSettings); None: the
    /// defaults, as for most zones.
    pub settings: Option<Box<crate::transfer::Settings>>,

    /// Failover and weighted RRsets; None: the zone has none.
    pools: Option<Box<Pools>>,
}

const EMPTY: u32 = u32::MAX;

/// The slot of the apex SOA signature in Zone::sigs, after the RRsets.
pub fn soa_slot(z: &Zone) -> usize {
    z.set_count()
}
pub fn dnskey_slot(z: &Zone) -> usize {
    z.set_count() + 1
}

/// Maps a hash onto [0, len) without a power-of-two table (Lemire's
/// multiply-shift).
fn slot_of(h: u64, len: usize) -> usize {
    ((h as u128 * len as u128) >> 64) as usize
}

impl Zone {
    /// Builds the zone from its rows. Rows that cannot be served are logged
    /// once here instead of on every query.
    pub fn build(row: &ZoneRow, records: &mut [RecordRow]) -> Option<Zone> {
        let zname = Name::from_text_raw(&row.name.to_ascii_lowercase())?;
        let mut owners: Vec<(Vec<u8>, usize)> = Vec::with_capacity(records.len());
        for (i, r) in records.iter().enumerate() {
            match relative(&r.name.to_ascii_lowercase(), zname.wire_len()) {
                Some(w) => owners.push((w, i)),
                None => {
                    warn!(zone = %row.name, id = %r.id, name = %r.name, "Skipping record with an unusable name")
                }
            }
        }
        // By owner, then type; the database order stays within a type (the
        // order answers keep).
        owners.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(records[a.1].rtype.cmp(&records[b.1].rtype))
                .then(a.1.cmp(&b.1))
        });

        let mut names = Vec::new();
        let mut nodes = Vec::new();
        let mut sets = Vec::new();
        let mut data = Vec::new();
        let mut node_names: Vec<&[u8]> = Vec::new();
        let mut rd = Vec::new();
        let mut seen: Vec<(usize, usize)> = Vec::new();
        let mut ttls: Vec<u32> = Vec::new();
        let mut ttl_index: HashMap<u32, u16> = HashMap::new();
        // Room for a TTL stored inline, written once the set's TTL is known.
        let mut inline_at = None;
        let mut pool_sets: Vec<(SetId, u32)> = Vec::new();
        let mut members: Vec<Member> = Vec::new();
        let mut set_members: Vec<Member> = Vec::new();

        let mut i = 0;
        while i < owners.len() {
            let owner = &owners[i].0;
            nodes.push(Node {
                name_off: names.len() as u32,
                sets_start: sets.len() as u32,
            });
            names.extend_from_slice(owner);
            node_names.push(owner);
            while i < owners.len() && owners[i].0 == *owner {
                let t = records[owners[i].1].rtype;
                let data_off = data.len();
                if ttls.len() >= TTL_INLINE as usize {
                    inline_at = Some(data.len());
                    data.extend_from_slice(&[0; 4]);
                }
                let (mut count, mut broken, mut ttl, mut any_ttl) =
                    (0usize, false, u32::MAX, u32::MAX);
                seen.clear();
                set_members.clear();
                let mut pooled = false;
                while i < owners.len() && owners[i].0 == *owner && records[owners[i].1].rtype == t {
                    let r = &records[owners[i].1];
                    i += 1;
                    any_ttl = any_ttl.min(r.ttl);
                    rd.clear();
                    if let Err(e) = rdata::encode(t, &r.data, &mut rd) {
                        warn!(zone = %row.name, id = %r.id, name = %r.name, rtype = t, err = %e, "Skipping malformed record");
                        broken = true;
                        continue;
                    }
                    if rd.len() > u16::MAX as usize {
                        warn!(zone = %row.name, id = %r.id, "Skipping record: data too long");
                        broken = true;
                        continue;
                    }
                    // RFC 2181 5: an RRset holds no duplicates. Signing
                    // drops them too, so serving them would break the RRSIG.
                    if seen.iter().any(|&(s, e)| data[s..e] == rd[..]) {
                        continue;
                    }
                    if rdata::layout(t) == Layout::Len {
                        data.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                    }
                    let start = data.len();
                    data.extend_from_slice(&rd);
                    seen.push((start, data.len()));
                    count += 1;
                    ttl = ttl.min(r.ttl);
                    if t == rtype::A || t == rtype::AAAA {
                        pooled |= r.weight > 0 || !r.health_check.is_empty();
                        set_members.push(Member {
                            weight: r.weight,
                            check: (!r.health_check.is_empty())
                                .then(|| r.health_check.as_str().into()),
                        });
                    }
                }
                if pooled {
                    pool_sets.push((sets.len() as SetId, members.len() as u32));
                    members.append(&mut set_members);
                }
                if count == 0 {
                    ttl = any_ttl;
                }
                let idx = match inline_at.take() {
                    Some(at) => {
                        data[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
                        TTL_INLINE
                    }
                    None => *ttl_index.entry(ttl).or_insert_with(|| {
                        ttls.push(ttl);
                        (ttls.len() - 1) as u16
                    }),
                };
                sets.push(RrSet {
                    data_off: data_off as u32,
                    rtype: t,
                    meta: idx | if broken { BROKEN } else { 0 },
                });
            }
        }

        // Empty non-terminals and the apex: every proper suffix of an owner.
        let known: std::collections::HashSet<&[u8]> = node_names.iter().copied().collect();
        let mut ents: Vec<&[u8]> = vec![&[]];
        for n in &node_names {
            let mut rest: &[u8] = n;
            while !rest.is_empty() {
                rest = &rest[1 + rest[0] as usize..];
                ents.push(rest);
            }
        }
        ents.sort_unstable();
        ents.dedup();
        for e in ents.into_iter().filter(|e| !known.contains(e)) {
            nodes.push(Node {
                name_off: names.len() as u32,
                sets_start: sets.len() as u32,
            });
            names.extend_from_slice(e);
        }
        // Sentinels: close the last node's name and RRsets, and the last
        // set's data.
        nodes.push(Node {
            name_off: names.len() as u32,
            sets_start: sets.len() as u32,
        });
        sets.push(RrSet {
            data_off: data.len() as u32,
            rtype: 0,
            meta: 0,
        });

        let mut z = Zone {
            name: zname.as_bytes().into(),
            text: row.name.to_ascii_lowercase().into(),
            serial: row.serial,
            refresh: row.refresh,
            retry: row.retry,
            expire: row.expire,
            min_ttl: row.min_ttl,
            names: names.into_boxed_slice(),
            nodes: nodes.into_boxed_slice(),
            table: Box::new([]),
            sets: sets.into_boxed_slice(),
            ttls: ttls.into_boxed_slice(),
            data: data.into_boxed_slice(),
            sigs: OnceLock::new(),
            content_sigs: Default::default(),
            signing: None,
            settings: None,
            pools: (!pool_sets.is_empty()).then(|| {
                Box::new(Pools {
                    sets: pool_sets.into_boxed_slice(),
                    members: members.into_boxed_slice(),
                })
            }),
        };
        z.build_table();
        Some(z)
    }

    fn build_table(&mut self) {
        let n = self.nodes.len() - 1;
        let len = (n + n / 3 + 1).max(2);
        let mut table = vec![EMPTY; len].into_boxed_slice();
        for id in 0..n {
            let mut slot = slot_of(hash(self.node_name(id as u32)), len);
            while table[slot] != EMPTY {
                slot = if slot + 1 == len { 0 } else { slot + 1 };
            }
            table[slot] = id as u32;
        }
        self.table = table;
    }

    /// The names in the zone (not counting the sentinel): node ids are
    /// 0..node_count.
    pub fn node_count(&self) -> usize {
        self.nodes.len() - 1
    }

    /// A node's name: relative wire labels without the zone, empty for the
    /// apex.
    pub fn node_name(&self, id: NodeId) -> &[u8] {
        let (a, b) = (
            self.nodes[id as usize].name_off,
            self.nodes[id as usize + 1].name_off,
        );
        &self.names[a as usize..b as usize]
    }

    /// The node of a zone-relative name (lower-case labels, no root), if the
    /// name exists in the zone, with records or as an empty non-terminal.
    pub fn node(&self, rel: &[u8]) -> Option<NodeId> {
        let len = self.table.len();
        let mut slot = slot_of(hash(rel), len);
        loop {
            let id = self.table[slot];
            if id == EMPTY {
                return None;
            }
            if self.node_name(id) == rel {
                return Some(id);
            }
            slot = if slot + 1 == len { 0 } else { slot + 1 };
        }
    }

    pub fn sets(&self, node: NodeId) -> std::ops::Range<SetId> {
        self.nodes[node as usize].sets_start..self.nodes[node as usize + 1].sets_start
    }

    /// Where a set's records start and end in self.data, and its TTL.
    fn span(&self, id: SetId) -> (usize, usize, u32) {
        let s = &self.sets[id as usize];
        let (start, end) = (
            s.data_off as usize,
            self.sets[id as usize + 1].data_off as usize,
        );
        match s.meta & !BROKEN {
            TTL_INLINE => (start + 4, end, wire::u32_at(&self.data, start)),
            i => (start, end, self.ttls[i as usize]),
        }
    }

    pub fn set(&self, id: SetId) -> SetInfo {
        let (start, end, ttl) = self.span(id);
        let s = &self.sets[id as usize];
        SetInfo {
            rtype: s.rtype,
            ttl,
            broken: s.meta & BROKEN != 0,
            empty: start == end,
        }
    }

    /// RRsets in the zone (not counting the sentinel).
    pub fn set_count(&self) -> usize {
        self.sets.len() - 1
    }

    /// The RRset of type t at node.
    pub fn find_set(&self, node: NodeId, t: u16) -> Option<SetId> {
        self.sets(node).find(|&s| self.sets[s as usize].rtype == t)
    }

    /// The RDATA of the records of a set, as (start, end) in self.data.
    pub fn rdata(&self, set: SetId) -> RdataIter<'_> {
        let (off, end, _) = self.span(set);
        RdataIter {
            data: &self.data,
            off,
            end,
            layout: rdata::layout(self.sets[set as usize].rtype),
        }
    }

    /// The members of a pool RRset, one per record in the order rdata
    /// gives them; None for every other set.
    pub fn pool(&self, set: SetId) -> Option<&[Member]> {
        let p = self.pools.as_deref()?;
        let i = p.sets.binary_search_by_key(&set, |&(s, _)| s).ok()?;
        let start = p.sets[i].1 as usize;
        let end = p
            .sets
            .get(i + 1)
            .map_or(p.members.len(), |&(_, e)| e as usize);
        Some(&p.members[start..end])
    }

    /// The first record's RDATA of a set.
    pub fn first(&self, set: SetId) -> Option<&[u8]> {
        self.rdata(set)
            .next()
            .map(|(a, b)| &self.data[a as usize..b as usize])
    }

    /// Heap bytes held.
    pub fn heap_size(&self) -> usize {
        self.name.len()
            + self.text.len()
            + self.names.len()
            + self.nodes.len() * std::mem::size_of::<Node>()
            + self.table.len() * 4
            + self.sets.len() * std::mem::size_of::<RrSet>()
            + self.ttls.len() * 4
            + self.data.len()
            + self.pools.as_deref().map_or(0, |p| {
                p.sets.len() * 8
                    + p.members
                        .iter()
                        .map(|m| {
                            std::mem::size_of::<Member>() + m.check.as_deref().map_or(0, str::len)
                        })
                        .sum::<usize>()
            })
    }
}

pub struct RdataIter<'a> {
    data: &'a [u8],
    off: usize,
    end: usize,
    layout: Layout,
}

impl Iterator for RdataIter<'_> {
    type Item = (u32, u32);
    fn next(&mut self) -> Option<(u32, u32)> {
        if self.off >= self.end {
            return None;
        }
        let (start, len) = match self.layout {
            Layout::Fixed(n) => (self.off, n),
            Layout::Name(prefix) => (
                self.off,
                prefix + rdata::name_len(&self.data[self.off + prefix..]),
            ),
            Layout::Len => (self.off + 2, wire::u16_at(self.data, self.off) as usize),
        };
        self.off = start + len;
        Some((start as u32, (start + len) as u32))
    }
}

/// A record name as stored (lower case, relative, "" for the apex) to
/// relative wire labels without the root. None when it cannot be a name
/// under a zone of zone_len wire bytes.
fn relative(name: &str, zone_len: usize) -> Option<Vec<u8>> {
    if name.is_empty() {
        return Some(Vec::new());
    }
    let n = Name::from_text_raw(name)?;
    let b = n.as_bytes();
    let rel = &b[..b.len() - 1];
    if rel.len() + zone_len > wire::MAX_NAME {
        return None;
    }
    Some(rel.to_vec())
}

/// FxHash over bytes: zone and owner names are ours, so lookups probe at most
/// the clusters our own keys form, whatever the query.
pub fn hash(b: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = b.len() as u64;
    let (chunks, rest) = b.as_chunks::<8>();
    for c in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(*c)).wrapping_mul(K);
    }
    for &c in rest {
        h = (h.rotate_left(5) ^ c as u64).wrapping_mul(K);
    }
    h ^ (h >> 29)
}

#[derive(Default, Clone, Copy)]
pub struct FxBuild;

pub struct FxHasher(u64);

impl Hasher for FxHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0 = self.0.rotate_left(5) ^ hash(bytes);
    }
}

impl BuildHasher for FxBuild {
    type Hasher = FxHasher;
    fn build_hasher(&self) -> FxHasher {
        FxHasher(0)
    }
}

/// Every zone the node serves, by lower-case wire name. Keys are shared with
/// the zone, so cloning the map for an update copies pointers only.
#[derive(Default)]
pub struct Index {
    pub zones: HashMap<Arc<[u8]>, Arc<Zone>, FxBuild>,
}

impl Index {
    /// The zone qname (lower case) falls in: the longest suffix that is a
    /// zone. Returns the zone and the length of the relative part.
    pub fn find_zone(&self, qname: &[u8]) -> Option<(&Arc<Zone>, usize)> {
        let mut off = 0;
        loop {
            if qname[off] == 0 {
                // The root is never a zone.
                return None;
            }
            if let Some(z) = self.zones.get(&qname[off..]) {
                return Some((z, off));
            }
            off += 1 + qname[off] as usize;
        }
    }

    pub fn insert(&mut self, z: Zone) {
        let key: Arc<[u8]> = z.name.as_ref().into();
        self.zones.insert(key, Arc::new(z));
    }

    pub fn remove(&mut self, name: &str) {
        if let Some(n) = Name::from_text_raw(&name.to_ascii_lowercase()) {
            self.zones.remove(n.as_bytes());
        }
    }

    pub fn record_count(&self) -> usize {
        self.zones
            .values()
            .map(|z| {
                (0..z.set_count() as u32)
                    .map(|s| z.rdata(s).count())
                    .sum::<usize>()
            })
            .sum()
    }

    pub fn heap_size(&self) -> usize {
        self.zones
            .values()
            .map(|z| z.heap_size() + std::mem::size_of::<Zone>() + z.name.len())
            .sum()
    }
}

/// Types at a node for an NSEC bitmap: an ALIAS stands for A and AAAA.
pub fn present_types(z: &Zone, node: Option<NodeId>, out: &mut Vec<u16>) {
    let Some(node) = node else { return };
    for s in z.sets(node) {
        let t = z.set(s).rtype;
        if t == rtype::ALIAS {
            out.extend_from_slice(&[rtype::A, rtype::AAAA]);
        } else {
            out.push(t);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn rec(name: &str, t: u16, data: &str, ttl: u32) -> RecordRow {
        RecordRow {
            id: format!("{name}/{t}/{data}"),
            name: name.into(),
            rtype: t,
            data: data.into(),
            ttl,
            ..Default::default()
        }
    }

    fn rel(s: &str) -> Vec<u8> {
        relative(s, 13).unwrap()
    }

    #[test]
    fn nodes_and_ents() {
        let row = ZoneRow {
            name: "example.com".into(),
            ..Default::default()
        };
        let mut recs = vec![
            rec("www", rtype::A, "192.0.2.1", 300),
            rec("www", rtype::A, "192.0.2.2", 60),
            rec("www", rtype::A, "192.0.2.1", 30),
            rec("www", rtype::TXT, "hello", 300),
            rec("www", rtype::MX, "10 mail.example.com", 300),
            rec("a.b.c", rtype::TXT, "x", 300),
            rec("*.w", rtype::A, "192.0.2.9", 300),
            rec("bad", rtype::A, "nope", 300),
            rec("half", rtype::A, "nope", 300),
            rec("half", rtype::A, "192.0.2.5", 300),
        ];
        let z = Zone::build(&row, &mut recs).unwrap();
        let www = z.node(&rel("www")).unwrap();
        let a = z.find_set(www, rtype::A).unwrap();
        // The duplicate is dropped, and only served records set the TTL.
        assert_eq!(z.rdata(a).count(), 2);
        assert_eq!(z.set(a).ttl, 60);
        let addrs: Vec<&[u8]> = z
            .rdata(a)
            .map(|(s, e)| &z.data[s as usize..e as usize])
            .collect();
        assert_eq!(addrs, vec![&[192, 0, 2, 1][..], &[192, 0, 2, 2][..]]);
        let txt = z.find_set(www, rtype::TXT).unwrap();
        assert_eq!(z.first(txt).unwrap(), b"\x05hello");
        let mx = z.find_set(www, rtype::MX).unwrap();
        assert_eq!(
            z.first(mx).unwrap(),
            b"\x00\x0a\x04mail\x07example\x03com\x00"
        );
        assert_eq!(z.sets(www).len(), 3);

        assert!(z.node(&rel("b.c")).is_some());
        assert!(z.node(&rel("c")).is_some());
        assert!(z.node(&[]).is_some());
        assert!(z.node(&rel("nope")).is_none());
        assert_eq!(z.sets(z.node(&rel("c")).unwrap()).len(), 0);
        let bad = z.find_set(z.node(&rel("bad")).unwrap(), rtype::A).unwrap();
        assert!(z.set(bad).broken());
        assert!(z.set(bad).is_empty());
        assert_eq!(z.rdata(bad).count(), 0);
        let half = z.find_set(z.node(&rel("half")).unwrap(), rtype::A).unwrap();
        assert!(z.set(half).broken());
        assert_eq!(z.rdata(half).count(), 1);

        let mut idx = Index::default();
        idx.insert(z);
        let q = Name::from_text("x.www.example.com").unwrap();
        let (z, off) = idx.find_zone(q.as_bytes()).unwrap();
        assert_eq!(&*z.text, "example.com");
        assert_eq!(&q.as_bytes()[..off], b"\x01x\x03www");
        assert!(
            idx.find_zone(Name::from_text("example.org").unwrap().as_bytes())
                .is_none()
        );
    }

    /// More distinct TTLs than the index holds: the rest are stored inline,
    /// and every set still reads back its own TTL and data.
    #[test]
    fn ttls_beyond_the_table() {
        let row = ZoneRow {
            name: "example.com".into(),
            ..Default::default()
        };
        let n = TTL_INLINE as usize + 100;
        let mut recs: Vec<RecordRow> = (0..n)
            .map(|i| {
                rec(
                    &format!("h{i}"),
                    rtype::A,
                    &format!("10.0.{}.{}", i >> 8 & 255, i & 255),
                    i as u32 + 1,
                )
            })
            .collect();
        recs.push(rec("h5", rtype::TXT, "x", 7));
        let z = Zone::build(&row, &mut recs).unwrap();
        assert!(z.ttls.len() <= TTL_INLINE as usize);
        for i in (0..n).step_by(97).chain([n - 1]) {
            let node = z.node(&rel(&format!("h{i}"))).unwrap();
            let a = z.find_set(node, rtype::A).unwrap();
            assert_eq!(z.set(a).ttl, i as u32 + 1, "h{i}");
            assert_eq!(
                z.first(a).unwrap(),
                &[10, 0, (i >> 8 & 255) as u8, (i & 255) as u8]
            );
        }
        let txt = z.find_set(z.node(&rel("h5")).unwrap(), rtype::TXT).unwrap();
        assert_eq!((z.set(txt).ttl, z.first(txt).unwrap()), (7, &b"\x01x"[..]));
    }

    #[test]
    fn empty_zone() {
        let row = ZoneRow {
            name: "empty.test".into(),
            ..Default::default()
        };
        let z = Zone::build(&row, &mut []).unwrap();
        assert!(z.node(&[]).is_some());
        assert_eq!(z.sets(z.node(&[]).unwrap()).len(), 0);
        assert!(z.node(b"\x01x").is_none());
    }

    /// A zone of n records shaped like real ones: mostly A, some AAAA, TXT,
    /// CNAME, MX; two records per name on average.
    pub fn synthetic(n: usize) -> Zone {
        let row = ZoneRow {
            name: "example.com".into(),
            ..Default::default()
        };
        let mut recs = Vec::with_capacity(n);
        for i in 0..n {
            let name = format!("host{}", i / 2);
            let (t, d) = match i % 20 {
                0..=11 => (rtype::A, format!("192.0.{}.{}", (i / 256) % 256, i % 256)),
                12..=13 => (rtype::AAAA, format!("2001:db8::{:x}", i)),
                14..=16 => (
                    rtype::TXT,
                    "v=spf1 include:_spf.example.net ~all".to_string(),
                ),
                17..=18 => (rtype::CNAME, format!("target{}.example.net", i)),
                _ => (rtype::MX, "10 mail.example.com".to_string()),
            };
            recs.push(RecordRow {
                id: i.to_string(),
                name,
                rtype: t,
                data: d,
                ttl: 300,
                ..Default::default()
            });
        }
        Zone::build(&row, &mut recs).unwrap()
    }

    #[test]
    #[ignore]
    fn size_report() {
        use crate::wire::Rr;
        println!("size_of Name   = {}", std::mem::size_of::<Name>());
        println!("size_of Rr     = {}", std::mem::size_of::<Rr>());
        println!("size_of Node   = {}", std::mem::size_of::<Node>());
        println!("size_of RrSet  = {}", std::mem::size_of::<RrSet>());
        println!("size_of Zone   = {}", std::mem::size_of::<Zone>());
        let z = synthetic(100_000);
        println!(
            "100k records: nodes {} sets {} | names {} B, nodes {} B, table {} B, sets {} B, rdata {} B | total {} B = {:.1} B/record",
            z.nodes.len(),
            z.sets.len(),
            z.names.len(),
            z.nodes.len() * std::mem::size_of::<Node>(),
            z.table.len() * 4,
            z.sets.len() * std::mem::size_of::<RrSet>(),
            z.data.len(),
            z.heap_size(),
            z.heap_size() as f64 / 100_000.0
        );
        let names: Vec<Vec<u8>> = (0..60_000)
            .map(|i| relative(&format!("host{i}"), 13).unwrap())
            .collect();
        let t = std::time::Instant::now();
        let mut found = 0;
        for i in 0..1_000_000 {
            found += z.node(&names[i % names.len()]).is_some() as usize;
        }
        println!("1M lookups: {:?} ({found} found)", t.elapsed());
    }
}

#[cfg(test)]
mod hash_unchanged {
    use super::hash;

    /// The hash before as_chunks (clippy 1.98): the same values, so the
    /// index lays out the same.
    fn reference(b: &[u8]) -> u64 {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h: u64 = b.len() as u64;
        #[allow(clippy::chunks_exact_to_as_chunks)]
        let mut chunks = b.chunks_exact(8);
        for c in &mut chunks {
            h = (h.rotate_left(5) ^ u64::from_le_bytes(c.try_into().unwrap())).wrapping_mul(K);
        }
        for &c in chunks.remainder() {
            h = (h.rotate_left(5) ^ c as u64).wrapping_mul(K);
        }
        h ^ (h >> 29)
    }

    #[test]
    fn same_as_before() {
        let data: Vec<u8> = (0..=255u8).cycle().take(300).collect();
        for len in 0..data.len() {
            assert_eq!(hash(&data[..len]), reference(&data[..len]), "length {len}");
        }
        assert_eq!(
            hash(b"\x07example\x03com\x00"),
            reference(b"\x07example\x03com\x00")
        );
    }
}

#[cfg(test)]
mod cost {
    use super::*;

    fn zone(recs: Vec<RecordRow>) -> usize {
        let row = ZoneRow {
            name: "example.com".into(),
            ..Default::default()
        };
        let mut recs = recs;
        let z = Zone::build(&row, &mut recs).unwrap();
        z.heap_size() - z.name.len() - z.text.len()
    }

    /// Bytes each record type costs in the index: alone at its own name
    /// (node + name + table slot + RRset + data), and as one more record in
    /// an existing RRset (data only).
    #[test]
    #[ignore]
    fn per_type() {
        const N: usize = 10_000;
        // Type name, type, data of the i-th record.
        type Case = (&'static str, u16, fn(usize) -> String);
        let cases: &[Case] = &[
            ("A", rtype::A, |i| {
                format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255)
            }),
            ("AAAA", rtype::AAAA, |i| format!("2001:db8::{i:x}")),
            ("CNAME", rtype::CNAME, |i| format!("t{i}.cdn.example.net")),
            ("NS", rtype::NS, |i| format!("ns{i}.example.net")),
            ("MX", rtype::MX, |i| format!("10 mx{i}.example.net")),
            ("SRV", rtype::SRV, |i| {
                format!("10 5 5060 sip{i}.example.net")
            }),
            ("TXT 36 chars", rtype::TXT, |i| {
                format!("v=spf1 include:_spf{i:05}.example ~all")
            }),
            ("CAA", rtype::CAA, |i| format!("0 issue \"ca{i}.example\"")),
            ("HTTPS", rtype::HTTPS, |i| {
                format!("1 . alpn=h2,h3 port={}", 1000 + i % 60000)
            }),
            ("ALIAS", rtype::ALIAS, |i| format!("app{i}.example.net")),
        ];
        let empty = zone(Vec::new());
        println!(
            "{:<14} {:>12} {:>14} {:>12}",
            "type", "own name", "extra in set", "wire RDATA"
        );
        for (label, t, data) in cases {
            // Owner names of 8 bytes on the wire ("h000001"), like typical
            // hosts.
            let alone: Vec<RecordRow> = (0..N)
                .map(|i| RecordRow {
                    id: i.to_string(),
                    name: format!("h{i:06}"),
                    rtype: *t,
                    data: data(i),
                    ttl: 300,
                    ..Default::default()
                })
                .collect();
            let shared: Vec<RecordRow> = (0..N)
                .map(|i| RecordRow {
                    id: i.to_string(),
                    name: "h000000".into(),
                    rtype: *t,
                    data: data(i),
                    ttl: 300,
                    ..Default::default()
                })
                .collect();
            let mut rd = Vec::new();
            rdata::encode(*t, &data(1), &mut rd).unwrap();
            let a = (zone(alone) - empty) as f64 / N as f64;
            let s = (zone(shared) - empty) as f64 / N as f64;
            println!("{label:<14} {a:>10.1} B {s:>12.1} B {:>10} B", rd.len());
        }
    }
}
