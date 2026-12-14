//! Instance-wide quotas: how much one account may store, so that no tenant
//! makes a zone or an update too big to check, log or send to the nodes.
//! A write over a quota is refused (4xx over HTTP, REFUSED-style rcode over
//! RFC 2136) with a message naming the limit.

/// The quotas of this control plane (`--max-*` flags). 0 means no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Records one zone may hold.
    pub records_per_zone: u64,
    /// Zones one account may own.
    pub zones_per_account: u64,
    /// Operations (prerequisites, and adds and deletes in the update
    /// section) one RFC 2136 update may carry.
    pub ops_per_update: u64,
    /// Health checks one account may have: every node of its pools runs
    /// each of them.
    pub health_checks_per_account: u64,
}

impl Limits {
    pub const DEFAULT_RECORDS_PER_ZONE: u64 = 10_000;
    pub const DEFAULT_ZONES_PER_ACCOUNT: u64 = 100;
    pub const DEFAULT_OPS_PER_UPDATE: u64 = 1_000;
    pub const DEFAULT_HEALTH_CHECKS_PER_ACCOUNT: u64 = 50;
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            records_per_zone: Limits::DEFAULT_RECORDS_PER_ZONE,
            zones_per_account: Limits::DEFAULT_ZONES_PER_ACCOUNT,
            ops_per_update: Limits::DEFAULT_OPS_PER_UPDATE,
            health_checks_per_account: Limits::DEFAULT_HEALTH_CHECKS_PER_ACCOUNT,
        }
    }
}

/// Whether `n` is more than `limit`, a quota where 0 means no limit.
pub fn over(limit: u64, n: u64) -> bool {
    limit != 0 && n > limit
}

/// The most wire bytes one RRset may take: whatever fits one DNS message
/// (64 KiB, less the header and question). Not configurable: a bigger one
/// could never be answered.
pub const MAX_RRSET_WIRE_BYTES: usize = 65_535 - 512;

/// The wire bytes of the RRset of type `t` at `owner` (relative, "" for
/// the apex) of `zone` with the records `data`, as an answer carries it:
/// the owner name in full once, then a compression pointer per record.
pub fn rrset_wire_bytes<'a>(
    zone: &str,
    owner: &str,
    t: u16,
    data: impl IntoIterator<Item = &'a str>,
) -> usize {
    // Wire length of a name: its text plus the first length byte and the
    // root label.
    let name = if owner.is_empty() {
        zone.len() + 2
    } else {
        owner.len() + 1 + zone.len() + 2
    };
    let mut total = 0;
    let mut rd = Vec::new();
    for (i, d) in data.into_iter().enumerate() {
        rd.clear();
        // Data the nodes could not encode is refused elsewhere; its text
        // length is near enough here.
        let rdlen = match miggidns_dns::rdata::encode(t, d, &mut rd) {
            Ok(()) => rd.len(),
            Err(_) => d.len(),
        };
        // Type, class, TTL and RDATA length: 10 bytes.
        total += if i == 0 { name } else { 2 } + 10 + rdlen;
    }
    total
}

/// Refuses an RRset larger than [`MAX_RRSET_WIRE_BYTES`], with a message
/// naming the limit.
pub fn check_rrset<'a>(
    zone: &str,
    owner: &str,
    t: u16,
    data: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let bytes = rrset_wire_bytes(zone, owner, t, data);
    if bytes <= MAX_RRSET_WIRE_BYTES {
        return Ok(());
    }
    Err(format!(
        "{} {} records would take {bytes} bytes, more than the {MAX_RRSET_WIRE_BYTES} one DNS \
         message can carry",
        if owner.is_empty() { "@" } else { owner },
        miggidns_dns::record::type_name(t),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use miggidns_dns::wire::rtype;

    #[test]
    fn rrset_sizes() {
        // www.example.com: 17 bytes on the wire, A: 4 bytes of data.
        assert_eq!(rrset_wire_bytes("example.com", "www", rtype::A, []), 0);
        assert_eq!(
            rrset_wire_bytes("example.com", "www", rtype::A, ["192.0.2.1"]),
            17 + 10 + 4
        );
        assert_eq!(
            rrset_wire_bytes("example.com", "", rtype::A, ["192.0.2.1", "192.0.2.2"]),
            13 + 10 + 4 + 2 + 10 + 4
        );
        // TXT in 255-byte strings, each with a length byte.
        let txt = "x".repeat(600);
        assert_eq!(
            rrset_wire_bytes("example.com", "t", rtype::TXT, [txt.as_str()]),
            15 + 10 + 603
        );
    }

    #[test]
    fn quotas() {
        assert!(!over(0, u64::MAX));
        assert!(!over(3, 3));
        assert!(over(3, 4));
    }
}
