use super::{
    Engine, NO_SLOT, Name, QNAME, Rr, Scratch, SetId, Zone, ZoneKey, dnssec, in_zone, rcode, rtype,
    wire,
};
use tracing::error;

impl Engine {
    pub(super) fn referral(
        &self,
        z: &Zone,
        rel: &[u8],
        cut_len: usize,
        ns_set: SetId,
        kd: Option<&ZoneKey>,
        s: &mut Scratch,
    ) -> u16 {
        s.resp.aa = false;
        let st = z.set(ns_set);
        if st.is_empty() {
            // Every NS row was broken: we can neither refer nor answer.
            return rcode::SERVFAIL;
        }
        let cut_name = Name::from_wire(&[&rel[rel.len() - cut_len..], &z.name[..]].concat());
        let qname = s.resp.names[QNAME as usize].clone();
        let owner = s.resp.name(wire::match_case_suffix(
            cut_name.as_bytes(),
            qname.as_bytes(),
        ));
        for rd in z.rdata(ns_set) {
            s.resp
                .authority
                .push(Rr::zone(owner, rtype::NS, st.ttl, rd, NO_SLOT).case_from_qname());
        }

        // Glue: A and AAAA of the nameservers that are names in this zone.
        // Every record of the set, with its own TTL: a pool's health,
        // weights and TTL cap (push_set) do not apply to glue, which is
        // only a hint for finding the child's servers. A resolver cannot
        // reach a server named below the cut without it, so a referral
        // that has no room for its glue is truncated.
        s.resp.additional_needed = true;
        let mut seen: Vec<Name> = Vec::new();
        for (a, b) in z.rdata(ns_set) {
            let target = wire::match_case_suffix(&z.data[a as usize..b as usize], qname.as_bytes());
            let lower = target.to_lowercase();
            let Some(trel) = in_zone(lower.as_bytes(), &z.name) else {
                continue;
            };
            if trel.is_empty() || seen.contains(&lower) {
                continue;
            }
            let Some(node) = z.node(trel) else { continue };
            seen.push(lower.clone());
            let glue_owner = s.resp.name(target);
            for t in [rtype::A, rtype::AAAA] {
                if let Some(set) = z.find_set(node, t) {
                    let ttl = z.set(set).ttl;
                    for rd in z.rdata(set) {
                        s.resp
                            .additional
                            .push(Rr::zone(glue_owner, t, ttl, rd, NO_SLOT));
                    }
                }
            }
        }

        if let Some(key) = kd {
            // No DS at the cut: the zone table holds none, so every
            // delegation is insecure. The NS RRset itself belongs to the child
            // and is not signed.
            s.types.clear();
            s.types.push(rtype::NS);
            let owner_name = s.resp.names[owner as usize].clone();
            let rd = s
                .resp
                .local_rdata(|b| dnssec::nsec_black_lie(owner_name.as_bytes(), &mut s.types, b));
            s.rrs.clear();
            s.rrs.push(Rr::local(
                owner,
                rtype::NSEC,
                z.min_ttl_or(self.cfg.soa.minimum),
                rd,
                NO_SLOT,
            ));
            if let Err(e) = self.sign_into(z, key, s) {
                error!(zone = %z.text, err = %e, "Failed to sign referral");
                return rcode::SERVFAIL;
            }
            s.resp.authority.extend_from_slice(&s.rrs);
        }
        rcode::NOERROR
    }
}
