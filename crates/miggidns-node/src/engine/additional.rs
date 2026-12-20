use super::{
    Engine, Name, QNAME, Scratch, Zone, ZoneKey, find_cut, in_zone, push_set, rdata, rtype, wire,
};
use tracing::error;

impl Engine {
    /// Fills the additional section with the A and AAAA records of the
    /// names that the NS, MX and SRV records of the answer point to (RFC
    /// 1034 4.3.2, RFC 2782), so the resolver need not ask for them. Only
    /// names this zone is authoritative for: not below a cut, and no
    /// wildcard expansions or ALIAS lookups. Pools answer as they would to
    /// a query for the name. Signed when the answer is.
    pub(super) fn target_addresses(&self, z: &Zone, kd: Option<&ZoneKey>, s: &mut Scratch) {
        let qname = s.resp.names[QNAME as usize].clone();
        let mut seen: Vec<Name> = Vec::new();
        for i in 0..s.resp.answer.len() {
            let rr = s.resp.answer[i];
            if !matches!(rr.rtype, rtype::NS | rtype::MX | rtype::SRV) {
                continue;
            }
            let target = rdata::target(rr.rtype, s.resp.rdata(&rr, &z.data));
            // SRV "." says the service is not offered.
            if target.len() <= 1 {
                continue;
            }
            let target = wire::match_case_suffix(target, qname.as_bytes());
            let lower = target.to_lowercase();
            if seen.contains(&lower) {
                continue;
            }
            seen.push(lower.clone());
            let Some(trel) = in_zone(lower.as_bytes(), &z.name) else {
                continue;
            };
            if find_cut(z, trel).is_some() {
                continue;
            }
            let Some(node) = z.node(trel) else { continue };
            let owner = s.resp.name(target);
            for t in [rtype::A, rtype::AAAA] {
                if let Some(set) = z.find_set(node, t) {
                    push_set(z, set, owner, false, &self.health, &mut s.resp.additional);
                }
            }
        }
        let Some(key) = kd else { return };
        std::mem::swap(&mut s.rrs, &mut s.resp.additional);
        let r = self.sign_into(z, key, s);
        std::mem::swap(&mut s.rrs, &mut s.resp.additional);
        if let Err(e) = r {
            // The answer is complete without them.
            error!(zone = %z.text, err = %e, "Failed to sign additional section");
            s.resp.additional.clear();
        }
    }
}
