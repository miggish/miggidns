//! The zones' name servers. Each pool has a list of host names (`PATCH
//! /instance/pools/{pool}`, and an account's own pool `PATCH
//! /accounts/{account}/pools/{pool}`); a zone's assigned name servers are
//! the names of the pools it is published to ([`assigned`]), the ones to set
//! at its registrar.
//!
//! A new zone gets one apex NS record per assigned name
//! ([`crate::zones::create`]). A zone without apex NS records gets them when
//! a pool's names are set and once when the control plane starts
//! ([`backfill`], `--apex-ns-backfill`). They are records like any other:
//! users change or delete them, and a zone with any apex NS record is never
//! touched.

use std::collections::{BTreeMap, HashMap};

use prost::Message;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, EntityTrait};

use crate::{
    api::ApiError,
    audit::{self, Origin, Source},
    changelog::{self, Wakes, statement},
    db::entity::zone,
    pb, zones,
};

/// The most name servers a pool may have.
pub const MAX_NAMESERVERS: usize = 8;

/// What [`backfill`] does (`--apex-ns-backfill`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Backfill {
    /// Adds the records.
    #[default]
    On,
    /// Only logs how many zones would get them.
    DryRun,
    /// Neither.
    Off,
}

/// A pool's name servers as given, checked and as stored: trimmed, lower
/// case, one trailing dot dropped, each a host name (letters, digits and
/// hyphens, at least two labels), the first of duplicates kept, at most
/// [`MAX_NAMESERVERS`]. Empty is none.
pub fn normalize(given: &[String]) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::with_capacity(given.len());
    for name in given {
        let host = host_name(name)?;
        if !names.contains(&host) {
            names.push(host);
        }
    }
    if names.len() > MAX_NAMESERVERS {
        return Err(format!(
            "a pool has at most {MAX_NAMESERVERS} name servers, got {}",
            names.len()
        ));
    }
    Ok(names)
}

fn host_name(given: &str) -> Result<String, String> {
    let bad = |why: String| format!("name server {given:?} is not a host name: {why}");
    let trimmed = given.trim();
    if trimmed.is_empty() {
        return Err(bad("empty".into()));
    }
    // Checked as a zone name is: labels, length, at least two labels, no
    // IPv4 address.
    let host = miggidns_dns::record::zone_name(trimmed).map_err(|e| {
        let why = e.split_once(": ").map_or(e.as_str(), |(_, why)| why);
        bad(why.to_string())
    })?;
    if host.contains('_') {
        return Err(bad("use letters, digits and '-'".into()));
    }
    Ok(host)
}

/// The assigned name servers of each of the zones `zone_ids` that has any:
/// the names of the pools it is active or pending in (not suspended), the
/// instance's pools first, then the account's own, each group by the pools'
/// age; each pool's names in their order, the first of duplicates kept.
pub async fn assigned(
    db: &impl ConnectionTrait,
    zone_ids: &[String],
) -> Result<HashMap<String, Vec<String>>, DbErr> {
    let mut assigned: HashMap<String, Vec<String>> = HashMap::new();
    if zone_ids.is_empty() {
        return Ok(assigned);
    }
    let rows = db
        .query_all_raw(statement(
            "SELECT zp.zone_id, p.nameservers FROM zone_pools zp
             JOIN pools p ON p.id = zp.pool_id
             WHERE zp.zone_id = ANY($1) AND zp.state IN ('active', 'pending')
             AND cardinality(p.nameservers) > 0
             ORDER BY zp.zone_id, p.owner_account_id IS NULL DESC, p.created_at, p.id",
            [zone_ids.to_vec().into()],
        ))
        .await?;
    for row in rows {
        let zone: String = row.try_get("", "zone_id")?;
        let names: Vec<String> = row.try_get("", "nameservers")?;
        let list = assigned.entry(zone).or_default();
        for name in names {
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    Ok(assigned)
}

/// Which zones a [`backfill`] looks at.
#[derive(Clone, Copy, Debug, Default)]
pub struct Scope<'a> {
    /// Only zones published to this pool (in any state).
    pub pool: Option<&'a str>,
    /// Only zones of this account.
    pub account: Option<&'a str>,
}

/// Gives each zone in `scope` that has no apex NS record and assigned name
/// servers one apex NS record per name ([`crate::zones::insert_apex_ns`]),
/// as the control plane's own change (audit source `system`): one change
/// per account under its lock, each zone a new serial, the nodes of the
/// pools it is active in get the records. A zone over its record quota, or
/// whose records clash with its others, is skipped with a warning. Answers
/// how many zones got records ([`Backfill::DryRun`]: would get them).
pub async fn backfill(
    db: &DatabaseConnection,
    wakes: &Wakes,
    max_records: u64,
    mode: Backfill,
    scope: Scope<'_>,
) -> Result<u64, ApiError> {
    if mode == Backfill::Off {
        return Ok(0);
    }
    let rows = db
        .query_all_raw(statement(
            "SELECT z.id, z.account_id FROM zones z
             WHERE NOT EXISTS (SELECT 1 FROM records r
                 WHERE r.zone_id = z.id AND r.type = 2 AND r.name IN ('@', ''))
             AND EXISTS (SELECT 1 FROM zone_pools zp JOIN pools p ON p.id = zp.pool_id
                 WHERE zp.zone_id = z.id AND zp.state IN ('active', 'pending')
                 AND cardinality(p.nameservers) > 0)
             AND ($1::text IS NULL OR EXISTS (SELECT 1 FROM zone_pools zp
                 WHERE zp.zone_id = z.id AND zp.pool_id = $1))
             AND ($2::text IS NULL OR z.account_id = $2)
             ORDER BY z.account_id, z.created_at, z.id",
            [
                scope.pool.map(str::to_string).into(),
                scope.account.map(str::to_string).into(),
            ],
        ))
        .await?;
    let mut by_account: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &rows {
        let account: String = row.try_get("", "account_id")?;
        by_account
            .entry(account)
            .or_default()
            .push(row.try_get("", "id")?);
    }
    let (pool, account) = (scope.pool.unwrap_or("*"), scope.account.unwrap_or("*"));
    if mode == Backfill::DryRun {
        tracing::info!(
            zones = rows.len(),
            pool,
            account,
            "apex NS backfill, dry run: this many zones without apex NS records would get them"
        );
        return Ok(rows.len() as u64);
    }
    let mut added = 0;
    for (owner, ids) in by_account {
        let id = owner.clone();
        let done = changelog::locked(
            db,
            wakes,
            &id,
            move |tx| {
                Box::pin(async move { backfill_account(tx, &owner, &ids, max_records).await })
            },
            |_| {},
        )
        .await;
        match done {
            Ok(n) => added += n,
            // Deleted meanwhile, say: the other accounts still get theirs.
            Err(e) => tracing::warn!(
                account = %id,
                error = %e,
                "apex NS backfill of an account failed"
            ),
        }
    }
    tracing::info!(
        zones = added,
        pool,
        account,
        "apex NS backfill: added apex NS records to this many zones without them"
    );
    Ok(added)
}

/// [`backfill`] of one account's zones `ids`, under its lock: how many got
/// records, and the pools whose logs grew.
async fn backfill_account(
    tx: &impl ConnectionTrait,
    account: &str,
    ids: &[String],
    max_records: u64,
) -> Result<(u64, Vec<String>), ApiError> {
    let names = assigned(tx, ids).await?;
    let origin = Origin::new(Source::System);
    // Each pool's log gets one entry with the zones active there.
    let mut by_pool: BTreeMap<String, Vec<pb::Zone>> = BTreeMap::new();
    let mut added = 0;
    for id in ids {
        let Some(names) = names.get(id).filter(|n| !n.is_empty()) else {
            continue;
        };
        // Checked again under the lock: deleted, moved or given apex NS
        // records meanwhile.
        let Some(zone) = zone::Entity::find_by_id(id.as_str()).one(tx).await? else {
            continue;
        };
        if zone.account_id != account || has_apex_ns(tx, &zone.id).await? {
            continue;
        }
        let before = audit::snapshot(tx, &zone.id, ["@"]).await?;
        let rows = match zones::insert_apex_ns(tx, &zone, names, max_records).await {
            Ok(rows) => rows,
            // Refused before anything was written: over the quota, or a
            // clash with the zone's records.
            Err(e) if e.status.is_client_error() => {
                tracing::warn!(zone = %zone.name, account, error = %e, "apex NS backfill skips the zone");
                continue;
            }
            Err(e) => return Err(e),
        };
        let after = audit::snapshot(tx, &zone.id, ["@"]).await?;
        audit::record_changes(tx, account, &zone.name, &origin, &before, &after).await?;
        let records = rows
            .iter()
            .map(|r| zones::record_proto(r, pb::UpdateType::Add))
            .collect();
        let logged = zones::zone_update(tx, &zone, records).await?;
        for pool in logged.pools {
            by_pool
                .entry(pool)
                .or_default()
                .extend(logged.update.zones.iter().cloned());
        }
        added += 1;
    }
    // In the logs' lock order (a BTreeMap's).
    for (pool, zones) in &by_pool {
        let update = pb::SyncUpdate {
            zones: zones.clone(),
            ..pb::SyncUpdate::default()
        };
        changelog::check_size(update.encoded_len())?;
        changelog::append_change(tx, pool, &update).await?;
    }
    Ok((added, by_pool.into_keys().collect()))
}

/// Whether the zone has an apex NS record.
async fn has_apex_ns(db: &impl ConnectionTrait, zone_id: &str) -> Result<bool, DbErr> {
    Ok(db
        .query_one_raw(statement(
            "SELECT 1 AS one FROM records
             WHERE zone_id = $1 AND type = 2 AND name IN ('@', '') LIMIT 1",
            [zone_id.into()],
        ))
        .await?
        .is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(
            normalize(&list(&[
                " NS1.Example.COM. ",
                "ns2.example.com",
                "ns1.example.com",
                "ns-3.sub.example.net.",
            ]))
            .unwrap(),
            ["ns1.example.com", "ns2.example.com", "ns-3.sub.example.net"]
        );
        assert!(normalize(&[]).unwrap().is_empty());
        // Duplicates count once towards the limit.
        let mut many: Vec<String> = (1..=8).map(|i| format!("ns{i}.example.com")).collect();
        many.push("NS1.example.com.".into());
        assert_eq!(normalize(&many).unwrap().len(), 8);
        many.push("ns9.example.com".into());
        let e = normalize(&many).unwrap_err();
        assert!(e.contains("at most 8 name servers, got 9"), "{e}");
    }

    #[test]
    fn bad_names_are_refused() {
        for bad in [
            "",
            "  ",
            "localhost",
            "ns1",
            "ns1.example.com..",
            ".",
            "ns1..example.com",
            "-ns.example.com",
            "ns_1.example.com",
            "ns 1.example.com",
            "192.0.2.1",
            "2001:db8::1",
            "ns1.exämple.com",
            "*.example.com",
        ] {
            let e = normalize(&list(&[bad])).unwrap_err();
            assert!(e.starts_with("name server "), "{bad}: {e}");
            assert!(e.contains("is not a host name"), "{bad}: {e}");
        }
        let long = format!("{}.example.com", "a".repeat(64));
        assert!(normalize(&[long]).is_err());
        let too_long = format!("{}.com", vec!["a".repeat(63); 4].join("."));
        assert!(normalize(&[too_long]).is_err());
    }
}
