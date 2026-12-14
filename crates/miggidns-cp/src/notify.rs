//! NOTIFY (RFC 1996) to the targets of a zone's transfer settings
//! ([`crate::transfers`]) once its serial moved: the secondaries of ours
//! then transfer the zone from the nodes instead of waiting for their next
//! refresh.
//!
//! A loop ([`run`]) looks for zones whose serial is not the one last
//! notified, and whose last change is at least `--notify-delay` (hidden,
//! 5 s) old: by then the nodes have it, and a burst of changes makes one
//! NOTIFY. Each target gets a NOTIFY signed with the zone's transfer key,
//! with our SOA in the answer section, over UDP from the
//! `--transfer-source` address, sent again up to 3 times while it is not
//! answered; then the serial counts as notified, answered or not (the
//! secondary still has its refresh timer). One target gets at most one
//! NOTIFY every [`PACE`]. Several control plane processes share the work:
//! a zone is claimed for [`CLAIM`] before its NOTIFYs go out.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use miggidns_dns::{wire::Name, xfr::Soa};
use sea_orm::{ConnectionTrait, DatabaseConnection};
use tokio::task::JoinSet;

use crate::{
    addresses, auth::now_micros, changelog::statement, secondary::Transfers, transfers::split_list,
    tsig_keys, zonefile, zonefile::SoaNames,
};

/// How long a claim on a zone's NOTIFYs holds another process off.
const CLAIM: Duration = Duration::from_secs(60);
/// Zones notified per round.
const BATCH: i64 = 64;
/// The least time between two NOTIFYs to one target address.
const PACE: Duration = Duration::from_millis(20);
/// Sends of one NOTIFY: the first and 3 more (RFC 1996 3.6).
const TRIES: usize = 4;

/// When each target may get its next NOTIFY.
#[derive(Default)]
struct Pace(Mutex<HashMap<IpAddr, Instant>>);

impl Pace {
    /// Waits for `ip`'s turn.
    async fn turn(&self, ip: IpAddr) {
        let at = {
            let mut next = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if next.len() > 10_000 {
                next.retain(|_, at| *at > now);
            }
            let at = next.get(&ip).copied().unwrap_or(now).max(now);
            next.insert(ip, at + PACE);
            at
        };
        tokio::time::sleep_until(at.into()).await;
    }
}

/// Sends the NOTIFYs that are due until the process ends.
pub async fn run(db: DatabaseConnection, transfers: Arc<Transfers>, soa_names: SoaNames) {
    let pace = Arc::new(Pace::default());
    loop {
        tokio::time::sleep(transfers.config.tick.min(Duration::from_secs(1))).await;
        match round(&db, &transfers, &soa_names, &pace).await {
            Ok(0) => {}
            Ok(n) => tracing::debug!(zones = n, "sent NOTIFYs"),
            Err(e) => tracing::error!("failed to send NOTIFYs: {e}"),
        }
    }
}

/// One round: claims the zones due, notifies their targets, notes the
/// serials. How many zones it took.
async fn round(
    db: &DatabaseConnection,
    transfers: &Arc<Transfers>,
    soa_names: &SoaNames,
    pace: &Arc<Pace>,
) -> Result<usize, sea_orm::DbErr> {
    let now = now_micros();
    let ready = now - time::Duration::try_from(transfers.config.notify_delay).unwrap_or_default();
    let stale = now - time::Duration::try_from(CLAIM).unwrap_or_default();
    let rows = db
        .query_all_raw(statement(
            "UPDATE zone_transfers t SET notify_claimed_at = $1
             FROM zones z
             WHERE z.id = t.zone_id AND t.zone_id IN (
                 SELECT t2.zone_id FROM zone_transfers t2 JOIN zones z2 ON z2.id = t2.zone_id
                 WHERE cardinality(t2.notify) > 0
                     AND t2.notified_serial IS DISTINCT FROM z2.serial
                     AND (z2.updated_at IS NULL OR z2.updated_at <= $2)
                     AND (t2.notify_claimed_at IS NULL OR t2.notify_claimed_at < $3)
                 ORDER BY z2.updated_at LIMIT $4
                 FOR UPDATE OF t2 SKIP LOCKED)
             RETURNING t.zone_id, z.name, z.serial, z.account_id,
                 array_to_string(t.notify, ',') AS notify, t.tsig_key_id::text AS key_id",
            [now.into(), ready.into(), stale.into(), BATCH.into()],
        ))
        .await?;
    let mut zones = JoinSet::new();
    let count = rows.len();
    for row in rows {
        let zone_id: String = row.try_get("", "zone_id")?;
        let name: String = row.try_get("", "name")?;
        let serial = row.try_get::<i64>("", "serial")? as u32;
        let account: String = row.try_get("", "account_id")?;
        let targets = split_list(row.try_get("", "notify")?);
        let key_id: String = row.try_get("", "key_id")?;
        let (db, transfers, soa_names, pace) = (
            db.clone(),
            transfers.clone(),
            soa_names.clone(),
            pace.clone(),
        );
        zones.spawn(async move {
            notify_zone(
                &db, &transfers, &soa_names, &pace, &account, &name, serial, &targets, &key_id,
            )
            .await;
            let done = db
                .execute_raw(statement(
                    "UPDATE zone_transfers SET notified_serial = $2, notify_claimed_at = NULL
                     WHERE zone_id = $1",
                    [zone_id.into(), i64::from(serial).into()],
                ))
                .await;
            if let Err(e) = done {
                tracing::error!(zone = %name, "failed to note the NOTIFY: {e}");
            }
        });
    }
    while zones.join_next().await.is_some() {}
    Ok(count)
}

/// Notifies every target of `zone` at `serial`, at once.
#[allow(clippy::too_many_arguments)]
async fn notify_zone(
    db: &DatabaseConnection,
    transfers: &Arc<Transfers>,
    soa_names: &SoaNames,
    pace: &Arc<Pace>,
    account: &str,
    zone: &str,
    serial: u32,
    targets: &[String],
    key_id: &str,
) {
    let key = match tsig_keys::transfer_key(db, account, key_id).await {
        Ok(Some(k)) if k.valid_at(now_micros()) => match k.tsig() {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!(zone, "NOTIFY not sent: TSIG key: {e}");
                return;
            }
        },
        Ok(_) => {
            tracing::warn!(zone, "NOTIFY not sent: the transfer key is gone or expired");
            return;
        }
        Err(e) => {
            tracing::error!(zone, "NOTIFY not sent: TSIG key: {e}");
            return;
        }
    };
    let Some(name) = Name::from_text(zone) else {
        return;
    };
    let soa = Soa {
        ttl: zonefile::SOA_MINIMUM,
        mname: soa_names.mname.to_string(),
        rname: soa_names.rname.to_string(),
        serial,
        refresh: zonefile::SOA_REFRESH,
        retry: zonefile::SOA_RETRY,
        expire: zonefile::SOA_EXPIRE,
        minimum: zonefile::SOA_MINIMUM,
    };
    let mut sends = JoinSet::new();
    for target in targets {
        let Ok(addr) = addresses::server(target, "notify", true) else {
            continue;
        };
        let (transfers, pace, name, soa, key) = (
            transfers.clone(),
            pace.clone(),
            name.clone(),
            soa.clone(),
            key.clone(),
        );
        let zone = zone.to_string();
        sends.spawn(async move {
            pace.turn(addr.ip()).await;
            match transfers
                .config
                .client
                .notify(addr, &name, &soa, Some(&key), TRIES)
                .await
            {
                Ok(()) => tracing::info!(zone, serial, target = %addr, "sent NOTIFY"),
                Err(e) => tracing::warn!(zone, serial, target = %addr, "NOTIFY failed: {e}"),
            }
        });
    }
    while sends.join_next().await.is_some() {}
}
