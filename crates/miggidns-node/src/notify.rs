//! NOTIFY (RFC 1996) for secondary zones: the engine accepts one from an
//! address in the zone's notify_from and queues it here; a task passes it
//! on to the control plane (Notify), which then asks the primaries for
//! their SOA. The queue is bounded and the same NOTIFY again within a few
//! seconds is passed on once, so a chatty primary costs the control plane
//! one call.
//!
//! A TSIG on a NOTIFY is not checked (the node has no key for it) and the
//! answer is unsigned: the address list is the check, and all a NOTIFY can
//! do is make the control plane look at the primaries' SOA, which is safe.

use crate::{pb, pb::control_plane_service_client::ControlPlaneServiceClient, stats::LogLimit};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tonic::transport::Channel;
use tracing::{debug, info, warn};

/// NOTIFYs waiting for the control plane; more are dropped (the zone's
/// refresh timer catches up).
pub const QUEUE: usize = 256;
/// The same zone and serial again within this is passed on once.
pub const DEDUPE: Duration = Duration::from_secs(5);
/// Entries kept for deduplication before old ones are dropped.
const MAX_RECENT: usize = 4096;
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// A NOTIFY to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// As stored: lower case, no trailing dot.
    pub zone: String,
    /// From the NOTIFY's SOA; 0 without one.
    pub serial: u32,
    pub source: IpAddr,
}

/// What became of a NOTIFY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Queued {
    Yes,
    /// The same one was passed on moments ago.
    Duplicate,
    /// The queue is full.
    Full,
}

pub struct Notifier {
    tx: mpsc::Sender<Notice>,
    rx: Mutex<Option<mpsc::Receiver<Notice>>>,
    /// When each zone and serial was last queued.
    recent: Mutex<HashMap<(Box<str>, u32), Instant>>,
}

impl Default for Notifier {
    fn default() -> Notifier {
        let (tx, rx) = mpsc::channel(QUEUE);
        Notifier {
            tx,
            rx: Mutex::new(Some(rx)),
            recent: Mutex::new(HashMap::new()),
        }
    }
}

impl Notifier {
    /// Queues a NOTIFY for zone from source. Never waits.
    pub fn push(&self, zone: &str, serial: Option<u32>, source: IpAddr) -> Queued {
        let serial = serial.unwrap_or(0);
        let now = Instant::now();
        {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            if recent.len() >= MAX_RECENT {
                recent.retain(|_, at| now.duration_since(*at) < DEDUPE);
            }
            let key = (Box::from(zone), serial);
            if recent
                .get(&key)
                .is_some_and(|at| now.duration_since(*at) < DEDUPE)
            {
                return Queued::Duplicate;
            }
            recent.insert(key, now);
        }
        let n = Notice {
            zone: zone.to_string(),
            serial,
            source: source.to_canonical(),
        };
        match self.tx.try_send(n) {
            Ok(()) => Queued::Yes,
            Err(_) => {
                // Not passed on: the next one must not count as a duplicate.
                self.recent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(Box::from(zone), serial));
                Queued::Full
            }
        }
    }

    /// The queue's other end, for the task that passes NOTIFYs on; once.
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<Notice>> {
        self.rx.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Passes queued NOTIFYs on to the control plane, one at a time, until the
/// queue closes. A control plane without Notify yet is logged once; the
/// NOTIFYs are dropped then, and the zones' timers do the work.
pub async fn forward(
    mut cp: ControlPlaneServiceClient<Channel>,
    mut rx: mpsc::Receiver<Notice>,
    node_id: String,
) {
    let mut unimplemented = false;
    let log = LogLimit::new(5);
    while let Some(n) = rx.recv().await {
        let req = pb::NotifyRequest {
            zone: n.zone.clone(),
            serial: n.serial,
            source: n.source.to_string(),
        };
        let started = Instant::now();
        let err = match tokio::time::timeout(CALL_TIMEOUT, cp.notify(req)).await {
            Ok(Ok(_)) => {
                info!(node_id = %node_id, zone = %n.zone, serial = n.serial, from = %n.source, took = ?started.elapsed(), "NOTIFY passed to the control plane");
                continue;
            }
            Ok(Err(e)) if e.code() == tonic::Code::Unimplemented => {
                if !std::mem::replace(&mut unimplemented, true) {
                    warn!(node_id = %node_id, zone = %n.zone, "The control plane does not take NOTIFY yet; dropping them (logged once)");
                } else {
                    debug!(node_id = %node_id, zone = %n.zone, "NOTIFY dropped: control plane does not take them");
                }
                continue;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timeout".to_string(),
        };
        if let Some(held_back) = log.allow() {
            warn!(node_id = %node_id, zone = %n.zone, from = %n.source, err = %err, held_back, "Passing on NOTIFY failed; the zone's refresh timer catches up");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_dedupes_and_is_bounded() {
        let n = Notifier::default();
        let mut rx = n.take_receiver().unwrap();
        assert!(n.take_receiver().is_none());
        let src: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(n.push("a.test", Some(5), src), Queued::Yes);
        assert_eq!(n.push("a.test", Some(5), src), Queued::Duplicate);
        // Another serial or zone is another NOTIFY.
        assert_eq!(n.push("a.test", Some(6), src), Queued::Yes);
        assert_eq!(n.push("b.test", None, src), Queued::Yes);
        let got = rx.try_recv().unwrap();
        assert_eq!(
            got,
            Notice {
                zone: "a.test".into(),
                serial: 5,
                source: "192.0.2.1".parse().unwrap(),
            }
        );
        assert_eq!(rx.try_recv().unwrap().serial, 6);
        assert_eq!(rx.try_recv().unwrap().zone, "b.test");
        // Full: dropped, and not remembered as passed on.
        for i in 0..QUEUE as u32 {
            assert_eq!(n.push("c.test", Some(i), src), Queued::Yes);
        }
        assert_eq!(n.push("d.test", Some(1), src), Queued::Full);
        rx.try_recv().unwrap();
        assert_eq!(n.push("d.test", Some(1), src), Queued::Yes);
    }
}
