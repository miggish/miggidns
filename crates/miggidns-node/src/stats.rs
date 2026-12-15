//! Query counters for the control plane's stats API. Every dns thread counts
//! into its own shard (a mutex only that thread takes per query, so it never
//! waits); once a minute the reporter takes what every shard has and sends it
//! to the control plane as one bucket.
//!
//! Memory is bounded by the served zones, never by query names: a flood of
//! random names lands in the counters of the zone it hits, or in the
//! node-wide ones.

use crate::{
    pb,
    pb::control_plane_service_client::ControlPlaneServiceClient,
    wire::{rcode, rtype},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use tonic::transport::Channel;
use tracing::{debug, info, warn};

/// Query types counted on their own; everything else counts as 0.
pub const QTYPES: [u16; 16] = [
    rtype::A,
    rtype::NS,
    rtype::CNAME,
    rtype::SOA,
    rtype::PTR,
    rtype::MX,
    rtype::TXT,
    rtype::AAAA,
    rtype::SRV,
    rtype::DS,
    rtype::DNSKEY,
    rtype::SVCB,
    rtype::HTTPS,
    rtype::CAA,
    rtype::ANY,
    0,
];

fn qtype_slot(t: u16) -> usize {
    QTYPES[..QTYPES.len() - 1]
        .iter()
        .position(|&x| x == t)
        .unwrap_or(QTYPES.len() - 1)
}

/// How a zone answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Answered,
    NoData,
    NxDomain,
    Referral,
    ServFail,
    Other,
}

impl Outcome {
    /// From the rcode and the response before truncation.
    pub fn of(rc: u16, aa: bool, answers: usize) -> Outcome {
        match rc {
            // A referral is the one NOERROR a zone gives without AA.
            rcode::NOERROR if !aa => Outcome::Referral,
            rcode::NOERROR if answers > 0 => Outcome::Answered,
            rcode::NOERROR => Outcome::NoData,
            rcode::NXDOMAIN => Outcome::NxDomain,
            rcode::SERVFAIL => Outcome::ServFail,
            _ => Outcome::Other,
        }
    }
}

/// One answered query, as finish saw it.
pub struct Query {
    pub qtype: u16,
    pub outcome: Outcome,
    pub tcp: bool,
    pub dnssec_ok: bool,
    pub truncated: bool,
    pub bytes_in: usize,
    pub bytes_out: usize,
    /// From parsing the query to the encoded response.
    pub took: Duration,
}

/// Counts of a time histogram (see dns.proto): count i is the times below
/// 512 ns << i and, for i > 0, not below 512 ns << (i - 1); the last one has
/// no upper bound.
pub const TIME_BUCKETS: usize = 24;

fn time_slot(d: Duration) -> usize {
    let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    ((u64::BITS - (ns >> 9).leading_zeros()) as usize).min(TIME_BUCKETS - 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times(pub [u64; TIME_BUCKETS]);

impl Default for Times {
    fn default() -> Times {
        Times([0; TIME_BUCKETS])
    }
}

impl Times {
    pub fn count(&mut self, d: Duration) {
        self.0[time_slot(d)] += 1;
    }

    fn add(&mut self, o: &Times) {
        for (a, b) in self.0.iter_mut().zip(o.0) {
            *a += b;
        }
    }

    /// Without the trailing zero counts.
    fn to_pb(self) -> Vec<u64> {
        let n = self.0.iter().rposition(|&c| c > 0).map_or(0, |i| i + 1);
        self.0[..n].to_vec()
    }
}

/// Adds the histogram src to dst, count by count.
fn add_times_pb(dst: &mut Vec<u64>, src: &[u64]) {
    if dst.len() < src.len() {
        dst.resize(src.len(), 0);
    }
    for (a, b) in dst.iter_mut().zip(src) {
        *a += b;
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct ZoneCounters {
    pub queries: u64,
    /// By Outcome, in declaration order.
    pub outcomes: [u64; 6],
    /// By QTYPES slot.
    pub qtypes: [u64; QTYPES.len()],
    pub tcp: u64,
    pub dnssec_ok: u64,
    pub truncated: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub answer_time: Times,
}

impl ZoneCounters {
    fn count(&mut self, q: &Query) {
        self.queries += 1;
        self.outcomes[q.outcome as usize] += 1;
        self.qtypes[qtype_slot(q.qtype)] += 1;
        self.tcp += q.tcp as u64;
        self.dnssec_ok += q.dnssec_ok as u64;
        self.truncated += q.truncated as u64;
        self.bytes_in += q.bytes_in as u64;
        self.bytes_out += q.bytes_out as u64;
        self.answer_time.count(q.took);
    }

    fn add(&mut self, o: &ZoneCounters) {
        self.queries += o.queries;
        for (a, b) in self.outcomes.iter_mut().zip(o.outcomes) {
            *a += b;
        }
        for (a, b) in self.qtypes.iter_mut().zip(o.qtypes) {
            *a += b;
        }
        self.tcp += o.tcp;
        self.dnssec_ok += o.dnssec_ok;
        self.truncated += o.truncated;
        self.bytes_in += o.bytes_in;
        self.bytes_out += o.bytes_out;
        self.answer_time.add(&o.answer_time);
    }

    fn to_pb(&self, zone: &str) -> pb::ZoneStats {
        let [answered, nodata, nxdomain, referral, servfail, other] = self.outcomes;
        pb::ZoneStats {
            zone: zone.to_string(),
            queries: self.queries,
            answered,
            nodata,
            nxdomain,
            referral,
            servfail,
            other,
            qtypes: QTYPES
                .iter()
                .zip(self.qtypes)
                .filter(|(_, n)| *n > 0)
                .map(|(&t, n)| (t as u32, n))
                .collect(),
            tcp: self.tcp,
            dnssec_ok: self.dnssec_ok,
            truncated: self.truncated,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            answer_time: self.answer_time.to_pb(),
        }
    }
}

/// Answers no zone gave, and packets not answered at all.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct NodeCounters {
    pub refused: u64,
    pub formerr: u64,
    pub notimp: u64,
    pub other: u64,
    pub dropped: u64,
    pub updates_forwarded: u64,
    pub updates_failed: u64,
    /// Of the answers counted above.
    pub answer_time: Times,
    pub update_forward_time: Times,
    pub control_plane_rtt: Times,
    pub tcp_rtt: Times,
}

impl NodeCounters {
    fn add(&mut self, o: &NodeCounters) {
        self.refused += o.refused;
        self.formerr += o.formerr;
        self.notimp += o.notimp;
        self.other += o.other;
        self.dropped += o.dropped;
        self.updates_forwarded += o.updates_forwarded;
        self.updates_failed += o.updates_failed;
        self.answer_time.add(&o.answer_time);
        self.update_forward_time.add(&o.update_forward_time);
        self.control_plane_rtt.add(&o.control_plane_rtt);
        self.tcp_rtt.add(&o.tcp_rtt);
    }

    fn is_zero(&self) -> bool {
        *self == NodeCounters::default()
    }

    fn to_pb(&self) -> pb::NodeStats {
        pb::NodeStats {
            refused: self.refused,
            formerr: self.formerr,
            notimp: self.notimp,
            other: self.other,
            dropped: self.dropped,
            updates_forwarded: self.updates_forwarded,
            updates_failed: self.updates_failed,
            answer_time: self.answer_time.to_pb(),
            update_forward_time: self.update_forward_time.to_pb(),
            control_plane_rtt: self.control_plane_rtt.to_pb(),
            tcp_rtt: self.tcp_rtt.to_pb(),
        }
    }
}

#[derive(Default)]
pub struct Counts {
    pub zones: HashMap<Box<str>, ZoneCounters>,
    pub node: NodeCounters,
}

impl Counts {
    fn add(&mut self, o: Counts) {
        for (z, c) in o.zones {
            self.zones.entry(z).or_default().add(&c);
        }
        self.node.add(&o.node);
    }
}

/// One thread's counters.
#[derive(Default)]
pub struct Shard(Mutex<Counts>);

impl Shard {
    pub fn zone(&self, zone: &str, q: &Query) {
        let mut c = self.0.lock().unwrap();
        match c.zones.get_mut(zone) {
            Some(z) => z.count(q),
            None => c.zones.entry(zone.into()).or_default().count(q),
        }
    }

    /// An answer without a zone, and how long it took.
    pub fn no_zone(&self, rc: u16, took: Duration) {
        let mut c = self.0.lock().unwrap();
        match rc {
            rcode::REFUSED | rcode::NOTAUTH => c.node.refused += 1,
            rcode::FORMERR => c.node.formerr += 1,
            rcode::NOTIMP => c.node.notimp += 1,
            _ => c.node.other += 1,
        }
        c.node.answer_time.count(took);
    }

    pub fn dropped(&self) {
        self.0.lock().unwrap().node.dropped += 1;
    }

    /// The round trip time of a TCP connection that ended.
    pub fn tcp_rtt(&self, rtt: Duration) {
        self.0.lock().unwrap().node.tcp_rtt.count(rtt);
    }
}

/// How often a log line that a client can trigger may be written: a few
/// per window, the rest counted and reported with the next one let through.
/// A flood of bad packets otherwise floods the journal too.
pub struct LogLimit {
    per_window: u64,
    window: Duration,
    /// Start of the window, lines let through in it, lines held back since
    /// the last one let through.
    state: Mutex<(Instant, u64, u64)>,
}

/// The window LogLimit::new counts in.
pub const LOG_WINDOW: Duration = Duration::from_secs(10);

impl LogLimit {
    /// At most per_window lines every LOG_WINDOW.
    pub fn new(per_window: u64) -> LogLimit {
        LogLimit::with_window(per_window, LOG_WINDOW)
    }

    pub fn with_window(per_window: u64, window: Duration) -> LogLimit {
        LogLimit {
            per_window,
            window,
            state: Mutex::new((Instant::now(), 0, 0)),
        }
    }

    /// Some(lines held back since the last one let through) when this line
    /// may be written; None when it is to be dropped.
    pub fn allow(&self) -> Option<u64> {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now.duration_since(s.0) >= self.window {
            (s.0, s.1) = (now, 0);
        }
        if s.1 >= self.per_window {
            s.2 += 1;
            return None;
        }
        s.1 += 1;
        Some(std::mem::take(&mut s.2))
    }
}

/// Every shard, plus what is counted off the query path.
#[derive(Default)]
pub struct Stats {
    shards: Mutex<Vec<Arc<Shard>>>,
    updates_forwarded: AtomicU64,
    updates_failed: AtomicU64,
    /// Forward times and control plane round trips: rare enough for one lock.
    times: Mutex<(Times, Times)>,
}

impl Stats {
    /// A new shard for a dns thread.
    pub fn shard(&self) -> Arc<Shard> {
        let s = Arc::new(Shard::default());
        self.shards.lock().unwrap().push(s.clone());
        s
    }

    /// An update forward that ended; took is None for one never sent.
    pub fn update_forwarded(&self, ok: bool, took: Option<Duration>) {
        let c = if ok {
            &self.updates_forwarded
        } else {
            &self.updates_failed
        };
        c.fetch_add(1, Ordering::Relaxed);
        if let Some(d) = took {
            self.times.lock().unwrap().0.count(d);
        }
    }

    /// A heartbeat the control plane answered.
    pub fn control_plane_rtt(&self, rtt: Duration) {
        self.times.lock().unwrap().1.count(rtt);
    }

    /// Everything counted since the last take, and resets it.
    pub fn take(&self) -> Counts {
        let shards = self.shards.lock().unwrap().clone();
        let mut all = Counts::default();
        for s in shards {
            let c = std::mem::take(&mut *s.0.lock().unwrap());
            all.add(c);
        }
        all.node.updates_forwarded += self.updates_forwarded.swap(0, Ordering::Relaxed);
        all.node.updates_failed += self.updates_failed.swap(0, Ordering::Relaxed);
        let (fwd, rtt) = std::mem::take(&mut *self.times.lock().unwrap());
        all.node.update_forward_time.add(&fwd);
        all.node.control_plane_rtt.add(&rtt);
        all
    }
}

fn bucket(minute: i64, c: Counts) -> pb::StatsBucket {
    let mut zones: Vec<pb::ZoneStats> = c.zones.iter().map(|(z, c)| c.to_pb(z)).collect();
    zones.sort_by(|a, b| a.zone.cmp(&b.zone));
    pb::StatsBucket {
        minute,
        zones,
        node: (!c.node.is_zero()).then(|| c.node.to_pb()),
    }
}

/// Minutes kept while the control plane cannot be reached; older ones are
/// dropped.
pub const MAX_PENDING_MINUTES: usize = 60;

fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// How long the last report on stop may take: an unreachable control plane
/// must not hold up a shutdown or a handover.
const STOP_REPORT_TIMEOUT: Duration = Duration::from_secs(2);

/// Sends a bucket at the end of every minute until stop. What the control
/// plane did not acknowledge goes again with the next one, and once more on
/// stop. The minute in progress is not sent on stop: the control plane
/// skips buckets for minutes up to the last one it stored, and the process
/// that serves on after a handover reports that minute.
pub async fn report(
    mut cp: ControlPlaneServiceClient<Channel>,
    node_id: String,
    stats: Arc<Stats>,
    mut stop: watch::Receiver<bool>,
) {
    let mut pending: VecDeque<pb::StatsBucket> = VecDeque::new();
    let mut unsupported = false;
    loop {
        let now = unix_now();
        let next = (now.as_secs() / 60 + 1) * 60;
        let wait = Duration::from_secs(next) - now;
        let stopping = tokio::select! {
            _ = tokio::time::sleep(wait) => false,
            _ = stop.changed() => true,
        };
        if unsupported {
            if stopping {
                return;
            }
            stats.take();
            continue;
        }
        // The minute that just ended. Should the clock have jumped, the
        // counts go to the minute we wake up in, which keeps buckets in
        // order.
        if !stopping {
            let minute = (unix_now().as_secs() / 60 * 60) as i64 - 60;
            collect(&mut pending, minute, stats.take());
        }
        while pending.len() > MAX_PENDING_MINUTES {
            pending.pop_front();
            warn!(node_id = %node_id, "Dropping query stats older than {MAX_PENDING_MINUTES} minutes; control plane unreachable");
        }
        if pending.is_empty() {
            if stopping {
                return;
            }
            continue;
        }
        let req = pb::StatsReport {
            node_id: node_id.clone(),
            buckets: pending.iter().cloned().collect(),
        };
        let timeout = if stopping {
            STOP_REPORT_TIMEOUT
        } else {
            Duration::from_secs(10)
        };
        match tokio::time::timeout(timeout, cp.report_stats(req)).await {
            Ok(Ok(_)) => pending.clear(),
            Ok(Err(e)) if e.code() == tonic::Code::Unimplemented => {
                info!(node_id = %node_id, "Control plane does not take query stats; not reporting them until restart");
                unsupported = true;
                pending.clear();
            }
            Ok(Err(e)) => {
                debug!(node_id = %node_id, err = %e, buckets = pending.len(), "Query stats not sent; retrying next minute")
            }
            Err(_) => {
                debug!(node_id = %node_id, buckets = pending.len(), "Query stats not sent: timeout; retrying next minute")
            }
        }
        if stopping {
            if !pending.is_empty() {
                warn!(node_id = %node_id, buckets = pending.len(), "Stopping: query stats not sent");
            }
            return;
        }
    }
}

/// Adds a minute's counts to the buckets to send.
fn collect(pending: &mut VecDeque<pb::StatsBucket>, minute: i64, c: Counts) {
    if let Some(b) = pending.back_mut()
        && b.minute >= minute
    {
        // The clock went back: add to the newest bucket instead.
        let mut merged = bucket(b.minute, c);
        merge_into(b, &mut merged);
    } else if !c.zones.is_empty() || !c.node.is_zero() {
        pending.push_back(bucket(minute, c));
    }
}

/// Adds src's counters to dst (same minute).
fn merge_into(dst: &mut pb::StatsBucket, src: &mut pb::StatsBucket) {
    for z in src.zones.drain(..) {
        match dst.zones.iter_mut().find(|d| d.zone == z.zone) {
            Some(d) => {
                d.queries += z.queries;
                d.answered += z.answered;
                d.nodata += z.nodata;
                d.nxdomain += z.nxdomain;
                d.referral += z.referral;
                d.servfail += z.servfail;
                d.other += z.other;
                for (t, n) in z.qtypes {
                    *d.qtypes.entry(t).or_default() += n;
                }
                d.tcp += z.tcp;
                d.dnssec_ok += z.dnssec_ok;
                d.truncated += z.truncated;
                d.bytes_in += z.bytes_in;
                d.bytes_out += z.bytes_out;
                add_times_pb(&mut d.answer_time, &z.answer_time);
            }
            None => dst.zones.push(z),
        }
    }
    if let Some(n) = src.node.take() {
        let d = dst.node.get_or_insert_with(Default::default);
        d.refused += n.refused;
        d.formerr += n.formerr;
        d.notimp += n.notimp;
        d.other += n.other;
        d.dropped += n.dropped;
        d.updates_forwarded += n.updates_forwarded;
        d.updates_failed += n.updates_failed;
        add_times_pb(&mut d.answer_time, &n.answer_time);
        add_times_pb(&mut d.update_forward_time, &n.update_forward_time);
        add_times_pb(&mut d.control_plane_rtt, &n.control_plane_rtt);
        add_times_pb(&mut d.tcp_rtt, &n.tcp_rtt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_limit() {
        let l = LogLimit::with_window(3, Duration::from_millis(200));
        assert_eq!(l.allow(), Some(0));
        assert_eq!(l.allow(), Some(0));
        assert_eq!(l.allow(), Some(0));
        for _ in 0..100 {
            assert_eq!(l.allow(), None);
        }
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(l.allow(), Some(100), "what was held back");
        assert_eq!(l.allow(), Some(0));
    }

    fn q(qtype: u16, outcome: Outcome) -> Query {
        Query {
            qtype,
            outcome,
            tcp: false,
            dnssec_ok: false,
            truncated: false,
            bytes_in: 30,
            bytes_out: 60,
            took: Duration::from_micros(3),
        }
    }

    #[test]
    fn time_slots() {
        let ns = Duration::from_nanos;
        assert_eq!(time_slot(ns(0)), 0);
        assert_eq!(time_slot(ns(511)), 0);
        assert_eq!(time_slot(ns(512)), 1);
        assert_eq!(time_slot(ns(1023)), 1);
        assert_eq!(time_slot(ns(1024)), 2);
        assert_eq!(time_slot(Duration::from_micros(3)), 3, "2048..4096 ns");
        assert_eq!(time_slot(ns((512 << 22) - 1)), 22);
        assert_eq!(time_slot(ns(512 << 22)), 23);
        assert_eq!(time_slot(Duration::from_secs(3600)), 23);
        assert_eq!(time_slot(Duration::MAX), 23);
        let mut t = Times::default();
        assert!(t.to_pb().is_empty());
        t.count(ns(600));
        assert_eq!(t.to_pb(), vec![0, 1], "trailing zeros left out");
    }

    #[test]
    fn outcome_of() {
        assert_eq!(Outcome::of(rcode::NOERROR, true, 1), Outcome::Answered);
        assert_eq!(Outcome::of(rcode::NOERROR, true, 0), Outcome::NoData);
        assert_eq!(Outcome::of(rcode::NOERROR, false, 0), Outcome::Referral);
        assert_eq!(Outcome::of(rcode::NXDOMAIN, true, 0), Outcome::NxDomain);
        assert_eq!(Outcome::of(rcode::SERVFAIL, true, 0), Outcome::ServFail);
        assert_eq!(Outcome::of(rcode::REFUSED, false, 0), Outcome::Other);
    }

    #[test]
    fn take_sums_shards_and_resets() {
        let st = Stats::default();
        let (a, b) = (st.shard(), st.shard());
        a.zone("example.com", &q(rtype::A, Outcome::Answered));
        b.zone("example.com", &q(rtype::AAAA, Outcome::NoData));
        b.zone("example.com", &q(35, Outcome::NxDomain));
        b.zone("other.org", &q(rtype::MX, Outcome::Answered));
        a.no_zone(rcode::REFUSED, Duration::from_nanos(100));
        a.dropped();
        b.tcp_rtt(Duration::from_millis(20));
        st.update_forwarded(true, Some(Duration::from_millis(3)));
        st.update_forwarded(false, None);
        st.control_plane_rtt(Duration::from_millis(40));

        let c = st.take();
        let z = &c.zones["example.com"];
        assert_eq!(z.queries, 3);
        assert_eq!(z.outcomes, [1, 1, 1, 0, 0, 0]);
        assert_eq!(z.bytes_out, 180);
        let p = z.to_pb("example.com");
        assert_eq!(p.qtypes.len(), 3);
        assert_eq!(p.qtypes[&(rtype::A as u32)], 1);
        assert_eq!(p.qtypes[&0], 1, "unlisted type counts as 0");
        assert_eq!(p.answer_time, vec![0, 0, 0, 3]);
        assert_eq!(c.zones["other.org"].queries, 1);
        let one = |d: Duration| {
            let mut t = Times::default();
            t.count(d);
            t
        };
        assert_eq!(
            c.node,
            NodeCounters {
                refused: 1,
                dropped: 1,
                updates_forwarded: 1,
                updates_failed: 1,
                answer_time: one(Duration::from_nanos(100)),
                update_forward_time: one(Duration::from_millis(3)),
                control_plane_rtt: one(Duration::from_millis(40)),
                tcp_rtt: one(Duration::from_millis(20)),
                ..Default::default()
            }
        );

        let c = st.take();
        assert!(c.zones.is_empty() && c.node.is_zero());
    }

    /// A minute is a bucket of its own after the one before; an empty
    /// minute adds none, an earlier one (clock gone back) joins the newest
    /// bucket.
    #[test]
    fn collect_minutes() {
        let st = Stats::default();
        let s = st.shard();
        let mut pending = VecDeque::new();
        s.zone("a.com", &q(rtype::A, Outcome::Answered));
        collect(&mut pending, 60, st.take());
        collect(&mut pending, 120, st.take());
        assert_eq!(pending.len(), 1);
        s.zone("a.com", &q(rtype::A, Outcome::Answered));
        collect(&mut pending, 120, st.take());
        assert_eq!(
            pending.iter().map(|b| b.minute).collect::<Vec<_>>(),
            [60, 120]
        );
        s.zone("a.com", &q(rtype::A, Outcome::Answered));
        collect(&mut pending, 60, st.take());
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[1].zones[0].queries, 2);
    }

    #[test]
    fn merge_same_minute() {
        let st = Stats::default();
        let s = st.shard();
        s.zone("a.com", &q(rtype::A, Outcome::Answered));
        let mut dst = bucket(60, st.take());
        s.zone("a.com", &q(rtype::A, Outcome::Answered));
        s.zone("b.com", &q(rtype::TXT, Outcome::NoData));
        s.no_zone(rcode::FORMERR, Duration::from_micros(1));
        let mut slow = q(rtype::A, Outcome::Answered);
        slow.took = Duration::from_millis(1);
        s.zone("a.com", &slow);
        let mut src = bucket(60, st.take());
        merge_into(&mut dst, &mut src);
        assert_eq!(dst.zones.len(), 2);
        let a = dst.zones.iter().find(|z| z.zone == "a.com").unwrap();
        assert_eq!((a.queries, a.answered, a.qtypes[&1]), (3, 3, 3));
        let mut want = vec![0; 12];
        want[3] = 2;
        want[11] = 1; // 1 ms: 512 ns << 10 .. << 11
        assert_eq!(
            a.answer_time, want,
            "histograms add count by count, the longer one wins the length"
        );
        let n = dst.node.unwrap();
        assert_eq!((n.formerr, n.answer_time.clone()), (1, vec![0, 1]));
    }
}
