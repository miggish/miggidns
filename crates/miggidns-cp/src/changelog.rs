//! The change log of each pool: every write that changes what nodes serve
//! appends a `SyncUpdate` to the logs of the pools it concerns, in the same
//! transaction. A node that reconnects resumes from the last entry it
//! applied instead of downloading every zone again.
//!
//! Each entry's hash chains the log: SHA-256 of the previous hash, the seq
//! (big endian) and the encoded update. A node presents the hash of its
//! position when it resumes; a mismatch means it followed another log (a
//! restored database, say) and it gets a snapshot. Each entry hashes the
//! bytes it stores, so a log continues whichever encoder wrote its earlier
//! entries.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use prost::Message;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr, Statement,
    TransactionTrait, Value,
};
use tokio::sync::watch;

use crate::{api::ApiError, auth::now_micros, pb};

/// What a change logs: the update, and the pools whose logs get it.
pub struct Logged {
    pub update: pb::SyncUpdate,
    pub pools: Vec<String>,
}

/// A future borrowing the transaction it runs in.
pub type TxFuture<'c, T> = Pin<Box<dyn Future<Output = T> + Send + 'c>>;

/// Tells the sync streams of a pool that its log grew: a counter per pool
/// that each write bumps after its commit. The log itself is in the
/// database; this only says when to read it.
///
/// It also holds the accounts' in-process locks ([`Wakes::lock_account`]):
/// every write path gets this already.
#[derive(Clone, Default)]
pub struct Wakes {
    pools: Arc<Mutex<HashMap<String, watch::Sender<u64>>>>,
    accounts: AccountLocks,
}

impl Wakes {
    /// A receiver that sees the pool's next wake. Take it before reading the
    /// log, so that a change committed in between is not missed.
    pub fn subscribe(&self, pool: &str) -> watch::Receiver<u64> {
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        pools
            .entry(pool.to_string())
            .or_insert_with(|| watch::channel(0).0)
            .subscribe()
    }

    /// Wakes the pool's streams. Call it after the transaction that grew the
    /// log committed; called earlier, a stream could look and find nothing.
    pub fn wake(&self, pool: &str) {
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = pools.get(pool) {
            tx.send_modify(|n| *n += 1);
            if tx.receiver_count() == 0 {
                pools.remove(pool);
            }
        }
    }

    /// Waits for the account's turn in this process, before the write takes
    /// a database connection: a burst of one account's writes then queues
    /// here instead of holding the pool's connections while they wait for
    /// the account's row lock. 503 when the turn does not come within
    /// [`ACCOUNT_WAIT`]. The row lock stays what serializes the writes (other
    /// processes, the gRPC side); this only keeps the waiting off the pool.
    pub async fn lock_account(&self, account: &str) -> Result<AccountGuard, ApiError> {
        let lock = {
            let mut locks = self.accounts.0.lock().unwrap_or_else(|e| e.into_inner());
            locks.entry(account.to_string()).or_default().clone()
        };
        // Declared before the wait: dropped after it, also when the wait is
        // given up, so the entry goes when nobody uses it.
        let mut guard = AccountGuard {
            locks: self.accounts.clone(),
            account: account.to_string(),
            held: None,
        };
        match tokio::time::timeout(ACCOUNT_WAIT, lock.lock_owned()).await {
            Ok(held) => {
                guard.held = Some(held);
                Ok(guard)
            }
            Err(_) => {
                tracing::warn!(account, "gave up waiting for the account's turn");
                Err(ApiError::busy(
                    "Too many concurrent changes to this account, try again later",
                ))
            }
        }
    }
}

/// How long a write waits for its account's turn ([`Wakes::lock_account`]).
pub const ACCOUNT_WAIT: Duration = Duration::from_secs(10);

/// One async mutex per account that has a write running or waiting.
#[derive(Clone, Default)]
struct AccountLocks(Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>);

/// An account's turn ([`Wakes::lock_account`]); dropping it ends the turn.
pub struct AccountGuard {
    locks: AccountLocks,
    account: String,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for AccountGuard {
    fn drop(&mut self) {
        let mut locks = self.locks.0.lock().unwrap_or_else(|e| e.into_inner());
        self.held = None;
        // Only the map's own reference left: nobody holds or waits for it.
        if locks
            .get(&self.account)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            locks.remove(&self.account);
        }
    }
}

/// Runs `f` in a transaction and appends the update it returns to the log
/// of each pool it names, in that same transaction: a change that rolls
/// back never reaches a node, and one that commits always does. Streams are
/// woken after the commit, when they can see it. No update (`None`), or one
/// for no pool, logs nothing.
///
/// The account row is locked before `f` runs, so the changes of an account
/// run one at a time: what `f` checks (a CNAME stands alone, say) still
/// holds when it writes. An account that is gone (deleted meanwhile) is a
/// 404. Pool rows are locked as their logs grow, in id order.
pub async fn change<T, F>(
    db: &DatabaseConnection,
    wakes: &Wakes,
    account: &str,
    f: F,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: for<'c> FnOnce(
            &'c DatabaseTransaction,
        ) -> TxFuture<'c, Result<(T, Option<Logged>), ApiError>>
        + Send
        + 'static,
{
    locked(
        db,
        wakes,
        account,
        move |tx| {
            Box::pin(async move {
                let (value, logged) = f(tx).await?;
                let mut pools = Vec::new();
                if let Some(Logged { update, pools: to }) = logged {
                    check_size(update.encoded_len())?;
                    pools = to;
                    pools.sort();
                    pools.dedup();
                    for pool in &pools {
                        append_change(tx, pool, &update).await?;
                    }
                }
                Ok((value, pools))
            })
        },
        |_| {},
    )
    .await
}

/// What [`change`] does for a write that appends to the logs itself: `f`
/// answers the pools whose logs grew, which are woken after the commit.
/// Then `after` runs with the value (ending node streams, say).
///
/// The account's turn ([`Wakes::lock_account`]) comes first, then the
/// transaction with the account's row lock. Once the turn came, the
/// transaction, the wakes and `after` run to the end in a task of their
/// own: a client that hangs up meanwhile cannot leave a committed change
/// without its wakes.
pub async fn locked<T, F, A>(
    db: &DatabaseConnection,
    wakes: &Wakes,
    account: &str,
    f: F,
    after: A,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: for<'c> FnOnce(&'c DatabaseTransaction) -> TxFuture<'c, Result<(T, Vec<String>), ApiError>>
        + Send
        + 'static,
    A: FnOnce(&T) + Send + 'static,
{
    let turn = wakes.lock_account(account).await?;
    let (db, wakes, account) = (db.clone(), wakes.clone(), account.to_string());
    let task = tokio::spawn(async move {
        let (value, pools) = db
            .transaction::<_, _, ApiError>(move |tx| {
                Box::pin(async move {
                    let locked = tx
                        .execute_raw(statement(
                            "UPDATE accounts SET id = id WHERE id = $1",
                            [account.into()],
                        ))
                        .await?;
                    if locked.rows_affected() == 0 {
                        return Err(ApiError::not_found("Account not found"));
                    }
                    f(tx).await
                })
            })
            .await?;
        for pool in &pools {
            wakes.wake(pool);
        }
        after(&value);
        drop(turn);
        Ok(value)
    });
    match task.await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => {
            tracing::error!("a change's task ended: {e}");
            Err(ApiError::internal())
        }
    }
}

/// Adds `update` to the pool's log. Bumping the counter on the pool row
/// locks that row until the transaction ends, so a second writer waits:
/// changes commit in seq order, and a stream never sees seq n+1 without n.
pub async fn append_change(
    tx: &impl ConnectionTrait,
    pool: &str,
    update: &pb::SyncUpdate,
) -> Result<(), DbErr> {
    let data = update.encode_to_vec();
    let head = tx
        .query_one_raw(statement(
            "UPDATE pools SET log_seq = log_seq + 1 WHERE id = $1 RETURNING log_seq, log_hash",
            [pool.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::RecordNotFound(format!("pool {pool}")))?;
    let seq: i64 = head.try_get("", "log_seq")?;
    let prev: Option<Vec<u8>> = head.try_get("", "log_hash")?;
    let hash = chain_hash(prev.as_deref().unwrap_or_default(), seq as u64, &data);
    let now = now_micros();
    tx.execute_raw(statement(
        "INSERT INTO changes (pool_id, seq, hash, update, created_at) VALUES ($1, $2, $3, $4, $5)",
        [
            pool.into(),
            seq.into(),
            hash.to_vec().into(),
            data.into(),
            now.into(),
        ],
    ))
    .await?;
    tx.execute_raw(statement(
        "UPDATE pools SET log_hash = $2, updated_at = $3 WHERE id = $1",
        [pool.into(), hash.to_vec().into(), now.into()],
    ))
    .await?;
    Ok(())
}

/// SHA-256 of the previous hash, the seq (big endian) and the update.
pub fn chain_hash(prev: &[u8], seq: u64, update: &[u8]) -> [u8; 32] {
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    h.update(prev);
    h.update(&seq.to_be_bytes());
    h.update(update);
    h.finish().as_ref().try_into().expect("32 bytes")
}

/// Appends the empty first entry to a pool's log that has none. An empty
/// log has head 0, and a snapshot at seq 0 looks to a node like one from a
/// control plane without a log: it would drop its position and get a
/// snapshot on every reconnect.
pub async fn start_log(tx: &impl ConnectionTrait, pool: &str) -> Result<(), DbErr> {
    let head = tx
        .query_one_raw(statement(
            "UPDATE pools SET log_seq = log_seq WHERE id = $1 RETURNING log_seq",
            [pool.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::RecordNotFound(format!("pool {pool}")))?;
    if head.try_get::<i64>("", "log_seq")? > 0 {
        return Ok(());
    }
    append_change(tx, pool, &pb::SyncUpdate::default()).await
}

/// Starts the log of every pool that has none yet (pools from before the
/// change log existed), when the control plane starts.
pub async fn ensure_change_logs(db: &DatabaseConnection) -> Result<(), DbErr> {
    let rows = db
        .query_all_raw(statement(
            "SELECT id FROM pools WHERE log_seq = 0 ORDER BY id",
            [],
        ))
        .await?;
    for row in rows {
        let id: String = row.try_get("", "id")?;
        let tx = db.begin().await?;
        start_log(&tx, &id).await?;
        tx.commit().await?;
        tracing::info!(pool = %id, "started the pool's change log");
    }
    Ok(())
}

/// Deletes the entries made before `before`. Per pool the newest of them
/// becomes the floor: a node at or past it resumes, one behind it gets a
/// snapshot. Returns how many entries went.
///
/// Each statement commits on its own and holds the lock of one pool row at
/// most, never while it waits for another lock: writes lock several pools
/// in id order, and an account's deletion locks entries before their pool.
pub async fn prune(db: &DatabaseConnection, before: time::OffsetDateTime) -> Result<u64, DbErr> {
    let floors = db
        .query_all_raw(statement(
            "SELECT c.pool_id, c.seq, c.hash FROM changes c
             JOIN (SELECT pool_id, MAX(seq) AS seq FROM changes WHERE created_at < $1
                   GROUP BY pool_id) f
             ON c.pool_id = f.pool_id AND c.seq = f.seq",
            [before.into()],
        ))
        .await?;
    let mut pruned = 0;
    for f in floors {
        let pool: String = f.try_get("", "pool_id")?;
        let seq: i64 = f.try_get("", "seq")?;
        let hash: Option<Vec<u8>> = f.try_get("", "hash")?;
        // Floor first: a node checking its position meanwhile then finds the
        // floor at or past the entries that are about to go.
        db.execute_raw(statement(
            "UPDATE pools SET log_floor = $2, log_floor_hash = $3, updated_at = $4
             WHERE id = $1 AND log_floor < $2",
            [
                pool.clone().into(),
                seq.into(),
                hash.into(),
                now_micros().into(),
            ],
        ))
        .await?;
        // An entry that is locked is being deleted with its pool.
        pruned += db
            .execute_raw(statement(
                "DELETE FROM changes WHERE pool_id = $1 AND seq IN
                     (SELECT seq FROM changes WHERE pool_id = $1 AND seq <= $2
                      FOR UPDATE SKIP LOCKED)",
                [pool.into(), seq.into()],
            ))
            .await?
            .rows_affected();
    }
    Ok(pruned)
}

/// The largest change one write may log. Nodes take changes in parts
/// (see dns.proto) but refuse one update over 256 MiB, and the quotas keep
/// real zones far below this; past it the write is refused, so that no
/// change can stop a pool.
const MAX_CHANGE_BYTES: usize = 64 << 20;

/// Refuses a change too big for the nodes, before it is logged.
pub(crate) fn check_size(len: usize) -> Result<(), ApiError> {
    if len > MAX_CHANGE_BYTES {
        return Err(ApiError::new(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "The change would take {len} bytes, more than the {MAX_CHANGE_BYTES} the nodes take at once"
            ),
        ));
    }
    Ok(())
}

/// A Postgres statement with `$n` placeholders.
pub fn statement<const N: usize>(sql: &str, values: [Value; N]) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql, values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_hash_of_the_first_entry() {
        // The first entry of a log: sha256("" || 00..01 || "").
        let h = chain_hash(&[], 1, &[]);
        let mut input = Vec::new();
        input.extend_from_slice(&1u64.to_be_bytes());
        let want = ring::digest::digest(&ring::digest::SHA256, &input);
        assert_eq!(h.as_slice(), want.as_ref());
        assert_ne!(chain_hash(&h, 2, b"x"), chain_hash(&h, 2, b"y"));
    }

    #[test]
    fn changes_too_big_for_the_nodes_are_refused() {
        assert!(check_size(MAX_CHANGE_BYTES).is_ok());
        let err = check_size(MAX_CHANGE_BYTES + 1).unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    }
}
