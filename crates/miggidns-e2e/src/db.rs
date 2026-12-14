//! Test databases on a throwaway Postgres.

use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio_postgres::{Client, NoTls};

/// The schema production has, without psql's meta-commands.
const BASELINE: &str = include_str!("../schema/baseline.sql");

/// Key of the advisory lock that makes the template database once.
const TEMPLATE_LOCK: i64 = 0x6d69_6767_6964_6e73;

/// A database of its own for one test, dropped when it goes out of scope
/// (kept with `MIGGIDNS_E2E_KEEP=1`).
pub struct TestDb {
    admin: String,
    name: String,
}

impl TestDb {
    /// The database a test starts from: production's schema
    /// ([`TestDb::baseline`]), or with `MIGGIDNS_E2E_DB=empty` none at all
    /// ([`TestDb::empty`]), so that the control plane makes its tables
    /// itself and the tests run on what it made.
    pub async fn new() -> TestDb {
        match std::env::var("MIGGIDNS_E2E_DB").as_deref() {
            Ok("empty") => TestDb::empty().await,
            Ok("baseline") | Err(_) => TestDb::baseline().await,
            Ok(other) => panic!("MIGGIDNS_E2E_DB={other:?}: want baseline or empty"),
        }
    }

    /// A database with production's schema and no rows.
    pub async fn baseline() -> TestDb {
        let admin = crate::env(
            "MIGGIDNS_E2E_PG",
            "URL of a throwaway Postgres as superuser",
        );
        let template = template(&admin).await;
        TestDb::create(admin, Some(&template)).await
    }

    /// A database with no tables at all.
    pub async fn empty() -> TestDb {
        let admin = crate::env(
            "MIGGIDNS_E2E_PG",
            "URL of a throwaway Postgres as superuser",
        );
        TestDb::create(admin, None).await
    }

    async fn create(admin: String, template: Option<&str>) -> TestDb {
        static N: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!(
            "e2e_{}_{}_{nanos}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let sql = match template {
            Some(t) => format!("CREATE DATABASE \"{name}\" TEMPLATE \"{t}\""),
            None => format!("CREATE DATABASE \"{name}\""),
        };
        connect(&admin)
            .await
            .batch_execute(&sql)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        TestDb { admin, name }
    }

    /// Its URL, as the control plane gets it in `DATABASE_DSN`.
    pub fn url(&self) -> String {
        with_database(&self.admin, &self.name)
    }

    /// A connection to it, for looking at what the control plane stored.
    pub async fn client(&self) -> Client {
        connect(&self.url()).await
    }

    /// Lets connections in again, or refuses new ones and ends those open:
    /// the database is gone for whoever uses it until it is let in again.
    pub async fn allow_connections(&self, allow: bool) {
        let mut sql = format!("ALTER DATABASE \"{}\" ALLOW_CONNECTIONS {allow}", self.name);
        if !allow {
            sql.push_str(&format!(
                "; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}'",
                self.name
            ));
        }
        connect(&self.admin)
            .await
            .batch_execute(&sql)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// Its tables, columns, indexes, constraints and sequences.
    pub async fn schema(&self) -> Schema {
        Schema::of(&self.client().await).await
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if std::env::var("MIGGIDNS_E2E_KEEP").is_ok_and(|v| v == "1") {
            eprintln!("kept database {}", self.name);
            return;
        }
        let (admin, name) = (self.admin.clone(), self.name.clone());
        // Drop runs inside the test's runtime, which cannot block on itself.
        let _ = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let sql = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
                if let Err(e) = connect(&admin).await.batch_execute(&sql).await {
                    eprintln!("{sql}: {e}");
                }
            });
        })
        .join();
    }
}

/// The template database with the baseline schema, made once per baseline
/// (its name carries a hash of it) by whichever test comes first.
async fn template(admin: &str) -> String {
    let name = format!("e2e_tpl_{:016x}", fnv1a(BASELINE.as_bytes()));
    let c = connect(admin).await;
    c.execute("SELECT pg_advisory_lock($1)", &[&TEMPLATE_LOCK])
        .await
        .unwrap();
    let exists = c
        .query_opt("SELECT 1 FROM pg_database WHERE datname = $1", &[&name])
        .await
        .unwrap()
        .is_some();
    if !exists {
        // Load into a scratch name first: a test that crashed half way must
        // not leave a template that looks done.
        let loading = format!("{name}_loading");
        // One statement per call: several in one run as a transaction, which
        // DROP and CREATE DATABASE refuse.
        for sql in [
            format!("DROP DATABASE IF EXISTS \"{loading}\" WITH (FORCE)"),
            format!("CREATE DATABASE \"{loading}\""),
        ] {
            c.batch_execute(&sql)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        {
            let (t, conn) = tokio_postgres::connect(&with_database(admin, &loading), NoTls)
                .await
                .unwrap_or_else(|e| panic!("connect to {loading}: {e}"));
            let task = tokio::spawn(conn);
            t.batch_execute(BASELINE)
                .await
                .unwrap_or_else(|e| panic!("load the baseline: {e}"));
            drop(t);
            // CREATE DATABASE ... TEMPLATE refuses while anyone is connected.
            let _ = task.await;
        }
        c.batch_execute(&format!(
            "ALTER DATABASE \"{loading}\" RENAME TO \"{name}\""
        ))
        .await
        .unwrap();
    }
    c.execute("SELECT pg_advisory_unlock($1)", &[&TEMPLATE_LOCK])
        .await
        .unwrap();
    name
}

/// Schema of a database as a set of lines, one per column, index,
/// constraint and sequence, so that two can be compared whatever the order
/// they were made in.
#[derive(Clone, PartialEq, Eq)]
pub struct Schema(pub BTreeSet<String>);

impl Schema {
    async fn of(c: &Client) -> Schema {
        let mut lines = BTreeSet::new();
        for r in c
            .query(
                "SELECT table_name::text, column_name::text, udt_name::text, is_nullable::text,
                    coalesce(column_default, ''), coalesce(character_maximum_length::text, '')
                 FROM information_schema.columns WHERE table_schema = 'public'",
                &[],
            )
            .await
            .unwrap()
        {
            let (t, col, typ, null, def, len): (String, String, String, String, String, String) =
                (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5));
            lines.insert(format!(
                "column {t}.{col} {typ}{len} nullable={null} default={def}"
            ));
        }
        for r in c
            .query(
                "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public'",
                &[],
            )
            .await
            .unwrap()
        {
            lines.insert(format!("index {}", r.get::<_, String>(0)));
        }
        for r in c
            .query(
                "SELECT conrelid::regclass::text, conname::text, pg_get_constraintdef(oid)
                 FROM pg_constraint WHERE connamespace = 'public'::regnamespace",
                &[],
            )
            .await
            .unwrap()
        {
            let (t, name, def): (String, String, String) = (r.get(0), r.get(1), r.get(2));
            lines.insert(format!("constraint {t} {name} {def}"));
        }
        for r in c
            .query(
                "SELECT sequence_name::text, data_type::text FROM information_schema.sequences
                 WHERE sequence_schema = 'public'",
                &[],
            )
            .await
            .unwrap()
        {
            let (name, typ): (String, String) = (r.get(0), r.get(1));
            lines.insert(format!("sequence {name} {typ}"));
        }
        Schema(lines)
    }

    /// Lines in `self` but not in `other`.
    pub fn minus<'a>(&'a self, other: &Schema) -> Vec<&'a str> {
        self.0
            .iter()
            .filter(|l| !other.0.contains(*l))
            .map(String::as_str)
            .collect()
    }
}

async fn connect(url: &str) -> Client {
    let (c, conn) = tokio_postgres::connect(url, NoTls)
        .await
        .unwrap_or_else(|e| panic!("connect to Postgres ({}): {e}", redact(url)));
    tokio::spawn(conn);
    c
}

/// `url` with its database (path) set to `name`; the query is kept.
fn with_database(url: &str, name: &str) -> String {
    let (base, query) = url.split_once('?').map_or((url, ""), |(b, q)| (b, q));
    let host = base.find("://").map_or(0, |i| i + 3);
    let base = match base[host..].find('/') {
        Some(i) => &base[..host + i],
        None => base,
    };
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("{base}/{name}{query}")
}

/// `url` without its password, for messages.
fn redact(url: &str) -> String {
    match (url.find("://"), url.find('@')) {
        (Some(s), Some(at)) if at > s => match url[s + 3..at].split_once(':') {
            Some((user, _)) => format!("{}{user}:***{}", &url[..s + 3], &url[at..]),
            None => url.to_string(),
        },
        _ => url.to_string(),
    }
}

/// FNV-1a, 64 bit: a hash that stays the same across Rust versions.
fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_in_url() {
        assert_eq!(
            with_database("postgres://u:p@h:5432/postgres", "x"),
            "postgres://u:p@h:5432/x"
        );
        assert_eq!(with_database("postgres://h", "x"), "postgres://h/x");
        assert_eq!(
            with_database("postgres://h/db?sslmode=disable", "x"),
            "postgres://h/x?sslmode=disable"
        );
    }

    #[test]
    fn password_redacted() {
        assert_eq!(redact("postgres://u:secret@h/db"), "postgres://u:***@h/db");
        assert_eq!(redact("postgres://h/db"), "postgres://h/db");
    }
}
