//! The database: Postgres through SeaORM, its schema made and kept current
//! by [`migration`] on every start.

pub mod entity;
mod migration;

use std::time::Duration;

use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbErr};
use sea_orm_migration::MigratorTrait;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("connect to the database ({url}): {source}")]
    Connect { url: String, source: DbErr },
    #[error("migrate the database: {0}")]
    Migrate(DbErr),
}

/// Connects to `url` and brings its schema up to date.
pub async fn connect(url: &str) -> Result<DatabaseConnection, DbError> {
    let mut options = ConnectOptions::new(url);
    options
        .sqlx_logging(false)
        .connect_timeout(Duration::from_secs(10))
        .max_connections(16);
    let db = Database::connect(options)
        .await
        .map_err(|source| DbError::Connect {
            url: redact(url),
            source,
        })?;
    migration::rename_numbered(&db)
        .await
        .map_err(DbError::Migrate)?;
    migration::Migrator::up(&db, None)
        .await
        .map_err(DbError::Migrate)?;
    Ok(db)
}

/// A pool of its own for the health check, of at most 2 connections made
/// when first needed: the check asks the database itself, not whether the
/// main pool has a connection free, which a burst of requests can take for
/// seconds.
pub async fn connect_health(url: &str, timeout: Duration) -> Result<DatabaseConnection, DbError> {
    let mut options = ConnectOptions::new(url);
    options
        .sqlx_logging(false)
        .connect_timeout(timeout)
        .acquire_timeout(timeout)
        .min_connections(0)
        .max_connections(2)
        .connect_lazy(true);
    Database::connect(options)
        .await
        .map_err(|source| DbError::Connect {
            url: redact(url),
            source,
        })
}

/// `url` without its password, for messages.
fn redact(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(s), Some(at)) if at > s => match url[s + 3..at].split_once(':') {
            Some((user, _)) => format!("{}{user}:***{}", &url[..s + 3], &url[at..]),
            None => url.to_string(),
        },
        _ => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_redacted() {
        assert_eq!(redact("postgres://u:secret@h/db"), "postgres://u:***@h/db");
        assert_eq!(redact("postgres://u:p@ss@h/db"), "postgres://u:***@h/db");
        assert_eq!(redact("postgres://h/db"), "postgres://h/db");
    }
}
