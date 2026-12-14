//! The schema. Migrations are frozen once released: change the schema with
//! a new one. Each runs in a transaction of its own (Postgres).
//!
//! Earlier versions made their schema without recording it. The baseline
//! migration is the schema they left: it makes it on an empty database and
//! takes a database of theirs as already there.
//!
//! Names: every migration is named `mYYYYMMDD_HHMMSS_<what>` (UTC, when it
//! was written), so two branches never claim the same name. New ones go at
//! the end of [`Migrator::migrations`], in timestamp order; the tests below
//! check both. The first five had numbered names once; [`rename_numbered`]
//! moves a database that recorded those to their timestamped names.

use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, Statement, TransactionTrait};
use sea_orm_migration::{async_trait::async_trait, prelude::*};

/// The numbered names the first migrations were recorded under, and their
/// names now.
const RENAMED: [(&str, &str); 5] = [
    ("m0001_baseline", "m20261120_234825_baseline"),
    ("m0002_schema_drift", "m20261120_234826_schema_drift"),
    ("m0003_api_tokens", "m20261120_234827_api_tokens"),
    ("m0004_without_users", "m20261120_235913_without_users"),
    ("m0005_usage", "m20261122_121440_usage"),
];

/// Renames the numbered migrations a database recorded to their
/// timestamped names, in one transaction, before [`Migrator::up`] reads
/// them: it refuses to start on a recorded name it does not know. The table
/// is named without a schema, found through `search_path` as sea-orm finds
/// it. Nothing to do on a new database or one already renamed.
pub async fn rename_numbered(db: &DatabaseConnection) -> Result<(), DbErr> {
    let backend = db.get_database_backend();
    let recorded = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT to_regclass('seaql_migrations') IS NOT NULL AS present",
        ))
        .await?
        .map(|row| row.try_get::<bool>("", "present"))
        .transpose()?
        .unwrap_or(false);
    if !recorded {
        return Ok(());
    }
    let tx = db.begin().await?;
    for (old, new) in RENAMED {
        tx.execute_raw(Statement::from_sql_and_values(
            backend,
            "UPDATE seaql_migrations SET version = $2 WHERE version = $1",
            [old.into(), new.into()],
        ))
        .await?;
    }
    tx.commit().await
}

pub struct Migrator;

#[async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(M20261120Baseline),
            Box::new(M20261120SchemaDrift),
            Box::new(M20261120ApiTokens),
            Box::new(M20261120WithoutUsers),
            Box::new(M20261122Usage),
            Box::new(M20261125RecordNames),
            Box::new(M20261127RecordsByZoneName),
            Box::new(M20261128Audit),
            Box::new(M20261128Secondary),
            Box::new(M20261129AccountStandings),
            Box::new(M20261129Health),
            Box::new(M20261129SecondaryClaims),
            Box::new(M20261129HealthTargetChanged),
            Box::new(M20261210HealthCheckUsage),
            Box::new(M20261210HealthCheckLimit),
            Box::new(M20261212PoolNameservers),
            Box::new(M20261213ZoneMultiProvider),
        ]
    }
}

/// The tables of the baseline migration, every one of which a database of
/// earlier versions has.
const BASELINE_TABLES: [&str; 20] = [
    "account_users",
    "accounts",
    "changes",
    "email_tokens",
    "instance_settings",
    "invites",
    "node_stats_minutes",
    "nodes",
    "pools",
    "records",
    "sessions",
    "setup_keys",
    "tsig_key_zones",
    "tsig_keys",
    "users",
    "zone_keys",
    "zone_pools",
    "zone_stats_hours",
    "zone_stats_minutes",
    "zones",
];

struct M20261120Baseline;

/// Stored in `seaql_migrations`: never change a released name (the
/// numbered ones moved once, see [`rename_numbered`]).
impl MigrationName for M20261120Baseline {
    fn name(&self) -> &str {
        "m20261120_234825_baseline"
    }
}

#[async_trait]
impl MigrationTrait for M20261120Baseline {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let rows = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT table_name::text AS name FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
            ))
            .await?;
        let mut existing = Vec::with_capacity(rows.len());
        for row in rows {
            existing.push(row.try_get::<String>("", "name")?);
        }
        let present: Vec<&str> = BASELINE_TABLES
            .into_iter()
            .filter(|t| existing.iter().any(|e| e == t))
            .collect();

        if present.is_empty() {
            db.execute_unprepared(include_str!("migration/m20261120_234825_baseline.sql"))
                .await?;
            return Ok(());
        }
        if present.len() == BASELINE_TABLES.len() {
            // A database of earlier versions: the schema is there already.
            return Ok(());
        }
        let missing: Vec<&str> = BASELINE_TABLES
            .into_iter()
            .filter(|t| !present.contains(t))
            .collect();
        Err(DbErr::Migration(format!(
            "the database has some of the control plane's tables but not {}: bring it up \
             to date with an earlier version of the control plane first, or use an empty \
             database",
            missing.join(", ")
        )))
    }
}

struct M20261120SchemaDrift;

impl MigrationName for M20261120SchemaDrift {
    fn name(&self) -> &str {
        "m20261120_234826_schema_drift"
    }
}

/// Two leftovers in databases of earlier versions that a new one does not
/// have: a column no code ever read (all NULL), and the NOT NULL constraint
/// of `changes.pool_id` still named after its old column, `account_id`.
#[async_trait]
impl MigrationTrait for M20261120SchemaDrift {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.nodes DROP COLUMN IF EXISTS connection_ip;
                 DO $$
                 BEGIN
                     IF EXISTS (SELECT 1 FROM pg_constraint
                                WHERE conrelid = 'public.changes'::regclass
                                  AND conname = 'changes_account_id_not_null') THEN
                         ALTER TABLE public.changes
                             RENAME CONSTRAINT changes_account_id_not_null TO changes_pool_id_not_null;
                     END IF;
                 END
                 $$;",
            )
            .await?;
        Ok(())
    }
}

struct M20261120ApiTokens;

impl MigrationName for M20261120ApiTokens {
    fn name(&self) -> &str {
        "m20261120_234827_api_tokens"
    }
}

/// API tokens (`miggidns_<id>_<secret>`, the secret kept as its SHA-256):
/// of an account with a scope, or of the instance (`account_id` NULL). And
/// accounts without an owner: the control plane has no users, the
/// platform's gateway keeps them. Accounts of earlier versions keep theirs.
#[async_trait]
impl MigrationTrait for M20261120ApiTokens {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE public.api_tokens (
                     id text NOT NULL,
                     name text NOT NULL,
                     account_id text,
                     scope text NOT NULL,
                     secret_sha256 bytea NOT NULL,
                     created_at timestamp with time zone NOT NULL,
                     last_used_at timestamp with time zone,
                     CONSTRAINT api_tokens_pkey PRIMARY KEY (id),
                     CONSTRAINT api_tokens_scope_check CHECK (scope IN ('read', 'write', 'admin')),
                     CONSTRAINT api_tokens_instance_admin_check
                         CHECK (account_id IS NOT NULL OR scope = 'admin'),
                     CONSTRAINT fk_api_tokens_account FOREIGN KEY (account_id)
                         REFERENCES public.accounts(id) ON DELETE CASCADE
                 );
                 CREATE INDEX idx_api_tokens_account_id ON public.api_tokens USING btree (account_id);
                 ALTER TABLE public.accounts ALTER COLUMN owner_id DROP NOT NULL;",
            )
            .await?;
        Ok(())
    }
}

struct M20261120WithoutUsers;

impl MigrationName for M20261120WithoutUsers {
    fn name(&self) -> &str {
        "m20261120_235913_without_users"
    }
}

/// Users, their sessions, email links, invites and the sign-up setting live
/// in the API gateway, with the accounts' owners and members: the tables
/// earlier versions kept them in go, and so does `accounts.owner_id`.
#[async_trait]
impl MigrationTrait for M20261120WithoutUsers {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.accounts DROP COLUMN IF EXISTS owner_id;
                 DROP TABLE IF EXISTS public.account_users, public.sessions,
                     public.email_tokens, public.invites, public.instance_settings,
                     public.users;",
            )
            .await?;
        Ok(())
    }
}

struct M20261122Usage;

impl MigrationName for M20261122Usage {
    fn name(&self) -> &str {
        "m20261122_121440_usage"
    }
}

/// What billing counts: every change of an account's zones and own nodes
/// (the counts after it), appended in the change's transaction, and per UTC
/// day the highest counts, computed from those changes. Neither refers to
/// the accounts: their rows outlive a deleted account. Each account there
/// is starts with its counts now (`seed`).
#[async_trait]
impl MigrationTrait for M20261122Usage {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE public.account_count_changes (
                     id bigserial NOT NULL,
                     account_id text NOT NULL,
                     at timestamp with time zone NOT NULL,
                     zones integer NOT NULL,
                     own_nodes integer NOT NULL,
                     cause text NOT NULL,
                     CONSTRAINT account_count_changes_pkey PRIMARY KEY (id)
                 );
                 CREATE INDEX idx_account_count_changes_account_id
                     ON public.account_count_changes USING btree (account_id, id);
                 CREATE TABLE public.account_usage_days (
                     account_id text NOT NULL,
                     day date NOT NULL,
                     zones_max integer NOT NULL,
                     own_nodes_max integer NOT NULL,
                     computed_at timestamp with time zone NOT NULL,
                     CONSTRAINT account_usage_days_pkey PRIMARY KEY (account_id, day)
                 );
                 CREATE INDEX idx_account_usage_days_day
                     ON public.account_usage_days USING btree (day);
                 INSERT INTO public.account_count_changes (account_id, at, zones, own_nodes, cause)
                 SELECT a.id, clock_timestamp(),
                     (SELECT count(*) FROM public.zones z WHERE z.account_id = a.id),
                     (SELECT count(*) FROM public.nodes n
                      JOIN public.pools p ON p.id = n.pool_id
                      WHERE p.owner_account_id = a.id),
                     'seed'
                 FROM public.accounts a ORDER BY a.id;",
            )
            .await?;
        Ok(())
    }
}

struct M20261125RecordNames;

impl MigrationName for M20261125RecordNames {
    fn name(&self) -> &str {
        "m20261125_130000_record_names"
    }
}

/// Record names as the API now stores them: lower case, relative to the
/// zone, "@" for the apex ("WWW", "www.example.com." and "example.com." in
/// example.com). The nodes read all spellings alike, so what is served does
/// not change. If two records of a zone would become the same record (same
/// name, type and data), the migration fails and names them: nothing is
/// merged or dropped silently.
#[async_trait]
impl MigrationTrait for M20261125RecordNames {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TEMP TABLE record_names ON COMMIT DROP AS
                 SELECT r.id, r.zone_id, r.type, r.data, r.name AS old_name,
                     CASE
                         WHEN lower(r.name) = lower(z.name) || '.' THEN '@'
                         WHEN right(lower(r.name), length(z.name) + 2) = '.' || lower(z.name) || '.'
                             THEN left(lower(r.name), length(r.name) - length(z.name) - 2)
                         ELSE lower(r.name)
                     END AS new_name
                 FROM public.records r JOIN public.zones z ON z.id = r.zone_id;
                 DO $$
                 DECLARE clash text;
                 BEGIN
                     SELECT string_agg(format('%s: %s type %s', zone_id, new_name, type), '; ')
                     INTO clash
                     FROM (SELECT zone_id, new_name, type FROM record_names
                           GROUP BY zone_id, new_name, type, data
                           HAVING count(*) > 1 AND bool_or(old_name <> new_name)) d;
                     IF clash IS NOT NULL THEN
                         RAISE EXCEPTION 'normalising record names would make duplicate records (zone: name type): %', clash;
                     END IF;
                 END $$;
                 UPDATE public.records r SET name = n.new_name
                 FROM record_names n WHERE n.id = r.id AND n.old_name <> n.new_name;",
            )
            .await?;
        Ok(())
    }
}
struct M20261127RecordsByZoneName;

impl MigrationName for M20261127RecordsByZoneName {
    fn name(&self) -> &str {
        "m20261127_121500_records_by_zone_name"
    }
}

/// An index for what every write and the RFC 2136 listener read: the
/// records of a zone at some names, and the count of a zone's records.
/// Without it each of those scans every record of every zone.
#[async_trait]
impl MigrationTrait for M20261127RecordsByZoneName {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE INDEX IF NOT EXISTS idx_records_zone_id_name
                 ON public.records USING btree (zone_id, name);",
            )
            .await?;
        Ok(())
    }
}

struct M20261128Audit;

impl MigrationName for M20261128Audit {
    fn name(&self) -> &str {
        "m20261128_120000_audit"
    }
}

/// The audit log ([`crate::audit`]): one row per change of an account's
/// DNS data, written in the change's transaction. `seq` is the feed's
/// cursor; `zone` is the zone's name (it outlives the zone), NULL for
/// changes of the account. The rows go with their account.
#[async_trait]
impl MigrationTrait for M20261128Audit {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE public.audit_log (
                     seq bigserial NOT NULL,
                     account_id text NOT NULL,
                     zone text,
                     created_at timestamp with time zone NOT NULL,
                     source text NOT NULL,
                     key_name text,
                     actor text,
                     token_id text,
                     action text NOT NULL,
                     changes jsonb NOT NULL,
                     CONSTRAINT audit_log_pkey PRIMARY KEY (seq),
                     CONSTRAINT fk_audit_log_account FOREIGN KEY (account_id)
                         REFERENCES public.accounts(id) ON DELETE CASCADE
                 );
                 CREATE INDEX idx_audit_log_account_id
                     ON public.audit_log USING btree (account_id, seq);
                 CREATE INDEX idx_audit_log_account_id_zone
                     ON public.audit_log USING btree (account_id, zone, seq);
                 CREATE INDEX idx_audit_log_created_at
                     ON public.audit_log USING btree (created_at);",
            )
            .await?;
        Ok(())
    }
}

struct M20261128Secondary;

impl MigrationName for M20261128Secondary {
    fn name(&self) -> &str {
        "m20261128_150000_secondary"
    }
}

/// Zone transfers ([`crate::secondary`], [`crate::transfers`]): a zone's
/// kind; for a secondary zone where it is transferred from and how that
/// goes (`zone_secondaries`); for any zone who may transfer it from the
/// nodes and whom to NOTIFY (`zone_transfers`). Both go with their zone;
/// a TSIG key they use cannot be deleted (the API refuses it first).
#[async_trait]
impl MigrationTrait for M20261128Secondary {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.zones ADD COLUMN kind text DEFAULT 'primary'::text NOT NULL;
                 CREATE TABLE public.zone_secondaries (
                     zone_id text NOT NULL,
                     primaries text[] NOT NULL,
                     tsig_key_id uuid,
                     primary_serial bigint,
                     refresh integer NOT NULL,
                     retry integer NOT NULL,
                     expire integer NOT NULL,
                     last_check_at timestamp with time zone,
                     last_success_at timestamp with time zone,
                     next_check_at timestamp with time zone NOT NULL,
                     notified_at timestamp with time zone,
                     expires_at timestamp with time zone,
                     expired boolean NOT NULL,
                     last_error text DEFAULT ''::text NOT NULL,
                     CONSTRAINT zone_secondaries_pkey PRIMARY KEY (zone_id),
                     CONSTRAINT fk_zone_secondaries_zone FOREIGN KEY (zone_id)
                         REFERENCES public.zones(id) ON DELETE CASCADE,
                     CONSTRAINT fk_zone_secondaries_tsig_key FOREIGN KEY (tsig_key_id)
                         REFERENCES public.tsig_keys(id)
                 );
                 CREATE INDEX idx_zone_secondaries_next_check_at
                     ON public.zone_secondaries USING btree (next_check_at);
                 CREATE TABLE public.zone_transfers (
                     zone_id text NOT NULL,
                     allow text[] NOT NULL,
                     tsig_key_id uuid NOT NULL,
                     notify text[] NOT NULL,
                     notified_serial bigint,
                     notify_claimed_at timestamp with time zone,
                     updated_at timestamp with time zone,
                     CONSTRAINT zone_transfers_pkey PRIMARY KEY (zone_id),
                     CONSTRAINT fk_zone_transfers_zone FOREIGN KEY (zone_id)
                         REFERENCES public.zones(id) ON DELETE CASCADE,
                     CONSTRAINT fk_zone_transfers_tsig_key FOREIGN KEY (tsig_key_id)
                         REFERENCES public.tsig_keys(id)
                 );",
            )
            .await?;
        Ok(())
    }
}

struct M20261129AccountStandings;

impl MigrationName for M20261129AccountStandings {
    fn name(&self) -> &str {
        "m20261129_090000_account_standings"
    }
}

/// What the gateway's billing allows an account (`PUT
/// /instance/accounts/{account}/standing`): limits on zones and own nodes,
/// paused, and the zones served while it is on the free tier. No row: no
/// such limits.
#[async_trait]
impl MigrationTrait for M20261129AccountStandings {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE IF NOT EXISTS public.account_standings (
                     account_id text PRIMARY KEY,
                     zone_limit integer,
                     node_limit integer,
                     paused boolean NOT NULL DEFAULT false,
                     served text[],
                     updated_at timestamptz NOT NULL DEFAULT now()
                 );",
            )
            .await?;
        Ok(())
    }
}

struct M20261129Health;

impl MigrationName for M20261129Health {
    fn name(&self) -> &str {
        "m20261129_093000_health"
    }
}

/// Health checks and failover ([`crate::health`]): an account's checks,
/// the state the control plane decided for each (`health_states`) and each
/// node's last view of it (`health_views`), which go with their check (and
/// a view with its node). A/AAAA records get a weight (0: none) and the
/// check that decides whether they are answered; a check in use cannot be
/// deleted (the API refuses it first).
#[async_trait]
impl MigrationTrait for M20261129Health {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE public.health_checks (
                     id text NOT NULL,
                     account_id text NOT NULL,
                     name text NOT NULL,
                     kind text NOT NULL,
                     target text NOT NULL,
                     expect_status integer NOT NULL,
                     expect_body text NOT NULL,
                     interval_s integer NOT NULL,
                     timeout_s integer NOT NULL,
                     threshold integer NOT NULL,
                     created_at timestamp with time zone NOT NULL,
                     updated_at timestamp with time zone,
                     CONSTRAINT health_checks_pkey PRIMARY KEY (id),
                     CONSTRAINT fk_health_checks_account FOREIGN KEY (account_id)
                         REFERENCES public.accounts(id) ON DELETE CASCADE
                 );
                 CREATE INDEX idx_health_checks_account_id
                     ON public.health_checks USING btree (account_id);
                 CREATE TABLE public.health_states (
                     check_id text NOT NULL,
                     healthy boolean NOT NULL,
                     changed_at timestamp with time zone NOT NULL,
                     healthy_nodes integer NOT NULL,
                     unhealthy_nodes integer NOT NULL,
                     CONSTRAINT health_states_pkey PRIMARY KEY (check_id),
                     CONSTRAINT fk_health_states_check FOREIGN KEY (check_id)
                         REFERENCES public.health_checks(id) ON DELETE CASCADE
                 );
                 CREATE TABLE public.health_views (
                     check_id text NOT NULL,
                     node_id text NOT NULL,
                     healthy boolean NOT NULL,
                     checked_at timestamp with time zone,
                     error text NOT NULL,
                     latency_ms integer NOT NULL,
                     reported_at timestamp with time zone NOT NULL,
                     CONSTRAINT health_views_pkey PRIMARY KEY (check_id, node_id),
                     CONSTRAINT fk_health_views_check FOREIGN KEY (check_id)
                         REFERENCES public.health_checks(id) ON DELETE CASCADE,
                     CONSTRAINT fk_health_views_node FOREIGN KEY (node_id)
                         REFERENCES public.nodes(id) ON DELETE CASCADE
                 );
                 CREATE INDEX idx_health_views_node_id
                     ON public.health_views USING btree (node_id);
                 ALTER TABLE public.records ADD COLUMN weight integer DEFAULT 0 NOT NULL;
                 ALTER TABLE public.records ADD COLUMN health_check_id text;
                 ALTER TABLE public.records ADD CONSTRAINT fk_records_health_check
                     FOREIGN KEY (health_check_id) REFERENCES public.health_checks(id);
                 CREATE INDEX idx_records_health_check_id ON public.records
                     USING btree (health_check_id) WHERE health_check_id IS NOT NULL;",
            )
            .await?;
        Ok(())
    }
}

struct M20261129SecondaryClaims;

impl MigrationName for M20261129SecondaryClaims {
    fn name(&self) -> &str {
        "m20261129_100000_secondary_claims"
    }
}

/// The claim of a running check of a secondary zone, in a column of its
/// own: a NOTIFY that makes the zone due meanwhile (`next_check_at`) does
/// not end it ([`crate::secondary`]).
#[async_trait]
impl MigrationTrait for M20261129SecondaryClaims {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.zone_secondaries
                     ADD COLUMN claimed_until timestamp with time zone;",
            )
            .await?;
        Ok(())
    }
}

struct M20261129HealthTargetChanged;

impl MigrationName for M20261129HealthTargetChanged {
    fn name(&self) -> &str {
        "m20261129_120000_health_target_changed"
    }
}

/// When a health check last got another kind, target or expectation
/// ([`crate::health`]): views of nodes that ran it before do not count.
/// NULL: never since it was made.
#[async_trait]
impl MigrationTrait for M20261129HealthTargetChanged {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.health_checks
                     ADD COLUMN target_changed_at timestamp with time zone;",
            )
            .await?;
        Ok(())
    }
}

struct M20261210HealthCheckUsage;

impl MigrationName for M20261210HealthCheckUsage {
    fn name(&self) -> &str {
        "m20261210_140000_health_check_usage"
    }
}

/// What billing counts gets the health checks ([`crate::usage`]): each
/// change row the account's checks after it, each day the most it had (0
/// before: not counted then). Each account with checks starts with its
/// counts now (`seed`).
#[async_trait]
impl MigrationTrait for M20261210HealthCheckUsage {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.account_count_changes
                     ADD COLUMN health_checks integer NOT NULL DEFAULT 0;
                 ALTER TABLE public.account_usage_days
                     ADD COLUMN health_checks_max integer NOT NULL DEFAULT 0;
                 INSERT INTO public.account_count_changes
                     (account_id, at, zones, own_nodes, health_checks, cause)
                 SELECT a.id, clock_timestamp(),
                     (SELECT count(*) FROM public.zones z WHERE z.account_id = a.id),
                     (SELECT count(*) FROM public.nodes n
                      JOIN public.pools p ON p.id = n.pool_id
                      WHERE p.owner_account_id = a.id),
                     (SELECT count(*) FROM public.health_checks h WHERE h.account_id = a.id),
                     'seed'
                 FROM public.accounts a
                 WHERE EXISTS (SELECT 1 FROM public.health_checks h WHERE h.account_id = a.id)
                 ORDER BY a.id;",
            )
            .await?;
        Ok(())
    }
}

struct M20261210HealthCheckLimit;

impl MigrationName for M20261210HealthCheckLimit {
    fn name(&self) -> &str {
        "m20261210_160000_health_check_limit"
    }
}

/// An account whose paid contract ended runs only its oldest checks: the
/// standing's `health_check_limit` ([`crate::standing`]), and which checks it
/// took off the nodes (`stopped`, [`crate::health::reconcile`]).
#[async_trait]
impl MigrationTrait for M20261210HealthCheckLimit {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.account_standings
                     ADD COLUMN IF NOT EXISTS health_check_limit integer;
                 ALTER TABLE public.health_checks
                     ADD COLUMN IF NOT EXISTS stopped boolean NOT NULL DEFAULT false;",
            )
            .await?;
        Ok(())
    }
}

struct M20261212PoolNameservers;

impl MigrationName for M20261212PoolNameservers {
    fn name(&self) -> &str {
        "m20261212_230000_pool_nameservers"
    }
}

/// The name servers of a pool's zones ([`crate::nameservers`]): host names,
/// none for every pool there is.
#[async_trait]
impl MigrationTrait for M20261212PoolNameservers {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.pools
                     ADD COLUMN IF NOT EXISTS nameservers text[] NOT NULL DEFAULT '{}';",
            )
            .await?;
        Ok(())
    }
}

struct M20261213ZoneMultiProvider;

impl MigrationName for M20261213ZoneMultiProvider {
    fn name(&self) -> &str {
        "m20261213_120000_zone_multi_provider"
    }
}

/// `zones.multi_provider` ([`crate::zones`]): off lets the apex NS records
/// that carry the zone's assigned name servers be read-only. A primary zone
/// whose apex NS records lack any of its assigned names (a user changed
/// them) gets it on, so that nothing changes for it. The assigned names are
/// those of [`crate::nameservers::assigned`]: the pools the zone is active or
/// pending in.
#[async_trait]
impl MigrationTrait for M20261213ZoneMultiProvider {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE public.zones
                     ADD COLUMN IF NOT EXISTS multi_provider boolean NOT NULL DEFAULT false;
                 UPDATE public.zones z SET multi_provider = true
                 WHERE z.kind = 'primary' AND EXISTS (
                     SELECT 1 FROM public.zone_pools zp
                     JOIN public.pools p ON p.id = zp.pool_id
                     CROSS JOIN LATERAL unnest(p.nameservers) AS n(name)
                     WHERE zp.zone_id = z.id AND zp.state IN ('active', 'pending')
                     AND NOT EXISTS (
                         SELECT 1 FROM public.records r
                         WHERE r.zone_id = z.id AND r.name = '@' AND r.type = 2
                         AND lower(rtrim(r.data, '.')) = n.name
                     )
                 );",
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timestamped(name: &str) -> Option<&str> {
        let rest = name.strip_prefix('m')?;
        let (stamp, what) = (rest.get(..15)?, rest.get(15..)?);
        let (date, time) = stamp.split_once('_')?;
        let digits = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
        let what = what.strip_prefix('_')?;
        let ok = digits(date, 8)
            && digits(time, 6)
            && !what.is_empty()
            && what
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        ok.then_some(stamp)
    }

    #[test]
    fn migrations_are_timestamped_unique_and_in_order() {
        let names: Vec<String> = Migrator::migrations()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let mut last = "";
        for name in &names {
            let stamp =
                timestamped(name).unwrap_or_else(|| panic!("{name}: want mYYYYMMDD_HHMMSS_<what>"));
            assert!(stamp > last, "{name}: not after the one before it");
            last = stamp;
        }
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), names.len(), "a migration name twice");
    }

    /// The renamed names are the first migrations', in their order.
    #[test]
    fn renamed_are_the_first_migrations() {
        let names: Vec<String> = Migrator::migrations()
            .iter()
            .take(RENAMED.len())
            .map(|m| m.name().to_owned())
            .collect();
        let new: Vec<&str> = RENAMED.iter().map(|(_, new)| *new).collect();
        assert_eq!(names, new);
    }

    #[test]
    fn the_name_check_refuses_bad_names() {
        assert_eq!(
            timestamped("m20261124_105703_account_cleanup"),
            Some("20261124_105703")
        );
        for bad in [
            "m0006_x",
            "m20261124105703_x",
            "m20261124_105703_",
            "m20261124_105703_X",
            "20261124_105703_x",
        ] {
            assert_eq!(timestamped(bad), None, "{bad}");
        }
    }
}
