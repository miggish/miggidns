//! Zone files (RFC 1035 presentation format, as BIND and most DNS providers
//! write them): `GET /accounts/{account}/zones/{zone}/export` writes a zone
//! as one, `POST /accounts/{account}/zones/{zone}/import` reads one into
//! it ([`miggidns_dns::zonefile`] parses and writes them).
//!
//! An import works on RRsets (the records of one name and type):
//!
//! - `merge` (the default): each RRset of the file replaces the zone's. Records
//!   of it the zone has already (the same data, in whatever spelling) stay as
//!   they are, with their ids; one with another TTL gets the file's. Records of
//!   it the file does not have go, records the zone does not have are added.
//!   The zone's RRsets the file does not have stay.
//! - `replace`: as `merge`, and every RRset of the zone the file does not have
//!   goes too, except the apex NS records.
//!
//! The SOA and NS records at the apex of the file are skipped with a
//! warning: the nodes make the SOA, and the apex NS records are the zone's
//! name servers, which come with the pools it is published to. DNSSEC
//! records are skipped too (the parser warns), and Cloudflare's TTL 1
//! ("automatic") becomes the default TTL, with a warning.
//!
//! The zone as the import leaves it is checked as every write is
//! ([`crate::zones`]): each added or changed record on its own (400), then
//! against the records at its name and for its RRset's size (409), and the
//! record count against the quota (409), all before anything is written.
//! Errors name the file's line. A dry run answers what the import would
//! change and changes nothing; an import that changes nothing writes
//! nothing (no serial, no change log, no audit entry). Otherwise it is one
//! transaction under the account's lock: one new serial, one change-log
//! entry per pool, one audit entry (source `import`).
//!
//! A secondary zone takes no imports (409): its records come from its
//! primaries, applied here as a `replace` ([`apply_transfer`]).
//!
//! Weights and health checks of A/AAAA records ([`crate::health`]) are not
//! zone-file data: an export writes such records plain, after a comment
//! naming their RRsets, and an import keeps them on the records that stay
//! (the same data), while records it adds have none.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Path, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use miggidns_api::types::{
    ImportChange, ImportMode, ImportRecord, ImportResult, LineMessage, RecordType,
    TokenScope::{Read, Write},
};
use miggidns_dns::{
    record,
    wire::rtype,
    zonefile::{self, LineError, ParsedZone, Soa},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, sea_query::Expr,
};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::{
    accounts,
    api::{self, ApiError, AppState},
    audit::{self, Origin, Source},
    auth::{Principal, now_micros},
    changelog::{self, Logged},
    db::entity::{record as record_row, zone},
    ids, limits, pb, zones,
};

/// The largest import body: a zone file of [`MAX_FILE_BYTES`], with room
/// for its escapes in JSON.
pub const MAX_IMPORT_BODY: usize = 8 << 20;

/// The largest zone file an import takes.
const MAX_FILE_BYTES: usize = 4 << 20;

/// Records a file may hold beyond the zone's quota: the apex NS records and
/// duplicates it skips. The quota itself is checked on the zone as the
/// import leaves it.
const PARSE_SLACK: usize = 1_000;

/// Rows per statement when an import writes many: well below Postgres'
/// 65535 parameters.
const WRITE_CHUNK: usize = 1_000;

/// The SOA an export writes: the control plane keeps only the serial, the
/// names come from `--soa-mname` and `--soa-rname` ([`SoaNames`]) and should
/// match the nodes' `soa_mname` and `soa_rname`. The TTL is the
/// negative-caching TTL, the minimum. The NOTIFYs of [`crate::notify`] carry
/// it too.
pub const DEFAULT_SOA_MNAME: &str = "ns1.miggidns.com.";
pub const DEFAULT_SOA_RNAME: &str = "dns.miggi.sh.";
pub const SOA_REFRESH: u32 = 86_400;
pub const SOA_RETRY: u32 = 7_200;
pub const SOA_EXPIRE: u32 = 1_209_600;
pub const SOA_MINIMUM: u32 = 300;

/// The primary name server and the responsible mailbox (as a name) of the
/// SOA in exports and NOTIFYs; absolute names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoaNames {
    pub mname: Arc<str>,
    pub rname: Arc<str>,
}

impl Default for SoaNames {
    fn default() -> SoaNames {
        SoaNames {
            mname: DEFAULT_SOA_MNAME.into(),
            rname: DEFAULT_SOA_RNAME.into(),
        }
    }
}

/// `GET /accounts/{account}/zones/{zone}/export`: the zone as a zone file
/// (`text/dns`, RFC 4027), an attachment named `<zone>.zone`.
pub async fn export(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    let rows = zone_records(&state.db, &zone.id).await?;
    let soa = Soa {
        line: 0,
        ttl: SOA_MINIMUM,
        mname: state.soa_names.mname.to_string(),
        rname: state.soa_names.rname.to_string(),
        serial: zone.serial as u32,
        refresh: SOA_REFRESH,
        retry: SOA_RETRY,
        expire: SOA_EXPIRE,
        minimum: SOA_MINIMUM,
    };
    let zone_name = zone.name.clone();
    let text = tokio::task::spawn_blocking(move || {
        let records: Vec<record::Record<'_>> = rows.iter().map(zones::checked).collect();
        let text = zonefile::serialize(&zone_name, Some(&soa), &records);
        match failover_note(&rows) {
            Some(note) => format!("{note}{text}"),
            None => text,
        }
    })
    .await
    .map_err(|e| {
        tracing::error!(zone = %zone.name, "export failed: {e}");
        ApiError::internal()
    })?;
    let headers = [
        (header::CONTENT_TYPE, "text/dns".to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}.zone\"", zone.name),
        ),
    ];
    Ok((headers, text).into_response())
}

/// `POST /accounts/{account}/zones/{zone}/import`: a zone file into the
/// zone (see the module's doc). The body is JSON, `{"zone": "<file>",
/// "mode": "merge" | "replace", "dryRun": false}`, or the file itself as
/// `text/dns` (or `text/plain`). `?mode=` and `?dryRun=` work with either;
/// given in both, they must agree. The answer is what changed
/// ([`ImportResult`]); a file with errors is a 400 (409 for records that
/// clash) with every error in `"errors": [{"line", "message"}]`.
pub async fn import(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    req: Request,
) -> Result<Response, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let request = read_request(req).await?;
    let origin = Origin {
        source: Source::Import,
        ..origin
    };
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    zones::writable(&zone)?;
    let max_records = state.limits.records_per_zone;
    let file_limits = zonefile::Limits {
        max_bytes: MAX_FILE_BYTES,
        max_records: match max_records {
            0 => usize::MAX,
            n => usize::try_from(n)
                .unwrap_or(usize::MAX)
                .saturating_add(PARSE_SLACK),
        },
    };
    let (zone_name, text) = (zone.name.clone(), request.zone);
    let parsed =
        tokio::task::spawn_blocking(move || zonefile::parse(&zone_name, &text, file_limits))
            .await
            .map_err(|e| {
                tracing::error!(zone = %zone.name, "zone file parse failed: {e}");
                ApiError::internal()
            })?;
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(errors) => return Ok(refused(StatusCode::BAD_REQUEST, &errors)),
    };
    let mode = request.mode;

    if request.dry_run {
        return Ok(
            match prepare(&state.db, &zone, parsed, mode, max_records).await? {
                Ok(prepared) => Json(result(&prepared.plan, true)).into_response(),
                Err(refusal) => refusal.into_response(),
            },
        );
    }
    let owner = account.clone();
    let outcome = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            // Again under the account's lock: the zone may have changed.
            let zone = zones::zone_by_name(tx, &owner, &name).await?;
            zones::writable(&zone)?;
            let prepared = match prepare(tx, &zone, parsed, mode, max_records).await? {
                Ok(prepared) => prepared,
                Err(refusal) => return Ok((Err(refusal), None)),
            };
            let logged = apply(tx, &owner, &zone, &origin, &prepared).await?;
            Ok((Ok(result(&prepared.plan, false)), logged))
        })
    })
    .await?;
    Ok(match outcome {
        Ok(result) => Json(result).into_response(),
        Err(refusal) => refusal.into_response(),
    })
}

/// An import as the request asks for it.
struct ImportRequest {
    zone: String,
    mode: ImportMode,
    dry_run: bool,
}

/// The JSON body of an import; `mode` as text for a clear 400.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportBody {
    #[serde(default)]
    zone: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    dry_run: Option<bool>,
}

/// The import the request asks for: from a JSON body, or a `text/dns` (or
/// `text/plain`) body that is the file, and the query.
async fn read_request(req: Request) -> Result<ImportRequest, ApiError> {
    let is_text = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v.starts_with("text/dns") || v.starts_with("text/plain")
        })
        .unwrap_or(false);
    let (query_mode, query_dry_run) = parse_query(req.uri().query())?;
    let bytes = Bytes::from_request(req, &()).await.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
        } else {
            ApiError::bad_request("invalid body")
        }
    })?;
    let (zone, body_mode, body_dry_run) = if is_text {
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| ApiError::bad_request("the zone file is not UTF-8"))?;
        if text.contains('\0') {
            return Err(ApiError::bad_request(
                "the zone file must not contain NUL characters",
            ));
        }
        (text, None, None)
    } else {
        let body: ImportBody = api::parse_object(&bytes)?;
        let zone = body
            .zone
            .ok_or_else(|| ApiError::bad_request("zone is required: the zone file's text"))?;
        let mode = body.mode.as_deref().map(parse_mode).transpose()?;
        (zone, mode, body.dry_run)
    };
    if zone.trim().is_empty() {
        return Err(ApiError::bad_request("the zone file is empty"));
    }
    Ok(ImportRequest {
        zone,
        mode: one_of("mode", body_mode, query_mode)?.unwrap_or_default(),
        dry_run: one_of("dryRun", body_dry_run, query_dry_run)?.unwrap_or(false),
    })
}

/// `mode` and `dryRun` from the query; other keys are ignored.
fn parse_query(query: Option<&str>) -> Result<(Option<ImportMode>, Option<bool>), ApiError> {
    let (mut mode, mut dry_run) = (None, None);
    for pair in query.unwrap_or_default().split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "mode" => mode = Some(parse_mode(value)?),
            "dryRun" => {
                dry_run = Some(match value {
                    "" | "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(ApiError::bad_request("dryRun must be true or false")),
                })
            }
            _ => {}
        }
    }
    Ok((mode, dry_run))
}

fn parse_mode(mode: &str) -> Result<ImportMode, ApiError> {
    match mode {
        "merge" => Ok(ImportMode::Merge),
        "replace" => Ok(ImportMode::Replace),
        _ => Err(ApiError::bad_request("mode must be merge or replace")),
    }
}

/// The value given in the body or the query; both must agree.
fn one_of<T: PartialEq>(
    what: &str,
    body: Option<T>,
    query: Option<T>,
) -> Result<Option<T>, ApiError> {
    match (body, query) {
        (Some(b), Some(q)) if b != q => Err(ApiError::bad_request(format!(
            "{what} is given in the body and the query with different values"
        ))),
        (Some(v), _) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

/// The zone's records, oldest first.
pub async fn zone_records(
    db: &impl ConnectionTrait,
    zone_id: &str,
) -> Result<Vec<record_row::Model>, sea_orm::DbErr> {
    record_row::Entity::find()
        .filter(record_row::Column::ZoneId.eq(zone_id))
        .order_by_asc(record_row::Column::CreatedAt)
        .order_by_asc(record_row::Column::Id)
        .all(db)
        .await
}

/// The comment an export starts with when records have weights or health
/// checks ([`crate::health`]), which a zone file cannot hold: it has the
/// records plain, and answers would differ if served from it. `None` when
/// no record has either.
fn failover_note(rows: &[record_row::Model]) -> Option<String> {
    let names: std::collections::BTreeSet<String> = rows
        .iter()
        .filter(|r| r.weight != 0 || r.health_check_id.is_some())
        .map(|r| {
            let name = if r.name.is_empty() { "@" } else { &r.name };
            format!("{name} {}", record::type_name(r.rtype as u16))
        })
        .collect();
    if names.is_empty() {
        return None;
    }
    let mut note = String::from(
        "; These RRsets have weights or health checks (failover), which a zone file\n\
         ; cannot hold; their records are written plain:\n",
    );
    for name in names {
        note.push_str(&format!(";   {name}\n"));
    }
    Some(note)
}

/// An import planned and checked against the zone as it is.
struct Prepared {
    /// The zone's records before the import.
    existing: Vec<record_row::Model>,
    plan: Plan,
}

/// A file refused with errors at its lines.
struct Refusal {
    status: StatusCode,
    errors: Vec<LineError>,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        refused(self.status, &self.errors)
    }
}

/// The error answer for a file with `errors`: the usual error body, its
/// message listing them all, and `"errors": [{"line", "message"}]`.
fn refused(status: StatusCode, errors: &[LineError]) -> Response {
    let mut message = format!(
        "The zone file has {} error{}:",
        errors.len(),
        if errors.len() == 1 { "" } else { "s" }
    );
    for e in errors {
        message.push('\n');
        message.push_str(&e.to_string());
    }
    let errors: Vec<LineMessage> = errors.iter().map(line_message).collect();
    let body = serde_json::json!({
        "error": { "message": message, "status": status.as_u16() },
        "errors": errors,
    });
    (status, Json(body)).into_response()
}

fn line_message(e: &LineError) -> LineMessage {
    LineMessage {
        line: u32::try_from(e.line).unwrap_or(u32::MAX),
        message: e.message.clone(),
    }
}

/// Plans the import of `parsed` into `zone` and checks the zone as it
/// would be after it, the quota last (a 409 [`ApiError`]). Reads the zone's
/// records; writes nothing.
async fn prepare(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    parsed: ParsedZone,
    mode: ImportMode,
    max_records: u64,
) -> Result<Result<Prepared, Refusal>, ApiError> {
    let existing = zone_records(db, &zone.id).await?;
    let (zone_id, zone_name) = (zone.id.clone(), zone.name.clone());
    // Planning and checking take CPU in proportion to the zone and the
    // file: not on the async runtime.
    let (existing, plan, problems) = tokio::task::spawn_blocking(move || {
        let plan = plan(
            &zone_id,
            &zone_name,
            &existing,
            parsed,
            mode,
            now_micros(),
            true,
        );
        let problems = check(&zone_name, &existing, &plan);
        (existing, plan, problems)
    })
    .await
    .map_err(|e| {
        tracing::error!(zone = %zone.name, "import check failed: {e}");
        ApiError::internal()
    })?;
    if !problems.is_empty() {
        let status = if problems.iter().any(|p| p.invalid) {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::CONFLICT
        };
        let errors = problems.into_iter().map(|p| p.error).collect();
        return Ok(Err(Refusal { status, errors }));
    }
    let (added, removed) = (plan.add.len() as u64, plan.remove.len() as u64);
    let after = existing.len() as u64 + added - removed;
    if added > removed && limits::over(max_records, after) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Zone {} would hold {after} records, more than its limit of {max_records}",
                zone.name
            ),
        ));
    }
    Ok(Ok(Prepared { existing, plan }))
}

/// The records of zone `zone` after an IXFR's `steps` (RFC 1995) on
/// `existing`, its records now, for [`apply_transfer`]: each step's
/// removals, then its additions. Records compare by name, type and data
/// in any spelling ([`data_key`]); a removal of a record the zone does not
/// have changes nothing (the zone keeps no records the primary's DNSSEC or
/// unsupported ones), an addition of one it has takes its TTL.
pub fn with_steps(
    zone: &str,
    existing: &[record_row::Model],
    steps: &[miggidns_dns::xfr::Step],
) -> Vec<zonefile::ZoneRecord> {
    let stored_owner = |name: &str| match owner_of(zone, name) {
        o if o.is_empty() => "@".to_string(),
        o => o,
    };
    let mut records: Vec<(String, zonefile::ZoneRecord)> = existing
        .iter()
        .map(|r| {
            let rec = zonefile::ZoneRecord {
                line: 0,
                name: stored_owner(&r.name),
                ttl: r.ttl.clamp(0, i64::from(u32::MAX)) as u32,
                rtype: r.rtype as u16,
                data: r.data.clone(),
            };
            (data_key(rec.rtype, &rec.data), rec)
        })
        .collect();
    let of = |r: &miggidns_dns::xfr::Record| {
        let owner = record::owner(zone, &r.name).ok()?;
        let rec = zonefile::ZoneRecord {
            line: 0,
            name: if owner.is_empty() { "@".into() } else { owner },
            ttl: r.ttl,
            rtype: r.rtype,
            data: r.data.clone(),
        };
        Some((data_key(rec.rtype, &rec.data), rec))
    };
    // Records by (name, type, data key): the places in `slots` that hold
    // one, so that each change is a lookup. Removed ones leave a `None`.
    type Key = (String, u16, String);
    let key_of = |(k, r): &(String, zonefile::ZoneRecord)| (r.name.clone(), r.rtype, k.clone());
    let mut index: HashMap<Key, Vec<usize>> = HashMap::new();
    for (i, entry) in records.iter().enumerate() {
        index.entry(key_of(entry)).or_default().push(i);
    }
    let mut slots: Vec<Option<zonefile::ZoneRecord>> =
        records.drain(..).map(|(_, r)| Some(r)).collect();
    for step in steps {
        for removed in step.removed.iter().filter_map(of) {
            if let Some(i) = index.get_mut(&key_of(&removed)).and_then(Vec::pop) {
                slots[i] = None;
            }
        }
        for added in step.added.iter().filter_map(of) {
            let places = index.entry(key_of(&added)).or_default();
            match places.last() {
                Some(&i) => {
                    if let Some(r) = &mut slots[i] {
                        r.ttl = added.1.ttl;
                    }
                }
                None => {
                    places.push(slots.len());
                    slots.push(Some(added.1));
                }
            }
        }
    }
    slots.into_iter().flatten().collect()
}

/// What a transfer changed ([`apply_transfer`]).
pub struct TransferApplied {
    /// The update for the zone's pools; `None` when nothing changed.
    pub logged: Option<Logged>,
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
}

/// Applies the records a secondary zone's primary has (`records`, the
/// whole zone, stored names) as an import with `replace` would: every
/// RRset of the zone becomes the primary's, except the apex NS records,
/// which stay ours (the zone's name servers are those of the pools it is
/// published to, as with imports). Checked as every write; a record the
/// nodes could not serve, two that clash or a zone over its quota is an
/// error (`Err(why)`) and nothing is written. A change gets `serial` and
/// an audit entry as by `origin`. Call it in the account's change.
pub async fn apply_transfer(
    tx: &impl ConnectionTrait,
    account: &str,
    zone: &zone::Model,
    mut records: Vec<zonefile::ZoneRecord>,
    max_records: u64,
    origin: &Origin,
    serial: u32,
) -> Result<Result<TransferApplied, String>, ApiError> {
    for (i, r) in records.iter_mut().enumerate() {
        r.line = i + 1;
    }
    let existing = zone_records(tx, &zone.id).await?;
    let names: Vec<String> = records
        .iter()
        .map(|r| format!("{} {}", r.name, record::type_name(r.rtype)))
        .collect();
    let parsed = ParsedZone {
        soa: None,
        records,
        warnings: Vec::new(),
    };
    let (zone_id, zone_name) = (zone.id.clone(), zone.name.clone());
    let (existing, plan, problems) = tokio::task::spawn_blocking(move || {
        let plan = plan(
            &zone_id,
            &zone_name,
            &existing,
            parsed,
            ImportMode::Replace,
            now_micros(),
            false,
        );
        let problems = check(&zone_name, &existing, &plan);
        (existing, plan, problems)
    })
    .await
    .map_err(|e| {
        tracing::error!(zone = %zone.name, "transfer check failed: {e}");
        ApiError::internal()
    })?;
    if !problems.is_empty() {
        // Records are numbered from 1 in place of lines.
        let mut why = format!(
            "the transfer has {} record{} this zone cannot take:",
            problems.len(),
            if problems.len() == 1 { "" } else { "s" }
        );
        for p in problems.iter().take(5) {
            let name = names.get(p.error.line.wrapping_sub(1));
            why.push_str(&format!(
                " {}: {};",
                name.map_or("?", String::as_str),
                p.error.message
            ));
        }
        why.pop();
        return Ok(Err(why));
    }
    let (added, removed) = (plan.add.len() as u64, plan.remove.len() as u64);
    let after = existing.len() as u64 + added - removed;
    if added > removed && limits::over(max_records, after) {
        return Ok(Err(format!(
            "the zone would hold {after} records, more than its limit of {max_records}"
        )));
    }
    let counts = (plan.add.len(), plan.update.len(), plan.remove.len());
    let prepared = Prepared { existing, plan };
    let logged = apply_with_serial(tx, account, zone, origin, &prepared, Some(serial)).await?;
    Ok(Ok(TransferApplied {
        logged,
        added: counts.0,
        changed: counts.1,
        removed: counts.2,
    }))
}

/// Writes a checked import: removes, TTL changes and adds in bounded
/// statements, the audit entry, and a new serial with the update for the
/// zone's pools. An empty plan writes nothing.
async fn apply(
    tx: &impl ConnectionTrait,
    account: &str,
    zone: &zone::Model,
    origin: &Origin,
    prepared: &Prepared,
) -> Result<Option<Logged>, ApiError> {
    apply_with_serial(tx, account, zone, origin, prepared, None).await
}

/// [`apply`], the zone getting `serial` if given, else the next one.
async fn apply_with_serial(
    tx: &impl ConnectionTrait,
    account: &str,
    zone: &zone::Model,
    origin: &Origin,
    prepared: &Prepared,
    serial: Option<u32>,
) -> Result<Option<Logged>, ApiError> {
    let plan = &prepared.plan;
    if plan.is_empty() {
        return Ok(None);
    }
    let mut ops = Vec::new();
    for rows in plan.remove.chunks(WRITE_CHUNK) {
        record_row::Entity::delete_many()
            .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
            .filter(record_row::Column::Id.is_in(rows.iter().map(|r| r.id.as_str())))
            .exec(tx)
            .await?;
        ops.extend(rows.iter().map(|r| pb::Record {
            update_type: pb::UpdateType::Remove as i32,
            id: r.id.clone(),
            ..pb::Record::default()
        }));
    }
    // One statement per TTL.
    let mut by_ttl: BTreeMap<i64, Vec<&str>> = BTreeMap::new();
    for (_, _, after) in &plan.update {
        by_ttl.entry(after.ttl).or_default().push(&after.id);
    }
    let now = now_micros();
    for (ttl, ids) in by_ttl {
        for ids in ids.chunks(WRITE_CHUNK) {
            record_row::Entity::update_many()
                .col_expr(record_row::Column::Ttl, Expr::value(ttl))
                .col_expr(record_row::Column::UpdatedAt, Expr::value(now))
                .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
                .filter(record_row::Column::Id.is_in(ids.iter().copied()))
                .exec(tx)
                .await?;
        }
    }
    ops.extend(
        plan.update
            .iter()
            .map(|(_, _, after)| zones::record_proto(after, pb::UpdateType::Update)),
    );
    for rows in plan.add.chunks(WRITE_CHUNK) {
        record_row::Entity::insert_many(
            rows.iter()
                .map(|(_, row)| record_row::ActiveModel::from(row.clone())),
        )
        .exec(tx)
        .await?;
        ops.extend(
            rows.iter()
                .map(|(_, row)| zones::record_proto(row, pb::UpdateType::Add)),
        );
    }
    let after = zone_records(tx, &zone.id).await?;
    audit::record_changes(tx, account, &zone.name, origin, &prepared.existing, &after).await?;
    // The file is at most 4 MiB and a removal is an id: the update stays
    // far below what one change-log entry may take (changelog::check_size).
    // A transfer is bounded by the quota of records.
    let serial = serial.unwrap_or_else(|| zones::next_serial(zone.serial as u32));
    Ok(Some(
        zones::zone_update_with_serial(tx, zone, ops, serial).await?,
    ))
}

/// What an import does to a zone.
#[derive(Debug, Default)]
struct Plan {
    /// New records, with the file's line.
    add: Vec<(usize, record_row::Model)>,
    /// Records that get the file's TTL: the line, the record before and
    /// after.
    update: Vec<(usize, record_row::Model, record_row::Model)>,
    remove: Vec<record_row::Model>,
    /// The zone's records that stay as they are.
    unchanged: u64,
    warnings: Vec<LineError>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.add.is_empty() && self.update.is_empty() && self.remove.is_empty()
    }
}

/// The owner of a stored or imported name: relative, "" for the apex; a
/// name that is no valid one (stored before the checks) stays as it is.
fn owner_of(zone: &str, name: &str) -> String {
    record::owner(zone, name).unwrap_or_else(|_| name.to_string())
}

/// What records of type `t` with data `data` compare by: the stored form
/// ([`zonefile::canonical_data`]), names in lower case where they compare
/// so ([`record::same_data`]). Data that does not parse compares as it is.
fn data_key(t: u16, data: &str) -> String {
    match zonefile::canonical_data(t, data) {
        Ok(key)
            if matches!(
                t,
                rtype::NS | rtype::CNAME | rtype::PTR | rtype::MX | rtype::SRV | record::TYPE_ALIAS
            ) =>
        {
            key.to_ascii_lowercase()
        }
        Ok(key) => key,
        Err(_) => format!("\0{data}"),
    }
}

/// Plans the import of `parsed` into the zone `zone_name` (id `zone_id`)
/// that holds `existing`, by RRset (see the module's doc). New records get
/// ids and `now` as their time. `from_file`: the records come from a zone file,
/// whose TTL 1 is Cloudflare's "automatic"; a transfer's TTLs stay.
fn plan(
    zone_id: &str,
    zone_name: &str,
    existing: &[record_row::Model],
    parsed: ParsedZone,
    mode: ImportMode,
    now: OffsetDateTime,
    from_file: bool,
) -> Plan {
    let mut p = Plan {
        warnings: parsed.warnings,
        ..Plan::default()
    };
    if let Some(soa) = &parsed.soa {
        p.warnings.push(LineError {
            line: soa.line,
            message: "SOA record skipped: the nodes make the zone's SOA".into(),
        });
    }
    // The file's RRsets, each record with its data's key, in file order.
    type FileSet = Vec<(String, zonefile::ZoneRecord)>;
    let mut file: BTreeMap<(String, u16), FileSet> = BTreeMap::new();
    // Data keys seen per RRset, to find duplicates at once: the line of the
    // first.
    let mut seen: HashMap<(String, u16, String), usize> = HashMap::new();
    for mut r in parsed.records {
        let owner = owner_of(zone_name, &r.name);
        if owner.is_empty() && r.rtype == rtype::NS {
            p.warnings.push(LineError {
                line: r.line,
                message: "NS record at the zone apex skipped: the zone's name servers are \
                          those of the pools it is published to"
                    .into(),
            });
            continue;
        }
        if from_file && r.ttl == 1 {
            p.warnings.push(LineError {
                line: r.line,
                message: format!(
                    "TTL 1 (automatic) set to the default TTL, {}",
                    zones::DEFAULT_TTL
                ),
            });
            r.ttl = zones::DEFAULT_TTL;
        }
        let key = data_key(r.rtype, &r.data);
        if let Some(first) = seen.get(&(owner.clone(), r.rtype, key.clone())) {
            p.warnings.push(LineError {
                line: r.line,
                message: format!("duplicate of the record at line {first}: skipped"),
            });
            continue;
        }
        seen.insert((owner.clone(), r.rtype, key.clone()), r.line);
        file.entry((owner, r.rtype)).or_default().push((key, r));
    }

    let mut ours: BTreeMap<(String, u16), Vec<&record_row::Model>> = BTreeMap::new();
    for row in existing {
        ours.entry((owner_of(zone_name, &row.name), row.rtype as u16))
            .or_default()
            .push(row);
    }
    for (key, records) in &file {
        let rows = ours.remove(key).unwrap_or_default();
        let mut by_data: HashMap<String, Vec<&record_row::Model>> = HashMap::new();
        for row in rows.iter().rev() {
            by_data
                .entry(data_key(row.rtype as u16, &row.data))
                .or_default()
                .push(row);
        }
        let mut kept = HashSet::new();
        for (data, r) in records {
            match by_data.get_mut(data).and_then(Vec::pop) {
                Some(row) => {
                    kept.insert(row.id.as_str());
                    if row.ttl == i64::from(r.ttl) {
                        p.unchanged += 1;
                    } else {
                        let after = record_row::Model {
                            ttl: i64::from(r.ttl),
                            updated_at: Some(now),
                            ..row.clone()
                        };
                        p.update.push((r.line, row.clone(), after));
                    }
                }
                None => p.add.push((
                    r.line,
                    record_row::Model {
                        id: ids::xid(),
                        zone_id: zone_id.to_string(),
                        name: r.name.clone(),
                        rtype: i32::from(r.rtype),
                        ttl: i64::from(r.ttl),
                        data: r.data.clone(),
                        created_at: now,
                        updated_at: Some(now),
                        // Zone files have no weights or health checks.
                        weight: 0,
                        health_check_id: None,
                    },
                )),
            }
        }
        p.remove.extend(
            rows.into_iter()
                .filter(|row| !kept.contains(row.id.as_str()))
                .cloned(),
        );
    }
    for ((owner, t), rows) in ours {
        let managed = owner.is_empty() && (t == rtype::NS || t == rtype::SOA);
        if mode == ImportMode::Replace && !managed {
            p.remove.extend(rows.into_iter().cloned());
        } else {
            p.unchanged += rows.len() as u64;
        }
    }
    p
}

/// An error of a planned import at a line of the file.
#[derive(Debug)]
struct Problem {
    error: LineError,
    /// A record the nodes could not serve (400), not a clash (409).
    invalid: bool,
}

/// Checks every record `p` adds or changes against the zone as it would be
/// after it: on its own, against the other records at its name, and its
/// RRset's size, as `dnsupdate::check_edit` does for an update. All errors,
/// up to [`zonefile::MAX_ERRORS`], in line order.
fn check(zone: &str, existing: &[record_row::Model], p: &Plan) -> Vec<Problem> {
    let gone: HashSet<&str> = p
        .remove
        .iter()
        .map(|r| r.id.as_str())
        .chain(p.update.iter().map(|(_, before, _)| before.id.as_str()))
        .collect();
    let changed: Vec<(usize, &record_row::Model)> = p
        .update
        .iter()
        .map(|(line, _, after)| (*line, after))
        .chain(p.add.iter().map(|(line, row)| (*line, row)))
        .collect();
    // The records after the import, by name: every rule is about one name.
    let mut after: HashMap<String, Vec<&record_row::Model>> = HashMap::new();
    for r in existing
        .iter()
        .filter(|r| !gone.contains(r.id.as_str()))
        .chain(changed.iter().map(|(_, r)| *r))
    {
        if let Ok(owner) = record::owner(zone, &r.name) {
            after.entry(owner).or_default().push(r);
        }
    }
    let mut problems = Vec::new();
    let mut problem = |line, message, invalid| {
        problems.push(Problem {
            error: LineError { line, message },
            invalid,
        })
    };
    let mut sized = HashSet::new();
    let mut clashes: HashMap<(String, i32), Option<String>> = HashMap::new();
    for (line, r) in changed {
        let candidate = zones::checked(r);
        if let Err(e) = record::validate(zone, &candidate) {
            problem(line, e, true);
            continue;
        }
        let Ok(owner) = record::owner(zone, &r.name) else {
            continue;
        };
        let here = after.get(&owner).map(Vec::as_slice).unwrap_or_default();
        // The first record at the name that clashes decides, so one is enough
        // for check_set. For types that clash only with other types, the
        // answer is the same for every record of the RRset: found once.
        let first_clash = |here: &[&record_row::Model]| {
            let other = here
                .iter()
                .find(|o| o.id != r.id && may_clash(r.rtype as u16, o.rtype as u16))?;
            record::check_set(zone, &candidate, &[zones::checked(other)]).err()
        };
        let clash = if matches!(r.rtype as u16, rtype::CNAME | record::TYPE_ALIAS) {
            first_clash(here)
        } else {
            clashes
                .entry((owner.clone(), r.rtype))
                .or_insert_with(|| first_clash(here))
                .clone()
        };
        if let Some(e) = clash {
            problem(line, e, false);
        }
        if sized.insert((owner.clone(), r.rtype)) {
            let rrset = here
                .iter()
                .filter(|o| o.rtype == r.rtype)
                .map(|o| o.data.as_str());
            if let Err(e) = limits::check_rrset(zone, &owner, r.rtype as u16, rrset) {
                problem(line, e, false);
            }
        }
    }
    problems.sort_by_key(|p| p.error.line);
    problems.truncate(zonefile::MAX_ERRORS);
    problems
}

/// Whether a record of type `t` can clash with one of type `o` at its name
/// in [`record::check_set`] (as in `dnsupdate`): a CNAME with anything, an
/// ALIAS with A, AAAA and ALIAS. Records of one type clash only as CNAME or
/// ALIAS: a duplicate of data is dropped when planning ([`data_key`]).
fn may_clash(t: u16, o: u16) -> bool {
    let address = |t| t == rtype::A || t == rtype::AAAA;
    (t == o && matches!(t, rtype::CNAME | record::TYPE_ALIAS))
        || t == rtype::CNAME
        || o == rtype::CNAME
        || (t == record::TYPE_ALIAS && address(o))
        || (o == record::TYPE_ALIAS && address(t))
}

/// The answer for `p`: records by name and type, warnings by line.
fn result(p: &Plan, dry_run: bool) -> ImportResult {
    let by_name = |a: &ImportRecord, b: &ImportRecord| {
        (&a.name, a.record_type.as_str()).cmp(&(&b.name, b.record_type.as_str()))
    };
    let mut added: Vec<ImportRecord> = p.add.iter().map(|(_, r)| import_record(r)).collect();
    added.sort_by(by_name);
    let mut changed: Vec<ImportChange> = p
        .update
        .iter()
        .map(|(_, before, after)| ImportChange {
            before: import_record(before),
            after: import_record(after),
        })
        .collect();
    changed.sort_by(|a, b| by_name(&a.after, &b.after));
    let mut removed: Vec<ImportRecord> = p.remove.iter().map(import_record).collect();
    removed.sort_by(by_name);
    let mut warnings = p.warnings.clone();
    warnings.sort_by_key(|w| w.line);
    ImportResult {
        added,
        changed,
        removed,
        unchanged: p.unchanged,
        warnings: warnings.iter().map(line_message).collect(),
        dry_run,
    }
}

fn import_record(r: &record_row::Model) -> ImportRecord {
    ImportRecord {
        name: if r.name.is_empty() {
            "@".into()
        } else {
            r.name.clone()
        },
        record_type: RecordType::from(record::type_name(r.rtype as u16)),
        ttl: r.ttl.clamp(0, i64::from(u32::MAX)) as u32,
        data: r.data.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = "example.com";

    fn row(id: &str, name: &str, t: u16, ttl: i64, data: &str) -> record_row::Model {
        let now = OffsetDateTime::UNIX_EPOCH;
        record_row::Model {
            id: id.into(),
            zone_id: "z".into(),
            name: name.into(),
            rtype: i32::from(t),
            ttl,
            data: data.into(),
            created_at: now,
            updated_at: Some(now),
            weight: 0,
            health_check_id: None,
        }
    }

    fn parse(text: &str) -> ParsedZone {
        zonefile::parse(ZONE, text, zonefile::Limits::default()).expect("parses")
    }

    fn planned(existing: &[record_row::Model], text: &str, mode: ImportMode) -> Plan {
        plan(
            "z",
            ZONE,
            existing,
            parse(text),
            mode,
            OffsetDateTime::UNIX_EPOCH,
            true,
        )
    }

    /// `name ttl TYPE data` of each record.
    fn rows<'a>(records: impl IntoIterator<Item = &'a record_row::Model>) -> Vec<String> {
        records
            .into_iter()
            .map(|r| {
                format!(
                    "{} {} {} {}",
                    r.name,
                    r.ttl,
                    record::type_name(r.rtype as u16),
                    r.data
                )
            })
            .collect()
    }

    fn lines(warnings: &[LineError]) -> Vec<usize> {
        let mut lines: Vec<usize> = warnings.iter().map(|w| w.line).collect();
        lines.sort();
        lines
    }

    #[test]
    fn same_data_in_another_spelling_is_unchanged() {
        // As the API stores them: no trailing dots, TXT quoted, CAA
        // unquoted, AAAA long.
        let existing = [
            row("1", "@", rtype::MX, 300, "10 Mail.example.com"),
            row("2", "www", rtype::TXT, 300, "\"hello world\""),
            row("3", "@", rtype::CAA, 300, "0 issue letsencrypt.org"),
            row("4", "v6", rtype::AAAA, 300, "2001:DB8:0::1"),
            row("5", "app", record::TYPE_ALIAS, 300, "Target.example.net"),
        ];
        let p = planned(
            &existing,
            "$TTL 300\n\
             @ MX 10 mail\n\
             www TXT \"hello\" \" world\"\n\
             @ CAA 0 issue \"letsencrypt.org\"\n\
             v6 AAAA 2001:db8::1\n\
             app ALIAS target.example.net.\n",
            ImportMode::Merge,
        );
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(p.unchanged, 5);
    }

    #[test]
    fn rrsets_of_the_file_replace_ours() {
        let existing = [
            row("1", "www", rtype::A, 300, "192.0.2.1"),
            row("2", "www", rtype::A, 300, "192.0.2.2"),
            row("3", "www", rtype::AAAA, 300, "2001:db8::1"),
            row("4", "mail", rtype::A, 300, "192.0.2.9"),
        ];
        let text = "$TTL 300\n\
                    www A 192.0.2.1\n\
                    www 60 A 192.0.2.2\n\
                    www A 192.0.2.3\n";
        let p = planned(&existing, text, ImportMode::Merge);
        assert_eq!(rows(p.add.iter().map(|(_, r)| r)), ["www 300 A 192.0.2.3"]);
        assert_eq!(p.add[0].0, 4);
        // A TTL change keeps the record, with its id.
        assert_eq!(p.update.len(), 1);
        assert_eq!((p.update[0].0, p.update[0].1.id.as_str()), (3, "2"));
        assert_eq!((p.update[0].1.ttl, p.update[0].2.ttl), (300, 60));
        assert!(p.remove.is_empty());
        // www A 192.0.2.1 and the RRsets the file does not have.
        assert_eq!(p.unchanged, 3);

        let p = planned(&existing, text, ImportMode::Replace);
        assert_eq!(
            rows(&p.remove),
            ["mail 300 A 192.0.2.9", "www 300 AAAA 2001:db8::1"]
        );
        assert_eq!(p.unchanged, 1);

        // A record of a file's RRset the file does not have goes.
        let p = planned(&existing, "www 300 A 192.0.2.2\n", ImportMode::Merge);
        assert_eq!(rows(&p.remove), ["www 300 A 192.0.2.1"]);
        assert!(p.add.is_empty() && p.update.is_empty());
    }

    #[test]
    fn apex_soa_and_ns_are_ours() {
        let existing = [
            row("1", "@", rtype::NS, 3600, "ns1.example.net."),
            row("2", "@", rtype::A, 300, "192.0.2.1"),
            row("3", "sub", rtype::NS, 3600, "ns.other.example."),
        ];
        let p = planned(
            &existing,
            "$TTL 300\n\
             @ SOA ns1.example.net. hostmaster.example.com. 1 7200 3600 1209600 300\n\
             @ NS ns9.example.net.\n\
             @ NS ns1.example.net.\n\
             sub 3600 NS ns.other.example.\n\
             @ DNSKEY 257 3 13 abcd\n",
            ImportMode::Replace,
        );
        assert_eq!(lines(&p.warnings), [2, 3, 4, 6]);
        assert!(p.add.is_empty() && p.update.is_empty());
        // The apex NS stays, though not in the file; the apex A goes.
        assert_eq!(rows(&p.remove), ["@ 300 A 192.0.2.1"]);
        assert_eq!(p.unchanged, 2);
    }

    #[test]
    fn ttl_1_is_the_default_and_duplicates_go() {
        let p = planned(
            &[],
            "www 1 A 192.0.2.1\nwww 300 A 192.0.2.1\n",
            ImportMode::Merge,
        );
        assert_eq!(rows(p.add.iter().map(|(_, r)| r)), ["www 3600 A 192.0.2.1"]);
        assert_eq!(lines(&p.warnings), [1, 2]);
        assert!(p.warnings.iter().any(|w| w.message.contains("TTL 1")));
        assert!(
            p.warnings
                .iter()
                .any(|w| w.message == "duplicate of the record at line 1: skipped")
        );
    }

    #[test]
    fn checks_name_the_lines() {
        let existing = [row("1", "www", rtype::A, 300, "192.0.2.1")];
        // A CNAME next to the A the merge keeps; a CNAME at the apex.
        let p = planned(
            &existing,
            "$TTL 300\nwww AAAA 2001:db8::1\nwww CNAME other.example.net.\n@ CNAME x.example.net.\n",
            ImportMode::Merge,
        );
        let problems = check(ZONE, &existing, &p);
        let found: Vec<(usize, bool)> =
            problems.iter().map(|p| (p.error.line, p.invalid)).collect();
        assert_eq!(found, [(2, false), (3, false), (4, true)], "{problems:?}");
        assert!(problems[1].error.message.contains("CNAME"));

        // Replace removes the A: the CNAME stands alone.
        let p = planned(
            &existing,
            "$TTL 300\nwww CNAME other.example.net.\n",
            ImportMode::Replace,
        );
        assert!(check(ZONE, &existing, &p).is_empty());
    }

    #[test]
    fn oversized_rrsets_are_refused() {
        let mut text = String::from("$TTL 300\n");
        for i in 0..300 {
            text.push_str(&format!("big TXT \"{i:0>250}\"\n"));
        }
        let p = planned(&[], &text, ImportMode::Merge);
        let problems = check(ZONE, &[], &p);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(!problems[0].invalid);
        assert!(problems[0].error.message.contains("one DNS message"));
    }

    #[test]
    fn one_huge_rrset_is_checked_fast() {
        let mut text = String::from("$TTL 300\n");
        for i in 0..11_000u32 {
            text.push_str(&format!(
                "www A 10.{}.{}.{}\n",
                i >> 16,
                (i >> 8) & 255,
                i & 255
            ));
        }
        let start = std::time::Instant::now();
        let limits = zonefile::Limits {
            max_records: 20_000,
            ..zonefile::Limits::default()
        };
        let parsed = zonefile::parse(ZONE, &text, limits).expect("parses");
        let p = plan(
            "z",
            ZONE,
            &[],
            parsed,
            ImportMode::Merge,
            OffsetDateTime::UNIX_EPOCH,
            true,
        );
        let problems = check(ZONE, &[], &p);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(p.add.len(), 11_000);
        // Only the size of the RRset is wrong.
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].error.message.contains("one DNS message"));
    }

    #[test]
    fn results_are_sorted() {
        let p = planned(
            &[],
            "$TTL 300\nwww A 192.0.2.1\n@ A 192.0.2.2\n",
            ImportMode::Merge,
        );
        let r = result(&p, true);
        let names: Vec<&str> = r.added.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["@", "www"]);
        assert!(r.dry_run);
    }

    #[test]
    fn queries() {
        assert_eq!(parse_query(None).unwrap(), (None, None));
        assert_eq!(
            parse_query(Some("mode=replace&dryRun=true&x=1")).unwrap(),
            (Some(ImportMode::Replace), Some(true))
        );
        assert_eq!(parse_query(Some("dryRun")).unwrap(), (None, Some(true)));
        assert!(parse_query(Some("mode=all")).is_err());
        assert!(one_of("dryRun", Some(true), Some(false)).is_err());
        assert_eq!(
            one_of("dryRun", Some(true), Some(true)).unwrap(),
            Some(true)
        );
        assert_eq!(one_of("dryRun", None, Some(false)).unwrap(), Some(false));
    }

    fn xfr_record(name: &str, t: u16, ttl: u32, data: &str) -> miggidns_dns::xfr::Record {
        miggidns_dns::xfr::Record {
            name: name.into(),
            rtype: t,
            ttl,
            data: data.into(),
        }
    }

    fn soa(serial: u32) -> miggidns_dns::xfr::Soa {
        miggidns_dns::xfr::Soa {
            ttl: 300,
            mname: "ns.example.com.".into(),
            rname: "hostmaster.example.com.".into(),
            serial,
            refresh: 60,
            retry: 30,
            expire: 600,
            minimum: 300,
        }
    }

    #[test]
    fn ixfr_steps_apply_in_order() {
        let existing = [
            row("1", "@", rtype::NS, 3600, "ns1.miggidns.com."),
            row("2", "www", rtype::A, 300, "192.0.2.1"),
            row("3", "mail", rtype::MX, 300, "10 MX.example.com."),
        ];
        let steps = [
            miggidns_dns::xfr::Step {
                from: soa(1),
                to: soa(2),
                removed: vec![xfr_record("www.example.com.", rtype::A, 300, "192.0.2.1")],
                added: vec![xfr_record("www.example.com.", rtype::A, 300, "192.0.2.2")],
            },
            miggidns_dns::xfr::Step {
                from: soa(2),
                to: soa(3),
                // The same MX in another spelling; one the zone never had.
                removed: vec![
                    xfr_record("mail.example.com.", rtype::MX, 300, "10 mx.example.com."),
                    xfr_record("gone.example.com.", rtype::A, 300, "192.0.2.9"),
                ],
                added: vec![
                    xfr_record("example.com.", rtype::A, 60, "192.0.2.3"),
                    // Present already: takes the new TTL.
                    xfr_record("www.example.com.", rtype::A, 120, "192.0.2.2"),
                ],
            },
        ];
        let got: Vec<String> = with_steps(ZONE, &existing, &steps)
            .iter()
            .map(|r| {
                format!(
                    "{} {} {} {}",
                    r.name,
                    r.ttl,
                    record::type_name(r.rtype),
                    r.data
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                "@ 3600 NS ns1.miggidns.com.",
                "www 120 A 192.0.2.2",
                "@ 60 A 192.0.2.3",
            ]
        );
    }

    #[test]
    fn transfers_keep_ttl_1_and_our_apex_ns() {
        let existing = [row("1", "@", rtype::NS, 3600, "ns1.miggidns.com.")];
        let parsed = ParsedZone {
            soa: None,
            records: vec![
                zonefile::ZoneRecord {
                    line: 1,
                    name: "@".into(),
                    ttl: 3600,
                    rtype: rtype::NS,
                    data: "ns.primary.example.".into(),
                },
                zonefile::ZoneRecord {
                    line: 2,
                    name: "www".into(),
                    ttl: 1,
                    rtype: rtype::A,
                    data: "192.0.2.1".into(),
                },
            ],
            warnings: Vec::new(),
        };
        let p = plan(
            "z",
            ZONE,
            &existing,
            parsed,
            ImportMode::Replace,
            OffsetDateTime::UNIX_EPOCH,
            false,
        );
        assert_eq!(rows(p.add.iter().map(|(_, r)| r)), ["www 1 A 192.0.2.1"]);
        assert!(p.remove.is_empty());
        assert_eq!(p.unchanged, 1);
    }
}
