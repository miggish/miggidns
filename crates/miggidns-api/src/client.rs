//! The typed HTTP client.

use std::{fmt, io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client as HyperClient, connect::HttpConnector},
    rt::TokioExecutor,
};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    error::Error,
    types::{
        Account, AccountStanding, AccountStandingEntry, ApiToken, AuditPage, AuditQuery,
        CreatedApiToken, CreatedInvite, CreatedPool, CreatedSetupKey, CreatedTsigKey, ErrorBody,
        HealthCheck, HealthCheckPatch, ImportResult, InstanceInfo, InstancePool, InstanceSettings,
        InstanceSettingsPatch, InstanceSetup, InstanceStats, Invite, InviteCheck, Login,
        NewAccount, NewApiToken, NewHealthCheck, NewInstanceToken, NewInvite, NewRecord,
        NewSecondaryZone, NewSetupKey, NewTsigKey, NewZone, Node, NodePatch, PasswordChange, Pool,
        PoolPatch, PromotePool, PutAccount, Record, RecordPatch, Register, Registered,
        SecondarySettings, SetupKey, Stats, StatsRange, TransferSettings, TsigKey, UpdateZone,
        UsageDays, User, Zone, ZoneDnssec, ZoneImport, ZoneMove, ZoneMoveCheck, ZonePool,
        ZoneSecondary, ZoneTransfers,
    },
};

/// How long connecting may take unless set otherwise.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a whole request may take unless set otherwise.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// The cookie the control plane puts the session token in.
const SESSION_COOKIE: &str = "authorization";

/// The characters percent-encoded in a path segment: controls, space,
/// everything URLs reserve, and `%` itself.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The characters percent-encoded in a query value: those of a path
/// segment, and `&`, `=` and `+`.
const QUERY_VALUE: &AsciiSet = &SEGMENT.add(b'&').add(b'=').add(b'+');

type Connector = HttpsConnector<HttpConnector>;

/// A client of the control plane's HTTP API.
///
/// Cheap to clone: clones share one connection pool. Use
/// [`Client::with_token`] to call with another session over the same pool.
///
/// ```no_run
/// # async fn run() -> Result<(), miggidns_api::Error> {
/// use miggidns_api::{Client, types::NewZone};
///
/// let anonymous = Client::builder("https://dns.example.net/api").build()?;
/// let token = anonymous.login("me@example.com", "secret").await?;
/// let client = anonymous.with_token(token);
/// for account in client.list_accounts().await? {
///     let zone = client
///         .create_zone(
///             &account.id,
///             &NewZone {
///                 name: "example.com".into(),
///             },
///         )
///         .await?;
///     println!("{} in {}", zone.name, account.name);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
    /// The session token sent as `Authorization: Bearer`.
    token: Option<Arc<str>>,
    /// Who the calls are for, sent as `X-Miggidns-Actor`.
    actor: Option<Arc<str>>,
}

/// The header that names who a change is for (a user, a token, as the
/// caller knows them); the control plane keeps it in the audit log as it
/// is.
const ACTOR_HEADER: &str = "x-miggidns-actor";

/// What clones of a client share.
struct Inner {
    http: HyperClient<Connector, Full<Bytes>>,
    /// The base URL's scheme.
    scheme: http::uri::Scheme,
    /// The base URL's host and port.
    authority: http::uri::Authority,
    /// The base URL's path without the trailing slash, e.g. `/api` or ``.
    prefix: String,
    /// How long a whole request may take.
    timeout: Duration,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url())
            .field("token", &self.token.as_ref().map(|_| "…"))
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

/// Sets up a [`Client`]; see [`Client::builder`].
#[derive(Clone)]
pub struct ClientBuilder {
    base_url: String,
    token: Option<String>,
    actor: Option<String>,
    extra_ca: Vec<Vec<u8>>,
    connect_timeout: Duration,
    timeout: Duration,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "…"))
            .field("actor", &self.actor)
            .field("extra_ca", &self.extra_ca.len())
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ClientBuilder {
    /// Sends `token` (a session token from [`Client::login`]) with every
    /// request.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Sends `actor` as `X-Miggidns-Actor` with every request: who the
    /// changes are for, as the caller knows them (a gateway's user id,
    /// say). The control plane stores it in the audit log and never reads
    /// it; at most 256 bytes of UTF-8 without control characters.
    pub fn actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Trusts the CA certificates in `pem` besides the system's roots.
    /// May be called more than once.
    pub fn extra_ca_pem(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.extra_ca.push(pem.as_ref().to_vec());
        self
    }

    /// How long connecting (TCP) may take; default 5 s.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How long a whole request may take, the answer's body included;
    /// default 30 s.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Builds the client. Fails on a base URL that is not `http://` or
    /// `https://` with a host, on a CA PEM without a usable certificate and
    /// on a token that cannot go in a header.
    pub fn build(self) -> Result<Client, Error> {
        let uri: Uri = self
            .base_url
            .parse()
            .map_err(|e| Error::Config(format!("base URL {:?}: {e}", self.base_url)))?;
        let scheme = match uri.scheme() {
            Some(scheme) if matches!(scheme.as_str(), "http" | "https") => scheme.clone(),
            _ => {
                return Err(Error::Config(format!(
                    "base URL {:?} must start with http:// or https://",
                    self.base_url
                )));
            }
        };
        let Some(authority) = uri.authority().cloned() else {
            return Err(Error::Config(format!(
                "base URL {:?} has no host",
                self.base_url
            )));
        };
        if authority.as_str().contains('@') {
            return Err(Error::Config(format!(
                "base URL {:?} must not have user info",
                self.base_url
            )));
        }
        if uri.query().is_some() {
            return Err(Error::Config(format!(
                "base URL {:?} must not have a query",
                self.base_url
            )));
        }
        let prefix = uri.path().trim_end_matches('/').to_owned();

        if let Some(token) = &self.token {
            bearer(token)?;
        }
        if let Some(actor) = &self.actor {
            actor_value(actor)?;
        }

        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Config(format!("TLS: {e}")))?
        .with_root_certificates(roots(&self.extra_ca)?)
        .with_no_client_auth();

        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        tcp.set_connect_timeout(Some(self.connect_timeout));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(tcp);
        let http = HyperClient::builder(TokioExecutor::new()).build(connector);

        Ok(Client {
            inner: Arc::new(Inner {
                http,
                scheme,
                authority,
                prefix,
                timeout: self.timeout,
            }),
            token: self.token.map(Arc::from),
            actor: self.actor.map(Arc::from),
        })
    }
}

/// The system's root certificates (webpki-roots if the system has none)
/// and the extra CAs.
fn roots(extra_ca: &[Vec<u8>]) -> Result<RootCertStore, Error> {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if store.is_empty() {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for pem in extra_ca {
        let mut found = false;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| Error::Config(format!("extra CA: {e}")))?;
            store
                .add(cert)
                .map_err(|e| Error::Config(format!("extra CA: {e}")))?;
            found = true;
        }
        if !found {
            return Err(Error::Config("extra CA: no certificate in the PEM".into()));
        }
    }
    Ok(store)
}

/// The `Authorization` header for a session token.
fn bearer(token: &str) -> Result<HeaderValue, Error> {
    let mut value = HeaderValue::try_from(format!("Bearer {token}"))
        .map_err(|_| Error::Config("the token has characters a header cannot hold".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// The `X-Miggidns-Actor` header for `actor` (UTF-8 kept as it is).
fn actor_value(actor: &str) -> Result<HeaderValue, Error> {
    if actor.len() > 256 || actor.chars().any(char::is_control) {
        return Err(Error::Config(
            "the actor must have at most 256 bytes and no control characters".into(),
        ));
    }
    HeaderValue::from_bytes(actor.as_bytes())
        .map_err(|_| Error::Config("the actor has characters a header cannot hold".into()))
}

/// An answer with its body read.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Client {
    /// Starts a client of the API at `base_url`, e.g.
    /// `https://dns.example.net/api` or `http://127.0.0.1:8080`. A path in the
    /// URL is kept as a prefix of every route (the control plane answers at
    /// its root and under `/api`).
    pub fn builder(base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            base_url: base_url.into(),
            token: None,
            actor: None,
            extra_ca: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// A client that shares this one's connection pool and settings but
    /// sends `token`.
    pub fn with_token(&self, token: impl Into<String>) -> Client {
        Client {
            inner: self.inner.clone(),
            token: Some(Arc::from(token.into())),
            actor: self.actor.clone(),
        }
    }

    /// A client like this one that sends `actor` as `X-Miggidns-Actor`
    /// (see [`ClientBuilder::actor`]); one that cannot go in a header fails
    /// each request with [`Error::Config`].
    pub fn with_actor(&self, actor: impl Into<String>) -> Client {
        Client {
            inner: self.inner.clone(),
            token: self.token.clone(),
            actor: Some(Arc::from(actor.into())),
        }
    }

    /// The actor this client sends, if any.
    pub fn actor(&self) -> Option<&str> {
        self.actor.as_deref()
    }

    /// The base URL, as given without a trailing slash.
    pub fn base_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.inner.scheme, self.inner.authority, self.inner.prefix
        )
    }

    /// The session token this client sends, if any.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Logs in (`POST /auth/login`) and returns the new session token, to
    /// use with [`Client::with_token`]. A session ends after 7 days without
    /// use, or 30 days after login.
    ///
    /// Wrong credentials are an [`Error::Api`] with status 401, too many
    /// failed attempts one with 429, an unconfirmed email one with 403.
    pub async fn login(&self, email: &str, password: &str) -> Result<String, Error> {
        let body = Login {
            email: email.to_owned(),
            password: password.to_owned(),
        };
        let answer = self
            .send(Method::POST, &["auth", "login"], Some(json_body(&body)?))
            .await?;
        session_cookie(&answer.headers)
            .ok_or_else(|| Error::Decode("the login answer has no session cookie".into()))
    }

    /// Ends this client's session (`POST /auth/logout`). Without a token, or
    /// with one that is no longer valid, it does nothing and succeeds.
    pub async fn logout(&self) -> Result<(), Error> {
        self.send(Method::POST, &["auth", "logout"], None)
            .await
            .map(drop)
    }

    /// Whether the instance still needs setting up and whether anyone may
    /// sign up (`GET /instance`, no login needed).
    pub async fn instance_info(&self) -> Result<InstanceInfo, Error> {
        self.get(&["instance"]).await
    }

    /// Sets a new instance up (`POST /instance/setup`, no login needed): the
    /// first user, instance admin and verified, without an account. 400 once
    /// the instance is set up.
    pub async fn setup_instance(&self, setup: &InstanceSetup) -> Result<(), Error> {
        self.call_empty(Method::POST, &["instance", "setup"], setup)
            .await
    }

    /// The instance's settings (`GET /instance/settings`); 403 for anyone
    /// but an instance admin.
    pub async fn instance_settings(&self) -> Result<InstanceSettings, Error> {
        self.get(&["instance", "settings"]).await
    }

    /// Changes the settings `patch` sets (`PATCH /instance/settings`) and
    /// returns them all.
    pub async fn update_instance_settings(
        &self,
        patch: &InstanceSettingsPatch,
    ) -> Result<InstanceSettings, Error> {
        self.call(Method::PATCH, &["instance", "settings"], patch)
            .await
    }

    /// The instance's invites, open and used, newest first (`GET
    /// /instance/invites`, instance admins).
    pub async fn list_invites(&self) -> Result<Vec<Invite>, Error> {
        self.list(&["instance", "invites"]).await
    }

    /// Makes an invite (`POST /instance/invites`, instance admins), mailed to
    /// `invite.email` if set. The answer's link is shown only now. 400 for an
    /// address that has a user already.
    pub async fn create_invite(&self, invite: &NewInvite) -> Result<CreatedInvite, Error> {
        self.call(Method::POST, &["instance", "invites"], invite)
            .await
    }

    /// Deletes an invite (`DELETE /instance/invites/{id}`); 404 for an
    /// unknown one.
    pub async fn delete_invite(&self, id: &str) -> Result<(), Error> {
        self.delete(&["instance", "invites", id]).await
    }

    /// Whether an invite's token still works and which address it is for
    /// (`POST /auth/invite`, no login needed); 400 for one that is unknown,
    /// used or expired.
    pub async fn check_invite(&self, token: &str) -> Result<InviteCheck, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            token: &'a str,
        }
        self.call(Method::POST, &["auth", "invite"], &Body { token })
            .await
    }

    /// Signs up (`POST /auth/register`, no login needed). While sign-up is
    /// closed it needs an invite (403 without one, 400 for a bad one); 400
    /// for an address that has a user already.
    pub async fn register(&self, register: &Register) -> Result<Registered, Error> {
        self.call(Method::POST, &["auth", "register"], register)
            .await
    }

    /// Creates an account owned by the logged-in user (`POST /accounts`;
    /// sessions only, the gateway's). It answers with no body: the new account
    /// shows up in [`Client::list_accounts`].
    pub async fn create_account(&self, name: &str) -> Result<(), Error> {
        let body = NewAccount {
            name: name.to_owned(),
        };
        self.call_empty(Method::POST, &["accounts"], &body).await
    }

    /// Sets a new password (`POST /user/password`; sessions only). Every
    /// other session of the user ends. 400 for a wrong current password or
    /// a new one that is too weak, 429 after too many wrong ones.
    pub async fn change_password(&self, current: &str, new: &str) -> Result<(), Error> {
        let body = PasswordChange {
            current_password: current.to_owned(),
            new_password: new.to_owned(),
        };
        self.call_empty(Method::POST, &["user", "password"], &body)
            .await
    }

    /// Confirms an email address with the token of the link the gateway
    /// mailed (`POST /auth/verify`, no login needed); 400 for a token
    /// that is unknown, used or expired.
    pub async fn verify_email(&self, token: &str) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            token: &'a str,
        }
        self.call_empty(Method::POST, &["auth", "verify"], &Body { token })
            .await
    }

    /// Mails a new confirmation link to `email` if it is a user's that is
    /// not confirmed yet (`POST /auth/verify/resend`, no login needed). The
    /// answer is the same for any address; 429 when asked too often.
    pub async fn resend_verification(&self, email: &str) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
        }
        self.call_empty(Method::POST, &["auth", "verify", "resend"], &Body { email })
            .await
    }

    /// Creates an account and answers it (`POST /accounts`; instance admins
    /// only). The gateway answers no account: use [`Client::create_account`]
    /// there.
    pub async fn create_account_for(&self, name: &str) -> Result<Account, Error> {
        let body = NewAccount {
            name: name.to_owned(),
        };
        self.call(Method::POST, &["accounts"], &body).await
    }

    /// Makes sure the account `id` exists with its own pool and answers it
    /// (`PUT /accounts/{id}`; instance admins only). Repeating it is
    /// harmless; `name`, if given, becomes the account's name. 400 for an
    /// id that is not 1 to 64 of `a-z0-9_-`, starting with a letter or digit.
    pub async fn put_account(&self, id: &str, name: Option<&str>) -> Result<Account, Error> {
        let body = PutAccount {
            name: name.map(str::to_owned),
        };
        self.call(Method::PUT, &["accounts", id], &body).await
    }

    /// Sets `account`'s standing (`PUT /instance/accounts/{account}/standing`,
    /// instance admins): limits, paused, the zones served. Idempotent.
    pub async fn put_standing(
        &self,
        account: &str,
        standing: &AccountStanding,
    ) -> Result<AccountStanding, Error> {
        self.call(
            Method::PUT,
            &["instance", "accounts", account, "standing"],
            standing,
        )
        .await
    }

    /// Every account's standing (`GET /instance/standings`, instance admins).
    pub async fn standings(&self) -> Result<Vec<AccountStandingEntry>, Error> {
        self.list(&["instance", "standings"]).await
    }

    /// What stands in the way of moving `zone` from `account` to the
    /// account `to` (`GET
    /// /instance/accounts/{account}/zones/{zone}/move-check?to=`, instance
    /// admins). Changes nothing; 404 for an unknown account or zone.
    pub async fn zone_move_check(
        &self,
        account: &str,
        zone: &str,
        to: &str,
    ) -> Result<ZoneMoveCheck, Error> {
        let query = format!("to={}", utf8_percent_encode(to, QUERY_VALUE));
        let answer = self
            .send_query(
                Method::GET,
                &["instance", "accounts", account, "zones", zone, "move-check"],
                &query,
                None,
            )
            .await?;
        decode(&answer.body)
    }

    /// Moves `zone` from `account` to the account `to` (`POST
    /// /instance/accounts/{account}/zones/{zone}/move`, instance admins),
    /// with its records, DNSSEC keys and settings; answers the zone as `to`
    /// has it. 409 while [`Client::zone_move_check`] finds blockers.
    pub async fn move_zone(&self, account: &str, zone: &str, to: &str) -> Result<Zone, Error> {
        self.call(
            Method::POST,
            &["instance", "accounts", account, "zones", zone, "move"],
            &ZoneMove { to: to.into() },
        )
        .await
    }

    /// The account's API tokens (`GET /accounts/{account}/tokens`; the
    /// control plane's own API, admin scope).
    pub async fn list_tokens(&self, account: &str) -> Result<Vec<ApiToken>, Error> {
        self.list(&["accounts", account, "tokens"]).await
    }

    /// Makes an API token in the account (`POST /accounts/{account}/tokens`;
    /// admin scope). Its secret is only in this answer.
    pub async fn create_token(
        &self,
        account: &str,
        token: &NewApiToken,
    ) -> Result<CreatedApiToken, Error> {
        self.call(Method::POST, &["accounts", account, "tokens"], token)
            .await
    }

    /// Deletes an API token of the account (`DELETE
    /// /accounts/{account}/tokens/{id}`; admin scope); it stops working at
    /// once.
    pub async fn delete_token(&self, account: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "tokens", id]).await
    }

    /// The instance admin tokens (`GET /instance/tokens`; instance admins).
    pub async fn list_instance_tokens(&self) -> Result<Vec<ApiToken>, Error> {
        self.list(&["instance", "tokens"]).await
    }

    /// Makes an instance admin token (`POST /instance/tokens`). Its secret
    /// is only in this answer.
    pub async fn create_instance_token(&self, name: &str) -> Result<CreatedApiToken, Error> {
        let body = NewInstanceToken {
            name: name.to_owned(),
        };
        self.call(Method::POST, &["instance", "tokens"], &body)
            .await
    }

    /// Deletes an instance admin token (`DELETE /instance/tokens/{id}`).
    pub async fn delete_instance_token(&self, id: &str) -> Result<(), Error> {
        self.delete(&["instance", "tokens", id]).await
    }

    /// The logged-in user (`GET /user`).
    pub async fn me(&self) -> Result<User, Error> {
        self.get(&["user"]).await
    }

    /// The accounts the user owns or is a member of (`GET /accounts`), each
    /// with its owner.
    pub async fn list_accounts(&self) -> Result<Vec<Account>, Error> {
        self.list(&["accounts"]).await
    }

    /// One account with its owner (`GET /accounts/{account}`). 404 for an
    /// unknown account, 403 for one the user is not a member of.
    pub async fn get_account(&self, account: &str) -> Result<Account, Error> {
        self.get(&["accounts", account]).await
    }

    /// Deletes the account (`DELETE /accounts/{account}`) with its zones,
    /// pools, nodes and keys; its nodes' certificates stop working.
    pub async fn delete_account(&self, account: &str) -> Result<(), Error> {
        self.delete(&["accounts", account]).await
    }

    /// The pools the account may publish its zones to (`GET
    /// /accounts/{account}/pools`): its own, then the instance's.
    pub async fn list_pools(&self, account: &str) -> Result<Vec<Pool>, Error> {
        self.list(&["accounts", account, "pools"]).await
    }

    /// The account's zones (`GET /accounts/{account}/zones`).
    pub async fn list_zones(&self, account: &str) -> Result<Vec<Zone>, Error> {
        self.list(&["accounts", account, "zones"]).await
    }

    /// One zone by its name (`GET /accounts/{account}/zones/{zone}`). The
    /// name may be in any case, with or without the trailing dot; so may
    /// every other method's `zone`.
    pub async fn get_zone(&self, account: &str, zone: &str) -> Result<Zone, Error> {
        self.get(&["accounts", account, "zones", zone]).await
    }

    /// Creates a zone (`POST /accounts/{account}/zones`); 409 if the account
    /// has it already.
    pub async fn create_zone(&self, account: &str, zone: &NewZone) -> Result<Zone, Error> {
        self.call(Method::POST, &["accounts", account, "zones"], zone)
            .await
    }

    /// Changes the settings of a zone that `patch` sets (`PATCH
    /// /accounts/{account}/zones/{zone}`) and returns the zone as it is now.
    pub async fn update_zone(
        &self,
        account: &str,
        zone: &str,
        patch: &UpdateZone,
    ) -> Result<Zone, Error> {
        self.call(Method::PATCH, &["accounts", account, "zones", zone], patch)
            .await
    }

    /// Deletes a zone with all its records (`DELETE
    /// /accounts/{account}/zones/{zone}`).
    pub async fn delete_zone(&self, account: &str, zone: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "zones", zone]).await
    }

    /// The zone's records (`GET /accounts/{account}/zones/{zone}/records`).
    pub async fn list_records(&self, account: &str, zone: &str) -> Result<Vec<Record>, Error> {
        self.list(&["accounts", account, "zones", zone, "records"])
            .await
    }

    /// One record (`GET /accounts/{account}/zones/{zone}/records/{id}`).
    pub async fn get_record(&self, account: &str, zone: &str, id: &str) -> Result<Record, Error> {
        self.get(&["accounts", account, "zones", zone, "records", id])
            .await
    }

    /// Creates a record (`POST /accounts/{account}/zones/{zone}/records`).
    /// Data the nodes could not serve is a 400, a clash with the zone's
    /// other records (e.g. a second CNAME) a 409.
    pub async fn create_record(
        &self,
        account: &str,
        zone: &str,
        record: &NewRecord,
    ) -> Result<Record, Error> {
        self.call(
            Method::POST,
            &["accounts", account, "zones", zone, "records"],
            record,
        )
        .await
    }

    /// Changes the fields of a record that `patch` sets (`PATCH
    /// /accounts/{account}/zones/{zone}/records/{id}`) and returns the
    /// record as stored after the change, with its new `updated_at`.
    pub async fn update_record(
        &self,
        account: &str,
        zone: &str,
        id: &str,
        patch: &RecordPatch,
    ) -> Result<Record, Error> {
        self.call(
            Method::PATCH,
            &["accounts", account, "zones", zone, "records", id],
            patch,
        )
        .await
    }

    /// Deletes a record (`DELETE
    /// /accounts/{account}/zones/{zone}/records/{id}`).
    pub async fn delete_record(&self, account: &str, zone: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "zones", zone, "records", id])
            .await
    }

    /// The account's setup keys (`GET /accounts/{account}/setup-keys`), each
    /// with only the first eight characters of its key.
    pub async fn list_setup_keys(&self, account: &str) -> Result<Vec<SetupKey>, Error> {
        self.list(&["accounts", account, "setup-keys"]).await
    }

    /// Makes a setup key for the account's pool (`POST
    /// /accounts/{account}/setup-keys`); the answer has the key and the join
    /// token, shown only now.
    pub async fn create_setup_key(
        &self,
        account: &str,
        key: &NewSetupKey,
    ) -> Result<CreatedSetupKey, Error> {
        self.call(Method::POST, &["accounts", account, "setup-keys"], key)
            .await
    }

    /// One setup key by its id (`GET /accounts/{account}/setup-keys/{id}`).
    pub async fn get_setup_key(&self, account: &str, id: &str) -> Result<SetupKey, Error> {
        self.get(&["accounts", account, "setup-keys", id]).await
    }

    /// Deletes a setup key (`DELETE /accounts/{account}/setup-keys/{id}`);
    /// nodes registered with it stay.
    pub async fn delete_setup_key(&self, account: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "setup-keys", id]).await
    }

    /// The nodes of the account's pool (`GET /accounts/{account}/nodes`).
    pub async fn list_nodes(&self, account: &str) -> Result<Vec<Node>, Error> {
        self.list(&["accounts", account, "nodes"]).await
    }

    /// Sets where a node of the account's own pools answers from (`PATCH
    /// /accounts/{account}/nodes/{id}`) and returns the node.
    pub async fn update_node(
        &self,
        account: &str,
        id: &str,
        patch: &NodePatch,
    ) -> Result<Node, Error> {
        self.call(Method::PATCH, &["accounts", account, "nodes", id], patch)
            .await
    }

    /// Removes a node (`DELETE /accounts/{account}/nodes/{id}`): its
    /// certificate is no longer accepted.
    pub async fn delete_node(&self, account: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "nodes", id]).await
    }

    /// The account's TSIG keys (`GET /accounts/{account}/tsig-keys`), without
    /// their secrets.
    pub async fn list_tsig_keys(&self, account: &str) -> Result<Vec<TsigKey>, Error> {
        self.list(&["accounts", account, "tsig-keys"]).await
    }

    /// Makes a TSIG key for some of the account's zones (`POST
    /// /accounts/{account}/tsig-keys`); the answer has the secret, shown only
    /// now.
    pub async fn create_tsig_key(
        &self,
        account: &str,
        key: &NewTsigKey,
    ) -> Result<CreatedTsigKey, Error> {
        self.call(Method::POST, &["accounts", account, "tsig-keys"], key)
            .await
    }

    /// One TSIG key by its id (`GET /accounts/{account}/tsig-keys/{id}`).
    pub async fn get_tsig_key(&self, account: &str, id: &str) -> Result<TsigKey, Error> {
        self.get(&["accounts", account, "tsig-keys", id]).await
    }

    /// Deletes a TSIG key (`DELETE /accounts/{account}/tsig-keys/{id}`):
    /// updates signed with it are refused from then on.
    pub async fn delete_tsig_key(&self, account: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "tsig-keys", id]).await
    }

    /// The account's health checks (`GET /accounts/{account}/health-checks`),
    /// oldest first, with their states but without the nodes' views.
    pub async fn list_health_checks(&self, account: &str) -> Result<Vec<HealthCheck>, Error> {
        self.list(&["accounts", account, "health-checks"]).await
    }

    /// Makes a health check (`POST /accounts/{account}/health-checks`); 409
    /// when the account has as many as it may.
    pub async fn create_health_check(
        &self,
        account: &str,
        check: &NewHealthCheck,
    ) -> Result<HealthCheck, Error> {
        self.call(Method::POST, &["accounts", account, "health-checks"], check)
            .await
    }

    /// One health check with each node's view (`GET
    /// /accounts/{account}/health-checks/{id}`).
    pub async fn get_health_check(&self, account: &str, id: &str) -> Result<HealthCheck, Error> {
        self.get(&["accounts", account, "health-checks", id]).await
    }

    /// Changes the fields of a health check that `patch` sets (`PATCH
    /// /accounts/{account}/health-checks/{id}`).
    pub async fn update_health_check(
        &self,
        account: &str,
        id: &str,
        patch: &HealthCheckPatch,
    ) -> Result<HealthCheck, Error> {
        self.call(
            Method::PATCH,
            &["accounts", account, "health-checks", id],
            patch,
        )
        .await
    }

    /// Deletes a health check (`DELETE
    /// /accounts/{account}/health-checks/{id}`); 409 while records use it.
    pub async fn delete_health_check(&self, account: &str, id: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "health-checks", id])
            .await
    }

    /// The pools the zone is published to (`GET
    /// /accounts/{account}/zones/{zone}/pools`).
    pub async fn list_zone_pools(&self, account: &str, zone: &str) -> Result<Vec<ZonePool>, Error> {
        self.list(&["accounts", account, "zones", zone, "pools"])
            .await
    }

    /// Publishes the zone to `pool`, one of the account's pools or the
    /// instance's (`POST /accounts/{account}/zones/{zone}/pools`): the pool's
    /// nodes serve it from then on. Answers the zone's pools; 409 when it is
    /// published there already, or when another account's zone of the same
    /// name is active in that shared pool.
    pub async fn publish_zone(
        &self,
        account: &str,
        zone: &str,
        pool: &str,
    ) -> Result<Vec<ZonePool>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(rename = "poolId")]
            pool_id: &'a str,
        }
        self.call(
            Method::POST,
            &["accounts", account, "zones", zone, "pools"],
            &Body { pool_id: pool },
        )
        .await
    }

    /// Takes the zone out of `pool` (`DELETE
    /// /accounts/{account}/zones/{zone}/pools/{pool}`); its nodes drop it.
    /// The zone and its records stay.
    pub async fn unpublish_zone(&self, account: &str, zone: &str, pool: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "zones", zone, "pools", pool])
            .await
    }

    /// The zone's DNSSEC state (`GET /accounts/{account}/zones/{zone}/dnssec`).
    pub async fn zone_dnssec(&self, account: &str, zone: &str) -> Result<ZoneDnssec, Error> {
        self.get(&["accounts", account, "zones", zone, "dnssec"])
            .await
    }

    /// Signs the zone (`POST /accounts/{account}/zones/{zone}/dnssec`) with
    /// `algorithm` (13 ECDSAP256SHA256, 15 ED25519; 0: the default, 13) and
    /// returns its new state.
    pub async fn enable_dnssec(
        &self,
        account: &str,
        zone: &str,
        algorithm: u8,
    ) -> Result<ZoneDnssec, Error> {
        #[derive(Serialize)]
        struct Body {
            algorithm: u8,
        }
        self.call(
            Method::POST,
            &["accounts", account, "zones", zone, "dnssec"],
            &Body { algorithm },
        )
        .await
    }

    /// Turns DNSSEC off (`DELETE /accounts/{account}/zones/{zone}/dnssec`).
    /// Unless `force`, the zone stays signed until its DS has left the
    /// parent: the answer is then `Some` state (202). `None` (204): unsigned
    /// now.
    pub async fn disable_dnssec(
        &self,
        account: &str,
        zone: &str,
        force: bool,
    ) -> Result<Option<ZoneDnssec>, Error> {
        let query = if force { "force=true" } else { "" };
        let answer = self
            .send_query(
                Method::DELETE,
                &["accounts", account, "zones", zone, "dnssec"],
                query,
                None,
            )
            .await?;
        if answer.status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        decode(&answer.body).map(Some)
    }

    /// Looks the zone's DS up at the parent now (`POST
    /// /accounts/{account}/zones/{zone}/dnssec/check`).
    pub async fn check_dnssec(&self, account: &str, zone: &str) -> Result<ZoneDnssec, Error> {
        let answer = self
            .send(
                Method::POST,
                &["accounts", account, "zones", zone, "dnssec", "check"],
                None,
            )
            .await?;
        decode(&answer.body)
    }

    /// Starts a ZSK rollover (`POST
    /// /accounts/{account}/zones/{zone}/dnssec/rollover`): the new key is
    /// published first, and signs once the DNSKEY TTL has passed.
    pub async fn rollover_zsk(&self, account: &str, zone: &str) -> Result<ZoneDnssec, Error> {
        let answer = self
            .send(
                Method::POST,
                &["accounts", account, "zones", zone, "dnssec", "rollover"],
                None,
            )
            .await?;
        decode(&answer.body)
    }

    /// The instance's pools (`GET /instance/pools`, instance admins).
    pub async fn list_instance_pools(&self) -> Result<Vec<InstancePool>, Error> {
        self.list(&["instance", "pools"]).await
    }

    /// Makes an empty pool of the instance (`POST /instance/pools`); 400
    /// without a name.
    pub async fn create_instance_pool(&self, name: &str) -> Result<CreatedPool, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            name: &'a str,
        }
        self.call(Method::POST, &["instance", "pools"], &Body { name })
            .await
    }

    /// Hands an account's pool, with its nodes, log and zones, over to the
    /// instance (`POST /instance/pools/promote`) and answers the instance's
    /// pools. An account left without a pool gets a new, empty one. 409 for
    /// a pool of the instance.
    pub async fn promote_pool(&self, promote: &PromotePool) -> Result<Vec<InstancePool>, Error> {
        self.call(Method::POST, &["instance", "pools", "promote"], promote)
            .await
    }

    /// Renames a pool of the instance (`PATCH /instance/pools/{pool}`).
    pub async fn rename_instance_pool(&self, pool: &str, name: &str) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            name: &'a str,
        }
        self.call_empty(Method::PATCH, &["instance", "pools", pool], &Body { name })
            .await
    }

    /// Changes a pool of the instance, its name or name servers (`PATCH
    /// /instance/pools/{pool}`).
    pub async fn patch_instance_pool(&self, pool: &str, patch: &PoolPatch) -> Result<(), Error> {
        self.call_empty(Method::PATCH, &["instance", "pools", pool], patch)
            .await
    }

    /// Changes one of the account's own pools, its name or name servers
    /// (`PATCH /accounts/{account}/pools/{pool}`).
    pub async fn patch_pool(
        &self,
        account: &str,
        pool: &str,
        patch: &PoolPatch,
    ) -> Result<(), Error> {
        self.call_empty(Method::PATCH, &["accounts", account, "pools", pool], patch)
            .await
    }

    /// The nodes of a pool of the instance (`GET
    /// /instance/pools/{pool}/nodes`).
    pub async fn list_instance_pool_nodes(&self, pool: &str) -> Result<Vec<Node>, Error> {
        self.list(&["instance", "pools", pool, "nodes"]).await
    }

    /// Sets where a node of a pool of the instance answers from (`PATCH
    /// /instance/pools/{pool}/nodes/{id}`) and returns the node.
    pub async fn update_instance_pool_node(
        &self,
        pool: &str,
        id: &str,
        patch: &NodePatch,
    ) -> Result<Node, Error> {
        self.call(
            Method::PATCH,
            &["instance", "pools", pool, "nodes", id],
            patch,
        )
        .await
    }

    /// Removes a node of a pool of the instance (`DELETE
    /// /instance/pools/{pool}/nodes/{id}`): its certificate stops working.
    pub async fn delete_instance_pool_node(&self, pool: &str, id: &str) -> Result<(), Error> {
        self.delete(&["instance", "pools", pool, "nodes", id]).await
    }

    /// The setup keys of a pool of the instance (`GET
    /// /instance/pools/{pool}/setup-keys`), each with only the first eight
    /// characters of its key.
    pub async fn list_instance_pool_setup_keys(&self, pool: &str) -> Result<Vec<SetupKey>, Error> {
        self.list(&["instance", "pools", pool, "setup-keys"]).await
    }

    /// Makes a setup key whose nodes join a pool of the instance (`POST
    /// /instance/pools/{pool}/setup-keys`); the key and join token are shown
    /// only now.
    pub async fn create_instance_pool_setup_key(
        &self,
        pool: &str,
        key: &NewSetupKey,
    ) -> Result<CreatedSetupKey, Error> {
        self.call(
            Method::POST,
            &["instance", "pools", pool, "setup-keys"],
            key,
        )
        .await
    }

    /// Deletes a setup key of a pool of the instance (`DELETE
    /// /instance/pools/{pool}/setup-keys/{id}`).
    pub async fn delete_instance_pool_setup_key(&self, pool: &str, id: &str) -> Result<(), Error> {
        self.delete(&["instance", "pools", pool, "setup-keys", id])
            .await
    }

    /// Stats of every zone and node of the instance (`GET /instance/stats`,
    /// instance admins).
    pub async fn instance_stats(&self, range: StatsRange) -> Result<InstanceStats, Error> {
        self.get_range(&["instance", "stats"], range).await
    }

    /// Query stats of the account's zones (`GET /accounts/{account}/stats`).
    pub async fn account_stats(&self, account: &str, range: StatsRange) -> Result<Stats, Error> {
        self.get_range(&["accounts", account, "stats"], range).await
    }

    /// Query stats of one zone (`GET /accounts/{account}/zones/{zone}/stats`).
    pub async fn zone_stats(
        &self,
        account: &str,
        zone: &str,
        range: StatsRange,
    ) -> Result<Stats, Error> {
        self.get_range(&["accounts", account, "zones", zone, "stats"], range)
            .await
    }

    /// The highest zone and own node counts of every account per UTC day
    /// (`GET /instance/usage?from=&to=`, instance admins), `from` to `to`
    /// (`YYYY-MM-DD`) both included, at most 400 days, deleted accounts too.
    /// The last four days are computed again first, so today's counts are
    /// current (and not final). 400 for a bad range.
    pub async fn usage(&self, from: &str, to: &str) -> Result<UsageDays, Error> {
        let query = format!(
            "from={}&to={}",
            utf8_percent_encode(from, QUERY_VALUE),
            utf8_percent_encode(to, QUERY_VALUE)
        );
        let answer = self
            .send_query(Method::GET, &["instance", "usage"], &query, None)
            .await?;
        decode(&answer.body)
    }

    /// A page of the account's audit log (`GET
    /// /accounts/{account}/audit`): every change of its DNS data, newest
    /// first, or oldest first after [`AuditQuery::after`] (the feed to
    /// follow: pass the last seq seen). [`AuditPage::next`] is where the
    /// next page starts, `None` when there is none now. 400 for a bad
    /// query.
    pub async fn list_audit(&self, account: &str, query: &AuditQuery) -> Result<AuditPage, Error> {
        let answer = self
            .send_query(
                Method::GET,
                &["accounts", account, "audit"],
                &audit_query(query)?,
                None,
            )
            .await?;
        decode(&answer.body)
    }

    /// A page of the audit log of the account's zone `zone` (`GET
    /// /accounts/{account}/zones/{zone}/audit`), also of one deleted since;
    /// as [`Client::list_audit`], `query.zone` aside.
    pub async fn list_zone_audit(
        &self,
        account: &str,
        zone: &str,
        query: &AuditQuery,
    ) -> Result<AuditPage, Error> {
        let answer = self
            .send_query(
                Method::GET,
                &["accounts", account, "zones", zone, "audit"],
                &audit_query(query)?,
                None,
            )
            .await?;
        decode(&answer.body)
    }

    /// The zone as a BIND zone file (`GET
    /// /accounts/{account}/zones/{zone}/export`, `text/dns`): an SOA with
    /// the zone's serial and the nodes' default names and timers, then
    /// every record.
    pub async fn export_zone(&self, account: &str, zone: &str) -> Result<String, Error> {
        let answer = self
            .send(
                Method::GET,
                &["accounts", account, "zones", zone, "export"],
                None,
            )
            .await?;
        String::from_utf8(answer.body.to_vec()).map_err(|e| Error::Decode(e.to_string()))
    }

    /// Imports a zone file into the zone (`POST
    /// /accounts/{account}/zones/{zone}/import`), or with
    /// [`ZoneImport::dry_run`] only answers what it would change. A file
    /// the control plane refuses is an [`Error::Api`] (400, 409 for records
    /// that clash or a zone over its quota) whose message lists every error
    /// with its line.
    pub async fn import_zone(
        &self,
        account: &str,
        zone: &str,
        import: &ZoneImport,
    ) -> Result<ImportResult, Error> {
        self.call(
            Method::POST,
            &["accounts", account, "zones", zone, "import"],
            import,
        )
        .await
    }

    /// Creates a secondary zone (`POST /accounts/{account}/zones` with
    /// `kind: "secondary"`): the control plane transfers its records from
    /// the primaries, starting at once.
    pub async fn create_secondary_zone(
        &self,
        account: &str,
        zone: &NewSecondaryZone,
    ) -> Result<Zone, Error> {
        self.call(Method::POST, &["accounts", account, "zones"], zone)
            .await
    }

    /// Where a secondary zone is transferred from and how its transfers go
    /// (`GET /accounts/{account}/zones/{zone}/secondary`); 404 for a
    /// primary zone.
    pub async fn zone_secondary(&self, account: &str, zone: &str) -> Result<ZoneSecondary, Error> {
        self.get(&["accounts", account, "zones", zone, "secondary"])
            .await
    }

    /// Sets a secondary zone's primaries and key (`PUT
    /// /accounts/{account}/zones/{zone}/secondary`); they are asked at
    /// once. 409 for a primary zone.
    pub async fn set_zone_secondary(
        &self,
        account: &str,
        zone: &str,
        settings: &SecondarySettings,
    ) -> Result<ZoneSecondary, Error> {
        self.call(
            Method::PUT,
            &["accounts", account, "zones", zone, "secondary"],
            settings,
        )
        .await
    }

    /// Makes a secondary zone a primary one (`DELETE
    /// /accounts/{account}/zones/{zone}/secondary`): its records stay and
    /// can be changed from then on.
    pub async fn delete_zone_secondary(&self, account: &str, zone: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "zones", zone, "secondary"])
            .await
    }

    /// Asks a secondary zone's primaries now (`POST
    /// /accounts/{account}/zones/{zone}/secondary/refresh`), without
    /// waiting for their answer: [`Client::zone_secondary`] shows it.
    pub async fn refresh_zone_secondary(
        &self,
        account: &str,
        zone: &str,
    ) -> Result<ZoneSecondary, Error> {
        self.send(
            Method::POST,
            &["accounts", account, "zones", zone, "secondary", "refresh"],
            None,
        )
        .await
        .and_then(|answer| decode(&answer.body))
    }

    /// Who may transfer the zone from the nodes (`GET
    /// /accounts/{account}/zones/{zone}/transfers`); 404 while nobody may.
    pub async fn zone_transfers(&self, account: &str, zone: &str) -> Result<ZoneTransfers, Error> {
        self.get(&["accounts", account, "zones", zone, "transfers"])
            .await
    }

    /// Sets who may transfer the zone and whom to NOTIFY of its changes
    /// (`PUT /accounts/{account}/zones/{zone}/transfers`).
    pub async fn set_zone_transfers(
        &self,
        account: &str,
        zone: &str,
        settings: &TransferSettings,
    ) -> Result<ZoneTransfers, Error> {
        self.call(
            Method::PUT,
            &["accounts", account, "zones", zone, "transfers"],
            settings,
        )
        .await
    }

    /// Turns zone transfers off (`DELETE
    /// /accounts/{account}/zones/{zone}/transfers`): nobody may transfer
    /// the zone, nobody gets NOTIFY.
    pub async fn delete_zone_transfers(&self, account: &str, zone: &str) -> Result<(), Error> {
        self.delete(&["accounts", account, "zones", zone, "transfers"])
            .await
    }

    /// GETs `path?from=&to=&step=` (the set ones) and decodes the answer.
    async fn get_range<T: DeserializeOwned>(
        &self,
        path: &[&str],
        range: StatsRange,
    ) -> Result<T, Error> {
        let query: Vec<String> = [("from", range.from), ("to", range.to), ("step", range.step)]
            .into_iter()
            .filter_map(|(key, value)| value.map(|v| format!("{key}={v}")))
            .collect();
        let answer = self
            .send_query(Method::GET, path, &query.join("&"), None)
            .await?;
        decode(&answer.body)
    }

    /// GETs `path` and decodes the answer.
    async fn get<T: DeserializeOwned>(&self, path: &[&str]) -> Result<T, Error> {
        let answer = self.send(Method::GET, path, None).await?;
        decode(&answer.body)
    }

    /// GETs a list at `path`; `null` is an empty list.
    async fn list<T: DeserializeOwned>(&self, path: &[&str]) -> Result<Vec<T>, Error> {
        let list: Option<Vec<T>> = self.get(path).await?;
        Ok(list.unwrap_or_default())
    }

    /// Sends `body` to `path` and decodes the answer.
    async fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        body: &B,
    ) -> Result<T, Error> {
        let answer = self.send(method, path, Some(json_body(body)?)).await?;
        decode(&answer.body)
    }

    /// Sends `body` to `path`; the answer's body, if any, is not read.
    async fn call_empty<B: Serialize>(
        &self,
        method: Method,
        path: &[&str],
        body: &B,
    ) -> Result<(), Error> {
        self.send(method, path, Some(json_body(body)?))
            .await
            .map(drop)
    }

    /// DELETEs `path`.
    async fn delete(&self, path: &[&str]) -> Result<(), Error> {
        self.send(Method::DELETE, path, None).await.map(drop)
    }

    /// Sends a request and reads the answer within the timeout. Any status
    /// but 2xx is an [`Error::Api`].
    async fn send(
        &self,
        method: Method,
        path: &[&str],
        body: Option<Vec<u8>>,
    ) -> Result<Answer, Error> {
        self.send_query(method, path, "", body).await
    }

    /// [`Client::send`] with a query string (without `?`; its values
    /// numbers or already percent-encoded).
    async fn send_query(
        &self,
        method: Method,
        path: &[&str],
        query: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Answer, Error> {
        let mut request = Request::builder()
            .method(method)
            .uri(self.uri_query(path, query)?)
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("miggidns-api/", env!("CARGO_PKG_VERSION")),
            );
        if let Some(token) = &self.token {
            request = request.header(header::AUTHORIZATION, bearer(token)?);
        }
        if let Some(actor) = &self.actor {
            request = request.header(ACTOR_HEADER, actor_value(actor)?);
        }
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Full::new(Bytes::from(body))
            }
            None => Full::new(Bytes::new()),
        };
        let request = request
            .body(body)
            .map_err(|e| Error::Config(format!("request: {e}")))?;

        let exchange = async {
            let response = self.inner.http.request(request).await.map_err(transport)?;
            let (parts, body) = response.into_parts();
            let body = body.collect().await.map_err(transport)?.to_bytes();
            Ok::<_, Error>(Answer {
                status: parts.status,
                headers: parts.headers,
                body,
            })
        };
        let answer = tokio::time::timeout(self.inner.timeout, exchange)
            .await
            .map_err(|_| Error::Timeout)??;

        if !answer.status.is_success() {
            return Err(api_error(answer.status, &answer.body));
        }
        Ok(answer)
    }

    /// The URI of the route made of `segments`, each percent-encoded.
    fn uri_query(&self, segments: &[&str], query: &str) -> Result<Uri, Error> {
        let mut path = self.inner.prefix.clone();
        for segment in segments {
            if segment.is_empty() || *segment == "." || *segment == ".." {
                return Err(Error::Config(format!(
                    "{segment:?} cannot be a path segment"
                )));
            }
            path.push('/');
            path.extend(utf8_percent_encode(segment, SEGMENT));
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(query);
        }
        Uri::builder()
            .scheme(self.inner.scheme.clone())
            .authority(self.inner.authority.clone())
            .path_and_query(path)
            .build()
            .map_err(|e| Error::Config(format!("URL: {e}")))
    }
}

/// The query string of an audit request: the fields that are set.
fn audit_query(q: &AuditQuery) -> Result<String, Error> {
    let time = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .map_err(|e| Error::Config(format!("time {t}: {e}")))
    };
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if let Some(after) = q.after {
        pairs.push(("after", after.to_string()));
    }
    if let Some(before) = q.before {
        pairs.push(("before", before.to_string()));
    }
    if let Some(limit) = q.limit {
        pairs.push(("limit", limit.to_string()));
    }
    for (key, value) in [
        ("zone", &q.zone),
        ("source", &q.source),
        ("action", &q.action),
    ] {
        if let Some(value) = value {
            pairs.push((key, value.clone()));
        }
    }
    if let Some(since) = q.since {
        pairs.push(("since", time(since)?));
    }
    if let Some(until) = q.until {
        pairs.push(("until", time(until)?));
    }
    Ok(pairs
        .iter()
        .map(|(key, value)| format!("{key}={}", utf8_percent_encode(value, QUERY_VALUE)))
        .collect::<Vec<_>>()
        .join("&"))
}

/// `body` as JSON.
fn json_body<B: Serialize>(body: &B) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(body).map_err(|e| Error::Config(format!("request body: {e}")))
}

/// Decodes a JSON answer.
fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|e| Error::Decode(e.to_string()))
}

/// The error of a non-2xx answer: the control plane's message, else the
/// body's text (e.g. the router's `404 page not found`), else the status
/// text.
fn api_error(status: StatusCode, body: &[u8]) -> Error {
    let message = match serde_json::from_slice::<ErrorBody>(body) {
        Ok(body) => body.error.message,
        Err(_) => match std::str::from_utf8(body).map(str::trim) {
            Ok(text) if !text.is_empty() && text.len() <= 512 => text.to_owned(),
            _ => status
                .canonical_reason()
                .unwrap_or("Unknown status")
                .to_owned(),
        },
    };
    Error::Api {
        status: status.as_u16(),
        code: None,
        message,
    }
}

/// [`Error::Timeout`] for a connect timeout, else [`Error::Transport`] with
/// the whole chain of causes (the outer errors say little on their own).
fn transport<E: std::error::Error + 'static>(error: E) -> Error {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        if cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
        {
            return Error::Timeout;
        }
        let text = cause.to_string();
        if !message.contains(&text) {
            message = format!("{message}: {text}");
        }
        source = cause.source();
    }
    Error::Transport(message)
}

/// The session token in the answer's `Set-Cookie: authorization=…`.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|cookie| cookie.split(';').next()?.split_once('='))
        .find(|(name, value)| name.trim() == SESSION_COOKIE && !value.trim().is_empty())
        .map(|(_, value)| value.trim().trim_matches('"').to_owned())
}

#[cfg(test)]
mod tests;
