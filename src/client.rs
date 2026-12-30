// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::codec::{as_f64, as_str, dump, parse, string_list, timing_eq};
use crate::config::{read_file, resolve, Config};
use crate::error::{fail, Continuation, Error};
use crate::http::{self, Answer, TlsOpt};
use crate::keys::public_key_object;
use crate::proof::{attached_jws, detached_jws, interaction_hash_with, sign_request};
use crate::subject::{person_from, IdCheck, Person};
use crate::urlutil::{href, is_loopback, origin, well_known};
use rand::Rng;
use serde_json::{Map, Value};
use crate::token_cache::{redact, Lifetimes, MemoryBackend, MemoryKeyProvider, SealedCache};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_PENDING: usize = 1000;
const MAX_USED: usize = 1000;

const FRONT: &[&str] = &["access_token", "id_token", "token", "value", "continue", "refresh_token"];

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Pending {
    /// The handle an application keeps (in a cookie or URL) and gives
    /// `finish_redirect`: 32 random bytes, base64url, independent of the
    /// interaction nonce.
    pub id: String,
    /// The client nonce of the interaction-finish hash. Internal: held only
    /// inside the sealed grant-in-progress state, never printed.
    pub client_nonce: String,
    /// The push finish's token (`gnap_push` in `finish.uri`): a random value
    /// per grant that finds this grant in progress without opening any other.
    /// Empty for a grant that is not finished by push.
    #[serde(default)]
    pub push_token: String,
    pub server_nonce: String,
    pub continuation: Continuation,
    pub continue_not_before: f64,
    pub grant_endpoint: String,
    pub created_at: f64,
    pub expected_sub: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Grant {
    pub access_token: String,
    pub bearer: bool,
    pub access: Value,
    pub expires_in: Option<f64>,
    pub expires_at: Option<f64>,
    pub manage: Option<Continuation>,
    pub continuation: Option<Continuation>,
    pub instance_id: Option<String>,
    pub subject: Option<Person>,
    pub grant_id: Option<String>,
}

/// The id, the server nonce and the continuation token are redacted; the
/// client nonce is not printed at all.
impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("id", &redact(&self.id))
            .field("server_nonce", &redact(&self.server_nonce))
            .field("continuation", &self.continuation)
            .field("continue_not_before", &self.continue_not_before)
            .field("grant_endpoint", &self.grant_endpoint)
            .field("created_at", &self.created_at)
            .field("expected_sub", &self.expected_sub)
            .finish()
    }
}

/// The access token and the manage and continuation tokens are redacted.
impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("access_token", &redact(&self.access_token))
            .field("bearer", &self.bearer)
            .field("access", &self.access)
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("manage", &self.manage)
            .field("continuation", &self.continuation)
            .field("instance_id", &self.instance_id)
            .field("subject", &self.subject.as_ref().map(|person| &person.sub))
            .field("grant_id", &self.grant_id)
            .finish()
    }
}

pub struct GrantResult {
    pub redirect_url: Option<String>,
    pub pending: Option<Pending>,
    pub grant: Option<Grant>,
}

pub struct Finished {
    pub grant: Grant,
}

/// Which grants in progress a finish is compared against.
enum Select<'a> {
    /// The ids this browser was given (`finish_redirect`).
    Allowed(&'a [String]),
    /// The one a push token names (`finish_push_at`).
    Push(String),
    /// Every one (`finish_push` without the token).
    All,
}

/// The query parameter a push finish's `finish.uri` carries the grant's push
/// token in; give its value to [`Client::finish_push_at`].
pub const PUSH_TOKEN_PARAM: &str = "gnap_push";

struct State {
    metadata: Option<Map<String, Value>>,
    instance_id: Option<String>,
    sub_ids: Vec<String>,
    assertions: Vec<String>,
    jwks: Option<Vec<Map<String, Value>>>,
    /// The grants in progress: slot (an HMAC of the id) to when it started.
    /// Each one itself is sealed in `Client::sealed` (AES-256-GCM under a
    /// key generated for this client and held only in memory).
    pending: HashMap<String, f64>,
    /// Push finishes: the slot of a grant's push token to its pending slot.
    push: HashMap<String, String>,
    /// The slots of `pending` in the order they were started (slots no longer
    /// pending are skipped), so the oldest is the one evicted.
    order: VecDeque<String>,
    used: VecDeque<String>,
    /// The continuation URIs of the grants this client revoked, newest
    /// last, so `decide_grant` denies them without asking.
    #[cfg(feature = "pep")]
    revoked: VecDeque<String>,
}

/// How many revoked grants `decide_grant` remembers.
#[cfg(feature = "pep")]
const REVOKED_REMEMBERED: usize = 10_000;

pub struct Client {
    pub config: Config,
    state: Mutex<State>,
    /// The grants in progress, sealed (see `State::pending`), and the grants
    /// a rotation just returned, by an HMAC of the manage token they were
    /// rotated with, for a minute (see `rotate`).
    sealed: SealedCache,
    rotated: SealedCache,
    /// One rotation at a time per manage token (see `rotate`).
    rotations: Mutex<HashMap<String, Arc<RotationFlight>>>,
}

/// A rotation in flight: the callers that wait for it read its answer here.
#[derive(Default)]
struct RotationFlight {
    answer: Mutex<Option<Result<Grant, Error>>>,
    done: Condvar,
}

/// How long a rotated grant is remembered for a caller that still holds the
/// grant from before the rotation.
const ROTATED_REMEMBERED_SEC: u64 = 60;

/// Publishes a rotation leader's answer when it is dropped: on its return,
/// or while it unwinds from a panic (then an error).
struct RotationGuard<'a> {
    flights: &'a Mutex<HashMap<String, Arc<RotationFlight>>>,
    key: &'a str,
    flight: &'a RotationFlight,
    answer: Option<Result<Grant, Error>>,
}

impl Drop for RotationGuard<'_> {
    fn drop(&mut self) {
        let answer = self.answer.take().unwrap_or_else(|| Err(fail("protocol", "the rotation failed")));
        self.flights.lock().unwrap_or_else(|e| e.into_inner()).remove(self.key);
        *self.flight.answer.lock().unwrap_or_else(|e| e.into_inner()) = Some(answer);
        self.flight.done.notify_all();
    }
}

impl Client {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::create(read_file(path.as_ref())?)
    }

    /// `new`, and then starts the embedded PEP when the configuration has a
    /// `pep` section (the `pep` feature): its registration and, in `local`
    /// mode, the first policy pull, then its own thread. An unreachable
    /// service is retried there, and decisions are `Unavailable` until then.
    /// Without a `pep` section this is `new`.
    pub fn create(config: Config) -> Result<Self, Error> {
        let client = Self::new(config);
        #[cfg(feature = "pep")]
        if let Some(pep) = &client.config.pep {
            pep.start().map_err(|e| fail("config", e.message))?;
        }
        Ok(client)
    }

    pub fn resolve(raw: &Value, base_dir: &Path) -> Result<Config, Error> {
        resolve(raw, base_dir)
    }

    pub fn new(config: Config) -> Self {
        let sub_ids = config.sub_id_formats.clone();
        let assertions = config.assertion_formats.clone();
        Self {
            config,
            state: Mutex::new(State {
                metadata: None,
                instance_id: None,
                sub_ids,
                assertions,
                jwks: None,
                pending: HashMap::new(),
                push: HashMap::new(),
                order: VecDeque::new(),
                used: VecDeque::new(),
                #[cfg(feature = "pep")]
                revoked: VecDeque::new(),
            }),
            sealed: SealedCache::new("gnap-caep-risc/pending", Arc::new(MemoryBackend::new(MAX_PENDING * 2, 0)), Arc::new(MemoryKeyProvider::new()), Lifetimes { idle_sec: 0, absolute_sec: 0 }),
            rotated: SealedCache::new("gnap-caep-risc/rotated", Arc::new(MemoryBackend::new(MAX_PENDING, ROTATED_REMEMBERED_SEC)), Arc::new(MemoryKeyProvider::new()), Lifetimes { idle_sec: 0, absolute_sec: ROTATED_REMEMBERED_SEC }),
            rotations: Mutex::new(HashMap::new()),
        }
    }

    pub fn tls(&self) -> TlsOpt {
        let key = &self.config.key;
        if key.proof == "mtls" && (!key.chain_pem.is_empty() || !key.cert_pem.is_empty()) {
            let cert = if key.chain_pem.is_empty() { key.cert_pem.clone() } else { key.chain_pem.clone() };
            let key_pem = key.private_pem().unwrap_or_default();
            return TlsOpt { ca: self.config.tls_ca.clone(), cert, key: key_pem, insecure: false };
        }
        TlsOpt { ca: self.config.tls_ca.clone(), ..TlsOpt::default() }
    }

    pub fn request_grant(&self) -> Result<GrantResult, Error> {
        self.request_grant_for(None, None, None)
    }

    pub fn request_grant_for(&self, access: Option<Vec<Value>>, expected_sub: Option<String>, user: Option<Value>) -> Result<GrantResult, Error> {
        self.discover()?;
        let rights = access.unwrap_or_else(|| self.config.access.clone());
        if rights.is_empty() {
            return Err(fail("config", "access is required"));
        }
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);
        let client_nonce = crate::codec::b64url(&nonce);
        let mut body = Map::new();
        let mut push_token = String::new();
        body.insert("access_token".into(), Value::Object(Map::from_iter([("access".into(), Value::Array(rights))])));
        body.insert("client".into(), self.client_member()?);
        if let Some(finish) = &self.config.finish_uri {
            let mut interact = Map::new();
            interact.insert("start".into(), Value::Array(self.config.interaction_start.iter().cloned().map(Value::String).collect()));
            let mut finish_doc = Map::new();
            finish_doc.insert("method".into(), Value::String(self.config.finish_method.clone()));
            // A push finish names the grant by a random token of its own in
            // the URI, so the finish finds it without opening the others.
            if self.config.finish_method == "push" {
                let mut token = [0u8; 32];
                rand::rng().fill_bytes(&mut token);
                push_token = crate::codec::b64url(&token);
                let mut uri = url::Url::parse(finish).map_err(|_| fail("config", "finishUri is not a URL"))?;
                uri.query_pairs_mut().append_pair(PUSH_TOKEN_PARAM, &push_token);
                finish_doc.insert("uri".into(), Value::String(uri.to_string()));
            } else {
                finish_doc.insert("uri".into(), Value::String(finish.clone()));
            }
            finish_doc.insert("nonce".into(), Value::String(client_nonce.clone()));
            interact.insert("finish".into(), Value::Object(finish_doc));
            body.insert("interact".into(), Value::Object(interact));
        }
        let (subs, asserts) = {
            let state = self.state.lock().unwrap();
            (state.sub_ids.clone(), state.assertions.clone())
        };
        if !subs.is_empty() || !asserts.is_empty() {
            let mut subject = Map::new();
            if !subs.is_empty() {
                subject.insert("sub_id_formats".into(), Value::Array(subs.into_iter().map(Value::String).collect()));
            }
            if !asserts.is_empty() {
                subject.insert("assertion_formats".into(), Value::Array(asserts.into_iter().map(Value::String).collect()));
            }
            body.insert("subject".into(), Value::Object(subject));
        }
        if let Some(user) = user {
            body.insert("user".into(), user);
        }
        let answer = self.signed_json("POST", &self.config.grant_endpoint, Some(&Value::Object(body)), None)?;
        self.remember_instance(answer.as_ref());
        if answer.as_ref().and_then(|doc| doc.get("interact")).is_some() {
            let doc = answer.as_ref().and_then(|v| v.as_object()).ok_or_else(|| fail("protocol", "the grant response has neither an interaction nor an access token"))?;
            return Ok(GrantResult { redirect_url: Some(self.redirect_of(doc)?), pending: Some(self.remember_pending(doc, &client_nonce, &push_token, expected_sub)?), grant: None });
        }
        if has_token(answer.as_ref()) {
            let grant = self.grant_from(answer.as_ref().unwrap_or(&Value::Null), None, None)?;
            expect(&grant, expected_sub.as_deref())?;
            return Ok(GrantResult { redirect_url: None, pending: None, grant: Some(grant) });
        }
        Err(fail("protocol", "the grant response has neither an interaction nor an access token"))
    }

    /// A grant for the client ITSELF (RFC 9635 section 2.3.3): no interaction, no subject and no
    /// user, so it acts for nobody. It is what a Shared Signals receiver authenticates with, never a
    /// person's grant. The authorization server must trust this client to skip interaction; when it
    /// answers with an interaction instead, this is an error.
    pub fn request_client_grant(&self, access: Option<Vec<Value>>) -> Result<Grant, Error> {
        self.discover()?;
        let rights = access.unwrap_or_else(|| self.config.access.clone());
        if rights.is_empty() {
            return Err(fail("config", "access is required"));
        }
        let mut body = Map::new();
        body.insert("access_token".into(), Value::Object(Map::from_iter([("access".into(), Value::Array(rights))])));
        body.insert("client".into(), self.client_member()?);
        let answer = self.signed_json("POST", &self.config.grant_endpoint, Some(&Value::Object(body)), None)?;
        self.remember_instance(answer.as_ref());
        if !has_token(answer.as_ref()) {
            return Err(fail("protocol", "the authorization server issued no client-only grant; it must trust this client to skip interaction"));
        }
        self.grant_from(answer.as_ref().unwrap_or(&Value::Null), None, None)
    }

    /// Finishes a redirect. The hash is consumed once: of concurrent finishes of the same
    /// interaction exactly one continues the grant. It runs on the caller's thread and may SLEEP
    /// there for the continuation's `wait` and any `too_fast` answer (at most `maxWaitSec`).
    pub fn finish_redirect(&self, query: impl QuerySource, allowed: &[impl AsRef<str>]) -> Result<Finished, Error> {
        let names = query.names()?;
        let injected: Vec<&str> = FRONT.iter().copied().filter(|name| names.contains_key(*name)).collect();
        if !injected.is_empty() {
            return Err(fail("validation", format!("the finish redirect carries {}; GNAP does not send tokens through the browser", injected.join(", "))));
        }
        for (key, values) in &names {
            if values.len() > 1 {
                return Err(fail("validation", format!("the finish redirect repeats \"{key}\"")));
            }
        }
        let digest = first(&names, "hash");
        let interact = first(&names, "interact_ref");
        if digest.is_none() || interact.is_none() {
            if let Some(code) = first(&names, "error") {
                let msg = first(&names, "error_description").unwrap_or_else(|| code.clone());
                let mut err = fail("protocol", msg);
                err.gnap = Some(code);
                return Err(err);
            }
            return Err(fail("validation", "the finish redirect has no hash or interact_ref"));
        }
        let allowed: Vec<String> = allowed.iter().map(|s| s.as_ref().to_string()).collect();
        let found = self.match_pending(digest.as_deref().unwrap(), interact.as_deref().unwrap(), Select::Allowed(&allowed))?;
        self.finish(found, interact.unwrap(), digest.unwrap())
    }

    /// Finishes a push. The same one-time and blocking rules as [`Client::finish_redirect`].
    /// Prefer [`Client::finish_push_at`]: without the push token this
    /// compares the hash against every grant in progress.
    pub fn finish_push(&self, body: &Value) -> Result<Finished, Error> {
        self.finish_push_inner(None, body)
    }

    /// Finishes a push delivered to `finish.uri`, given the value of its
    /// `gnap_push` query parameter ([`PUSH_TOKEN_PARAM`]): the grant in
    /// progress it names is the only one compared.
    pub fn finish_push_at(&self, push_token: &str, body: &Value) -> Result<Finished, Error> {
        self.finish_push_inner(Some(push_token), body)
    }

    fn finish_push_inner(&self, push_token: Option<&str>, body: &Value) -> Result<Finished, Error> {
        let Some(doc) = body.as_object() else { return Err(fail("validation", "a push finish is a JSON object")) };
        let digest = doc.get("hash").and_then(as_str).map(|s| s.to_string());
        let interact = doc.get("interact_ref").and_then(as_str).map(|s| s.to_string());
        if digest.is_none() || interact.is_none() {
            if let Some(code) = doc.get("error").and_then(as_str) {
                let mut err = fail("protocol", code);
                err.gnap = Some(code.to_string());
                return Err(err);
            }
            return Err(fail("validation", "a push finish needs hash and interact_ref"));
        }
        let only = push_token.map(|token| Select::Push(self.sealed.slot("push", token))).unwrap_or(Select::All);
        let found = self.match_pending(digest.as_deref().unwrap(), interact.as_deref().unwrap(), only)?;
        self.finish(found, interact.unwrap(), digest.unwrap())
    }

    pub fn authorization_headers(&self, grant: &Grant, method: &str, url: &str, body: Option<&str>) -> Result<HashMap<String, String>, Error> {
        self.proof_headers(method, url, body, Some(grant.access_token.as_str()), None)
    }

    pub fn call(&self, grant: &Grant, url: &str, method: &str, headers: Option<HashMap<String, String>>, body: Option<&str>) -> Result<Answer, Error> {
        let proof = self.authorization_headers(grant, method, url, body)?;
        let mut merged = headers.unwrap_or_default();
        for (key, value) in proof {
            merged.insert(key, value);
        }
        let pairs: Vec<(String, String)> = merged.into_iter().collect();
        http::send(url, method, &pairs, body, &self.tls(), "protocol")
    }

    /// Rotates the access token through its manage URI. Concurrent calls for
    /// one grant rotate ONCE: the first caller rotates and the others wait for
    /// and get its answer (a GNAP rotation invalidates the token it was made
    /// with, so a second rotation with the same token would be refused). A
    /// caller arriving within a minute after, still holding the grant from
    /// before, gets the rotated grant too.
    pub fn rotate(&self, grant: &Grant) -> Result<Grant, Error> {
        let manage = grant.manage.as_ref().ok_or_else(|| fail("protocol", "this access token has no manage URI"))?;
        let key = self.rotated.slot("manage", &manage.access_token);
        let (flight, leader) = {
            let mut flights = self.rotations.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(remembered) = self.rotated.read(&key).and_then(|opened| serde_json::from_slice::<Grant>(&opened.body).ok()) {
                return Ok(remembered);
            }
            match flights.get(&key) {
                Some(flight) => (Arc::clone(flight), false),
                None => {
                    let flight = Arc::new(RotationFlight::default());
                    flights.insert(key.clone(), Arc::clone(&flight));
                    (flight, true)
                }
            }
        };
        if !leader {
            let mut answer = flight.answer.lock().unwrap_or_else(|e| e.into_inner());
            while answer.is_none() {
                answer = flight.done.wait(answer).unwrap_or_else(|e| e.into_inner());
            }
            return answer.clone().unwrap();
        }
        // The leader's answer is published from a guard, so a leader that
        // panics still lets its waiters go (with an error) and frees the slot.
        let mut guard = RotationGuard { flights: &self.rotations, key: &key, flight: &flight, answer: None };
        let result = self.rotate_once(grant, manage);
        if let Ok(next) = &result {
            if let Ok(body) = serde_json::to_vec(next).map(zeroize::Zeroizing::new) {
                self.rotated.write(&key, &body, None);
            }
        }
        guard.answer = Some(result.clone());
        drop(guard);
        result
    }

    fn rotate_once(&self, grant: &Grant, manage: &Continuation) -> Result<Grant, Error> {
        self.check_origin(&manage.uri, "manage.uri")?;
        let answer = self.signed_json("POST", &manage.uri, None, Some(&manage.access_token))?;
        if !has_token(answer.as_ref()) {
            return Err(fail("protocol", "the rotation returned no access token"));
        }
        let next = self.grant_from(answer.as_ref().unwrap_or(&Value::Null), Some(grant), None)?;
        if !grant.bearer && next.bearer {
            return Err(fail("validation", "rotating a key-bound token returned a bearer token"));
        }
        Ok(next)
    }

    pub fn revoke(&self, grant: &Grant) -> Result<(), Error> {
        let cont = grant.continuation.as_ref().ok_or_else(|| fail("protocol", "this grant has no continuation, so it cannot be revoked"))?;
        self.check_origin(&cont.uri, "continue.uri")?;
        self.signed_json("DELETE", &cont.uri, None, Some(&cont.access_token))?;
        #[cfg(feature = "pep")]
        {
            let mut state = self.state.lock().unwrap();
            if state.revoked.len() >= REVOKED_REMEMBERED {
                state.revoked.pop_front();
            }
            state.revoked.push_back(cont.uri.clone());
        }
        Ok(())
    }

    /// The embedded PEP, when the configuration has a `pep` section.
    #[cfg(feature = "pep")]
    pub fn pep(&self) -> Option<&std::sync::Arc<crate::pep::Pep>> {
        self.config.pep.as_ref()
    }

    /// Decides one access for the person a grant named, with the embedded
    /// PEP. With no `pep` section the answer is `Unavailable`: nothing here
    /// permits by default.
    #[cfg(feature = "pep")]
    pub fn decide(&self, person: &Person, access: &crate::pep::Access) -> crate::pep::Decision {
        match &self.config.pep {
            Some(pep) => pep.decide(&crate::pep::subject_for(person), access),
            None => crate::pep::Decision::Unavailable { why: "no pep section is configured".into() },
        }
    }

    /// `decide` for a grant's subject. A grant that has ended is denied
    /// without asking: one with no subject (nobody signed in), one this
    /// client revoked, or one whose access token has expired (rotate it
    /// with `ensure_fresh` and decide on the grant that returns).
    #[cfg(feature = "pep")]
    pub fn decide_grant(&self, grant: &Grant, access: &crate::pep::Access) -> crate::pep::Decision {
        let deny = |why: &str| crate::pep::Decision::Deny { why: why.into() };
        let Some(person) = &grant.subject else { return deny("the grant names no subject") };
        if let Some(cont) = &grant.continuation {
            if self.state.lock().unwrap().revoked.iter().any(|uri| uri == &cont.uri) {
                return deny("the grant was revoked");
            }
        }
        if grant.expires_at.is_some_and(|at| at <= now_ms()) {
            return deny("the grant's access token has expired");
        }
        self.decide(person, access)
    }

    pub fn ensure_fresh(&self, grant: &Grant) -> Result<Grant, Error> {
        let now = now_ms();
        if grant.expires_at.map(|at| at - now > 60000.0).unwrap_or(true) {
            return Ok(grant.clone());
        }
        self.rotate(grant)
    }

    fn discover(&self) -> Result<(), Error> {
        if self.state.lock().unwrap().metadata.is_some() {
            return Ok(());
        }
        let answer = http::send(&self.config.grant_endpoint, "OPTIONS", &[("accept".into(), "application/json".into())], None, &self.tls(), "discovery")?;
        let parsed = parse(&answer.body).map_err(|_| fail("discovery", format!("{} did not answer JSON grant-server metadata ({})", self.config.grant_endpoint, answer.status)))?;
        if answer.status != 200 {
            return Err(fail("discovery", format!("{} answered {} for discovery", self.config.grant_endpoint, answer.status)));
        }
        let doc = parsed.as_object().cloned().ok_or_else(|| fail("discovery", "grant-server metadata must be a JSON object"))?;
        let endpoint = doc.get("grant_request_endpoint").and_then(as_str).unwrap_or("");
        if endpoint.is_empty() {
            return Err(fail("discovery", "grant-server metadata has no grant_request_endpoint"));
        }
        if href(endpoint)?.trim_end_matches('/') != href(&self.config.grant_endpoint)?.trim_end_matches('/') {
            return Err(fail("discovery", format!("the grant server says its endpoint is {endpoint}, not {}", self.config.grant_endpoint)));
        }
        if let Some(proofs) = doc.get("key_proofs_supported").and_then(string_list) {
            if !proofs.iter().any(|p| p == &self.config.key.proof) {
                return Err(fail("discovery", format!("the grant server does not accept the {} key proof", self.config.key.proof)));
            }
        }
        if let Some(finishes) = doc.get("interaction_finish_methods_supported").and_then(string_list) {
            if self.config.finish_uri.is_some() && !finishes.iter().any(|m| m == &self.config.finish_method) {
                return Err(fail("discovery", format!("the grant server does not accept a {} interaction finish", self.config.finish_method)));
            }
        }
        let mut state = self.state.lock().unwrap();
        if state.metadata.is_some() {
            return Ok(());
        }
        if let Some(subs) = doc.get("sub_id_formats_supported").and_then(string_list) {
            state.sub_ids.retain(|item| subs.iter().any(|s| s == item));
        }
        if let Some(asserts) = doc.get("assertion_formats_supported").and_then(string_list) {
            state.assertions.retain(|item| asserts.iter().any(|s| s == item));
        }
        state.metadata = Some(doc);
        Ok(())
    }

    fn client_member(&self) -> Result<Value, Error> {
        let instance = self.state.lock().unwrap().instance_id.clone();
        if self.config.use_instance_id {
            if let Some(instance) = instance {
                return Ok(Value::String(instance));
            }
        }
        let mut member = Map::new();
        member.insert("key".into(), public_key_object(&self.config.key)?);
        if let Some(display) = &self.config.display {
            let mut doc = Map::new();
            if let Some(name) = &display.name {
                doc.insert("name".into(), Value::String(name.clone()));
            }
            if let Some(uri) = &display.uri {
                doc.insert("uri".into(), Value::String(uri.clone()));
            }
            if !doc.is_empty() {
                member.insert("display".into(), Value::Object(doc));
            }
        }
        if let Some(class_id) = &self.config.class_id {
            if !class_id.is_empty() {
                member.insert("class_id".into(), Value::String(class_id.clone()));
            }
        }
        Ok(Value::Object(member))
    }

    fn remember_instance(&self, answer: Option<&Value>) {
        if !self.config.use_instance_id {
            return;
        }
        if let Some(id) = answer.and_then(|v| v.as_object()).and_then(|doc| doc.get("instance_id")).and_then(as_str) {
            if !id.is_empty() {
                self.state.lock().unwrap().instance_id = Some(id.to_string());
            }
        }
    }

    fn redirect_of(&self, answer: &Map<String, Value>) -> Result<String, Error> {
        let redirect = answer.get("interact").and_then(|v| v.as_object()).and_then(|doc| doc.get("redirect")).and_then(as_str).unwrap_or("");
        if redirect.is_empty() {
            return Err(fail("protocol", "the interaction is not a redirect"));
        }
        let Ok(url) = url::Url::parse(redirect) else { return Err(fail("protocol", format!("interact.redirect is not a URL: {redirect}"))) };
        if url.host_str().is_none() {
            return Err(fail("protocol", format!("interact.redirect is not a URL: {redirect}")));
        }
        if url.scheme() != "https" && !(url.scheme() == "http" && (self.config.allow_insecure || is_loopback(redirect))) {
            return Err(fail("validation", format!("interact.redirect must use https: {redirect}")));
        }
        Ok(redirect.to_string())
    }

    fn remember_pending(&self, answer: &Map<String, Value>, client_nonce: &str, push_token: &str, expected_sub: Option<String>) -> Result<Pending, Error> {
        let finish = answer.get("interact").and_then(|v| v.as_object()).and_then(|doc| doc.get("finish")).and_then(as_str).unwrap_or("");
        if finish.is_empty() {
            return Err(fail("protocol", "the grant response has no interaction finish nonce"));
        }
        let cont = read_continuation(answer.get("continue"), "continue", &self.config)?;
        let wait = cont.wait.unwrap_or(0.0);
        let now = now_ms();
        let mut id = [0u8; 32];
        rand::rng().fill_bytes(&mut id);
        let item = Pending {
            id: crate::codec::b64url(&id),
            client_nonce: client_nonce.to_string(),
            push_token: push_token.to_string(),
            server_nonce: finish.to_string(),
            continuation: cont,
            continue_not_before: now + wait * 1000.0,
            grant_endpoint: self.config.grant_endpoint.clone(),
            created_at: now,
            expected_sub,
        };
        let slot = self.sealed.slot("pending", &item.id);
        let body = zeroize::Zeroizing::new(serde_json::to_vec(&item).map_err(|_| fail("protocol", "the grant in progress could not be kept"))?);
        let mut state = self.state.lock().unwrap();
        let cutoff = now - self.config.transaction_ttl_sec * 1000.0;
        let stale: Vec<String> = state.pending.iter().filter(|(_, at)| **at < cutoff).map(|(slot, _)| slot.clone()).collect();
        for gone in &stale {
            state.pending.remove(gone);
            self.sealed.remove(gone);
        }
        self.sealed.write(&slot, &body, None);
        if !push_token.is_empty() {
            state.push.insert(self.sealed.slot("push", push_token), slot.clone());
        }
        state.pending.insert(slot.clone(), item.created_at);
        state.order.push_back(slot);
        // Past the cap the OLDEST grant in progress goes, never an arbitrary one: a HashMap's
        // first key is any entry, and evicting it could end the sign-in a person just started.
        while state.pending.len() > MAX_PENDING {
            let Some(oldest) = state.order.pop_front() else { break };
            if state.pending.remove(&oldest).is_some() {
                self.sealed.remove(&oldest);
            }
        }
        // Ids finished or expired stay in `order` until they reach the front; keep it bounded.
        if state.order.len() > MAX_PENDING * 2 {
            let State { order, pending, .. } = &mut *state;
            order.retain(|id| pending.contains_key(id));
        }
        if state.push.len() > MAX_PENDING {
            let State { push, pending, .. } = &mut *state;
            push.retain(|_, slot| pending.contains_key(slot));
        }
        Ok(item)
    }

    // Three steps, so no grant in progress is opened under the lock: the
    // candidates are chosen under it, compared outside it, and the match is
    // claimed under it again (the one-time rule: the hash is recorded and the
    // grant removed in that one critical section, #47).
    fn match_pending(&self, digest: &str, interact_ref: &str, select: Select<'_>) -> Result<Pending, Error> {
        let (slots, use_allow) = {
            let state = self.state.lock().unwrap();
            if state.used.iter().any(|item| item == digest) {
                return Err(fail("validation", "this interaction finish was already used"));
            }
            match select {
                // Only the grants this browser started: their slots, not every one.
                Select::Allowed(ids) => (ids.iter().map(|id| self.sealed.slot("pending", id)).filter(|slot| state.pending.contains_key(slot)).collect::<Vec<_>>(), true),
                Select::Push(token_slot) => (state.push.get(&token_slot).filter(|slot| state.pending.contains_key(*slot)).cloned().into_iter().collect(), true),
                Select::All => (state.pending.keys().cloned().collect(), false),
            }
        };
        let mut found = None;
        let mut unreadable = Vec::new();
        for slot in slots {
            let Some(item) = self.sealed.peek(&slot).and_then(|opened| serde_json::from_slice::<Pending>(&opened.body).ok()) else {
                unreadable.push(slot);
                continue;
            };
            let expected = interaction_hash_with(&self.config.hash_method, &item.client_nonce, &item.server_nonce, interact_ref, &item.grant_endpoint)?;
            if timing_eq(digest, &expected) {
                found = Some((slot, item));
                break;
            }
        }
        let mut state = self.state.lock().unwrap();
        for slot in &unreadable {
            state.pending.remove(slot);
        }
        let Some((slot, found)) = found else {
            return Err(fail("validation", if use_allow { "this finish is not a sign-in this browser started" } else { "the interaction hash matches no grant in progress" }));
        };
        if state.used.iter().any(|item| item == digest) || state.pending.remove(&slot).is_none() {
            return Err(fail("validation", "this interaction finish was already used"));
        }
        self.sealed.remove(&slot);
        if !found.push_token.is_empty() {
            state.push.remove(&self.sealed.slot("push", &found.push_token));
        }
        if now_ms() - found.created_at > self.config.transaction_ttl_sec * 1000.0 {
            return Err(fail("validation", "the approval took too long; start again"));
        }
        state.used.push_back(digest.to_string());
        while state.used.len() > MAX_USED {
            state.used.pop_front();
        }
        Ok(found)
    }

    /// Continues a matched grant. It runs on the caller's thread and SLEEPS there: first until the
    /// continuation's `wait` has passed, then for each `too_fast` answer, never longer in all than
    /// `maxWaitSec`. Call it from a request thread that may block, or from `spawn_blocking`.
    fn finish(&self, item: Pending, interact_ref: String, _digest: String) -> Result<Finished, Error> {
        let due = item.continue_not_before - now_ms();
        if due > 0.0 {
            let cap = self.config.max_wait_sec * 1000.0;
            thread::sleep(Duration::from_millis(due.min(cap) as u64));
        }
        let answer = self.continue_grant(&item.continuation, &interact_ref)?;
        if !has_token(answer.as_ref()) {
            let mut err = fail("protocol", "the resource owner did not approve the grant");
            err.gnap = Some("user_denied".into());
            return Err(err);
        }
        let grant = self.grant_from(answer.as_ref().unwrap_or(&Value::Null), None, Some(&item.continuation))?;
        expect(&grant, item.expected_sub.as_deref())?;
        Ok(Finished { grant })
    }

    fn continue_grant(&self, cont: &Continuation, interact_ref: &str) -> Result<Option<Value>, Error> {
        let mut current = cont.clone();
        let mut waited = 0.0;
        let mut immediate = 0;
        let body = Value::Object(Map::from_iter([("interact_ref".into(), Value::String(interact_ref.to_string()))]));
        loop {
            match self.signed_json("POST", &current.uri, Some(&body), Some(&current.access_token)) {
                Ok(answer) => return Ok(answer),
                Err(err) => {
                    if err.gnap.as_deref() != Some("too_fast") {
                        return Err(err);
                    }
                    if let Some(next) = &err.continuation {
                        self.check_origin(&next.uri, "continue.uri")?;
                        current = next.clone();
                    }
                    let wait = current.wait.unwrap_or(0.0).max(0.0);
                    if wait == 0.0 {
                        immediate += 1;
                        if immediate > 2 {
                            return Err(err);
                        }
                        continue;
                    }
                    if waited + wait > self.config.max_wait_sec {
                        return Err(err);
                    }
                    thread::sleep(Duration::from_secs_f64(wait));
                    waited += wait;
                }
            }
        }
    }

    fn signed_json(&self, method: &str, url: &str, body: Option<&Value>, token: Option<&str>) -> Result<Option<Value>, Error> {
        self.check_origin(url, "the request URL")?;
        let text = match body {
            Some(body) => Some(dump(body)?),
            None => None,
        };
        let mut extra = HashMap::new();
        if self.config.key.proof == "jws" {
            if let Some(json) = &text {
                // The body is the signed request itself (`application/jose`).
                let signed = attached_jws(&self.config.key, method, url, json, token)?;
                extra.insert("content-type".into(), "application/jose".into());
                extra.insert("accept".into(), "application/json".into());
                if let Some(token) = token.filter(|t| !t.is_empty()) {
                    extra.insert("authorization".into(), format!("GNAP {token}"));
                }
                let pairs: Vec<(String, String)> = extra.into_iter().collect();
                return self.read(http::send(url, method, &pairs, Some(&signed), &self.tls(), "protocol")?);
            }
        }
        if text.is_some() {
            extra.insert("content-type".into(), "application/json".into());
        }
        let mut headers = self.proof_headers(method, url, text.as_deref(), token, Some(extra))?;
        headers.insert("accept".into(), "application/json".into());
        let pairs: Vec<(String, String)> = headers.into_iter().collect();
        self.read(http::send(url, method, &pairs, text.as_deref(), &self.tls(), "protocol")?)
    }

    fn proof_headers(&self, method: &str, url: &str, body: Option<&str>, token: Option<&str>, extra: Option<HashMap<String, String>>) -> Result<HashMap<String, String>, Error> {
        let mut headers = extra.unwrap_or_default();
        if let Some(token) = token {
            if !token.is_empty() {
                headers.insert("authorization".into(), format!("GNAP {token}"));
            }
        }
        if self.config.key.proof == "httpsig" {
            for (key, value) in sign_request(&self.config.key, method, url, &headers, body)? {
                headers.insert(key, value);
            }
        } else if self.config.key.proof == "jwsd" || self.config.key.proof == "jws" {
            headers.insert("detached-jws".into(), detached_jws(&self.config.key, method, url, body, token)?);
        }
        Ok(headers)
    }

    fn read(&self, answer: Answer) -> Result<Option<Value>, Error> {
        if answer.status == 204 || answer.body.is_empty() {
            if answer.status >= 400 {
                return Err(fail("protocol", format!("the authorization server answered {}", answer.status)));
            }
            return Ok(None);
        }
        let parsed = parse(&answer.body).map_err(|_| fail("protocol", format!("the authorization server answered {} with a body that is not JSON", answer.status)))?;
        if (200..300).contains(&answer.status) {
            return Ok(Some(parsed));
        }
        let doc = parsed.as_object();
        let code = doc.and_then(|d| d.get("error")).and_then(as_str).map(|s| s.to_string());
        let mut cont = None;
        if let Some(raw) = doc.and_then(|d| d.get("continue")).and_then(|v| v.as_object()) {
            let token = raw.get("access_token").and_then(|v| v.as_object()).and_then(|t| t.get("value")).and_then(as_str);
            let uri = raw.get("uri").and_then(as_str);
            if let (Some(uri), Some(token)) = (uri, token) {
                cont = Some(Continuation { uri: uri.to_string(), access_token: token.to_string(), wait: raw.get("wait").and_then(as_f64) });
            }
        }
        let mut msg = doc.and_then(|d| d.get("error_description")).and_then(as_str).unwrap_or("").to_string();
        if msg.is_empty() {
            msg = code.clone().unwrap_or_default();
        }
        if msg.is_empty() {
            msg = format!("the authorization server answered {}", answer.status);
        }
        let mut err = fail("protocol", msg);
        err.gnap = code;
        err.continuation = cont;
        Err(err)
    }

    fn grant_from(&self, answer: &Value, previous: Option<&Grant>, previous_continue: Option<&Continuation>) -> Result<Grant, Error> {
        let doc = answer.as_object();
        let mut token = doc.and_then(|d| d.get("access_token"));
        if let Some(list) = token.and_then(|v| v.as_array()) {
            token = list.first();
        }
        let token_doc = token.and_then(|v| v.as_object()).ok_or_else(|| fail("protocol", "the access token is not an object"))?;
        let value = token_doc.get("value").and_then(as_str).unwrap_or("");
        if value.is_empty() {
            return Err(fail("protocol", "the access token has no value"));
        }
        let flags = token_doc.get("flags").and_then(|v| v.as_array()).map(|list| list.iter().filter_map(|item| item.as_str()).collect::<Vec<_>>()).unwrap_or_default();
        let bearer = flags.iter().any(|flag| *flag == "bearer");
        if bearer && self.config.require_bound_tokens {
            return Err(fail("validation", "the authorization server issued a bearer token, and this client requires a key-bound one"));
        }
        self.remember_instance(Some(answer));
        let manage = if let Some(raw) = token_doc.get("manage").and_then(|v| v.as_object()) {
            let manage_token = raw.get("access_token").and_then(|v| v.as_object()).and_then(|t| t.get("value")).and_then(as_str);
            let uri = raw.get("uri").and_then(as_str);
            let (Some(uri), Some(manage_token)) = (uri, manage_token) else { return Err(fail("protocol", "the access token manage object is not usable")) };
            self.check_origin(uri, "manage.uri")?;
            Some(Continuation { uri: uri.to_string(), access_token: manage_token.to_string(), wait: None })
        } else {
            previous.and_then(|grant| grant.manage.clone())
        };
        let cont = if doc.and_then(|d| d.get("continue")).is_some() {
            Some(read_continuation(doc.and_then(|d| d.get("continue")), "continue", &self.config)?)
        } else if let Some(previous_continue) = previous_continue {
            Some(previous_continue.clone())
        } else {
            previous.and_then(|grant| grant.continuation.clone())
        };
        let instance = self.state.lock().unwrap().instance_id.clone();
        let mut audiences = Vec::new();
        if let Some(instance) = &instance {
            audiences.push(instance.clone());
        }
        if !self.config.application.is_empty() {
            audiences.push(self.config.application.clone());
        }
        let subject = if doc.and_then(|d| d.get("subject")).is_some() {
            let keys_fn = || self.id_token_keys();
            person_from(doc.and_then(|d| d.get("subject")).unwrap(), &IdCheck { issuer: &self.config.id_token_issuer, audiences, skew: self.config.clock_tolerance_sec, keys: &keys_fn })?
        } else {
            previous.and_then(|grant| grant.subject.clone())
        };
        let expires_in = token_doc.get("expires_in").and_then(as_f64);
        let expires_at = expires_in.map(|secs| now_ms() + secs * 1000.0);
        Ok(Grant {
            access_token: value.to_string(),
            bearer,
            access: token_doc.get("access").cloned().unwrap_or(Value::Null),
            expires_in,
            expires_at,
            manage,
            continuation: cont.clone(),
            instance_id: instance,
            subject,
            grant_id: cont.as_ref().and_then(|item| grant_id_of(&item.uri)),
        })
    }

    fn id_token_keys(&self) -> Result<Vec<Map<String, Value>>, Error> {
        if let Some(keys) = &self.state.lock().unwrap().jwks {
            return Ok(keys.clone());
        }
        let urls = well_known(&self.config.id_token_issuer, "openid-configuration")?;
        let mut last = fail("discovery", format!("no OpenID Provider metadata at {}", urls.join(" or ")));
        let mut openid = None;
        for (i, one) in urls.iter().enumerate() {
            let answer = http::send(one, "GET", &[("accept".into(), "application/json".into())], None, &self.tls(), "discovery")?;
            let parsed = parse(&answer.body).ok();
            let doc = parsed.as_ref().and_then(|v| v.as_object());
            let issuer = doc.and_then(|d| d.get("issuer")).and_then(as_str).unwrap_or("").trim_end_matches('/');
            if answer.status == 200 && issuer == self.config.id_token_issuer.trim_end_matches('/') {
                openid = doc.cloned();
                break;
            }
            if answer.status == 404 && i + 1 != urls.len() {
                continue;
            }
            let got = doc.and_then(|d| d.get("issuer")).and_then(as_str).unwrap_or("");
            if !got.is_empty() && got != self.config.id_token_issuer {
                last = fail("discovery", format!("{one} says its issuer is {got}, not {}", self.config.id_token_issuer));
            } else {
                last = fail("discovery", format!("{one} answered {}", answer.status));
            }
        }
        let openid = openid.ok_or(last)?;
        let jwks_uri = openid.get("jwks_uri").and_then(as_str).unwrap_or("");
        let answer = http::send(jwks_uri, "GET", &[("accept".into(), "application/json".into())], None, &self.tls(), "discovery")?;
        let parsed = parse(&answer.body).map_err(|_| fail("discovery", "the issuer JWKS is not JSON"))?;
        let list = parsed.get("keys").and_then(|v| v.as_array()).ok_or_else(|| fail("discovery", format!("the issuer JWKS answered {}", answer.status)))?;
        if answer.status != 200 {
            return Err(fail("discovery", format!("the issuer JWKS answered {}", answer.status)));
        }
        let keys: Vec<Map<String, Value>> = list.iter().filter_map(|item| item.as_object().cloned()).collect();
        self.state.lock().unwrap().jwks = Some(keys.clone());
        Ok(keys)
    }

    fn check_origin(&self, uri: &str, what: &str) -> Result<(), Error> {
        let Ok(parts) = url::Url::parse(uri) else { return Err(fail("validation", format!("{what} is not a URL: {uri}"))) };
        if parts.scheme() != "http" && parts.scheme() != "https" || parts.host_str().is_none() {
            return Err(fail("validation", format!("{what} is not a URL: {uri}")));
        }
        if parts.scheme() != "https" && !self.config.allow_insecure {
            return Err(fail("validation", format!("{what} must use https: {uri}")));
        }
        if origin(uri)? != origin(&self.config.grant_endpoint)? {
            return Err(fail("validation", format!("{what} {uri} is not on the grant endpoint's origin")));
        }
        Ok(())
    }
}

pub trait QuerySource {
    fn names(self) -> Result<HashMap<String, Vec<String>>, Error>;
}

impl QuerySource for &str {
    fn names(self) -> Result<HashMap<String, Vec<String>>, Error> {
        query_text(self)
    }
}

impl QuerySource for String {
    fn names(self) -> Result<HashMap<String, Vec<String>>, Error> {
        query_text(&self)
    }
}

impl QuerySource for HashMap<String, String> {
    fn names(self) -> Result<HashMap<String, Vec<String>>, Error> {
        Ok(self.into_iter().map(|(k, v)| (k, vec![v])).collect())
    }
}

impl QuerySource for &HashMap<String, String> {
    fn names(self) -> Result<HashMap<String, Vec<String>>, Error> {
        Ok(self.iter().map(|(k, v)| (k.clone(), vec![v.clone()])).collect())
    }
}

fn query_text(text: &str) -> Result<HashMap<String, Vec<String>>, Error> {
    let mut text = text.to_string();
    if text.contains("://") || text.starts_with('/') {
        let parsed = if text.contains("://") { url::Url::parse(&text).ok() } else { url::Url::parse(&format!("http://local{text}")).ok() };
        let Some(parsed) = parsed else { return Err(fail("validation", "the finish redirect could not be read")) };
        text = parsed.query().unwrap_or("").to_string();
    } else if text.starts_with('?') || text.starts_with('#') {
        text = text[1..].to_string();
    }
    let mut names: HashMap<String, Vec<String>> = HashMap::new();
    if text.is_empty() {
        return Ok(names);
    }
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = urlencoding_decode(key);
        let value = urlencoding_decode(value);
        names.entry(key).or_default().push(value);
    }
    Ok(names)
}

fn urlencoding_decode(value: &str) -> String {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(byte);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn read_continuation(raw: Option<&Value>, what: &str, config: &Config) -> Result<Continuation, Error> {
    let doc = raw.and_then(|v| v.as_object()).ok_or_else(|| fail("protocol", format!("the response has no {what} object")))?;
    let token = doc.get("access_token").and_then(|v| v.as_object()).and_then(|t| t.get("value")).and_then(as_str);
    let uri = doc.get("uri").and_then(as_str);
    let (Some(uri), Some(token)) = (uri, token) else { return Err(fail("protocol", format!("the response has no usable {what} object"))) };
    check_origin_config(uri, &format!("{what}.uri"), config)?;
    let wait = if doc.contains_key("wait") && !doc.get("wait").unwrap().is_null() {
        let n = as_f64(doc.get("wait").unwrap()).filter(|n| *n >= 0.0).ok_or_else(|| fail("protocol", format!("{what}.wait is not a number of seconds")))?;
        Some(n)
    } else {
        None
    };
    Ok(Continuation { uri: uri.to_string(), access_token: token.to_string(), wait })
}

fn check_origin_config(uri: &str, what: &str, config: &Config) -> Result<(), Error> {
    let Ok(parts) = url::Url::parse(uri) else { return Err(fail("validation", format!("{what} is not a URL: {uri}"))) };
    if parts.scheme() != "https" && !config.allow_insecure {
        return Err(fail("validation", format!("{what} must use https: {uri}")));
    }
    if origin(uri)? != origin(&config.grant_endpoint)? {
        return Err(fail("validation", format!("{what} {uri} is not on the grant endpoint's origin")));
    }
    Ok(())
}

fn has_token(answer: Option<&Value>) -> bool {
    let Some(doc) = answer.and_then(|v| v.as_object()) else { return false };
    let Some(token) = doc.get("access_token") else { return false };
    if let Some(list) = token.as_array() {
        return !list.is_empty();
    }
    token.as_str().map(|s| !s.is_empty()).unwrap_or(true)
}

fn expect(grant: &Grant, expected: Option<&str>) -> Result<(), Error> {
    if let (Some(expected), Some(subject)) = (expected, &grant.subject) {
        if subject.sub != expected {
            return Err(fail("validation", "the grant was approved by somebody other than the account that was asked for"));
        }
    }
    Ok(())
}

fn grant_id_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    let chunk = url.path_segments()?.filter(|s| !s.is_empty()).last()?;
    Some(urlencoding_decode(chunk))
}

fn first(names: &HashMap<String, Vec<String>>, key: &str) -> Option<String> {
    names.get(key).and_then(|values| values.first()).cloned()
}

fn now_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

#[cfg(test)]
mod rotation_guard_test {
    use super::*;

    #[test]
    fn a_rotation_leader_that_panics_still_releases_its_waiters() {
        let flights: Mutex<HashMap<String, Arc<RotationFlight>>> = Mutex::new(HashMap::new());
        let flight = Arc::new(RotationFlight::default());
        flights.lock().unwrap().insert("k".into(), Arc::clone(&flight));
        let waiter = {
            let flight = Arc::clone(&flight);
            std::thread::spawn(move || {
                let mut answer = flight.answer.lock().unwrap();
                while answer.is_none() {
                    answer = flight.done.wait(answer).unwrap();
                }
                answer.clone().unwrap().is_err()
            })
        };
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RotationGuard { flights: &flights, key: "k", flight: &flight, answer: None };
            panic!("the leader panics");
        }));
        assert!(panicked.is_err());
        assert!(waiter.join().unwrap(), "the waiter gets an error, not a hang");
        assert!(flights.lock().unwrap().is_empty(), "the slot is freed");
    }
}
