// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::codec::{b64url_decode, obj};
use crate::error::{fail, Error};
use crate::http::{self, TlsOpt};
use crate::sigalg;
use crate::urlutil::well_known;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const POLL: &str = "urn:ietf:rfc:8936";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
const SSF: &str = "https://schemas.openid.net/secevent/ssf/event-type/";

pub struct Events;

impl Events {
    pub const SESSION_REVOKED: &'static str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    pub const TOKEN_CLAIMS_CHANGE: &'static str = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change";
    pub const CREDENTIAL_CHANGE: &'static str = "https://schemas.openid.net/secevent/caep/event-type/credential-change";
    pub const ASSURANCE_LEVEL_CHANGE: &'static str = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change";
    pub const DEVICE_COMPLIANCE_CHANGE: &'static str = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change";
    pub const SESSION_ESTABLISHED: &'static str = "https://schemas.openid.net/secevent/caep/event-type/session-established";
    pub const SESSION_PRESENTED: &'static str = "https://schemas.openid.net/secevent/caep/event-type/session-presented";
    pub const RISK_LEVEL_CHANGE: &'static str = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";
    pub const ACCOUNT_CREDENTIAL_CHANGE_REQUIRED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required";
    pub const ACCOUNT_PURGED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/account-purged";
    pub const ACCOUNT_DISABLED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    pub const ACCOUNT_ENABLED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";
    pub const IDENTIFIER_CHANGED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/identifier-changed";
    pub const IDENTIFIER_RECYCLED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled";
    pub const CREDENTIAL_COMPROMISE: &'static str = "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
    pub const OPT_IN: &'static str = "https://schemas.openid.net/secevent/risc/event-type/opt-in";
    pub const OPT_OUT_INITIATED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated";
    pub const OPT_OUT_CANCELLED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled";
    pub const OPT_OUT_EFFECTIVE: &'static str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective";
    pub const RECOVERY_ACTIVATED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/recovery-activated";
    pub const RECOVERY_INFORMATION_CHANGED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed";
    pub const SESSIONS_REVOKED: &'static str = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked";
    pub const VERIFICATION: &'static str = "https://schemas.openid.net/secevent/ssf/event-type/verification";
    pub const STREAM_UPDATED: &'static str = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
}

fn default_events() -> Vec<String> {
    [
        Events::SESSION_REVOKED,
        Events::CREDENTIAL_CHANGE,
        Events::ASSURANCE_LEVEL_CHANGE,
        Events::TOKEN_CLAIMS_CHANGE,
        Events::ACCOUNT_DISABLED,
        Events::ACCOUNT_ENABLED,
        Events::ACCOUNT_PURGED,
        Events::CREDENTIAL_COMPROMISE,
        Events::SESSIONS_REVOKED,
        Events::ACCOUNT_CREDENTIAL_CHANGE_REQUIRED,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// The events that end the sign-ins they are about when `ReceiverOpt::end_on`
/// is not given. Unchanged by #90, for backwards compatibility: an
/// application that wants `credential-change`, `token-claims-change` or
/// `identifier-changed` to end sign-ins too adds them to `end_on`.
pub fn default_ending_events() -> Vec<String> {
    default_ending()
}

fn default_ending() -> Vec<String> {
    [
        Events::SESSION_REVOKED,
        Events::ACCOUNT_DISABLED,
        Events::ACCOUNT_PURGED,
        Events::CREDENTIAL_COMPROMISE,
        Events::SESSIONS_REVOKED,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub struct VerifiedJws {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
}

pub fn verify_compact(token: &str, keys: &[Map<String, Value>]) -> Result<VerifiedJws, Error> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
        return Err(fail("signature", "the token is not a compact JWS"));
    }
    let header_b = b64_part(parts[0], "header")?;
    let payload_b = b64_part(parts[1], "payload")?;
    b64_part(parts[2], "signature")?;
    let header_val: Value = serde_json::from_slice(&header_b).map_err(|_| fail("signature", "the token's header or payload is not JSON"))?;
    let payload_val: Value = serde_json::from_slice(&payload_b).map_err(|_| fail("signature", "the token's header or payload is not JSON"))?;
    let header = header_val.as_object().cloned().ok_or_else(|| fail("signature", "the token's header or payload is not a JSON object"))?;
    let payload = payload_val.as_object().cloned().ok_or_else(|| fail("signature", "the token's header or payload is not a JSON object"))?;
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let spec = alg_kty(&alg).ok_or_else(|| {
        let shown = if alg.is_empty() { "(no alg)".to_string() } else { alg.clone() };
        fail("signature", format!("the token is signed with {shown}, which this client does not verify ({})", supported_algs()))
    })?;
    if header.contains_key("crit") {
        return Err(fail("signature", "the token's header has a crit member this client does not understand"));
    }
    let kid = header.get("kid").and_then(|v| v.as_str());
    let candidates: Vec<&Map<String, Value>> = keys
        .iter()
        .filter(|key| {
            (kid.is_none() || key.get("kid").and_then(|v| v.as_str()) == kid)
                && key.get("kty").and_then(|v| v.as_str()) == Some(spec)
                && key.get("use").and_then(|v| v.as_str()).map(|use_| use_ == "sig").unwrap_or(true)
                && key.get("alg").and_then(|v| v.as_str()).map(|one| one == alg).unwrap_or(true)
        })
        .collect();
    if candidates.is_empty() {
        let suffix = kid.map(|id| format!(" with kid {id}")).unwrap_or_default();
        return Err(fail("signature", format!("no {spec} signing key{suffix} was published")));
    }
    // The provider is the algorithm table's (cryptotable.rs): josekit, or
    // this crate's own code behind josekit's trait (joseprovider.rs).
    for jwk in candidates {
        if spec == "RSA" && rsa_bytes(jwk) * 8 < sigalg::RSA_MIN_BITS {
            continue;
        }
        if crate::joseprovider::verify_compact(token, jwk, &alg) {
            return Ok(VerifiedJws { header, payload });
        }
    }
    Err(fail("signature", "the token's signature does not verify against the published keys"))
}

/// The size of an RSA JWK's modulus in whole octets, as `RsaPublicKey::size`.
fn rsa_bytes(jwk: &Map<String, Value>) -> usize {
    let n = jwk.get("n").and_then(|v| v.as_str()).and_then(|v| b64url_decode(v).ok()).unwrap_or_default();
    n.iter().skip_while(|b| **b == 0).count()
}

fn b64_part(value: &str, what: &str) -> Result<Vec<u8>, Error> {
    if !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(fail("signature", format!("the JWS {what} is not base64url")));
    }
    b64url_decode(value).map_err(|_| fail("signature", format!("the JWS {what} is not base64url")))
}

/// Every JWS `alg` `verify_compact` accepts, for Security Event Tokens and
/// ID Token assertions alike: RSA (PKCS#1 v1.5 and PSS), ECDSA on P-256,
/// P-384, P-521 and secp256k1, EdDSA on Ed25519 and Ed448 (the key's `crv`
/// decides), ML-DSA, SLH-DSA and the composite ML-DSA algorithms.
pub const JWS_ALGORITHMS: &[&str] = sigalg::JWS_ASYMMETRIC;

fn alg_kty(alg: &str) -> Option<&'static str> {
    if !JWS_ALGORITHMS.contains(&alg) {
        return None;
    }
    sigalg::key_type(alg)
}

fn supported_algs() -> String {
    sigalg::listed(JWS_ALGORITHMS)
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct TrackedSession {
    pub local_id: String,
    pub person: Option<String>,
    pub email: Option<String>,
    pub idp_session: Option<String>,
    /// The GNAP grant this sign-in holds (`Grant::grant_id`). iya-sts names
    /// a revoked grant's session `gnap-grant:<id>` in `session-revoked`, so
    /// that event ends exactly the sign-ins holding the grant.
    pub grant_id: Option<String>,
    pub expires_at: Option<f64>,
}

/// The local session id (the application's session handle) is redacted.
impl std::fmt::Debug for TrackedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedSession")
            .field("local_id", &crate::token_cache::redact(&self.local_id))
            .field("person", &self.person)
            .field("email", &self.email)
            .field("idp_session", &self.idp_session)
            .field("grant_id", &self.grant_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The prefix iya-sts gives a GNAP grant's id where an event names a
/// session (`gnap-grant:<id>`), so it is never mistaken for a sign-on
/// session id of the same bytes.
pub const GRANT_SESSION_PREFIX: &str = "gnap-grant:";

/// The sign-ins this receiver follows, SEALED (#90): every record is
/// AES-256-GCM under a key generated for the receiver and held only in
/// memory, and found by HMACs of its local id, person, email, provider
/// session and grant, never by the values themselves.
struct Index {
    sealed: crate::token_cache::SealedIndex,
}

impl Index {
    fn new(max: usize) -> Self {
        Self { sealed: crate::token_cache::SealedIndex::new("gnap-caep-risc/ssf-sessions", max) }
    }

    fn add(&mut self, session: TrackedSession) {
        let email = session.email.as_ref().map(|value| value.to_ascii_lowercase());
        let stored = TrackedSession { email, ..session };
        let facets = [
            ("person", stored.person.clone().unwrap_or_default()),
            ("email", stored.email.clone().unwrap_or_default()),
            ("idp_session", stored.idp_session.clone().unwrap_or_default()),
            ("grant", stored.grant_id.clone().unwrap_or_default()),
        ];
        let refs: Vec<(&str, &str)> = facets.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let record = serde_json::to_value(&stored).unwrap_or(Value::Null);
        // The expiry (ms) lets the bound remove an expired sign-in first.
        self.sealed.put_until(&stored.local_id, &record, &refs, stored.expires_at.filter(|at| *at > 0.0).map(|at| at as u64));
    }

    fn get(&self, local_id: &str) -> Option<TrackedSession> {
        self.sealed.get(local_id).and_then(|record| serde_json::from_value(record).ok())
    }

    fn remove(&mut self, local_id: &str) {
        self.sealed.remove(local_id);
    }

    /// When `local_id` was first followed (its sign-in), if it is.
    fn created_at_ms(&self, local_id: &str) -> Option<u64> {
        self.sealed.created_at_ms(local_id)
    }

    /// The marker of `local_id`'s last write (every track changes it).
    fn marker(&self, local_id: &str) -> Option<String> {
        self.sealed.marker(local_id)
    }

    /// Removes `local_id` only while it still carries `marker`.
    fn take_if_marker(&mut self, local_id: &str, marker: &str) -> Option<TrackedSession> {
        self.sealed.take_if_marker(local_id, marker).and_then(|record| serde_json::from_value(record).ok())
    }

    /// Every sign-in followed, oldest first (expired ones included).
    fn all(&self) -> Vec<TrackedSession> {
        self.sealed.all().into_iter().filter_map(|record| serde_json::from_value(record).ok()).collect()
    }

    /// The local ids of the unexpired sign-ins with this facet; expired ones are dropped.
    fn find(&mut self, kind: &str, value: &str) -> Vec<String> {
        let now = now_ms();
        let mut out = Vec::new();
        for record in self.sealed.find(kind, value) {
            let Ok(session) = serde_json::from_value::<TrackedSession>(record) else { continue };
            if session.expires_at.is_some_and(|at| at <= now) {
                self.sealed.remove(&session.local_id);
                continue;
            }
            out.push(session.local_id);
        }
        out
    }
}

pub fn subject_of(sub_id: &Value, issuer: &str) -> Map<String, Value> {
    let Some(doc) = obj(sub_id) else { return Map::new() };
    let fmt = doc.get("format").or_else(|| doc.get("subject_type")).and_then(|v| v.as_str()).unwrap_or("");
    if fmt == "complex" || (fmt.is_empty() && (doc.get("user").is_some() || doc.get("session").is_some())) {
        let user = simple(doc.get("user"), issuer);
        let session = simple(doc.get("session"), issuer);
        let mut out = Map::new();
        if let Some(sub) = user.get("sub") {
            out.insert("person".into(), Value::String(sub.clone()));
        }
        if let Some(email) = user.get("email") {
            out.insert("email".into(), Value::String(email.clone()));
        }
        if let Some(id) = session.get("opaque").or_else(|| session.get("sub")) {
            out.insert("idp_session".into(), Value::String(id.clone()));
        }
        return out;
    }
    let one = simple(Some(sub_id), issuer);
    let mut out = Map::new();
    // A bare opaque subject is the person's sub.
    if let Some(sub) = one.get("sub").or_else(|| one.get("opaque")) {
        out.insert("person".into(), Value::String(sub.clone()));
    }
    if let Some(email) = one.get("email") {
        out.insert("email".into(), Value::String(email.clone()));
    }
    out
}

fn simple(identifier: Option<&Value>, issuer: &str) -> HashMap<String, String> {
    let Some(doc) = identifier.and_then(obj) else { return HashMap::new() };
    let fmt = doc.get("format").or_else(|| doc.get("subject_type")).and_then(|v| v.as_str()).unwrap_or("");
    let mut out = HashMap::new();
    if fmt == "iss_sub" {
        if let Some(sub) = doc.get("sub").and_then(|v| v.as_str()) {
            let iss_ok = doc.get("iss").and_then(|v| v.as_str()).map(|iss| iss == issuer).unwrap_or(true);
            if iss_ok {
                out.insert("sub".into(), sub.to_string());
            }
        }
    } else if fmt == "email" {
        if let Some(email) = doc.get("email").and_then(|v| v.as_str()) {
            out.insert("email".into(), email.to_string());
        }
    } else if fmt == "opaque" {
        if let Some(id) = doc.get("id").and_then(|v| v.as_str()) {
            out.insert("opaque".into(), id.to_string());
        }
    } else if fmt == "aliases" {
        if let Some(list) = doc.get("identifiers").and_then(|v| v.as_array()) {
            for one in list {
                for (key, value) in simple(Some(one), issuer) {
                    out.insert(key, value);
                }
            }
        }
    }
    out
}

#[derive(Clone)]
pub struct SignalEvent {
    pub event_type: String,
    pub payload: Value,
    pub subject: Map<String, Value>,
    pub jti: String,
    pub sessions: Vec<String>,
    pub ended: bool,
    pub iat: Option<f64>,
    pub txn: Option<String>,
}

/// Prints the event without the local session ids it ended, or the
/// subject's values: only their count and kinds.
impl std::fmt::Debug for SignalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kinds: Vec<&str> = self.subject.keys().map(String::as_str).collect();
        kinds.sort_unstable();
        f.debug_struct("SignalEvent")
            .field("event_type", &self.event_type)
            .field("jti", &self.jti)
            .field("subject", &format_args!("[redacted: {}]", kinds.join(", ")))
            .field("sessions", &format_args!("[{} redacted]", self.sessions.len()))
            .field("ended", &self.ended)
            .field("iat", &self.iat)
            .field("txn", &self.txn)
            .finish_non_exhaustive()
    }
}

pub type EndFn = dyn Fn(&[String], &mut SignalEvent) + Send + Sync;
pub type HeaderFn = dyn Fn(&str, &str, Option<&str>) -> Vec<(String, String)> + Send + Sync;
type HandlerFn = dyn Fn(&SignalEvent) + Send + Sync;
/// Receives the receiver's error lines (see `ReceiverOpt::on_error`).
pub type ErrorFn = dyn Fn(&str) + Send + Sync;
/// Told of a 401 from the transmitter, with the method and URL of the call
/// (see `ReceiverOpt::on_unauthorized`).
pub type UnauthorizedFn = dyn Fn(&str, &str) + Send + Sync;

pub struct ReceiverOpt {
    pub transmitter: String,
    pub on_end: Arc<EndFn>,
    pub headers: Option<Arc<HeaderFn>>,
    pub tls: TlsOpt,
    pub events_requested: Option<Vec<String>>,
    pub end_on: Option<Vec<String>>,
    pub description: Option<String>,
    pub poll_interval_ms: i64,
    pub max_events: i64,
    /// Where the receiver's error lines go: a failed poll, a refused SET, a
    /// handler that panicked, and a stream update the transmitter refused.
    /// `None` prints them to standard output, as before.
    pub on_error: Option<Arc<ErrorFn>>,
    /// Called when the transmitter answers a call 401: the credential the
    /// `headers` function supplied is unknown, revoked or expired (iya-sts
    /// says so for a GNAP token whose grant was finalized, STS-GNAP-0541).
    /// The application drops whatever it cached for those headers (a GNAP
    /// application its client-only grant), and the receiver then asks
    /// `headers` again and sends the same call once more. Without it a 401
    /// is a failed call, as before, and the poll keeps failing until the
    /// credential changes by itself.
    pub on_unauthorized: Option<Arc<UnauthorizedFn>>,
    /// Tell the transmitter which subjects this application cares about
    /// (SSF 1.0 §8.1.3.2 and §8.1.3.3): Add Subject when `track` starts
    /// following a person's first sign-in, Remove Subject when the last one
    /// ends (`untrack`, or an event that ends it). Default `true`, from
    /// `ssf.addSubjects`. With `pep` (when it wants events), `start` also adds
    /// the application (`{format: opaque, id: <application>}`) and never
    /// removes it, so `pep-policies-changed` still reaches a stream that names
    /// people. Skipped when the transmitter publishes no
    /// `add_subject_endpoint` (or `remove_subject_endpoint`, for removal).
    pub add_subjects: bool,
    /// The client's embedded PEP (`client.pep().cloned()`; the `pep`
    /// feature). When it wants policy events (`local`, or `central` with a
    /// Permit cache), the receiver asks for `pep-policies-changed` and hands
    /// each verified one to it.
    #[cfg(feature = "pep")]
    pub pep: Option<Arc<crate::pep::Pep>>,
}

impl ReceiverOpt {
    pub fn new(transmitter: impl Into<String>, on_end: Arc<EndFn>) -> Self {
        Self {
            transmitter: transmitter.into(),
            on_end,
            headers: None,
            tls: TlsOpt::default(),
            events_requested: None,
            end_on: None,
            description: None,
            poll_interval_ms: 5000,
            max_events: 50,
            on_error: None,
            on_unauthorized: None,
            add_subjects: true,
            #[cfg(feature = "pep")]
            pep: None,
        }
    }

    pub fn set_headers<F>(&mut self, headers: F)
    where
        F: Fn(&str, &str, Option<&str>) -> Vec<(String, String)> + Send + Sync + 'static,
    {
        self.headers = Some(Arc::new(headers));
    }

    /// Sets `on_unauthorized`.
    pub fn set_on_unauthorized<F>(&mut self, hook: F)
    where
        F: Fn(&str, &str) + Send + Sync + 'static,
    {
        self.on_unauthorized = Some(Arc::new(hook));
    }
}

struct Inner {
    config: Option<Map<String, Value>>,
    stream: Option<Map<String, Value>>,
    keys: Vec<Map<String, Value>>,
    keys_at: f64,
    ack: Vec<String>,
    errs: Map<String, Value>,
    index: Index,
    handlers: HashMap<String, Vec<Arc<HandlerFn>>>,
    /// The subjects the transmitter accepted from Add Subject (by
    /// `subject_key`), so Remove Subject goes only for those.
    added: HashSet<String>,
}

/// For a test: a poll held until `stop` (see `SignalsReceiver::hold_next_poll`).
#[cfg(test)]
pub(crate) struct PollHold {
    thread: thread::ThreadId,
    held: Mutex<bool>,
    wake: Condvar,
}

#[cfg(test)]
impl PollHold {
    /// Whether the held poll has reached the hold.
    pub(crate) fn was_held(&self) -> bool {
        *self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Waits until the held poll has reached the hold.
    pub(crate) fn wait_until_held(&self) {
        let mut held = self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*held {
            held = self.wake.wait(held).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

struct Flight {
    done: Mutex<bool>,
    cv: Condvar,
    result: Mutex<Option<Result<bool, Error>>>,
}

struct Shared {
    transmitter: String,
    on_end: Arc<EndFn>,
    headers: Option<Arc<HeaderFn>>,
    tls: TlsOpt,
    events: Vec<String>,
    end_on: Vec<String>,
    description: Option<String>,
    interval: i64,
    max_events: i64,
    on_error: Option<Arc<ErrorFn>>,
    on_unauthorized: Option<Arc<UnauthorizedFn>>,
    add_subjects: bool,
    /// The PEP whose policy events this stream carries, told by `start`
    /// whether the stream does.
    #[cfg(feature = "pep")]
    pep: Option<Arc<crate::pep::Pep>>,
    /// What the stream carries for the PEP (`Requested` or `Excluded`), once
    /// `start` knows: a failed poll reports `Down`, and the next good one this.
    #[cfg(feature = "pep")]
    pep_stream: Mutex<Option<crate::pep::EventStream>>,
    inner: Mutex<Inner>,
    flight: Mutex<Option<Arc<Flight>>>,
    running: AtomicBool,
    /// Counts the starts and stops, and is the lock the PEP's stream state
    /// is reported under. A poll remembers the generation it began in and
    /// reports a stream state only if the receiver is still running in it,
    /// so a poll that finishes after `stop` (on the poll thread, or one an
    /// application started with `poll_once`) never overwrites the `Down`
    /// that `stop` reported. `running` changes only while this is held.
    generation: Mutex<u64>,
    /// Woken when `generation` changes.
    generation_changed: Condvar,
    /// For a test: holds the next poll made on one thread, after the
    /// transmitter answered and before it is reported, until `stop`.
    #[cfg(test)]
    poll_hold: Mutex<Option<Arc<PollHold>>>,
    /// Held by `start` and `stop` from beginning to end, so two starts never
    /// spawn two poll threads and a stop never races a start (#47).
    life: Mutex<()>,
    /// One lock per subject key, held while Add or Remove Subject is decided
    /// and sent for that subject, so a concurrent track and untrack of the
    /// same person are applied in order (#47).
    subject_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    entered: Mutex<bool>,
    entered_cv: Condvar,
    wait_mu: Mutex<()>,
    wait_cv: Condvar,
}

#[derive(Clone)]
pub struct SignalsReceiver {
    shared: Arc<Shared>,
}

impl SignalsReceiver {
    pub fn new(opt: ReceiverOpt) -> Result<Self, Error> {
        let transmitter = opt.transmitter.trim_end_matches('/').to_string();
        if !transmitter.starts_with("https://") && !transmitter.starts_with("http://") {
            return Err(fail("config", "transmitter must be an http(s) URL"));
        }
        #[allow(unused_mut)]
        let mut events = opt.events_requested.unwrap_or_else(default_events);
        #[allow(unused_mut)]
        let mut handlers: HashMap<String, Vec<Arc<HandlerFn>>> = HashMap::new();
        // The embedded PEP's policy events ride this stream (iya-sts#1206 D4).
        #[cfg(feature = "pep")]
        let event_pep = opt.pep.filter(|pep| crate::pep::wants_events(pep));
        #[cfg(feature = "pep")]
        if let Some(pep) = event_pep.clone() {
            if !events.iter().any(|e| e == crate::pep::POLICIES_CHANGED_EVENT) {
                events.push(crate::pep::POLICIES_CHANGED_EVENT.to_string());
            }
            // `handle` runs handlers only after the SET verified; the PEP
            // treats the event as a hint and pulls with its own token.
            let handler: Arc<HandlerFn> = Arc::new(move |event: &SignalEvent| {
                pep.on_policy_event(&event.payload);
            });
            handlers.insert(crate::pep::POLICIES_CHANGED_EVENT.to_string(), vec![handler]);
        }
        Ok(Self {
            shared: Arc::new(Shared {
                transmitter,
                on_end: opt.on_end,
                headers: opt.headers,
                tls: opt.tls,
                events,
                end_on: opt.end_on.unwrap_or_else(default_ending),
                description: opt.description,
                interval: opt.poll_interval_ms,
                max_events: opt.max_events,
                on_error: opt.on_error,
                on_unauthorized: opt.on_unauthorized,
                add_subjects: opt.add_subjects,
                #[cfg(feature = "pep")]
                pep: event_pep,
                #[cfg(feature = "pep")]
                pep_stream: Mutex::new(None),
                inner: Mutex::new(Inner {
                    config: None,
                    stream: None,
                    keys: Vec::new(),
                    keys_at: 0.0,
                    ack: Vec::new(),
                    errs: Map::new(),
                    index: Index::new(100_000),
                    handlers,
                    added: HashSet::new(),
                }),
                flight: Mutex::new(None),
                running: AtomicBool::new(false),
                generation: Mutex::new(0),
                generation_changed: Condvar::new(),
                #[cfg(test)]
                poll_hold: Mutex::new(None),
                life: Mutex::new(()),
                subject_locks: Mutex::new(HashMap::new()),
                thread: Mutex::new(None),
                entered: Mutex::new(false),
                entered_cv: Condvar::new(),
                wait_mu: Mutex::new(()),
                wait_cv: Condvar::new(),
            }),
        })
    }

    /// The event types this receiver asks its stream for.
    pub fn events_requested(&self) -> &[String] {
        &self.shared.events
    }

    pub fn stream(&self) -> Option<Map<String, Value>> {
        self.shared.inner.lock().unwrap().stream.clone()
    }

    /// Follows a local sign-in. For a person the transmitter has not been
    /// told of yet, this also calls Add Subject (`ReceiverOpt::add_subjects`)
    /// inline, in the caller's thread; before `start` the call waits for
    /// `start`, which makes it for every tracked person. A refusal (a 403 is
    /// iya-sts#2234's "no active session" race) or a failure goes to
    /// `on_error` and is not retried; the sign-in is never failed by it.
    /// The session's `email` is matched against events, so it must be a
    /// verified one (`Person::email` is set only when `email_verified`).
    pub fn track(&self, session: TrackedSession) {
        let replaced = {
            let mut inner = self.shared.inner.lock().unwrap();
            let replaced = inner.index.get(&session.local_id);
            inner.index.add(session.clone());
            replaced
        };
        if let Some(old) = replaced {
            self.shared.subject_gone(&old);
        }
        self.shared.subject_added(&session);
    }

    /// The sign-ins followed now (expired ones are not), as a host's status
    /// page shows them.
    pub fn tracked_sessions(&self) -> Vec<TrackedSession> {
        let inner = self.shared.inner.lock().unwrap();
        let now = now_ms();
        inner.index.all().into_iter().filter(|one| one.expires_at.map(|at| at > now).unwrap_or(true)).collect()
    }

    /// Stops following a local sign-in. When it was the person's last one,
    /// this also calls Remove Subject inline (for a subject the transmitter
    /// accepted), reporting a refusal to `on_error`.
    pub fn untrack(&self, local_id: &str) {
        let gone = {
            let mut inner = self.shared.inner.lock().unwrap();
            let gone = inner.index.get(local_id);
            inner.index.remove(local_id);
            gone
        };
        if let Some(gone) = gone {
            self.shared.subject_gone(&gone);
        }
    }

    pub fn on(&self, kind: &str, handler: Arc<HandlerFn>) {
        self.shared.inner.lock().unwrap().handlers.entry(kind.to_string()).or_default().push(handler);
    }

    /// Starts the poll thread, once: concurrent starts are serialised and
    /// the second returns `Ok` on the running receiver. It makes network
    /// calls (discovery, keys, the stream, Add Subject) on the caller's
    /// thread, and a concurrent `stop` waits for it.
    pub fn start(&self) -> Result<(), Error> {
        let _life = self.shared.life.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.shared.running.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(handle) = self.shared.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        let config = self.discover()?;
        self.store_config(config);
        self.jwks(true)?;
        let stream = self.ensure_stream()?;
        // The PEP's heartbeat says whether this stream carries its event.
        #[cfg(feature = "pep")]
        if let Some(pep) = &self.shared.pep {
            let carries = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().any(|v| v.as_str() == Some(crate::pep::POLICIES_CHANGED_EVENT)));
            let carried = carries("events_delivered").or_else(|| carries("events_requested")).unwrap_or(true);
            let state = if carried { crate::pep::EventStream::Requested } else { crate::pep::EventStream::Excluded };
            pep.set_event_stream(state);
            *self.shared.pep_stream.lock().unwrap() = Some(state);
        }
        let endpoint = stream.get("delivery").and_then(|v| v.as_object()).and_then(|d| d.get("endpoint_url")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        if endpoint.is_empty() {
            return Err(fail("ssf", "the stream has no poll endpoint_url"));
        }
        let delivered = stream.get("events_delivered").and_then(|v| v.as_array()).map(|list| list.len()).unwrap_or(0);
        let id = stream.get("stream_id").and_then(|v| v.as_str()).unwrap_or("");
        println!("ssf: polling stream {id} at {endpoint}, delivering {delivered} event type(s)");
        {
            let mut inner = self.shared.inner.lock().unwrap();
            inner.stream = Some(stream);
        }
        // A transmitter narrows a stream that names subjects to those subjects
        // (iya-sts; SSF 1.0 8.1.3). `pep-policies-changed` is about the
        // application the PEP is embedded in: iya-sts's complex subject whose
        // `application` member is {format: opaque, id: <application>}, which
        // GNAP's subject scope (iya-sts#2028) lets through to the
        // application's own stream. Once people are added, the stream would
        // stop carrying it unless the application is named too; so a receiver
        // whose PEP wants events names it here, before anyone, and never
        // removes it.
        #[cfg(feature = "pep")]
        if self.shared.add_subjects {
            if let Some(pep) = &self.shared.pep {
                let application = pep.config().application.clone();
                if !application.is_empty() {
                    self.shared.add_subject(serde_json::json!({"format": "opaque", "id": application}), "the application its PEP hears about");
                }
            }
        }
        // The people tracked before the stream was known: Add Subject now.
        let tracked: Vec<TrackedSession> = self.shared.inner.lock().unwrap().index.all();
        for session in &tracked {
            self.shared.subject_added(session);
        }
        *self.shared.entered.lock().unwrap() = false;
        let generation = {
            let mut generation = self.shared.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.shared.running.store(true, Ordering::SeqCst);
            *generation += 1;
            self.shared.generation_changed.notify_all();
            *generation
        };
        let shared = self.shared.clone();
        let handle = thread::Builder::new().name("ssf-poll".into()).spawn(move || shared.background(generation)).map_err(|err| fail("ssf", err.to_string()))?;
        *self.shared.thread.lock().unwrap() = Some(handle);
        let mut entered = self.shared.entered.lock().unwrap();
        while !*entered {
            entered = self.shared.entered_cv.wait(entered).unwrap();
        }
        Ok(())
    }

    /// Stops the poll thread and waits until it has finished. Safe to call
    /// from any thread, any number of times, but not from a handler or
    /// `on_end` (the poll thread would wait for itself).
    ///
    /// The PEP is told `Down` here, and nothing after this reports anything
    /// else: a poll still in flight (on the poll thread, or one an
    /// application started with `poll_once`) reports a stream state only
    /// under the same lock, only while running and only in the generation
    /// it began in.
    pub fn stop(&self) {
        let _life = self.shared.life.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        {
            let mut generation = self.shared.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.shared.running.swap(false, Ordering::SeqCst) {
                *generation += 1;
            }
            // A stopped receiver hears nothing: the PEP polls from now on.
            // Reported under the lock a poll reports under, so no poll can
            // report between the two lines above and this one.
            #[cfg(feature = "pep")]
            if let Some(pep) = &self.shared.pep {
                pep.set_event_stream(crate::pep::EventStream::Down);
            }
            self.shared.generation_changed.notify_all();
        }
        {
            // Taken so the wake cannot fall between the poll thread's check
            // and its wait (it checks under this lock).
            let _wait = self.shared.wait_mu.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.shared.wait_cv.notify_all();
        }
        if let Some(handle) = self.shared.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }

    pub fn poll_once(&self) -> Result<bool, Error> {
        self.shared.poll_once()
    }

    /// For a test: the next poll this thread makes is held, once the
    /// transmitter has answered and before it is reported, until `stop`
    /// has been called.
    #[cfg(test)]
    pub(crate) fn hold_next_poll(&self) -> Arc<PollHold> {
        let hold = Arc::new(PollHold { thread: thread::current().id(), held: Mutex::new(false), wake: Condvar::new() });
        *self.shared.poll_hold.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&hold));
        hold
    }

    pub fn verify(&self, state: Option<&str>) -> Result<(), Error> {
        let (endpoint, stream_id) = {
            let inner = self.shared.inner.lock().unwrap();
            let endpoint = inner.config.as_ref().and_then(|cfg| cfg.get("verification_endpoint")).and_then(|v| v.as_str()).map(|s| s.to_string());
            let stream_id = inner.stream.as_ref().and_then(|stream| stream.get("stream_id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            (endpoint, stream_id)
        };
        let Some(endpoint) = endpoint else { return Err(fail("ssf", "the transmitter publishes no verification_endpoint")) };
        let mut body = Map::new();
        body.insert("stream_id".into(), Value::String(stream_id));
        if let Some(state) = state {
            if !state.is_empty() {
                body.insert("state".into(), Value::String(state.to_string()));
            }
        }
        let (status, _) = self.shared.call("POST", &endpoint, Some(&Value::Object(body)))?;
        if status != 200 && status != 204 {
            return Err(fail("ssf", format!("verification answered {status}")));
        }
        Ok(())
    }

    fn store_config(&self, config: Map<String, Value>) {
        self.shared.inner.lock().unwrap().config = Some(config);
    }

    fn discover(&self) -> Result<Map<String, Value>, Error> {
        let urls = well_known(&self.shared.transmitter, "ssf-configuration")?;
        let mut last = fail("ssf", format!("no transmitter configuration at {}", urls.join(" or ")));
        for (index, url) in urls.iter().enumerate() {
            let (status, doc) = self.shared.call("GET", url, None)?;
            if status == 404 && index + 1 != urls.len() {
                continue;
            }
            let usable = doc.as_object().and_then(|one| {
                let ready = one.get("configuration_endpoint").and_then(|v| v.as_str()).is_some() && one.get("jwks_uri").and_then(|v| v.as_str()).is_some();
                if status == 200 && ready {
                    Some(one.clone())
                } else {
                    None
                }
            });
            let Some(doc) = usable else {
                last = fail("ssf", format!("{url} answered {status} without a usable transmitter configuration"));
                continue;
            };
            if let Some(methods) = doc.get("delivery_methods_supported").and_then(|v| v.as_array()) {
                if !methods.iter().any(|item| item.as_str() == Some(POLL)) {
                    return Err(fail("ssf", "the transmitter does not offer poll delivery (RFC 8936)"));
                }
            }
            return Ok(doc);
        }
        Err(last)
    }

    fn jwks(&self, force: bool) -> Result<Vec<Map<String, Value>>, Error> {
        {
            let inner = self.shared.inner.lock().unwrap();
            if !force && !inner.keys.is_empty() && now_ms() - inner.keys_at < 3_600_000.0 {
                return Ok(inner.keys.clone());
            }
        }
        let uri = {
            let inner = self.shared.inner.lock().unwrap();
            inner.config.as_ref().and_then(|cfg| cfg.get("jwks_uri")).and_then(|v| v.as_str()).unwrap_or("").to_string()
        };
        let (status, doc) = self.shared.call("GET", &uri, None)?;
        let keys = doc.as_object().and_then(|one| one.get("keys")).and_then(|v| v.as_array()).cloned();
        let Some(keys) = keys else { return Err(fail("ssf", format!("the transmitter's JWKS answered {status}"))) };
        if status != 200 {
            return Err(fail("ssf", format!("the transmitter's JWKS answered {status}")));
        }
        let parsed: Vec<Map<String, Value>> = keys.into_iter().filter_map(|item| item.as_object().cloned()).collect();
        let mut inner = self.shared.inner.lock().unwrap();
        inner.keys = parsed.clone();
        inner.keys_at = now_ms();
        Ok(parsed)
    }

    fn ensure_stream(&self) -> Result<Map<String, Value>, Error> {
        let endpoint = {
            let inner = self.shared.inner.lock().unwrap();
            inner.config.as_ref().and_then(|cfg| cfg.get("configuration_endpoint")).and_then(|v| v.as_str()).unwrap_or("").to_string()
        };
        let (status, listed) = self.shared.call("GET", &endpoint, None)?;
        if status == 200 {
            let all = if let Some(list) = listed.as_array() {
                list.clone()
            } else if listed.is_object() {
                vec![listed]
            } else {
                Vec::new()
            };
            if let Some(mine) = all.into_iter().find(|stream| {
                stream.as_object().and_then(|one| one.get("delivery")).and_then(|v| v.as_object()).and_then(|d| d.get("method")).and_then(|v| v.as_str()) == Some(POLL)
                    && stream.as_object().and_then(|one| one.get("stream_id")).and_then(|v| v.as_str()).is_some()
            }) {
                return Ok(self.with_requested_events(mine.as_object().cloned().unwrap_or_default(), &endpoint));
            }
        } else if status != 404 {
            return Err(fail("ssf", format!("listing the streams at {endpoint} answered {status}: {}", clip(&listed))));
        }
        let mut payload = Map::new();
        let mut delivery = Map::new();
        delivery.insert("method".into(), Value::String(POLL.into()));
        payload.insert("delivery".into(), Value::Object(delivery));
        payload.insert("events_requested".into(), Value::Array(self.shared.events.iter().cloned().map(Value::String).collect()));
        if let Some(description) = &self.shared.description {
            payload.insert("description".into(), Value::String(description.clone()));
        }
        let (status, created) = self.shared.call("POST", &endpoint, Some(&Value::Object(payload)))?;
        let stream = created.as_object().filter(|one| one.get("stream_id").and_then(|v| v.as_str()).is_some()).cloned();
        if (status != 200 && status != 201) || stream.is_none() {
            return Err(fail("ssf", format!("creating a stream at {endpoint} answered {status}: {}", clip(&created))));
        }
        Ok(stream.unwrap())
    }

    /// A stream found rather than created can predate an event type this
    /// receiver asks for now: the embedded PEP's `pep-policies-changed`,
    /// added once the configuration gained a `pep` section (or moved from
    /// `central` to `local`). Reused as it was, the transmitter never sends
    /// that type and the PEP hears of a change only on its fallback poll.
    /// PATCH merges the missing types in (SSF 1.0, updating a stream). A
    /// transmitter that refuses leaves the stream as it was, and the refusal
    /// goes to `on_error`; the receiver still starts.
    fn with_requested_events(&self, stream: Map<String, Value>, endpoint: &str) -> Map<String, Value> {
        let listed = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>());
        let Some(requested) = listed("events_requested").or_else(|| listed("events_delivered")) else {
            return stream;
        };
        let missing: Vec<String> = self.shared.events.iter().filter(|e| !requested.contains(e)).cloned().collect();
        if missing.is_empty() {
            return stream;
        }
        let stream_id = stream.get("stream_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut merged = requested;
        merged.extend(missing.iter().cloned());
        let body = serde_json::json!({"stream_id": stream_id, "events_requested": merged});
        let line = match self.shared.call("PATCH", endpoint, Some(&body)) {
            Ok((200, Value::Object(mut updated))) if updated.get("stream_id").and_then(|v| v.as_str()) == Some(stream_id.as_str()) => {
                if !updated.contains_key("delivery") {
                    if let Some(delivery) = stream.get("delivery") {
                        updated.insert("delivery".into(), delivery.clone());
                    }
                }
                return updated;
            }
            Ok((status, parsed)) => format!("ssf: adding {} to stream {stream_id} answered {status}: {}", missing.join(", "), clip(&parsed)),
            Err(err) => format!("ssf: adding {} to stream {stream_id} failed: {err}", missing.join(", ")),
        };
        self.shared.report(&line);
        stream
    }
}

impl Shared {
    /// An error line to `on_error`, or to standard output without one.
    fn report(&self, line: &str) {
        match &self.on_error {
            Some(hook) => {
                let _ = catch_unwind(AssertUnwindSafe(|| hook(line)));
            }
            None => println!("{line}"),
        }
    }

    /// Whether the receiver is running in the generation `generation`.
    fn is_current(&self, generation: u64) -> bool {
        let current = self.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.running.load(Ordering::SeqCst) && *current == generation
    }

    /// Polls until `stop`. `generation` is the start this thread belongs
    /// to; the thread leaves as soon as it sees a later one, and it polls
    /// once per pass, never after a stop or a new start.
    fn background(self: Arc<Self>, generation: u64) {
        {
            let mut entered = self.entered.lock().unwrap();
            *entered = true;
            self.entered_cv.notify_all();
        }
        loop {
            if !self.is_current(generation) {
                break;
            }
            let mut delay = self.interval;
            match self.poll_once() {
                Ok(true) => delay = 0,
                Ok(false) => {}
                Err(err) => {
                    self.report(&format!("ssf: poll failed: {err}"));
                    delay = (self.interval.saturating_mul(4)).min(60_000);
                }
            }
            if delay > 0 {
                let guard = self.wait_mu.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if !self.is_current(generation) {
                    break;
                }
                let _ = self.wait_cv.wait_timeout(guard, Duration::from_millis(delay as u64));
            } else if !self.is_current(generation) {
                break;
            }
        }
    }

    fn poll_once(&self) -> Result<bool, Error> {
        let (flight, owner) = {
            let mut slot = self.flight.lock().unwrap();
            if let Some(existing) = slot.clone() {
                (existing, false)
            } else {
                let flight = Arc::new(Flight { done: Mutex::new(false), cv: Condvar::new(), result: Mutex::new(None) });
                *slot = Some(flight.clone());
                (flight, true)
            }
        };
        if !owner {
            let mut done = flight.done.lock().unwrap();
            while !*done {
                done = flight.cv.wait(done).unwrap();
            }
            return flight.result.lock().unwrap().clone().unwrap_or_else(|| Err(fail("ssf", "the poll failed")));
        }
        let generation = *self.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let result = self.poll_now();
        #[cfg(test)]
        self.hold_until_stop(generation);
        // The PEP's view of the stream follows the polls: down while they
        // fail (it polls its own policies instead), and what the stream
        // carries again once one succeeds. Reported under the lock `stop`
        // reports `Down` under, and only while the receiver is running in
        // the generation this poll began in, so a poll that finishes after
        // `stop` reports nothing.
        #[cfg(feature = "pep")]
        if let Some(pep) = &self.pep {
            let current = self.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.running.load(Ordering::SeqCst) && *current == generation {
                let state = if result.is_ok() { *self.pep_stream.lock().unwrap() } else { Some(crate::pep::EventStream::Down) };
                if let Some(state) = state {
                    pep.set_event_stream(state);
                }
            }
        }
        #[cfg(not(feature = "pep"))]
        let _ = generation;
        *flight.result.lock().unwrap() = Some(result.clone());
        *flight.done.lock().unwrap() = true;
        flight.cv.notify_all();
        {
            let mut slot = self.flight.lock().unwrap();
            if slot.as_ref().map(|one| Arc::ptr_eq(one, &flight)).unwrap_or(false) {
                *slot = None;
            }
        }
        result
    }

    /// For a test: waits, if `hold_next_poll` asked for it on this thread,
    /// until the generation the poll began in (`generation`) has ended.
    #[cfg(test)]
    fn hold_until_stop(&self, generation: u64) {
        let hold = {
            let mut slot = self.poll_hold.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.as_ref().map(|hold| hold.thread == thread::current().id()) != Some(true) {
                return;
            }
            slot.take()
        };
        let Some(hold) = hold else { return };
        *hold.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        hold.wake.notify_all();
        let mut current = self.generation.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while *current == generation {
            current = self.generation_changed.wait(current).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn poll_now(&self) -> Result<bool, Error> {
        let url = {
            let inner = self.inner.lock().unwrap();
            inner
                .stream
                .as_ref()
                .and_then(|stream| stream.get("delivery"))
                .and_then(|v| v.as_object())
                .and_then(|d| d.get("endpoint_url"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let (ack, set_errs) = {
            let mut inner = self.inner.lock().unwrap();
            let ack = std::mem::take(&mut inner.ack);
            let errs = std::mem::take(&mut inner.errs);
            (ack, errs)
        };
        let mut body = Map::new();
        body.insert("maxEvents".into(), Value::from(self.max_events));
        body.insert("returnImmediately".into(), Value::Bool(true));
        if !ack.is_empty() {
            body.insert("ack".into(), Value::Array(ack.iter().cloned().map(Value::String).collect()));
        }
        if !set_errs.is_empty() {
            body.insert("setErrs".into(), Value::Object(set_errs.clone()));
        }
        let (status, answer) = match self.call("POST", &url, Some(&Value::Object(body))) {
            Ok(pair) => pair,
            Err(err) => return Err(err),
        };
        if status != 200 {
            let mut inner = self.inner.lock().unwrap();
            let mut restored = ack;
            restored.append(&mut inner.ack);
            inner.ack = restored;
            for (key, value) in set_errs {
                inner.errs.entry(key).or_insert(value);
            }
            return Err(fail("ssf", format!("the poll answered {status}: {}", clip(&answer))));
        }
        let sets = answer.as_object().and_then(|doc| doc.get("sets")).and_then(|v| v.as_object()).cloned().unwrap_or_default();
        for (jti, token) in sets {
            let token = token.as_str().unwrap_or("").to_string();
            match self.handle(&jti, &token) {
                Ok(()) => self.inner.lock().unwrap().ack.push(jti),
                Err(err) => {
                    self.report(&format!("ssf: SET {jti} refused: {err}"));
                    let code = if err.code == "signature" { "invalid_key" } else { "invalid_request" };
                    let mut problem = Map::new();
                    problem.insert("err".into(), Value::String(code.into()));
                    problem.insert("description".into(), Value::String(err.message.clone()));
                    self.inner.lock().unwrap().errs.insert(jti, Value::Object(problem));
                }
            }
        }
        Ok(answer.as_object().and_then(|doc| doc.get("moreAvailable")).and_then(|v| v.as_bool()).unwrap_or(false))
    }

    fn handle(&self, jti: &str, token: &str) -> Result<(), Error> {
        let keys = {
            let receiver = self;
            let _ = receiver;
            jwks_of(self, false)?
        };
        let verified = match verify_compact(token, &keys) {
            Ok(value) => value,
            Err(err) => {
                let message = err.message.clone();
                if !(message.contains("publishes no") || message.contains("signing key") || message.contains("does not verify")) {
                    return Err(err);
                }
                let fresh = jwks_of(self, true)?;
                verify_compact(token, &fresh)?
            }
        };
        let header = verified.header;
        let payload = verified.payload;
        if let Some(typ) = header.get("typ").and_then(|v| v.as_str()) {
            if !typ.eq_ignore_ascii_case("secevent+jwt") {
                return Err(fail("validation", format!("the SET's typ is {typ}")));
            }
        }
        let issuer = {
            let inner = self.inner.lock().unwrap();
            inner.config.as_ref().and_then(|cfg| cfg.get("issuer")).and_then(|v| v.as_str()).unwrap_or("").to_string()
        };
        let token_iss = payload.get("iss").and_then(|v| v.as_str()).unwrap_or("");
        if token_iss != issuer {
            return Err(fail("validation", format!("the SET was issued by {token_iss}, not {issuer}")));
        }
        let want = {
            let inner = self.inner.lock().unwrap();
            inner.stream.as_ref().and_then(|stream| stream.get("aud")).cloned()
        };
        let want_list = stringish(want.as_ref());
        let aud_list = stringish(payload.get("aud"));
        if !want_list.is_empty() && !aud_list.iter().any(|one| want_list.iter().any(|item| item == one)) {
            return Err(fail("validation", format!("the SET is for {}, not this stream", aud_list.join(", "))));
        }
        if let Some(claimed) = payload.get("jti") {
            if !claimed.is_null() && claimed.as_str() != Some(jti) {
                return Err(fail("validation", "the SET's jti is not the one it was delivered under"));
            }
        }
        let events = payload.get("events").and_then(|v| v.as_object()).cloned().filter(|one| !one.is_empty()).ok_or_else(|| fail("validation", "the SET carries no events"))?;
        for (kind, body) in events {
            let sub_id = payload.get("sub_id").cloned().or_else(|| body.as_object().and_then(|one| one.get("subject")).cloned());
            let subject = subject_of(sub_id.as_ref().unwrap_or(&Value::Null), &issuer);
            let sessions = self.signed_in_by(self.sessions_for(&kind, &subject), payload.get("iat").and_then(crate::codec::as_f64));
            let ends = self.end_on.iter().any(|one| one == &kind) && !sessions.is_empty();
            let mut event = SignalEvent {
                event_type: kind.clone(),
                payload: if body.is_null() { Value::Object(Map::new()) } else { body },
                subject,
                jti: jti.to_string(),
                sessions: sessions.clone(),
                ended: ends,
                iat: payload.get("iat").and_then(crate::codec::as_f64),
                txn: payload.get("txn").and_then(|v| v.as_str()).map(|s| s.to_string()),
            };
            if ends {
                let before: Vec<_> = {
                    let inner = self.inner.lock().unwrap();
                    sessions.iter().map(|local_id| inner.index.marker(local_id)).collect()
                };
                let outcome = catch_unwind(AssertUnwindSafe(|| (self.on_end)(&sessions, &mut event)));
                if outcome.is_err() {
                    self.report(&format!("ssf: onEndSessions threw for {kind} (SET {jti} is still acknowledged)"));
                    event.ended = false;
                }
                if event.ended {
                    let gone: Vec<TrackedSession> = {
                        let mut inner = self.inner.lock().unwrap();
                        // A sign-in tracked again while the callback ran is
                        // a new one, and stays followed: each is taken only
                        // while it still carries the marker read before.
                        sessions.iter().zip(&before).filter_map(|(local_id, marker)| inner.index.take_if_marker(local_id, marker.as_deref()?)).collect()
                    };
                    // On the poll thread: Remove Subject for a person whose
                    // last sign-in the event ended.
                    for session in &gone {
                        self.subject_gone(session);
                    }
                }
            }
            let handlers = {
                let inner = self.inner.lock().unwrap();
                let mut list = inner.handlers.get(&kind).cloned().unwrap_or_default();
                if let Some(star) = inner.handlers.get("*") {
                    list.extend(star.iter().cloned());
                }
                list
            };
            for handler in handlers {
                if catch_unwind(AssertUnwindSafe(|| handler(&event))).is_err() {
                    self.report(&format!("ssf: a handler for {kind} threw (SET {jti} is still acknowledged)"));
                }
            }
        }
        Ok(())
    }

    fn sessions_for(&self, kind: &str, subject: &Map<String, Value>) -> Vec<String> {
        if kind == Events::VERIFICATION || kind == Events::STREAM_UPDATED {
            return Vec::new();
        }
        let mut inner = self.inner.lock().unwrap();
        let mut by_session = Vec::new();
        if let Some(idp) = subject.get("idp_session").and_then(|v| v.as_str()) {
            // The session an event names is a sign-on session at the provider, or a GNAP grant
            // (`gnap-grant:<id>`), which only the sign-ins holding that grant match.
            let grant = idp.strip_prefix(GRANT_SESSION_PREFIX).filter(|id| !id.is_empty());
            let mut found = inner.index.find("idp_session", idp);
            if let Some(id) = grant {
                for local_id in inner.index.find("grant", id) {
                    if !found.contains(&local_id) {
                        found.push(local_id);
                    }
                }
            }
            // Only CAEP session-revoked is about one session; every other
            // event naming `{user, session}` is about the whole account.
            if kind == Events::SESSION_REVOKED {
                return found;
            }
            by_session = found;
        }
        if let Some(person) = subject.get("person").and_then(|v| v.as_str()) {
            return inner.index.find("person", person);
        }
        if let Some(email) = subject.get("email").and_then(|v| v.as_str()) {
            let wanted = email.to_ascii_lowercase();
            return inner.index.find("email", &wanted);
        }
        // An account-wide event that names only a session: every sign-in of
        // the people who own a sign-in there, and that session's alone when
        // nobody does.
        let mut owners: Vec<String> = by_session.iter().filter_map(|local_id| inner.index.get(local_id)).filter_map(|session| session.person).filter(|person| !person.is_empty()).collect();
        owners.sort();
        owners.dedup();
        if owners.is_empty() {
            return by_session;
        }
        let mut out: Vec<String> = Vec::new();
        for person in &owners {
            out.extend(inner.index.find("person", person));
        }
        for local_id in by_session {
            if !out.contains(&local_id) {
                out.push(local_id);
            }
        }
        out
    }

    /// A SET ends only sign-ins at or before the earlier of its `iat` and
    /// its arrival plus a minute; a sign-in whose time is unknown counts as
    /// covered.
    fn signed_in_by(&self, sessions: Vec<String>, iat: Option<f64>) -> Vec<String> {
        let arrival = now_ms() as u64;
        let iat_ms = iat.filter(|at| at.is_finite() && *at > 0.0 && *at < (u64::MAX / 1000) as f64).map(|at| (at * 1000.0) as u64).unwrap_or(arrival);
        let cutoff = iat_ms.min(arrival).saturating_add(60_000);
        let inner = self.inner.lock().unwrap();
        sessions.into_iter().filter(|local_id| inner.index.created_at_ms(local_id).map_or(true, |at| at <= cutoff)).collect()
    }

    /// The subject a tracked sign-in is followed by, in the form `handle`
    /// matches events on: `iss_sub` with the transmitter's issuer when the
    /// person's subject identifier is known, else `email`. `None` without
    /// either, or before the transmitter's configuration is known.
    fn subject_of_session(&self, session: &TrackedSession) -> Option<Value> {
        let issuer = {
            let inner = self.inner.lock().unwrap();
            inner.config.as_ref().and_then(|cfg| cfg.get("issuer")).and_then(|v| v.as_str()).map(str::to_string)
        };
        if let Some(person) = session.person.as_deref().filter(|p| !p.is_empty()) {
            let issuer = issuer?;
            return Some(serde_json::json!({"format": "iss_sub", "iss": issuer, "sub": person}));
        }
        session.email.as_deref().filter(|e| !e.is_empty()).map(|email| serde_json::json!({"format": "email", "email": email.to_ascii_lowercase()}))
    }

    /// The endpoint (`add_subject_endpoint` or `remove_subject_endpoint`)
    /// and the stream id, once `start` knows both.
    fn subject_endpoint(&self, name: &str) -> Option<(String, String)> {
        let inner = self.inner.lock().unwrap();
        let endpoint = inner.config.as_ref()?.get(name)?.as_str()?.to_string();
        let stream_id = inner.stream.as_ref()?.get("stream_id")?.as_str()?.to_string();
        (!endpoint.is_empty()).then_some((endpoint, stream_id))
    }

    /// Add Subject for `session`'s person when a tracked sign-in of theirs
    /// remains and the transmitter has not accepted the subject yet.
    fn subject_added(&self, session: &TrackedSession) {
        self.reconcile_subject(session);
    }

    /// Remove Subject for `session`'s person when no tracked sign-in of
    /// theirs remains and the transmitter had accepted the subject.
    fn subject_gone(&self, session: &TrackedSession) {
        self.reconcile_subject(session);
    }

    /// Decides Add or Remove Subject for one person from the index as it is
    /// NOW, under that subject's own lock, and sends it. Every track and
    /// untrack calls this after changing the index, so whichever call runs
    /// last sees the final index: the transmitter ends with the subject
    /// exactly when a tracked sign-in of the person remains. Sent inline and
    /// unordered, a concurrent track and untrack of the same person could
    /// leave a signed-in person removed or a signed-out one added (#47).
    fn reconcile_subject(&self, session: &TrackedSession) {
        if !self.add_subjects {
            return;
        }
        let Some(subject) = self.subject_of_session(session) else { return };
        let key = subject.to_string();
        let lock = {
            let mut locks = self.subject_locks.lock().unwrap();
            locks.entry(key.clone()).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
        };
        {
            let _held = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let tracked = {
                let inner = self.inner.lock().unwrap();
                inner.index.all()
            };
            let wanted = tracked.iter().any(|other| self.subject_of_session(other).map(|s| s.to_string()).as_deref() == Some(key.as_str()));
            let added = self.inner.lock().unwrap().added.contains(&key);
            if wanted && !added {
                self.add_subject(subject, "a signed-in person");
            } else if !wanted && added {
                self.remove_subject(subject, &key);
            }
        }
        let mut locks = self.subject_locks.lock().unwrap();
        // Ours and the map's: nobody else is waiting on this subject.
        if locks.get(&key).map(|one| Arc::strong_count(one) == 2).unwrap_or(false) {
            locks.remove(&key);
        }
    }

    /// Add Subject for `subject` (`what` names it in a reported line, never
    /// its identifier), once: a subject the transmitter accepted is not sent
    /// again.
    fn add_subject(&self, subject: Value, what: &str) {
        let Some((endpoint, stream_id)) = self.subject_endpoint("add_subject_endpoint") else { return };
        let key = subject.to_string();
        if self.inner.lock().unwrap().added.contains(&key) {
            return;
        }
        let format = subject["format"].as_str().unwrap_or("").to_string();
        let body = serde_json::json!({"stream_id": stream_id, "subject": subject, "verified": true});
        match self.call("POST", &endpoint, Some(&body)) {
            Ok((200 | 201 | 204, _)) => {
                self.inner.lock().unwrap().added.insert(key);
            }
            // The person's identifier stays out of the line.
            Ok((status, parsed)) => self.report(&format!("ssf: Add Subject ({format}) for {what} on stream {stream_id} answered {status}: {}", clip(&parsed))),
            Err(err) => self.report(&format!("ssf: Add Subject ({format}) for {what} on stream {stream_id} failed: {err}")),
        }
    }

    fn remove_subject(&self, subject: Value, key: &str) {
        let Some((endpoint, stream_id)) = self.subject_endpoint("remove_subject_endpoint") else { return };
        if !self.inner.lock().unwrap().added.remove(key) {
            return;
        }
        let format = subject["format"].as_str().unwrap_or("").to_string();
        let body = serde_json::json!({"stream_id": stream_id, "subject": subject});
        match self.call("POST", &endpoint, Some(&body)) {
            Ok((200 | 204, _)) => {}
            Ok((status, parsed)) => self.report(&format!("ssf: Remove Subject ({format}) for a signed-out person on stream {stream_id} answered {status}: {}", clip(&parsed))),
            Err(err) => self.report(&format!("ssf: Remove Subject ({format}) for a signed-out person on stream {stream_id} failed: {err}")),
        }
    }

    /// One call to the transmitter. A 401 goes to `on_unauthorized`, and
    /// then the call is sent once more with headers asked for again, so a
    /// credential the application replaced in the hook is used at once.
    fn call(&self, method: &str, url: &str, body: Option<&Value>) -> Result<(u16, Value), Error> {
        let text = match body {
            Some(value) => Some(serde_json::to_string(value).map_err(|err| fail("ssf", err.to_string()))?),
            None => None,
        };
        let (status, parsed) = self.send_once(method, url, text.as_deref())?;
        if status != 401 {
            return Ok((status, parsed));
        }
        let Some(hook) = &self.on_unauthorized else { return Ok((status, parsed)) };
        if catch_unwind(AssertUnwindSafe(|| hook(method, url))).is_err() {
            self.report("ssf: the on_unauthorized hook panicked");
        }
        self.send_once(method, url, text.as_deref())
    }

    fn send_once(&self, method: &str, url: &str, text: Option<&str>) -> Result<(u16, Value), Error> {
        let mut headers = Vec::new();
        if let Some(func) = &self.headers {
            headers.extend(func(method, url, text));
        }
        if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("accept")) {
            headers.push(("accept".into(), "application/json".into()));
        }
        if text.is_some() && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
            headers.push(("content-type".into(), "application/json".into()));
        }
        let answer = http::send(url, method, &headers, text, &self.tls, "ssf")?;
        let parsed = if answer.body.is_empty() { Value::Null } else { serde_json::from_str(&answer.body).unwrap_or(Value::String(answer.body)) };
        Ok((answer.status, parsed))
    }
}

fn jwks_of(shared: &Shared, force: bool) -> Result<Vec<Map<String, Value>>, Error> {
    {
        let inner = shared.inner.lock().unwrap();
        if !force && !inner.keys.is_empty() && now_ms() - inner.keys_at < 3_600_000.0 {
            return Ok(inner.keys.clone());
        }
    }
    let uri = {
        let inner = shared.inner.lock().unwrap();
        inner.config.as_ref().and_then(|cfg| cfg.get("jwks_uri")).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let (status, doc) = shared.call("GET", &uri, None)?;
    let keys = doc.as_object().and_then(|one| one.get("keys")).and_then(|v| v.as_array()).cloned();
    if status != 200 || keys.is_none() {
        return Err(fail("ssf", format!("the transmitter's JWKS answered {status}")));
    }
    let parsed: Vec<Map<String, Value>> = keys.unwrap().into_iter().filter_map(|item| item.as_object().cloned()).collect();
    let mut inner = shared.inner.lock().unwrap();
    inner.keys = parsed.clone();
    inner.keys_at = now_ms();
    Ok(parsed)
}

fn stringish(value: Option<&Value>) -> Vec<String> {
    let Some(value) = value else { return Vec::new() };
    if let Some(list) = value.as_array() {
        return list.iter().map(|item| item.as_str().map(|s| s.to_string()).unwrap_or_else(|| item.to_string())).collect();
    }
    if value.is_null() {
        return Vec::new();
    }
    vec![value.as_str().map(|s| s.to_string()).unwrap_or_else(|| value.to_string())]
}

fn clip(value: &Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    text.chars().take(300).collect()
}

fn now_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

#[allow(dead_code)]
fn _anchors() {
    let _ = (CAEP, RISC, SSF, Instant::now());
}
