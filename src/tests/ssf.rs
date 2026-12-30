// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use super::MustErr;
use crate::{subject_of, verify_compact, Events, ReceiverOpt, SignalEvent, SignalsReceiver, TrackedSession};
use base64::Engine;
use rsa::pkcs1v15::SigningKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use signature::{SignatureEncoding, Signer};
use std::collections::HashMap;
use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

pub(super) use super::stub_realm::read_http;
use std::time::Duration;

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub(super) fn rsa_key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap())
}

pub(super) fn other_key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap())
}

fn jwk(key: &RsaPrivateKey, kid: &str) -> Map<String, Value> {
    let mut doc = Map::new();
    doc.insert("kty".into(), json!("RSA"));
    doc.insert("n".into(), json!(b64url(&key.n().to_be_bytes_trimmed_vartime())));
    doc.insert("e".into(), json!(b64url(&key.e().to_be_bytes_trimmed_vartime())));
    doc.insert("kid".into(), json!(kid));
    doc.insert("alg".into(), json!("RS256"));
    doc.insert("use".into(), json!("sig"));
    doc
}

fn jws(payload: &Value, key: &RsaPrivateKey, header: Option<&str>) -> String {
    let header = header.unwrap_or(r#"{"alg":"RS256","kid":"k1","typ":"secevent+jwt"}"#);
    let h = b64url(header.as_bytes());
    let p = b64url(serde_json::to_string(payload).unwrap().as_bytes());
    let sig = SigningKey::<Sha256>::new(key.clone()).sign(format!("{h}.{p}").as_bytes()).to_vec();
    format!("{h}.{p}.{}", b64url(&sig))
}

pub(super) struct Tx {
    pub(super) base: String,
    queue: Map<String, Value>,
    acked: Vec<String>,
    errs: Map<String, Value>,
    pub(super) streams: Vec<Value>,
    pub(super) created: i64,
    authorization: String,
    /// The one Authorization value accepted; anything else is 401 (a token
    /// the transmitter no longer takes).
    pub(super) valid_token: String,
    /// Every PATCH body, and whether PATCH is refused (405).
    pub(super) patches: Vec<Value>,
    pub(super) refuse_patch: bool,
    /// When not 0, every poll is answered with this status (a transmitter down).
    pub(super) poll_status: u16,
    /// How many polls arrived, answered or failed.
    pub(super) polls: usize,
    /// Whether the metadata publishes add_subject_endpoint and
    /// remove_subject_endpoint, every Add/Remove Subject call ("add" or
    /// "remove", its body), and, when not 0, the status they are answered with.
    pub(super) subject_endpoints: bool,
    pub(super) subject_calls: Vec<(String, Value)>,
    pub(super) subject_status: u16,
    /// Milliseconds a Remove Subject call waits before it is recorded and
    /// answered: a transmitter whose answers take varying time.
    pub(super) remove_delay_ms: u64,
}

pub(super) fn start_transmitter() -> (thread::JoinHandle<()>, Arc<Mutex<Tx>>, String) {
    warm_keys();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let state = Arc::new(Mutex::new(Tx {
        base: base.clone(),
        queue: Map::new(),
        acked: Vec::new(),
        errs: Map::new(),
        streams: Vec::new(),
        created: 0,
        authorization: String::new(),
        valid_token: "GNAP app-token".into(),
        patches: Vec::new(),
        refuse_patch: false,
        poll_status: 0,
        polls: 0,
        subject_endpoints: false,
        subject_calls: Vec::new(),
        subject_status: 0,
        remove_delay_ms: 0,
    }));
    let shared = state.clone();
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut tcp) = stream else { continue };
            tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let shared = shared.clone();
            thread::spawn(move || {
                let Ok((method, path, headers, body)) = read_http(&mut tcp) else { return };
                if path == "/ssf/subjects:remove" {
                    let delay = shared.lock().unwrap().remove_delay_ms;
                    thread::sleep(Duration::from_millis(delay));
                }
                let response = handle(&shared, &method, &path, &headers, &body);
                let _ = tcp.write_all(response.as_bytes());
            });
        }
    });
    (handle, state, base)
}

fn handle(state: &Mutex<Tx>, method: &str, path: &str, headers: &HashMap<String, String>, body: &str) -> String {
    let mut tx = state.lock().unwrap();
    tx.authorization = headers.get("authorization").cloned().unwrap_or_default();
    if tx.authorization != tx.valid_token && path != "/.well-known/ssf-configuration" && !path.starts_with("/jwks") {
        return http(401, &json!({"error": "invalid_token"}).to_string());
    }
    let base = tx.base.clone();
    if path == "/.well-known/ssf-configuration" {
        let mut config = json!({
            "issuer": base,
            "jwks_uri": format!("{base}/jwks"),
            "configuration_endpoint": format!("{base}/ssf/stream"),
            "verification_endpoint": format!("{base}/ssf/verify"),
            "delivery_methods_supported": ["urn:ietf:rfc:8936"],
        });
        if tx.subject_endpoints {
            config["add_subject_endpoint"] = json!(format!("{base}/ssf/subjects:add"));
            config["remove_subject_endpoint"] = json!(format!("{base}/ssf/subjects:remove"));
        }
        return http(200, &config.to_string());
    }
    if (path == "/ssf/subjects:add" || path == "/ssf/subjects:remove") && method == "POST" {
        let kind = if path.ends_with("add") { "add" } else { "remove" };
        tx.subject_calls.push((kind.to_string(), serde_json::from_str(body).unwrap_or(Value::Null)));
        if tx.subject_status != 0 {
            return http(tx.subject_status, &json!({"error": "forbidden", "error_description": "no active session"}).to_string());
        }
        return if kind == "add" { http(200, "") } else { http_empty(204) };
    }
    if path == "/jwks" {
        return http(200, &json!({"keys": [jwk(rsa_key(), "k1")]}).to_string());
    }
    if path == "/ssf/stream" && method == "GET" {
        return http(200, &Value::Array(tx.streams.clone()).to_string());
    }
    if path == "/ssf/stream" && method == "PATCH" {
        let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        tx.patches.push(parsed.clone());
        if tx.refuse_patch {
            return http(405, &json!({"error": "method_not_allowed"}).to_string());
        }
        let Some(stream) = tx.streams.iter_mut().find(|item| item["stream_id"] == parsed["stream_id"]) else {
            return http(404, &json!({"error": "not_found"}).to_string());
        };
        if let Some(events) = parsed.get("events_requested") {
            stream["events_requested"] = events.clone();
            stream["events_delivered"] = events.clone();
        }
        // An answer without delivery: the receiver keeps the one it listed.
        let mut answer = stream.clone();
        answer.as_object_mut().unwrap().remove("delivery");
        return http(200, &answer.to_string());
    }
    if path == "/ssf/stream" && method == "POST" {
        let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        tx.created += 1;
        let id = tx.created;
        let events = parsed.get("events_requested").cloned().unwrap_or(Value::Array(Vec::new()));
        let stream = json!({
            "stream_id": format!("s{id}"),
            "iss": base,
            "aud": "my-app",
            "delivery": {"method": parsed["delivery"]["method"], "endpoint_url": format!("{base}/ssf/poll/s{id}")},
            "events_requested": events.clone(),
            "events_delivered": events,
        });
        tx.streams.push(stream.clone());
        return http(201, &stream.to_string());
    }
    if path == "/ssf/verify" {
        return http_empty(204);
    }
    if path.starts_with("/ssf/poll/") {
        tx.polls += 1;
        if tx.poll_status != 0 {
            return http(tx.poll_status, &json!({"error": "temporarily_unavailable"}).to_string());
        }
        let parsed: Value = serde_json::from_str(if body.is_empty() { "{}" } else { body }).unwrap_or(json!({}));
        if let Some(ack) = parsed.get("ack").and_then(|v| v.as_array()) {
            for jti in ack {
                if let Some(jti) = jti.as_str() {
                    tx.acked.push(jti.to_string());
                    tx.queue.remove(jti);
                }
            }
        }
        if let Some(errs) = parsed.get("setErrs").and_then(|v| v.as_object()) {
            for (jti, value) in errs {
                tx.errs.insert(jti.clone(), value.clone());
                tx.queue.remove(jti);
            }
        }
        let body = json!({"sets": tx.queue, "moreAvailable": false});
        return http(200, &body.to_string());
    }
    http(404, &json!({"error": "not_found"}).to_string())
}

pub(super) fn deliver(state: &Mutex<Tx>, kind: &str, sub_id: Value, extra: Value, key: &RsaPrivateKey, aud: Option<&str>, iss: Option<&str>) -> String {
    let mut tx = state.lock().unwrap();
    let jti = format!("jti-{}", tx.queue.len() + tx.acked.len() + 1);
    let base = tx.base.clone();
    let mut event = Map::new();
    event.insert("event_timestamp".into(), json!(1));
    // A test sets the SET's iat with `__iat` (seconds); it is now otherwise.
    let mut iat = json!(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    if let Some(extra) = extra.as_object() {
        for (key, value) in extra {
            if key == "__iat" {
                iat = value.clone();
            } else {
                event.insert(key.clone(), value.clone());
            }
        }
    }
    let token = jws(
        &json!({
            "iss": iss.unwrap_or(&base),
            "aud": aud.unwrap_or("my-app"),
            "jti": jti,
            "iat": iat,
            "sub_id": sub_id,
            "events": {kind: event},
        }),
        key,
        None,
    );
    tx.queue.insert(jti.clone(), Value::String(token));
    jti
}

pub(super) fn http(status: u16, body: &str) -> String {
    format!("HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

fn http_empty(status: u16) -> String {
    format!("HTTP/1.1 {status} No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
}

#[test]
fn verifies_a_set_and_refuses_another_key() {
    let keys = vec![jwk(rsa_key(), "k1")];
    let ok = verify_compact(&jws(&json!({"a": 1}), rsa_key(), None), &keys).unwrap();
    assert_eq!(ok.payload.get("a").and_then(|v| v.as_i64()), Some(1));
    let bad = verify_compact(&jws(&json!({"a": 1}), other_key(), None), &keys).must_err();
    assert!(bad.to_string().contains("does not verify"));
    let kid = verify_compact(&jws(&json!({"a": 1}), rsa_key(), Some(r#"{"alg":"RS256","kid":"nope"}"#)), &keys).must_err();
    assert!(kid.to_string().contains("kid nope"));
    let none = verify_compact(&jws(&json!({"a": 1}), rsa_key(), Some(r#"{"alg":"none"}"#)), &keys).must_err();
    assert!(none.to_string().contains("does not verify"));
}

#[test]
fn reads_subject_forms() {
    assert_eq!(Events::SESSION_REVOKED, "https://schemas.openid.net/secevent/caep/event-type/session-revoked");
    assert_eq!(Events::CREDENTIAL_COMPROMISE, "https://schemas.openid.net/secevent/risc/event-type/credential-compromise");
    let complex = subject_of(
        &json!({
            "format": "complex",
            "user": {"format": "iss_sub", "iss": "https://i", "sub": "urn:uuid:a"},
            "session": {"format": "opaque", "id": "S1"},
        }),
        "https://i",
    );
    assert_eq!(complex.get("person").and_then(|v| v.as_str()), Some("urn:uuid:a"));
    assert_eq!(complex.get("idp_session").and_then(|v| v.as_str()), Some("S1"));
    let other = subject_of(&json!({"format": "iss_sub", "iss": "https://other", "sub": "urn:uuid:a"}), "https://i");
    assert!(other.is_empty());
    let email = subject_of(&json!({"format": "email", "email": "A@x.com"}), "https://i");
    assert_eq!(email.get("email").and_then(|v| v.as_str()), Some("A@x.com"));
    let opaque = subject_of(&json!({"format": "opaque", "id": "urn:uuid:b"}), "https://i");
    assert_eq!(opaque.get("person").and_then(|v| v.as_str()), Some("urn:uuid:b"), "a bare opaque subject is the sub");
}

#[test]
fn polls_with_the_gnap_token_and_acknowledges() {
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let seen = Arc::new(Mutex::new(Vec::<SignalEvent>::new()));
    let signed = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    let ended_cb = ended.clone();
    let seen_cb = seen.clone();
    let signed_cb = signed.clone();
    let mut opt = ReceiverOpt::new(base, Arc::new(move |ids, _event| ended_cb.lock().unwrap().push(ids.to_vec())));
    opt.poll_interval_ms = 60_000;
    opt.headers = Some(Arc::new(move |method, url, body| {
        signed_cb.lock().unwrap().push((method.to_string(), url.to_string(), body.unwrap_or("").to_string()));
        vec![("authorization".into(), "GNAP app-token".into())]
    }));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.on("*", Arc::new(move |event| seen_cb.lock().unwrap().push(event.clone())));
    receiver.start().unwrap();
    receiver.stop();
    {
        let tx = state.lock().unwrap();
        assert_eq!(tx.created, 1);
        assert_eq!(tx.authorization, "GNAP app-token");
    }
    assert_eq!(receiver.stream().unwrap().get("stream_id").and_then(|v| v.as_str()), Some("s1"));
    let created = signed.lock().unwrap().iter().find(|item| item.0 == "POST" && item.1.ends_with("/ssf/stream")).cloned().unwrap();
    assert!(created.2.contains("\"delivery\""));

    receiver.track(TrackedSession { local_id: "L-a1".into(), person: Some("urn:uuid:alice".into()), email: Some("alice@example.com".into()), idp_session: Some("IDP-A1".into()), grant_id: None, expires_at: None });
    receiver.track(TrackedSession { local_id: "L-a2".into(), person: Some("urn:uuid:alice".into()), email: Some("alice@example.com".into()), idp_session: Some("IDP-A2".into()), grant_id: None, expires_at: None });
    receiver.track(TrackedSession { local_id: "L-b1".into(), person: Some("urn:uuid:bob".into()), email: Some("bob@example.com".into()), idp_session: Some("IDP-B1".into()), grant_id: None, expires_at: None });
    let iss = state.lock().unwrap().base.clone();
    let revoked = deliver(
        &state,
        Events::SESSION_REVOKED,
        json!({"format": "complex", "user": {"format": "iss_sub", "iss": iss, "sub": "urn:uuid:alice"}, "session": {"format": "opaque", "id": "IDP-A1"}}),
        json!({}),
        rsa_key(),
        None,
        None,
    );
    deliver(&state, Events::CREDENTIAL_CHANGE, json!({"format": "iss_sub", "iss": iss, "sub": "urn:uuid:bob"}), json!({"credential_type": "password"}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec![vec!["L-a1".to_string()]]);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].ended);
    assert_eq!(seen[1].event_type, Events::CREDENTIAL_CHANGE);
    assert!(!seen[1].ended);
    let poll = signed.lock().unwrap().iter().find(|item| item.1.contains("/ssf/poll/")).cloned().unwrap();
    assert_eq!(poll.0, "POST");
    assert!(poll.2.contains("maxEvents"));
    receiver.poll_once().unwrap();
    let acked = state.lock().unwrap().acked.clone();
    let rest: Vec<String> = acked.iter().filter(|item| *item != &revoked).cloned().collect();
    let mut expected = vec![revoked];
    expected.extend(rest);
    assert_eq!(acked, expected);
    let bad = deliver(&state, Events::ACCOUNT_DISABLED, json!({"format": "email", "email": "alice@example.com"}), json!({}), other_key(), None, None);
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    let err = state.lock().unwrap().errs.get(&bad).cloned().unwrap();
    assert_eq!(err.get("err").and_then(|v| v.as_str()), Some("invalid_key"));
    receiver.verify(Some("abc")).unwrap();
    receiver.stop();
}

/// iya-sts names a revoked GNAP grant's session `gnap-grant:<id>` in `session-revoked`. It
/// ends exactly the sign-ins holding that grant: not the person's other sign-ins, not anyone
/// else's, and nothing for a grant no sign-in holds.
#[test]
fn session_revoked_for_a_grant_ends_exactly_the_sign_ins_holding_it() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base, Arc::new(move |ids, _event| ended_cb.lock().unwrap().push(ids.to_vec())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    let alice = |local: &str, grant: &str| TrackedSession { local_id: local.into(), person: Some("urn:uuid:alice".into()), grant_id: Some(grant.into()), ..TrackedSession::default() };
    receiver.track(alice("L-a1", "g-1"));
    receiver.track(alice("L-a2", "g-2"));
    receiver.track(TrackedSession { local_id: "L-b1".into(), person: Some("urn:uuid:bob".into()), grant_id: Some("g-3".into()), ..TrackedSession::default() });
    let iss = state.lock().unwrap().base.clone();
    let revoked = |grant: &str| json!({"format": "complex", "user": {"format": "iss_sub", "iss": iss, "sub": "urn:uuid:alice"}, "session": {"format": "opaque", "id": format!("gnap-grant:{grant}")}});
    deliver(&state, Events::SESSION_REVOKED, revoked("g-1"), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec![vec!["L-a1".to_string()]], "only the sign-in holding g-1");
    deliver(&state, Events::SESSION_REVOKED, revoked("g-9"), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().len(), 1, "a grant no sign-in holds ends nothing, not the person's other sign-ins");
    let mut left: Vec<String> = receiver.tracked_sessions().into_iter().map(|one| one.local_id).collect();
    left.sort();
    assert_eq!(left, vec!["L-a2".to_string(), "L-b1".to_string()]);
    receiver.stop();
}

/// The stub's signing key is a 2048-bit RSA key made on first use, which
/// an unoptimised build under a parallel suite can take longer than the
/// receiver's 15 s HTTP timeout to make while a `start` waits on `/jwks`.
/// Made here first, in the test's own thread, it is ready before any request.
fn warm_keys() {
    let _ = (rsa_key(), other_key());
}

/// A receiver on the stub transmitter, its error lines collected.
fn subject_receiver(base: String, add_subjects: bool) -> (SignalsReceiver, Arc<Mutex<Vec<String>>>) {
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let errors_cb = errors.clone();
    let mut opt = ReceiverOpt::new(base, Arc::new(|_ids, _event| {}));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = add_subjects;
    opt.on_error = Some(Arc::new(move |line| errors_cb.lock().unwrap().push(line.to_string())));
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    (SignalsReceiver::new(opt).unwrap(), errors)
}

fn sign_in(local_id: &str, person: &str) -> TrackedSession {
    TrackedSession { local_id: local_id.into(), person: Some(person.into()), email: Some(format!("{person}@example.com")), idp_session: None, grant_id: None, expires_at: None }
}

fn calls(state: &Mutex<Tx>) -> Vec<(String, String)> {
    state.lock().unwrap().subject_calls.iter().map(|(kind, body)| (kind.clone(), body["subject"]["sub"].as_str().unwrap_or("").to_string())).collect()
}

#[test]
fn a_persons_subject_is_added_at_the_first_sign_in_and_removed_after_the_last() {
    let (_server, state, base) = start_transmitter();
    state.lock().unwrap().subject_endpoints = true;
    let (receiver, errors) = subject_receiver(base.clone(), true);
    // Tracked before start: added by start, once the stream is known.
    receiver.track(sign_in("g1", "alice"));
    assert!(calls(&state).is_empty(), "no stream yet");
    receiver.start().unwrap();
    assert_eq!(calls(&state), vec![("add".to_string(), "alice".to_string())]);
    let body = state.lock().unwrap().subject_calls[0].1.clone();
    assert_eq!(body, json!({"stream_id": "s1", "subject": {"format": "iss_sub", "iss": base, "sub": "alice"}, "verified": true}), "the form events are matched in, as stream management authenticates");
    assert_eq!(state.lock().unwrap().authorization, "GNAP app-token");
    // A second sign-in of alice adds nothing; bob's is added.
    receiver.track(sign_in("g2", "alice"));
    receiver.track(sign_in("g3", "bob"));
    assert_eq!(calls(&state).len(), 2);
    // Re-tracking a sign-in (its grant rotated) neither adds nor removes.
    receiver.track(sign_in("g1", "alice"));
    assert_eq!(calls(&state).len(), 2);
    // Alice's first sign-out: another remains, so she stays.
    receiver.untrack("g1");
    assert_eq!(calls(&state).len(), 2);
    receiver.untrack("g2");
    assert_eq!(calls(&state)[2], ("remove".to_string(), "alice".to_string()));
    assert_eq!(state.lock().unwrap().subject_calls[2].1, json!({"stream_id": "s1", "subject": {"format": "iss_sub", "iss": base, "sub": "alice"}}));
    receiver.untrack("g2");
    receiver.untrack("nobody");
    assert_eq!(calls(&state).len(), 3, "a sign-in already gone removes nothing again");
    // An event that ends bob's last sign-in removes him, on the poll.
    deliver(&state, Events::SESSION_REVOKED, json!({"format": "iss_sub", "iss": base, "sub": "bob"}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(calls(&state)[3], ("remove".to_string(), "bob".to_string()));
    assert!(errors.lock().unwrap().is_empty(), "{:?}", errors.lock().unwrap());
    receiver.stop();
}

#[test]
fn a_refused_add_is_reported_once_and_fails_nothing() {
    let (_server, state, base) = start_transmitter();
    {
        let mut tx = state.lock().unwrap();
        tx.subject_endpoints = true;
        tx.subject_status = 403;
    }
    let (receiver, errors) = subject_receiver(base, true);
    receiver.start().unwrap();
    receiver.track(sign_in("g1", "carol"));
    assert_eq!(calls(&state), vec![("add".to_string(), "carol".to_string())], "asked once, not retried");
    let lines = errors.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("Add Subject (iss_sub)") && lines[0].contains("answered 403"), "{lines:?}");
    assert!(!lines[0].contains("carol"), "the person's identifier stays out of the line: {lines:?}");
    // Never accepted, so never removed.
    receiver.untrack("g1");
    assert_eq!(calls(&state).len(), 1);
    // A transmitter that is down: reported, and tracking goes on.
    state.lock().unwrap().subject_status = 503;
    receiver.track(sign_in("g2", "dave"));
    assert_eq!(errors.lock().unwrap().len(), 2);
    receiver.stop();
}

#[test]
fn no_subject_calls_without_the_endpoints_or_with_the_switch_off() {
    // The transmitter publishes no add_subject_endpoint.
    let (_server, state, base) = start_transmitter();
    let (receiver, errors) = subject_receiver(base, true);
    receiver.start().unwrap();
    receiver.track(sign_in("g1", "erin"));
    receiver.untrack("g1");
    assert!(calls(&state).is_empty());
    assert!(errors.lock().unwrap().is_empty());
    receiver.stop();
    // ssf.addSubjects false: the endpoints are there and unused.
    let (_server, state, base) = start_transmitter();
    state.lock().unwrap().subject_endpoints = true;
    let (receiver, _errors) = subject_receiver(base, false);
    receiver.track(sign_in("g1", "frank"));
    receiver.start().unwrap();
    receiver.track(sign_in("g2", "grace"));
    receiver.untrack("g1");
    receiver.untrack("g2");
    assert!(calls(&state).is_empty());
    receiver.stop();
}

// ---- Concurrency: start and stop, track and untrack, revocation per person (#47) ----

/// Runs `n` threads released together by a barrier and answers their results.
fn together<T: Send + 'static>(n: usize, work: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let work = Arc::new(work);
    let handles: Vec<_> = (0..n)
        .map(|i| {
            let (barrier, work) = (barrier.clone(), work.clone());
            thread::spawn(move || {
                barrier.wait();
                work(i)
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

/// Regression (#47): `start` read `running` with no compare-and-swap, so concurrent starts
/// each created or found a stream and each spawned a poll thread. They now start one.
#[test]
fn concurrency_concurrent_starts_start_one_receiver() {
    warm_keys();
    for round in 0..20 {
        let (_server, state, base) = start_transmitter();
        let (receiver, _errors) = subject_receiver(base, false);
        let r = receiver.clone();
        let results = together(6, move |_| r.start().is_ok());
        assert!(results.iter().all(|ok| *ok), "round {round}: {results:?}");
        assert_eq!(state.lock().unwrap().created, 1, "round {round}: one stream");
        receiver.stop();
    }
}

/// Poll versus stop: polls from other threads while `stop` runs; once `stop` returns, no poll
/// thread is left, so the transmitter sees no further poll from the background.
#[test]
fn concurrency_poll_versus_stop_leaves_no_poll_thread() {
    warm_keys();
    for round in 0..4 {
        let (_server, state, base) = start_transmitter();
        let mut opt = ReceiverOpt::new(base, Arc::new(|_ids, _event| {}));
        opt.poll_interval_ms = 5;
        opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
        let receiver = SignalsReceiver::new(opt).unwrap();
        receiver.start().unwrap();
        let r = receiver.clone();
        together(5, move |i| {
            if i == 0 {
                thread::sleep(Duration::from_millis(20));
                r.stop();
            } else {
                for _ in 0..5 {
                    let _ = r.poll_once();
                }
            }
        });
        receiver.stop();
        let before = state.lock().unwrap().polls;
        thread::sleep(Duration::from_millis(60));
        assert_eq!(state.lock().unwrap().polls, before, "round {round}: a poll thread outlived stop");
    }
}

/// The last call the transmitter saw for `person`: "add", "remove" or "".
fn last_for(state: &Mutex<Tx>, person: &str) -> String {
    calls(state).into_iter().filter(|(_, who)| who == person).map(|(kind, _)| kind).last().unwrap_or_default()
}

/// Regression (#47): Add and Remove Subject were decided and sent inline, unordered. A sign-in
/// and the sign-out of the person's previous sign-in, at once, could leave a signed-in person
/// removed at the transmitter. Each round ends with alice signed in, so the transmitter must
/// end each round following her.
#[test]
fn concurrency_track_and_untrack_of_one_person_keep_the_subscription_right() {
    let (_server, state, base) = start_transmitter();
    {
        let mut tx = state.lock().unwrap();
        tx.subject_endpoints = true;
        // A Remove Subject sent first can arrive after an Add sent later.
        tx.remove_delay_ms = 15;
    }
    let (receiver, errors) = subject_receiver(base, true);
    receiver.start().unwrap();
    receiver.track(sign_in("a-0", "alice"));
    for round in 1..80 {
        let r = receiver.clone();
        together(2, move |i| {
            if i == 0 {
                r.track(sign_in(&format!("a-{round}"), "alice"));
            } else {
                r.untrack(&format!("a-{}", round - 1));
            }
        });
        assert_eq!(last_for(&state, "alice"), "add", "round {round}: alice is signed in and must be followed");
    }
    // Her last sign-out removes her, once.
    receiver.untrack("a-79");
    assert_eq!(last_for(&state, "alice"), "remove");
    assert!(errors.lock().unwrap().is_empty(), "{:?}", errors.lock().unwrap());
    receiver.stop();
}

/// Many people signing in and out at once on one receiver: every call alternates add and
/// remove per person, and the transmitter ends following exactly those still signed in.
#[test]
fn concurrency_many_people_tracked_and_untracked_at_once() {
    let (_server, state, base) = start_transmitter();
    {
        let mut tx = state.lock().unwrap();
        tx.subject_endpoints = true;
        tx.remove_delay_ms = 3;
    }
    let (receiver, _errors) = subject_receiver(base, true);
    receiver.start().unwrap();
    let r = receiver.clone();
    together(8, move |i| {
        let person = format!("p{i}");
        for j in 0..10 {
            r.track(sign_in(&format!("{person}-{j}"), &person));
            r.track(sign_in(&format!("{person}-{j}-b"), &person));
            r.untrack(&format!("{person}-{j}"));
            if j < 9 {
                r.untrack(&format!("{person}-{j}-b"));
            }
        }
    });
    for i in 0..8 {
        let person = format!("p{i}");
        let kinds: Vec<String> = calls(&state).into_iter().filter(|(_, who)| *who == person).map(|(kind, _)| kind).collect();
        for pair in kinds.windows(2) {
            assert_ne!(pair[0], pair[1], "{person}: {kinds:?}");
        }
        assert_eq!(kinds.last().map(String::as_str), Some("add"), "{person} is still signed in");
    }
    receiver.stop();
}

/// A session-revoked about A, with A and B signed in (twice each), ends A's sessions only,
/// while other people sign in and out on other threads.
#[test]
fn concurrency_a_revocation_for_one_person_ends_only_theirs() {
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base.clone(), Arc::new(move |ids, _event| ended_cb.lock().unwrap().extend(ids.iter().cloned())));
    opt.poll_interval_ms = 60_000;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    for (local, person) in [("A-1", "alice"), ("A-2", "alice"), ("B-1", "bob"), ("B-2", "bob")] {
        receiver.track(sign_in(local, person));
    }
    deliver(&state, Events::SESSION_REVOKED, json!({"format": "iss_sub", "iss": base, "sub": "alice"}), json!({}), rsa_key(), None, None);
    let r = receiver.clone();
    together(5, move |i| {
        if i == 0 {
            r.poll_once().unwrap();
        } else {
            for j in 0..20 {
                let local = format!("other-{i}-{j}");
                r.track(sign_in(&local, &format!("other-{i}")));
                r.untrack(&local);
            }
        }
    });
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["A-1".to_string(), "A-2".to_string()]);
    // Bob's sessions are still tracked: an event about him ends exactly them.
    deliver(&state, Events::SESSION_REVOKED, json!({"format": "iss_sub", "iss": base, "sub": "bob"}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["A-1".to_string(), "A-2".to_string(), "B-1".to_string(), "B-2".to_string()]);
    receiver.stop();
}

/// The application's own grant, as a GNAP demo caches it: one token until the
/// `on_unauthorized` hook drops it, then a new one (#86).
struct GrantCache {
    current: Mutex<Option<String>>,
    issued: Mutex<usize>,
}

impl GrantCache {
    fn headers(&self) -> Vec<(String, String)> {
        let mut current = self.current.lock().unwrap();
        if current.is_none() {
            let mut issued = self.issued.lock().unwrap();
            *issued += 1;
            *current = Some(format!("GNAP grant-{issued}"));
        }
        vec![("authorization".into(), current.clone().unwrap())]
    }
}

#[test]
fn a_401_goes_to_on_unauthorized_and_the_poll_succeeds_with_a_new_grant() {
    let (_server, state, base) = start_transmitter();
    state.lock().unwrap().valid_token = "GNAP grant-1".into();
    let cache = Arc::new(GrantCache { current: Mutex::new(None), issued: Mutex::new(0) });
    let told = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ended = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base, Arc::new(move |ids, _event| ended_cb.lock().unwrap().push(ids.to_vec())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    let headers_cache = cache.clone();
    opt.set_headers(move |_m, _u, _b| headers_cache.headers());
    let hook_cache = cache.clone();
    let hook_told = told.clone();
    opt.set_on_unauthorized(move |method, url| {
        hook_told.lock().unwrap().push((method.to_string(), url.to_string()));
        *hook_cache.current.lock().unwrap() = None;
    });
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    receiver.stop();
    receiver.track(TrackedSession { local_id: "L-a1".into(), person: Some("urn:uuid:alice".into()), email: None, idp_session: Some("IDP-A1".into()), grant_id: None, expires_at: None });
    assert_eq!(*cache.issued.lock().unwrap(), 1);
    assert!(told.lock().unwrap().is_empty());

    // The transmitter stops taking grant-1 (its grant was finalized) and will take only a new one.
    let iss = {
        let mut tx = state.lock().unwrap();
        tx.valid_token = "GNAP grant-2".into();
        tx.base.clone()
    };
    deliver(
        &state,
        Events::SESSION_REVOKED,
        json!({"format": "complex", "user": {"format": "iss_sub", "iss": iss, "sub": "urn:uuid:alice"}, "session": {"format": "opaque", "id": "IDP-A1"}}),
        json!({}),
        rsa_key(),
        None,
        None,
    );
    let polls_before = state.lock().unwrap().polls;
    receiver.poll_once().unwrap();
    let told = told.lock().unwrap().clone();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, "POST");
    assert!(told[0].1.contains("/ssf/poll/"), "{told:?}");
    assert_eq!(*cache.issued.lock().unwrap(), 2);
    // The stub counts a poll only once its Authorization passed, so the refused one is not counted.
    assert_eq!(state.lock().unwrap().polls, polls_before + 1, "one poll answered, with the new grant");
    assert_eq!(state.lock().unwrap().authorization, "GNAP grant-2");
    assert_eq!(ended.lock().unwrap().clone(), vec![vec!["L-a1".to_string()]]);
    receiver.poll_once().unwrap();
    assert_eq!(*cache.issued.lock().unwrap(), 2, "the new grant is kept");
}

#[test]
fn without_on_unauthorized_a_401_is_a_failed_poll() {
    let (_server, state, base) = start_transmitter();
    let mut opt = ReceiverOpt::new(base, Arc::new(|_ids, _event| {}));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    receiver.stop();
    state.lock().unwrap().valid_token = "GNAP another".into();
    let err = receiver.poll_once().must_err();
    assert!(err.to_string().contains("401"), "{err}");
}

/// Every event of `default_ending_events` ends exactly the sign-ins of the
/// person it names (#90), an event that is not on the list ends nothing, and
/// one an application adds to `end_on` ends that person's sign-ins too.
#[test]
fn each_revoking_event_ends_exactly_the_persons_sign_ins() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base.clone(), Arc::new(move |ids, _event| ended_cb.lock().unwrap().extend(ids.iter().cloned())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    for (n, kind) in crate::default_ending_events().iter().enumerate() {
        let person = format!("person-{n}");
        receiver.track(sign_in(&format!("{person}-1"), &person));
        receiver.track(sign_in(&format!("{person}-2"), &person));
        receiver.track(sign_in(&format!("bystander-{n}"), &format!("bystander-{n}")));
        ended.lock().unwrap().clear();
        deliver(&state, kind, json!({"format": "iss_sub", "iss": base, "sub": person}), json!({}), rsa_key(), None, None);
        receiver.poll_once().unwrap();
        let mut gone = ended.lock().unwrap().clone();
        gone.sort();
        assert_eq!(gone, vec![format!("{person}-1"), format!("{person}-2")], "{kind}");
    }
    ended.lock().unwrap().clear();
    receiver.track(sign_in("kept-1", "kept"));
    deliver(&state, Events::ASSURANCE_LEVEL_CHANGE, json!({"format": "iss_sub", "iss": base, "sub": "kept"}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty());
    assert!(receiver.tracked_sessions().iter().any(|one| one.local_id == "kept-1"));
    receiver.stop();
    assert!(!crate::default_ending_events().contains(&Events::CREDENTIAL_CHANGE.to_string()), "the default list is unchanged");
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base.clone(), Arc::new(move |ids, _event| ended_cb.lock().unwrap().extend(ids.iter().cloned())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let mut end_on = crate::default_ending_events();
    end_on.extend([Events::CREDENTIAL_CHANGE, Events::TOKEN_CLAIMS_CHANGE, Events::IDENTIFIER_CHANGED].map(str::to_string));
    opt.end_on = Some(end_on);
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    receiver.track(sign_in("opted-1", "opted"));
    deliver(&state, Events::CREDENTIAL_CHANGE, json!({"format": "iss_sub", "iss": base, "sub": "opted"}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["opted-1".to_string()]);
    receiver.stop();
}

/// An account-wide event that names `{user, session}` ends every sign-in of
/// the person; only CAEP session-revoked is narrowed to the session.
fn ending_receiver(base: &str, ended: Arc<Mutex<Vec<String>>>) -> SignalsReceiver {
    let mut opt = ReceiverOpt::new(base.to_string(), Arc::new(move |ids, _event| ended.lock().unwrap().extend(ids.iter().cloned())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    receiver
}

#[test]
fn an_account_wide_event_naming_only_a_session_ends_every_sign_in_of_its_owners() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let receiver = ending_receiver(&base, ended.clone());
    let at = |local: &str, who: &str, idp: &str| TrackedSession { idp_session: Some(idp.into()), ..sign_in(local, who) };
    receiver.track(at("w-1", "wendy", "IDP-W1"));
    receiver.track(at("w-2", "wendy", "IDP-W2"));
    receiver.track(at("x-1", "xavier", "IDP-X1"));
    deliver(&state, Events::ACCOUNT_DISABLED, json!({"format": "complex", "session": {"format": "opaque", "id": "IDP-W1"}}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["w-1".to_string(), "w-2".to_string()], "every sign-in of the person who owns it");
    ended.lock().unwrap().clear();
    receiver.track(at("x-2", "xavier", "IDP-X2"));
    deliver(&state, Events::SESSION_REVOKED, json!({"format": "complex", "session": {"format": "opaque", "id": "IDP-X1"}}), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["x-1".to_string()], "session-revoked narrows to the session");
    receiver.stop();
}

#[test]
fn a_late_set_ends_only_sign_ins_by_its_iat_plus_a_minute() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let receiver = ending_receiver(&base, ended.clone());
    receiver.track(sign_in("y-1", "yara"));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let subject = json!({"format": "iss_sub", "iss": base, "sub": "yara"});
    deliver(&state, Events::ACCOUNT_DISABLED, subject.clone(), json!({"__iat": now - 120}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty(), "signed in 120 s after the iat: kept");
    receiver.track(sign_in("y-1", "yara"));
    deliver(&state, Events::ACCOUNT_DISABLED, subject, json!({"__iat": now - 30}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["y-1".to_string()], "30 s after the iat: ended, and a re-track keeps the sign-in time");
    ended.lock().unwrap().clear();
    receiver.track(sign_in("y-2", "yara"));
    deliver(&state, Events::ACCOUNT_DISABLED, json!({"format": "iss_sub", "iss": base, "sub": "yara"}), json!({"__iat": 1e300}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["y-2".to_string()], "an iat that is not a valid time is the arrival");
    receiver.stop();
}

#[test]
fn a_sign_in_tracked_again_while_the_callback_runs_stays_followed() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let slot: Arc<Mutex<Option<SignalsReceiver>>> = Arc::new(Mutex::new(None));
    let (ended_cb, slot_cb) = (ended.clone(), slot.clone());
    let mut opt = ReceiverOpt::new(base.to_string(), Arc::new(move |ids: &[String], _event: &mut SignalEvent| {
        let first = ended_cb.lock().unwrap().is_empty();
        ended_cb.lock().unwrap().extend(ids.iter().cloned());
        // The person signs in again under the same local id meanwhile.
        if first {
            if let Some(receiver) = slot_cb.lock().unwrap().as_ref() {
                receiver.track(sign_in("z-1", "zed"));
            }
        }
    }));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    *slot.lock().unwrap() = Some(receiver.clone());
    receiver.track(sign_in("z-1", "zed"));
    receiver.track(sign_in("z-2", "zed"));
    let subject = json!({"format": "iss_sub", "iss": base, "sub": "zed"});
    deliver(&state, Events::ACCOUNT_DISABLED, subject.clone(), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    ended.lock().unwrap().clear();
    deliver(&state, Events::ACCOUNT_DISABLED, subject, json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["z-1".to_string()], "the re-tracked sign-in is still followed; the other was forgotten");
    slot.lock().unwrap().take();
    receiver.stop();
}

#[test]
fn a_signal_event_never_prints_the_sessions_it_ended() {
    let event = SignalEvent { event_type: "e".into(), payload: json!({}), subject: serde_json::Map::from_iter([("person".to_string(), json!("secret-sub"))]), jti: "j1".into(), sessions: vec!["local-session-1".into()], ended: true, iat: None, txn: None };
    let printed = format!("{event:?}");
    assert!(!printed.contains("local-session-1") && !printed.contains("secret-sub"), "{printed}");
    assert!(printed.contains("1 redacted") && printed.contains("person"), "{printed}");
}

#[test]
fn an_account_wide_event_naming_a_session_ends_every_sign_in_of_the_person() {
    warm_keys();
    let (_server, state, base) = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let ended_cb = ended.clone();
    let mut opt = ReceiverOpt::new(base.clone(), Arc::new(move |ids, _event| ended_cb.lock().unwrap().extend(ids.iter().cloned())));
    opt.poll_interval_ms = 60_000;
    opt.add_subjects = false;
    opt.headers = Some(Arc::new(|_m, _u, _b| vec![("authorization".into(), "GNAP app-token".into())]));
    let receiver = SignalsReceiver::new(opt).unwrap();
    receiver.start().unwrap();
    let at = |local: &str, idp: &str| TrackedSession { idp_session: Some(idp.into()), ..sign_in(local, "hank") };
    receiver.track(at("h-1", "IDP-1"));
    receiver.track(at("h-2", "IDP-2"));
    let subject = json!({"format": "complex", "user": {"format": "iss_sub", "iss": base, "sub": "hank"}, "session": {"format": "opaque", "id": "IDP-1"}});
    deliver(&state, Events::SESSION_REVOKED, subject.clone(), json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["h-1".to_string()], "session-revoked: the one session");
    receiver.track(at("h-1", "IDP-1"));
    ended.lock().unwrap().clear();
    deliver(&state, Events::ACCOUNT_DISABLED, subject, json!({}), rsa_key(), None, None);
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["h-1".to_string(), "h-2".to_string()], "account-disabled: every sign-in");
    receiver.stop();
}
