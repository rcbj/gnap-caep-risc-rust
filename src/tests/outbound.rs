// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! What this client signs: the GNAP key proofs (httpsig, jwsd, jws) with
//! every algorithm it offers, each verified by the crate's own verifier
//! (`src/sigalg.rs`).
//!
//! With `OUTBOUND_ARTIFACTS=<dir>` each proof is also written in the input
//! format of sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`),
//! which runs iya-sts's own verifiers over them. The post-quantum proofs
//! carry `known_defect` naming rcbj/iya-sts#2709: iya-sts refuses them
//! until it is fixed. CI cannot run that image; the PR records the result.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use super::MustErr;
use crate::codec::{b64std_decode, b64url, b64url_decode, sha256};
use crate::keys::{load_client_key_with, public_key_object, ClientKey, GNAP_PQ_PENDING};
use crate::proof::{attached_jws, detached_jws, sign_request};
use crate::joseprovider::verify_raw as verify_jwk;
use crate::sigsign::{test_key, SIGNING_ALGORITHMS};

const TARGET: &str = "https://as.example.test/gnap";

fn key_for(alg: &str, ed448: bool, proof: &str) -> ClientKey {
    let key = test_key(if ed448 { "Ed448" } else { alg });
    let pem = key.to_pkcs8_pem();
    let client = load_client_key_with(&pem, "", proof, alg).unwrap_or_else(|e| panic!("{alg}: {}", e.message));
    assert_eq!(client.alg, alg);
    client
}

fn cases() -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    for alg in SIGNING_ALGORITHMS {
        out.push((*alg, false));
        if *alg == "EdDSA" {
            out.push((*alg, true));
        }
    }
    out
}

fn name(alg: &str, ed448: bool) -> String {
    if ed448 { format!("{alg}-ed448") } else { alg.to_string() }
}

fn request_body(key: &ClientKey) -> String {
    let body = json!({"access_token": {"access": ["read"]}, "client": {"key": public_key_object(key).unwrap()}});
    serde_json::to_string(&body).unwrap()
}

fn write_artifact(file: &str, alg: &str, key: &ClientKey, mut value: Value) {
    let Some(dir) = std::env::var("OUTBOUND_ARTIFACTS").ok().filter(|v| !v.is_empty()) else { return };
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    value["kind"] = json!("gnap");
    value["alg"] = json!(alg);
    value["proof"] = json!(key.proof);
    value["method"] = json!("POST");
    value["target_uri"] = json!(TARGET);
    value["client_key"] = public_key_object(key).unwrap();
    if alg == "ES256K" {
        value["expect_by_mode"] = json!({"development": "accepted", "product": "refused"});
    } else {
        value["expect"] = json!("accepted");
    }
    if key.post_quantum() {
        value["known_defect"] = json!(format!("iya-sts cannot verify a post-quantum GNAP key proof yet ({GNAP_PQ_PENDING})"));
    }
    std::fs::write(dir.join(format!("{file}.json")), serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

/// The RFC 9421 signature base, rebuilt from the headers the client sent.
fn httpsig_base(headers: &HashMap<String, String>) -> (String, i64) {
    let input = headers["signature-input"].strip_prefix("sig1=").unwrap().to_string();
    let (covered, params) = input.split_once(')').unwrap();
    let mut lines = Vec::new();
    for component in covered.trim_start_matches('(').split(' ') {
        let component = component.trim_matches('"');
        let value = match component {
            "@method" => "POST".to_string(),
            "@target-uri" => TARGET.to_string(),
            other => headers[other].clone(),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {input}"));
    assert!(params.contains(";tag=\"gnap\""));
    assert!(!params.contains(";alg="), "iya-sts forbids the alg parameter");
    let created = params.split(";created=").nth(1).unwrap().split(';').next().unwrap().parse().unwrap();
    (lines.join("\n"), created)
}

#[test]
fn every_offered_algorithm_signs_an_httpsig_proof_that_verifies() {
    for (alg, ed448) in cases() {
        let key = key_for(alg, ed448, "httpsig");
        let body = request_body(&key);
        let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        let added = sign_request(&key, "POST", TARGET, &headers, Some(&body)).unwrap();
        headers.extend(added);
        let (base, created) = httpsig_base(&headers);
        let sig = headers["signature"].strip_prefix("sig1=:").unwrap().trim_end_matches(':').to_string();
        let sig = b64std_decode(&sig).unwrap();
        assert!(verify_jwk(&key.jwk, alg, base.as_bytes(), &sig), "{}", name(alg, ed448));
        assert!(!verify_jwk(&key.jwk, alg, b"other", &sig));
        headers.insert("host".into(), "as.example.test".into());
        write_artifact(&format!("httpsig--{}", name(alg, ed448)), alg, &key, json!({"now": created, "headers": headers, "body": body, "signature_base": base}));
    }
}

fn verify_compact(key: &ClientKey, alg: &str, token: &str, typ: &str) -> (Map<String, Value>, String) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Map<String, Value> = serde_json::from_slice(&b64url_decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], json!(alg));
    assert_eq!(header["kid"], json!(key.kid));
    assert_eq!(header["typ"], json!(typ));
    let sig = b64url_decode(parts[2]).unwrap();
    assert!(verify_jwk(&key.jwk, alg, format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig), "{alg} {typ}");
    (header, parts[1].to_string())
}

#[test]
fn every_offered_algorithm_signs_jwsd_and_jws_proofs_that_verify() {
    for (alg, ed448) in cases() {
        let key = key_for(alg, ed448, "jwsd");
        let body = request_body(&key);
        let detached = detached_jws(&key, "POST", TARGET, Some(&body), None).unwrap();
        let (header, payload) = verify_compact(&key, alg, &detached, "gnap-binding-jwsd");
        assert_eq!(payload, b64url(&sha256(body.as_bytes())));
        assert_eq!(header["uri"], TARGET);
        let headers = json!({"content-type": "application/json", "host": "as.example.test", "detached-jws": detached});
        write_artifact(&format!("jwsd--{}", name(alg, ed448)), alg, &key, json!({"now": header["created"], "headers": headers, "body": body}));

        let key = key_for(alg, ed448, "jws");
        let body = request_body(&key);
        let attached = attached_jws(&key, "POST", TARGET, &body, Some("tok")).unwrap();
        let (header, payload) = verify_compact(&key, alg, &attached, "gnap-binding-jws");
        assert_eq!(b64url_decode(&payload).unwrap(), body.as_bytes());
        assert_eq!(header["ath"], json!(b64url(&sha256(b"tok"))));
        let attached = attached_jws(&key, "POST", TARGET, &body, None).unwrap();
        let (header, _) = verify_compact(&key, alg, &attached, "gnap-binding-jws");
        let headers = json!({"content-type": "application/jose", "host": "as.example.test"});
        write_artifact(&format!("jws--{}", name(alg, ed448)), alg, &key, json!({"now": header["created"], "headers": headers, "body": attached}));
    }
}

#[test]
fn an_rsa_key_signs_every_rsa_algorithm_named_by_key_alg() {
    // Before #78 an RSA key always signed RS256: PS256-512 and RS384/512 were unreachable.
    let pem = test_key("PS512").to_pkcs8_pem();
    for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
        let key = load_client_key_with(&pem, "", "jwsd", alg).unwrap();
        assert_eq!(key.jwk["alg"], json!(alg));
        let token = detached_jws(&key, "GET", TARGET, None, None).unwrap();
        verify_compact(&key, alg, &token, "gnap-binding-jwsd");
    }
    assert_eq!(load_client_key_with(&pem, "", "jwsd", "").unwrap().alg, "RS256");
    let err = load_client_key_with(&pem, "", "jwsd", "ES256").must_err();
    assert!(err.message.contains("keyAlg"), "{}", err.message);
}

#[test]
fn the_key_decides_the_algorithm_and_wrong_keys_are_refused() {
    for (alg, curve) in [("ES256", "P-256"), ("ES384", "P-384"), ("ES512", "P-521"), ("ES256K", "secp256k1")] {
        let key = load_client_key_with(&test_key(alg).to_pkcs8_pem(), "", "httpsig", "").unwrap();
        assert_eq!(key.alg, alg);
        assert_eq!(key.jwk["crv"], json!(curve));
    }
    let ml = load_client_key_with(&test_key("ML-DSA-65").to_pkcs8_pem(), "", "httpsig", "").unwrap();
    assert_eq!(ml.alg, "ML-DSA-65");
    assert_eq!(ml.jwk["kty"], "AKP");
    assert!(ml.post_quantum());
    // X25519 (RFC 8410 OID 1.3.101.110) is a key-agreement key.
    let x25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIHBl0b3nM8pmCmZ8CKSfbKyQUp4nFTW0jBLMmz6uEFhc\n-----END PRIVATE KEY-----\n";
    let err = load_client_key_with(x25519, "", "httpsig", "").must_err();
    assert!(err.message.contains("key-agreement"), "{}", err.message);
    // A private JWK names its own kid.
    let mut jwk = test_key("ES384").private_jwk(Some("client-1"));
    jwk.insert("use".into(), json!("sig"));
    let key = load_client_key_with(&Value::Object(jwk).to_string(), "", "httpsig", "").unwrap();
    assert_eq!(key.kid, "client-1");
}

#[test]
fn key_alg_is_checked_at_resolve() {
    let doc = json!({"grantEndpoint": "https://sts.example/gnap", "application": "a", "privateKey": test_key("ES256").to_pkcs8_pem(), "keyAlg": "ML-DSA-99"});
    let err = crate::resolve(&doc, std::path::Path::new(".")).map(|_| ()).must_err();
    assert!(err.message.contains("keyAlg must be one of"), "{}", err.message);
    let doc = json!({"grantEndpoint": "https://sts.example/gnap", "application": "a", "privateKey": test_key("ES256").to_pkcs8_pem(), "keyProof": "jws", "keyAlg": "ES256"});
    let config = crate::resolve(&doc, std::path::Path::new(".")).map_err(|e| e.message).unwrap();
    assert_eq!(config.key.proof, "jws");
}
