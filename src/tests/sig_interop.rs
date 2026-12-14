// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Every signature iya-sts can put on a Security Event Token or an ID Token
//! assertion, through `verify_compact`: the vectors in `sig_interop/`
//! (see its README) and the allow-list `JWS_ALGORITHMS`.

use super::MustErr;
use crate::{verify_compact, JWS_ALGORITHMS};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop")
}

fn load(file: &str) -> Value {
    let text = std::fs::read_to_string(dir().join(file)).unwrap_or_else(|err| panic!("{file}: {err}"));
    serde_json::from_str(&text).unwrap()
}

/// The JWS vectors of `index.json`: (file, alg, expected valid).
fn jws_vectors() -> Vec<(String, String, bool)> {
    let index = load("index.json");
    let list = index["vectors"].as_array().unwrap();
    let out: Vec<(String, String, bool)> = list
        .iter()
        .filter(|one| one["kind"] == "jws")
        .map(|one| (one["file"].as_str().unwrap().to_string(), one["alg"].as_str().unwrap().to_string(), one["expect"] == "valid"))
        .collect();
    assert!(out.len() >= 140, "the index lists {} JWS vectors", out.len());
    out
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

#[test]
fn every_asymmetric_vector_gets_its_expected_verdict() {
    let mut checked = 0;
    for (file, alg, valid) in jws_vectors() {
        if alg.starts_with("HS") {
            continue;
        }
        let vector = load(&file);
        let token = vector["token"].as_str().unwrap();
        let result = verify_compact(token, &keys_of(&vector));
        if valid {
            let verified = result.unwrap_or_else(|err| panic!("{file} must verify: {err}"));
            assert_eq!(Value::Object(verified.payload), vector["payload"], "{file}");
            assert_eq!(verified.header.get("alg").and_then(|v| v.as_str()), Some(alg.as_str()), "{file}");
        } else {
            let err = result.must_err();
            assert_eq!(err.code, "signature", "{file}: {err}");
            assert!(err.to_string().contains("does not verify"), "{file}: {err}");
        }
        checked += 1;
    }
    assert!(checked >= 120, "{checked}");
}

#[test]
fn hmac_is_refused_because_no_client_secret_signs_what_gnap_receives() {
    for (file, alg, _) in jws_vectors().into_iter().filter(|(_, alg, _)| alg.starts_with("HS")) {
        let vector = load(&file);
        let err = verify_compact(vector["token"].as_str().unwrap(), &keys_of(&vector)).must_err();
        assert_eq!(err.code, "signature");
        assert!(err.to_string().contains(&format!("signed with {alg}, which this client does not verify")), "{file}: {err}");
    }
}

/// `Ed25519` as a JWS `alg` has no iya-sts vector (iya-sts uses RFC 9864
/// names only in COSE), so this signs one.
fn ed25519_named_token() -> (String, Vec<Map<String, Value>>) {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let header = b64url(br#"{"alg":"Ed25519","kid":"ed","typ":"secevent+jwt"}"#);
    let payload = b64url(br#"{"iss":"https://sts.example.test"}"#);
    let input = format!("{header}.{payload}");
    let token = format!("{input}.{}", b64url(&key.sign(input.as_bytes()).to_bytes()));
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "use": "sig", "x": b64url(key.verifying_key().as_bytes())});
    (token, vec![jwk.as_object().unwrap().clone()])
}

#[test]
fn every_listed_algorithm_has_a_vector_that_verifies() {
    let vectors = jws_vectors();
    for alg in JWS_ALGORITHMS {
        if *alg == "Ed25519" {
            let (token, keys) = ed25519_named_token();
            verify_compact(&token, &keys).unwrap();
            continue;
        }
        let passing = vectors.iter().filter(|(_, one, valid)| one == alg && *valid).filter(|(file, _, _)| {
            let vector = load(file);
            verify_compact(vector["token"].as_str().unwrap(), &keys_of(&vector)).is_ok()
        });
        assert!(passing.count() > 0, "{alg} is listed but no vector verifies");
    }
    for alg in ["HS256", "none", "Ed448", "ESP256"] {
        assert!(!JWS_ALGORITHMS.contains(&alg), "{alg}");
    }
}

#[test]
fn eddsa_runs_the_curve_the_key_names() {
    for curve in ["ed25519", "ed448"] {
        let vector = load(&format!("jws/EdDSA-{curve}.json"));
        let token = vector["token"].as_str().unwrap();
        let mut keys = keys_of(&vector);
        verify_compact(token, &keys).unwrap();
        // The same octets under the other curve's name never verify.
        let other = if curve == "ed25519" { "Ed448" } else { "Ed25519" };
        keys[0].insert("crv".into(), json!(other));
        assert!(verify_compact(token, &keys).must_err().to_string().contains("does not verify"), "{curve}");
    }
}

#[test]
fn an_akp_key_bound_to_another_algorithm_is_not_used() {
    let vector = load("jws/ML-DSA-44.json");
    let token = vector["token"].as_str().unwrap();
    let mut keys = keys_of(&vector);
    keys[0].insert("alg".into(), json!("ML-DSA-65"));
    verify_compact(token, &keys).must_err();
    keys[0].remove("alg");
    // RFC 9964: an AKP key's alg is required.
    verify_compact(token, &keys).must_err();
}

#[test]
fn composite_message_representatives_match_the_signer() {
    for (file, alg, valid) in jws_vectors() {
        let Some(comp) = crate::sigalg::composite(&alg) else { continue };
        if !valid {
            continue;
        }
        let vector = load(&file);
        let token = vector["token"].as_str().unwrap();
        let input = &token[..token.rfind('.').unwrap()];
        let built: String = crate::sigalg::composite_message(&comp, input.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(built, vector["composite"]["message_representative_hex"].as_str().unwrap(), "{file}");
    }
}
