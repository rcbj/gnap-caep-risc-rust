// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Both providers at once: threads released together by a barrier verify the
//! iya-sts JWS vectors (josekit, and this crate's own post-quantum verifier
//! behind josekit's trait) and sign `jws` proofs (josekit's signer and this
//! crate's own), and every answer must be the one it is alone. Nothing here
//! writes to a process-wide registry: each call builds its own josekit
//! verifier or signer.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::keys::{load_client_key_with, ClientKey};
use crate::proof::attached_jws;
use crate::sigsign::test_key;
use crate::ssf::verify_compact;

fn load(path: &str) -> Value {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop").join(path);
    serde_json::from_str(&std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

#[test]
fn standard_and_iya_algorithms_sign_and_verify_in_parallel() {
    let vectors: Vec<Value> = ["ES256", "RS256", "EdDSA-ed25519", "ML-DSA-44", "ML-DSA-65-ES256-draft07"].iter().map(|alg| load(&format!("jws/{alg}.json"))).collect();
    let keys: Vec<ClientKey> = ["ES256", "PS256", "ML-DSA-44"]
        .iter()
        .map(|alg| load_client_key_with(&test_key(alg).to_pkcs8_pem(), "", "jws", alg).unwrap_or_else(|e| panic!("{alg}: {}", e.message)))
        .collect();
    assert_eq!(cryptotable::provider(Kind::Jws, "ES256"), Some(Provider::Standard));
    assert_eq!(cryptotable::provider(Kind::Jws, "ML-DSA-44"), Some(Provider::Iya));
    let data = Arc::new((vectors, keys));
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|n| {
            let data = Arc::clone(&data);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let (vectors, keys) = &*data;
                barrier.wait();
                for round in 0..3 {
                    let vector = &vectors[(n + round) % vectors.len()];
                    verify_compact(vector["token"].as_str().unwrap(), &keys_of(vector)).unwrap_or_else(|e| panic!("{}: {}", vector["alg"], e.message));
                    let key = &keys[(n + round) % keys.len()];
                    let proof = attached_jws(key, "POST", "https://as.example.test/gnap", r#"{"n":1}"#, None).unwrap();
                    verify_compact(&proof, &[key.jwk.clone()]).unwrap_or_else(|e| panic!("{}: {}", key.alg, e.message));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a thread failed");
    }
}
