// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The JOSE provider: josekit, with this crate's own code behind josekit's
//! public traits for the algorithms josekit does not have.
//!
//! josekit parses and serializes every compact JWS, whichever provider holds
//! the algorithm (`cryptotable.rs`): the parts, the header, the `alg` it must
//! carry, the signing input. A `Standard` row uses josekit's own RustCrypto
//! signers and verifiers. An `Iya` row uses [`IyaVerifier`] and [`IyaSigner`]
//! (josekit's `JwsVerifier`/`JwsSigner` over `sigalg.rs` and `sigsign.rs`:
//! ML-DSA, SLH-DSA, the composites and the `Ed25519` name). An HTTP Message
//! Signature (RFC 9421) is not a JWS, but its signature value is the JWS
//! encoding, so [`sign_raw`] takes it from the same signer. Moving a row needs
//! no change here beyond the match that names josekit's algorithm.
//!
//! The policy (which algorithms, which keys may be tried, RSA of 2048 bits or
//! more, `crit` refused) is the callers' and is applied before this module is
//! asked.

use josekit::jwk::Jwk;
use josekit::jws::{JwsAlgorithm, JwsHeader, JwsSigner, JwsVerifier};
use josekit::JoseError;
use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::sigalg;
use crate::sigsign::SigningKey;

/// The key members josekit is given: the key material only. The key was
/// chosen by the caller (`kid`, `use`, `alg`), so those are not handed on to
/// be checked a second time under other rules.
const KEY_MEMBERS: &[&str] = &["kty", "crv", "n", "e", "d", "p", "q", "dp", "dq", "qi", "x", "y"];

fn material(jwk: &Map<String, Value>) -> Option<Jwk> {
    let mut out = Map::new();
    for name in KEY_MEMBERS {
        if let Some(value) = jwk.get(*name) {
            out.insert((*name).to_string(), value.clone());
        }
    }
    Jwk::from_map(out).ok()
}

// ---------------------------------------------------------------------------
// JWS verification.

/// Whether `token` (a compact JWS) verifies with the public `jwk` under `alg`.
pub(crate) fn verify_compact(token: &str, jwk: &Map<String, Value>, alg: &str) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => match standard_verifier(jwk, row.id) {
            Some(verifier) => josekit::jws::deserialize_compact(token, &*verifier).is_ok(),
            None => false,
        },
        Provider::Iya => {
            let verifier = IyaVerifier { alg: IyaAlgorithm(row.id), jwk: jwk.clone() };
            josekit::jws::deserialize_compact(token, &verifier).is_ok()
        }
    }
}

/// Whether `sig` over `data` (a JWS signing input) verifies with `jwk`
/// under `alg`, through the provider `cryptotable.rs` names: the tests' way
/// to check a signature of any algorithm.
#[cfg(test)]
pub(crate) fn verify_raw(jwk: &Map<String, Value>, alg: &str, data: &[u8], sig: &[u8]) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => standard_verifier(jwk, row.id).is_some_and(|verifier| verifier.verify(data, sig).is_ok()),
        Provider::Iya => sigalg::verify_jwk(jwk, row.id, data, sig),
    }
}

fn standard_verifier(jwk: &Map<String, Value>, alg: &str) -> Option<Box<dyn JwsVerifier>> {
    let key = material(jwk)?;
    use josekit::jws::{EdDSA, ES256, ES256K, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512};
    let verifier: Box<dyn JwsVerifier> = match alg {
        "RS256" => Box::new(RS256.verifier_from_jwk(&key).ok()?),
        "RS384" => Box::new(RS384.verifier_from_jwk(&key).ok()?),
        "RS512" => Box::new(RS512.verifier_from_jwk(&key).ok()?),
        "PS256" => Box::new(PS256.verifier_from_jwk(&key).ok()?),
        "PS384" => Box::new(PS384.verifier_from_jwk(&key).ok()?),
        "PS512" => Box::new(PS512.verifier_from_jwk(&key).ok()?),
        "ES256" => Box::new(ES256.verifier_from_jwk(&key).ok()?),
        "ES384" => Box::new(ES384.verifier_from_jwk(&key).ok()?),
        "ES512" => Box::new(ES512.verifier_from_jwk(&key).ok()?),
        "ES256K" => Box::new(ES256K.verifier_from_jwk(&key).ok()?),
        "EdDSA" => Box::new(EdDSA.verifier_from_jwk(&key).ok()?),
        _ => return None,
    };
    Some(verifier)
}

/// An `Iya` row's name, as josekit's `JwsAlgorithm`.
#[derive(Clone, Debug)]
struct IyaAlgorithm(&'static str);

impl JwsAlgorithm for IyaAlgorithm {
    fn name(&self) -> &str {
        self.0
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        Box::new(self.clone())
    }
}

/// josekit's `JwsVerifier` over this crate's own verification.
#[derive(Clone, Debug)]
struct IyaVerifier {
    alg: IyaAlgorithm,
    jwk: Map<String, Value>,
}

impl JwsVerifier for IyaVerifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        if sigalg::verify_jwk(&self.jwk, self.alg.0, message, signature) {
            Ok(())
        } else {
            Err(JoseError::InvalidSignature(anyhow::anyhow!("the signature does not verify")))
        }
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}

// ---------------------------------------------------------------------------
// JWS signing.

/// A compact JWS of `payload` under `header` (whose `alg` josekit sets to the
/// signer's), signed with `key` and `alg`. The caller has checked that the
/// key fits the algorithm.
pub(crate) fn sign_compact(key: &SigningKey, alg: &str, header: &Map<String, Value>, payload: &[u8]) -> Result<String, String> {
    let signer = signer(key, alg)?;
    let header = JwsHeader::from_map(header.clone()).map_err(|e| e.to_string())?;
    josekit::jws::serialize_compact(payload, &header, &*signer).map_err(|e| e.to_string())
}

/// The signature value over `data` in the JWS encoding (ECDSA `r || s`,
/// ML-DSA/SLH-DSA raw, the composites as sig-interop-vectors SPEC.md 1.7),
/// for an HTTP Message Signature (RFC 9421).
pub(crate) fn sign_raw(key: &SigningKey, alg: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    signer(key, alg)?.sign(data).map_err(|e| e.to_string())
}

fn signer(key: &SigningKey, alg: &str) -> Result<Box<dyn JwsSigner>, String> {
    key.check_alg(alg)?;
    let row = cryptotable::row(Kind::Jws, alg).ok_or_else(|| format!("{alg} is not an algorithm this library signs with"))?;
    Ok(match row.provider {
        Provider::Standard => standard_signer(key, row.id)?,
        Provider::Iya => Box::new(IyaSigner { alg: IyaAlgorithm(row.id), key: key.clone() }),
    })
}

fn standard_signer(key: &SigningKey, alg: &str) -> Result<Box<dyn JwsSigner>, String> {
    let jwk = material(&key.private_jwk(None)).ok_or("the key cannot be given to josekit")?;
    use josekit::jws::{EdDSA, ES256, ES256K, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512};
    let e = |e: JoseError| e.to_string();
    Ok(match alg {
        "RS256" => Box::new(RS256.signer_from_jwk(&jwk).map_err(e)?),
        "RS384" => Box::new(RS384.signer_from_jwk(&jwk).map_err(e)?),
        "RS512" => Box::new(RS512.signer_from_jwk(&jwk).map_err(e)?),
        "PS256" => Box::new(PS256.signer_from_jwk(&jwk).map_err(e)?),
        "PS384" => Box::new(PS384.signer_from_jwk(&jwk).map_err(e)?),
        "PS512" => Box::new(PS512.signer_from_jwk(&jwk).map_err(e)?),
        "ES256" => Box::new(ES256.signer_from_jwk(&jwk).map_err(e)?),
        "ES384" => Box::new(ES384.signer_from_jwk(&jwk).map_err(e)?),
        "ES512" => Box::new(ES512.signer_from_jwk(&jwk).map_err(e)?),
        "ES256K" => Box::new(ES256K.signer_from_jwk(&jwk).map_err(e)?),
        "EdDSA" => Box::new(EdDSA.signer_from_jwk(&jwk).map_err(e)?),
        _ => return Err(format!("{alg} has no josekit signer")),
    })
}

/// josekit's `JwsSigner` over this crate's own signing (`sigsign.rs`).
#[derive(Clone)]
struct IyaSigner {
    alg: IyaAlgorithm,
    key: SigningKey,
}

impl std::fmt::Debug for IyaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IyaSigner").field("alg", &self.alg).finish_non_exhaustive()
    }
}

impl JwsSigner for IyaSigner {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn signature_len(&self) -> usize {
        // Only sizes josekit's buffer; the signature is what sigsign makes.
        0
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JoseError> {
        self.key.sign(self.alg.0, message).map_err(|e| JoseError::InvalidKeyFormat(anyhow::anyhow!(e)))
    }

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        Box::new(self.clone())
    }
}
