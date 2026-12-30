// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The GNAP client key (RFC 9635 section 7.1). The key and the signing are
//! `src/sigsign.rs`'s: every algorithm iya-sts accepts. The algorithm comes
//! from the key (`SigningKey::default_alg`: RS256 for RSA, the EC curve's,
//! EdDSA, the AKP key's) unless `keyAlg` names another one that fits it.

use crate::codec::sha256;
use crate::error::{fail, Error};
use crate::sigsign::{jwk_thumbprint, SigningKey};
use serde_json::{Map, Value};
use x509_cert::der::{Decode, Reader, SliceReader};
use x509_cert::Certificate;

/// The key proof methods (RFC 9635 section 7.3) this client signs.
pub const PROOFS: &[&str] = &["mtls", "httpsig", "jwsd", "jws"];

/// Post-quantum GNAP key proofs are refused by iya-sts until this issue is
/// fixed (sig-interop-vectors OUTBOUND_SPEC.md, D2).
pub const GNAP_PQ_PENDING: &str = "rcbj/iya-sts#2709";

pub struct ClientKey {
    pub proof: String,
    pub alg: String,
    pub kid: String,
    /// The public JWK (`kid` and `alg` included).
    pub jwk: Map<String, Value>,
    pub cert_pem: String,
    pub chain_pem: String,
    secret: SigningKey,
}

/// The client key with the key's own algorithm.
pub fn load_client_key(private_pem: &str, certificate_pem: &str, proof: &str) -> Result<ClientKey, Error> {
    load_client_key_with(private_pem, certificate_pem, proof, "")
}

/// The client key. `private_key` is PEM (PKCS#8, SEC 1 or PKCS#1) or a
/// private JWK; `alg` empty means the key's own algorithm, else it must fit
/// the key. A JWK's `kid` is kept; otherwise the `kid` is the key's RFC 7638
/// thumbprint.
pub fn load_client_key_with(private_key: &str, certificate_pem: &str, proof: &str, alg: &str) -> Result<ClientKey, Error> {
    let secret = SigningKey::from_text(private_key).map_err(|err| fail("config", format!("the private key could not be read: {err}")))?;
    let alg = if alg.is_empty() {
        secret.default_alg().to_string()
    } else {
        secret.check_alg(alg).map_err(|err| fail("config", format!("keyAlg: {err}")))?;
        alg.to_string()
    };
    let mut jwk = secret.public_jwk();
    let named_kid = serde_json::from_str::<Value>(private_key.trim())
        .ok()
        .and_then(|v| v.get("kid").and_then(Value::as_str).map(str::to_string))
        .filter(|k| !k.is_empty());
    let kid = named_kid.unwrap_or_else(|| jwk_thumbprint(&jwk));
    jwk.insert("alg".into(), Value::String(alg.clone()));
    jwk.insert("kid".into(), Value::String(kid.clone()));
    let cert_der = if certificate_pem.trim().is_empty() {
        None
    } else {
        Some(first_cert_der(certificate_pem)?)
    };
    if let Some(der) = &cert_der {
        if !same_public(&secret, der)? {
            return Err(fail("config", "the certificate is not the public half of the private key"));
        }
    }
    let mut chosen = proof.to_string();
    if chosen.is_empty() {
        chosen = if cert_der.is_some() { "mtls" } else { "httpsig" }.to_string();
    }
    if chosen == "mtls" && cert_der.is_none() {
        return Err(fail("config", "keyProof \"mtls\" needs certificate"));
    }
    if chosen == "mtls" && !matches!(alg.as_str(), "RS256" | "ES256" | "ES384") && !(alg == "EdDSA" && !secret.is_ed448()) {
        // The client-certificate key types: RSA, P-256, P-384 or Ed25519.
        return Err(fail("config", format!("keyProof \"mtls\" needs an RSA, P-256, P-384 or Ed25519 key, not {}", secret.describe())));
    }
    if chosen == "mtls" {
        let blocks = cert_blocks(certificate_pem);
        let leaf = blocks.first().cloned().unwrap_or_else(|| certificate_pem.to_string());
        let chain = if blocks.is_empty() { vec![certificate_pem.trim().to_string()] } else { blocks.iter().map(|b| b.trim().to_string()).collect::<Vec<_>>() };
        return Ok(ClientKey {
            proof: "mtls".into(),
            alg,
            kid,
            jwk,
            cert_pem: leaf.trim().to_string() + "\n",
            chain_pem: chain.join("\n") + "\n",
            secret,
        });
    }
    Ok(ClientKey {
        proof: chosen,
        alg,
        kid,
        jwk,
        cert_pem: certificate_pem.to_string(),
        chain_pem: String::new(),
        secret,
    })
}

pub fn public_key_object(key: &ClientKey) -> Result<Value, Error> {
    if key.proof == "mtls" {
        if key.cert_pem.trim().is_empty() {
            return Err(fail("config", "mutual TLS needs the client certificate"));
        }
        let mut doc = Map::new();
        doc.insert("proof".into(), Value::String("mtls".into()));
        doc.insert("cert".into(), Value::String(key.cert_pem.trim().to_string()));
        return Ok(Value::Object(doc));
    }
    let mut doc = Map::new();
    doc.insert("proof".into(), Value::String(key.proof.clone()));
    doc.insert("jwk".into(), Value::Object(key.jwk.clone()));
    Ok(Value::Object(doc))
}

/// The signature over `data` in the key's algorithm, in the JWS encoding
/// (ECDSA `r || s`, ML-DSA/SLH-DSA raw, composites as SPEC.md section 1.7),
/// which RFC 9421 uses too.
pub fn sign(key: &ClientKey, data: &[u8]) -> Result<Vec<u8>, Error> {
    crate::joseprovider::sign_raw(&key.secret, &key.alg, data).map_err(|err| fail("config", err))
}

/// A compact JWS of `payload` under `header`, by the algorithm table's
/// provider (`joseprovider.rs`): josekit serializes it, and signs it unless
/// the key's algorithm is one of this crate's own (`sigsign.rs`).
pub fn sign_compact(key: &ClientKey, header: &serde_json::Map<String, serde_json::Value>, payload: &[u8]) -> Result<String, Error> {
    crate::joseprovider::sign_compact(&key.secret, &key.alg, header, payload).map_err(|err| fail("config", err))
}

pub fn fingerprint(der: &[u8]) -> String {
    sha256(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

impl ClientKey {
    /// The private key as PKCS#8 PEM (the mutual-TLS client key).
    pub fn private_pem(&self) -> Result<String, Error> {
        Ok(self.secret.to_pkcs8_pem())
    }

    /// The signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.secret
    }

    /// Whether iya-sts can verify this key's proofs yet: post-quantum GNAP
    /// key proofs are pending rcbj/iya-sts#2709.
    pub fn post_quantum(&self) -> bool {
        self.alg.starts_with("ML-DSA") || self.alg.starts_with("SLH-DSA")
    }
}

fn same_public(secret: &SigningKey, cert_der: &[u8]) -> Result<bool, Error> {
    let cert = Certificate::from_der(cert_der).map_err(|err| fail("config", format!("the certificate could not be read: {err}")))?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let bits = spki.subject_public_key.raw_bytes();
    if let SigningKey::Rsa(key) = secret {
        use rsa::traits::PublicKeyParts;
        // Only an rsaEncryption key is read as RSA (RFC 8017 appendix A.1.1:
        // RSAPublicKey ::= SEQUENCE { modulus, publicExponent }); a key of any
        // other algorithm is not this one.
        if spki.algorithm.oid != RSA_ENCRYPTION {
            return Ok(false);
        }
        let (modulus, exponent) = rsa_public_parts(bits).map_err(|err| fail("config", format!("the certificate could not be read: {err}")))?;
        return Ok(rsa::BoxedUint::from_be_slice_vartime(modulus).to_be_bytes_trimmed_vartime() == key.n().to_be_bytes_trimmed_vartime()
            && rsa::BoxedUint::from_be_slice_vartime(exponent).to_be_bytes_trimmed_vartime() == key.e().to_be_bytes_trimmed_vartime());
    }
    Ok(bits == secret.public_bytes().as_slice())
}

/// rsaEncryption (RFC 8017 appendix A.1).
const RSA_ENCRYPTION: x509_cert::spki::ObjectIdentifier = x509_cert::spki::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// The modulus and public exponent of an RSAPublicKey, each as its INTEGER's
/// bytes.
fn rsa_public_parts(der: &[u8]) -> Result<(&[u8], &[u8]), x509_cert::der::Error> {
    use x509_cert::der::asn1::IntRef;
    let mut reader = SliceReader::new(der)?;
    reader.sequence(|seq| {
        let modulus = IntRef::decode(seq)?;
        let exponent = IntRef::decode(seq)?;
        Ok((modulus.as_bytes(), exponent.as_bytes()))
    })
}

fn first_cert_der(text: &str) -> Result<Vec<u8>, Error> {
    crate::sigsign::pem_blocks(text)
        .into_iter()
        .find(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| der)
        .ok_or_else(|| fail("config", "the certificate could not be read: no PEM certificate"))
}

pub(crate) fn cert_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start..];
        if let Some(end) = after.find("-----END CERTIFICATE-----") {
            let stop = end + "-----END CERTIFICATE-----".len();
            out.push(after[..stop].trim().to_string());
            rest = &after[stop..];
        } else {
            break;
        }
    }
    out
}
