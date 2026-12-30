// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! base64url segments are decoded strictly: a segment whose last character
//! differs from the canonical one only in the bits that encode nothing is
//! refused, in every JWS segment and a JWK member, for a row of each
//! provider (`cryptotable.rs`).

use serde_json::{json, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::joseprovider;
use crate::sigsign::SigningKey;
use crate::ssf::verify_compact;

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `text` with the lowest bit of its last character's six flipped, which a
/// lenient decoder reads as the same octets; `None` when every bit encodes
/// something (a length that is a multiple of four).
fn non_canonical(text: &str) -> Option<String> {
    if text.is_empty() || text.len() % 4 == 0 {
        return None;
    }
    let last = *text.as_bytes().last().unwrap();
    let index = ALPHABET.iter().position(|c| *c == last).unwrap();
    let mut out = text[..text.len() - 1].to_string();
    out.push(ALPHABET[index ^ 1] as char);
    // The case is not vacuous: a decoder that ignores the unused bits reads
    // exactly the original octets, so only strictness can refuse it.
    let original = lenient().decode(text).expect("the original is base64url");
    assert_eq!(lenient().decode(&out).expect("a lenient decoder reads it"), original, "only unused bits changed");
    assert!(URL_SAFE_NO_PAD.decode(&out).is_err(), "the strict decoder refuses it");
    Some(out)
}

/// A decoder that accepts nonzero unused trailing bits: the behaviour the
/// tests prove this library does NOT have.
fn lenient() -> GeneralPurpose {
    GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new().with_encode_padding(false).with_decode_padding_mode(DecodePaddingMode::RequireNone).with_decode_allow_trailing_bits(true))
}

#[test]
fn a_non_canonical_jws_segment_or_key_member_is_refused() {
    for alg in ["ES256", "ML-DSA-44"] {
        let provider = cryptotable::provider(Kind::Jws, alg).unwrap();
        assert_eq!(provider, if alg == "ES256" { Provider::Standard } else { Provider::Iya });
        let key = SigningKey::generate(alg).unwrap();
        let jwk = key.public_jwk();
        let mut tried = [false; 3];
        // The `pad` member varies the lengths, so that each segment has, in
        // some token, a length with bits that encode nothing.
        for pad in 0..4 {
            let header = json!({"typ": "secevent+jwt", "pad": "x".repeat(pad)}).as_object().unwrap().clone();
            let claims = json!({"iss": "https://as.example.test", "pad": "y".repeat(pad)});
            let token = joseprovider::sign_compact(&key, alg, &header, claims.to_string().as_bytes()).unwrap();
            verify_compact(&token, &[jwk.clone()]).unwrap_or_else(|e| panic!("{alg}: {}", e.message));
            for n in 0..3 {
                let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
                let Some(bad) = non_canonical(&parts[n]) else { continue };
                parts[n] = bad;
                tried[n] = true;
                assert!(verify_compact(&parts.join("."), &[jwk.clone()]).is_err(), "{alg} segment {n}");
            }
            let member = if alg == "ES256" { "x" } else { "pub" };
            let mut bad_key = jwk.clone();
            let value = bad_key[member].as_str().unwrap().to_string();
            bad_key.insert(member.into(), Value::String(non_canonical(&value).unwrap_or_else(|| panic!("{alg} {member}"))));
            assert!(verify_compact(&token, &[bad_key]).is_err(), "{alg} JWK {member}");
        }
        assert_eq!(tried, [true; 3], "{alg}: every segment was tried");
    }
}
