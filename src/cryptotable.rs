// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The algorithm table: the one place a cryptographic provider is chosen.
//!
//! Every JWS `alg` this library verifies or signs with has one row. A `Standard` row is done by josekit 0.11.1
//! on its RustCrypto backends. An `Iya` row is done by this crate's own code
//! (`sigalg.rs`, `sigsign.rs`), kept because no
//! released josekit supports it yet; its `until` names what is missing, so
//! moving it is a checklist item: change `Iya` to `Standard` here, run the
//! interoperability vectors (`src/tests/`) and delete the code the row no longer reaches.
//!
//! What an algorithm is ALLOWED to do (the allow-lists, key sizes, the
//! refusals of `none`, HMAC and `crit`) is not decided here: the wrapper above
//! both providers (`ssf.rs`, `keys.rs`, `proof.rs`, `config.rs`) decides it,
//! the same for either provider.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A JWS `alg`, verified (Security Event Tokens, ID Token assertions)
    /// or signed (the `jwsd` and `jws` proofs, HTTP Message Signatures).
    Jws,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// josekit.
    Standard,
    /// This crate's own code.
    Iya,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub kind: Kind,
    pub id: &'static str,
    pub provider: Provider,
    /// For an `Iya` row: what josekit lacks, and the release expected to add
    /// it. Empty for a `Standard` row.
    pub until: &'static str,
}

const fn std_row(kind: Kind, id: &'static str) -> Row {
    Row { kind, id, provider: Provider::Standard, until: "" }
}

const fn iya_row(kind: Kind, id: &'static str, until: &'static str) -> Row {
    Row { kind, id, provider: Provider::Iya, until }
}

const JOSE_PQ: &str = "josekit 0.11.1 has no post-quantum JWS; expected in a josekit release with ML-DSA/SLH-DSA JOSE (RFC 9964)";
const JOSE_COMPOSITE: &str = "josekit 0.11.1 has no composite ML-DSA JWS (draft-ietf-jose-pq-composite-sigs); expected once the draft is an RFC";
const JOSE_ED25519: &str = "josekit 0.11.1 accepts only the EdDSA name, not RFC 9864's Ed25519; expected in a josekit release with RFC 9864";

pub const TABLE: &[Row] = &[
    std_row(Kind::Jws, "RS256"),
    std_row(Kind::Jws, "RS384"),
    std_row(Kind::Jws, "RS512"),
    std_row(Kind::Jws, "PS256"),
    std_row(Kind::Jws, "PS384"),
    std_row(Kind::Jws, "PS512"),
    std_row(Kind::Jws, "ES256"),
    std_row(Kind::Jws, "ES384"),
    std_row(Kind::Jws, "ES512"),
    std_row(Kind::Jws, "ES256K"),
    std_row(Kind::Jws, "EdDSA"),
    iya_row(Kind::Jws, "Ed25519", JOSE_ED25519),
    iya_row(Kind::Jws, "ML-DSA-44", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-65", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-87", JOSE_PQ),
    iya_row(Kind::Jws, "SLH-DSA-SHA2-128s", JOSE_PQ),
    iya_row(Kind::Jws, "SLH-DSA-SHAKE-128s", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-44-ES256", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-ES256", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-ES384", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-87-ES384", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-44-Ed25519", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-Ed25519", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-87-Ed448", JOSE_COMPOSITE),
];

/// The row of an algorithm, `None` when this library does not know it (the
/// wrapper refuses it before any provider is asked).
pub fn row(kind: Kind, id: &str) -> Option<&'static Row> {
    TABLE.iter().find(|row| row.kind == kind && row.id == id)
}

/// The provider of an algorithm.
pub fn provider(kind: Kind, id: &str) -> Option<Provider> {
    row(kind, id).map(|row| row.provider)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The migration checklist: every row still on this crate's own code,
    /// with what josekit lacks. Moving one is: flip the row, run the
    /// vectors, delete the code it no longer reaches.
    #[test]
    fn every_iya_row_names_what_the_standard_library_lacks() {
        for row in TABLE {
            match row.provider {
                Provider::Iya => assert!(!row.until.is_empty(), "{} has no `until`", row.id),
                Provider::Standard => assert!(row.until.is_empty(), "{} is standard and still has an `until`", row.id),
            }
        }
    }

    #[test]
    fn no_algorithm_has_two_rows() {
        for (i, a) in TABLE.iter().enumerate() {
            for b in &TABLE[i + 1..] {
                assert!(!(a.kind == b.kind && a.id == b.id), "{} twice", a.id);
            }
        }
    }

    #[test]
    fn every_accepted_algorithm_has_a_row_and_nothing_else_does() {
        let jws: Vec<&str> = crate::ssf::JWS_ALGORITHMS.iter().chain(crate::SIGNING_ALGORITHMS).copied().collect();
        for alg in &jws {
            assert!(row(Kind::Jws, alg).is_some(), "{alg}");
        }
        for row in TABLE {
            assert!(jws.contains(&row.id), "{} has a row and is in no allow-list", row.id);
        }
    }
}
