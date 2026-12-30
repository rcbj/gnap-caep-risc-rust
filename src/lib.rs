// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

mod client;
mod codec;
mod config;
mod cryptotable;
mod error;
mod http;
mod joseprovider;
mod keys;
#[cfg(feature = "pep")]
pub mod pep;
mod proof;
mod sigalg;
mod sigsign;
mod ssf;
mod subject;
mod tlsprovider;
pub mod token_cache;
mod http_url;
mod urlutil;

pub use client::{Client, Finished, Grant, GrantResult, Pending, PUSH_TOKEN_PARAM};
pub use config::{resolve, Config, Display, SsfConfig};
pub use error::{Continuation, Error};
pub use http::{Answer, TlsOpt};
pub use keys::{fingerprint, load_client_key, load_client_key_with, public_key_object, ClientKey, PROOFS};
pub use sigsign::{SigningKey, SIGNING_ALGORITHMS};
pub use proof::interaction_hash;
pub use ssf::{default_ending_events, subject_of, verify_compact, JWS_ALGORITHMS, EndFn, ErrorFn, Events, HeaderFn, ReceiverOpt, UnauthorizedFn, SignalEvent, SignalsReceiver, TrackedSession, VerifiedJws, GRANT_SESSION_PREFIX};
pub use subject::{person_from, IdCheck, Person};
pub use token_cache::{hardening, CacheBackend, CacheKeyProvider, Lifetimes, MemoryBackend, MemoryKeyProvider, StaticKeyProvider};

#[cfg(test)]
mod tests;

use std::sync::OnceLock;

/// The rustls provider every TLS configuration here names
/// (`tlsprovider.rs`, aws-lc-rs). It is also offered once as the process
/// default; a default the application installed first is kept.
pub(crate) fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static OFFERED: OnceLock<()> = OnceLock::new();
    let provider = tlsprovider::provider();
    OFFERED.get_or_init(|| {
        let _ = (*provider).clone().install_default();
    });
    provider
}
