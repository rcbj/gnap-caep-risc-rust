---
title: Token and grant state security
---

# Token and grant state security

This library holds two kinds of state in the process. It keeps the **grants in progress**: between `request_grant` and the browser's return, each one holds a continuation access token and the interaction nonces. Its Shared Signals receiver keeps the **sign-ins it follows** (`track`). The grants a finished sign-in returns (`Grant`: the access, manage and continuation tokens) are the application's to keep, and the library keeps no cache of them. Everything below is in `src/token_cache.rs`, `src/client.rs` and `src/ssf.rs`. `token_cache.rs` is the same file in the four Rust client libraries (oidc-caep-risc-rust, gnap-caep-risc-rust, saml2-sp-rust, wsfed-caep-rust).

**A fresh install needs nothing new.** With only the required configuration, the library works as it did before. It needs no key, no external store, no KMS and no Shared Signals transmitter.

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Grants in progress sealed in memory | **On**: AES-256-GCM under a random key generated for each `Client` and held only in memory, in slots that are HMACs of the grant id | Nothing to set |
| The receiver's followed sign-ins sealed | **On**, the same way. They are found by HMACs of the local id, person, email, provider session and grant | Nothing to set |
| Lifetimes | Unchanged: `transactionTtlSec` for a grant in progress, `expires_at` for a followed sign-in, checked at read | As before |
| One rotation per grant | **On**: concurrent `rotate`/`ensure_fresh` calls for one grant rotate once. A caller still holding the grant from before gets the rotated one for a minute | Nothing to set |
| Redaction in `Debug` | **On** for `Grant`, `Pending`, `Continuation` (and so `Error`) and `TrackedSession` | Nothing to set |
| Wiping keys and plaintext buffers (`zeroize`) | **On** | Nothing to set |
| Ending sign-ins on Shared Signals events | **On once the application builds a `SignalsReceiver`**. Without a receiver nothing changes | `ReceiverOpt::end_on` |
| Key providers for a shared store (`StaticKeyProvider`, `CacheKeyProvider`) | **Off**. They are exported for an application that seals a grant cache of its own | Opt-in |
| Process hardening (no core dumps, locked memory) | **Off** | `token_cache::hardening::disable_core_dumps()`, `lock_memory()` |
| Key proofs | Unchanged | `key.proof` |

## Sealed entries

An entry is `{"v":1,"kid","nonce","ct","m"}`, AES-256-GCM from RustCrypto `aes-gcm`, with a fresh 12-byte nonce per write. It also carries `m`, a sign-in marker: a digest of the entry's write-once generation, kept when the entry is touched or re-sealed and new when it is written again. It is not a secret and is never trusted for a read. The additional authenticated data is `iya-token-cache/v1`, the namespace, the hashed slot and the `kid`, each length-prefixed. An entry that does not open is deleted and treated as absent.

## Rotation

A GNAP rotation (`rotate`, and `ensure_fresh` within 60 seconds of expiry) invalidates the token it was made with. Concurrent rotations of one grant are single-flight: the first caller rotates, and the others wait and receive its answer. For a minute afterwards, a caller that still presents the grant from before the rotation receives the rotated grant from a sealed memo keyed by an HMAC of the manage token. Without that memo, the caller would make a second rotation that the server refuses.

## Shared Signals

`default_ending_events()` ends the followed sign-ins of the person an event names, and calls `on_end` so that the application drops their grants:

| Event | What ends |
|---|---|
| CAEP `session-revoked` | The provider session, or the GNAP grant (`gnap-grant:<id>`), that it names. Otherwise every sign-in of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | Every sign-in of the person |

An application that wants `credential-change`, `token-claims-change` or `identifier-changed` to end sign-ins as well adds them to `end_on`. The default list is unchanged, so an upgrade ends nothing it did not end before. The session index has no idle timeout. A record ends at its own expiry, as before.

## A grant cache of the application's own

An application that keeps grants for many sessions can use the same building blocks. `SealedCache` takes a `CacheBackend`: `MemoryBackend`, or your Redis or SQL store with an optional `compare_and_set`. It also takes a `CacheKeyProvider`: `MemoryKeyProvider`, `StaticKeyProvider` for several processes with rotation by `kid`, or your KMS. `by_id` answers `Ok(None)` for an unknown `kid` and `Err` when the KMS is down. Either is a miss that keeps the entry; only a malformed or unauthenticated entry is deleted. Each entry carries a random generation, and the version a read reports combines it with your store's version. So a compare-and-set cannot land on an entry that was deleted and created again, even in a store whose versions restart at 1. `Lifetimes` sets the idle and absolute limits (24 hours and 30 days by default, `0` for off). This crate never depends on a KMS or store SDK.


## Indexes, bounds and versions

- An index list (person, session or grant to entries) is never read as empty, and never overwritten, while its key is unavailable. The operation reports `KeyUnavailable` instead.
- An entry is listed in its indexes before it is written. A listed member whose entry does not exist yet is not pruned for 60 seconds. So a failure part-way leaves a listed entry that does not exist, never a stored entry that an event cannot find.
- At the size bound, an entry past its expiry goes first, then the oldest-written. The choice is made from plaintext, identifier-free metadata, without opening any entry. A sealed index removes an entry together with its index rows, and a live entry's index row is never dropped to make room.
- Versions are below 2^53, so they survive JSON, and they are never reused.
- Base64url is canonical: a padded or otherwise non-canonical envelope is malformed.
- An account-wide event that names `{user, session}` ends every session of the person. Only CAEP `session-revoked` is narrowed to the session it names. An email is matched only when verified: the library keeps a person's email only when `email_verified` is the boolean `true`, and an email an application passes to `track` must be a verified one. An account-wide event that names only a session ends every session at that provider session and every session of the people who own one there.
- A SET ends only sessions signed in at or before min(its `iat`, its arrival) plus 60 seconds, so a late SET does not end a newer sign-in. The sign-in time is kept when a session is tracked again or refreshed, and is sealed with the record; a session whose sign-in time is unknown counts as covered. An `iat` that is not a finite, positive time is treated as absent (the arrival is used). A bare opaque subject is the person's `sub`.

## Accepted limits

- **Seals per key.** Every write is AES-256-GCM under a fresh random 96-bit nonce, which is safe for about 2^32 seals under one key. A sign-in's last-used time is written back at most once a minute (`LAST_USED_WRITE_INTERVAL_MS`), so a busy store shared under one `StaticKeyProvider` key re-seals every active entry each minute. Rotate `current()` (put a new key first) well before a key has sealed 2^32 entries; the process key of the default provider lives only as long as the process.
- **Replay of an old envelope.** Someone who can write to the store can put back an envelope it read earlier, and it opens, because it was sealed under a key still read: the AEAD binds an envelope to its namespace, slot and key, not to a moment. That can bring a removed session back. It is bounded by the absolute lifetime, which is sealed inside the envelope and checked at every read. Protect write access to the store; this is an accepted limit of the design.

## Wiping

Keys are `Zeroizing<[u8; 32]>`, and every sealed plaintext is `Zeroizing` too. The `String` fields of `Grant` belong to the application, and the library does not wipe them. The hardening helpers are opt-in, and the library never calls them.
