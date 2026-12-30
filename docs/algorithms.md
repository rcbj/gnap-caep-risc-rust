---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Which library does the work

Every JWS algorithm has one row in `src/cryptotable.rs`, naming its provider:

- **josekit** 0.11.1 (MIT OR Apache-2.0, on its RustCrypto backends, never OpenSSL) parses and serializes every compact JWS (the SETs and `id_token` assertions verified, the `jwsd` and `jws` proofs signed) and does the cryptography of the classical rows: `RS256`/`384`/`512`, `PS256`/`384`/`512`, `ES256`/`384`/`512`, `ES256K`, `EdDSA` (Ed25519 and Ed448), verified and signed. The `httpsig` signature value (RFC 9421) comes from the same signer.
- **This crate's own code** (`src/sigalg.rs`, `src/sigsign.rs`), behind josekit's `JwsVerifier` and `JwsSigner` traits (`src/joseprovider.rs`), does what josekit does not have yet: `Ed25519` by that name (RFC 9864; josekit knows only `EdDSA`), ML-DSA, SLH-DSA and the composite ML-DSA algorithms.

josekit also checks the registered header members of every token it reads: one of the wrong type (a numeric `kid`, a `typ` or `cty` that is not a string, a `jwk` that is not a JWK, an `x5t` or `nonce` that is not base64url) is refused as an invalid signature, whichever provider holds the algorithm. Every base64url segment and key member is decoded strictly: a last character with nonzero unused bits is refused.

When josekit gains one of the second group, its row moves and nothing else changes. The policy (which algorithms are accepted, which keys may be tried, RSA of 2048 bits or more, the refusals) is applied above both providers and is the same for either.

## Signature algorithms

### Verified

josekit and `src/sigalg.rs` (as [the table](#which-library-does-the-work) says) verify every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through `verify_compact` (`src/ssf.rs`), which accepts exactly the algorithms in `JWS_ALGORITHMS` (`sigalg::JWS_ASYMMETRIC`):

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm: its `kty`, an `EC` key's `crv`, an `OKP` key's `crv`, an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. RSA keys under 2048 bits (`RSA_MIN_BITS`) are refused. ECDSA accepts a low or a high `s`, as plain ECDSA does. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512`, the RFC 9864 names `Ed448` and `ESP256` (iya-sts uses those only in COSE) and every other name not in the table, and a header with `crit`.
- **Runtime:** josekit 0.11.1 (MIT OR Apache-2.0) for the rows above, and the RustCrypto crates, all MIT OR Apache-2.0: `rsa` 0.10, `p256`/`p384`/`p521`/`k256` 0.14, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `shake` 0.1 (the SHAKE256 pre-hash of `ML-DSA-87-Ed448`) and `ed448-goldilocks` pinned `=0.14.0-pre.15` (a pre-release, but the only Ed448 crate on the `signature` 3 generation); Ed25519 is `ed25519-dalek` 3 (BSD-3-Clause). Rust edition 2021. The minimum supported Rust version is 1.88 (`rust-version` in `Cargo.toml`): `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need it. The test image is `rust:1-bookworm`.
- **Interop:** `src/tests/sig_interop.rs` runs every vector in `src/tests/sig_interop/` (made by iya-sts's own signer) through `verify_compact`: every valid one verifies, every invalid one is refused, and `every_listed_algorithm_has_a_vector_that_verifies` fails if an algorithm in `JWS_ALGORITHMS` has no passing vector (`Ed25519` as an `alg` is signed in the test, because iya-sts never emits it).

### Signed by the library

Read from the code. The library holds one key of its own, the GNAP client instance key (`privateKey`, with `certificate` for `mtls`), and signs every GNAP request with it (`src/keys.rs` `sign` and `sign_compact`, through josekit for the classical algorithms and `src/sigsign.rs` for the others, the same signer as oidc-caep-risc-rust and saml2-sp-rust); with the `pep` Cargo feature it also runs the embedded PEP, which holds a second key. Nothing else is signed: the library makes no client assertion, request object or DPoP proof for GNAP. No Cargo feature changes the list.

**Algorithms offered** for `httpsig`, `jwsd` and `jws` (`SIGNING_ALGORITHMS`): `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 or Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384` (draft -07 encoding), `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. The wire format is the JWS one (SPEC.md section 1): ECDSA `r || s`; ML-DSA and SLH-DSA pure, empty context, hedged; composites over M' with both halves. **Post-quantum GNAP proofs are pending rcbj/iya-sts#2709:** the library signs them and verifies them itself, but iya-sts refuses every post-quantum GNAP key proof (a pure ML-DSA key's signatures fail, a composite AKP key is refused) until that issue is fixed. Keep a classical key (the default `ES256`) for iya-sts until then.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP request proof `httpsig`: HTTP Message Signatures (RFC 9421), headers `Signature-Input` and `Signature` with label `sig1` | the list above, by its JWS name (RFC 9421 section 3.3.7: the algorithm is the key's JWK `alg`) | the key's own: `ES256` for P-256 (the demo's key), `ES384`/`ES512`/`ES256K` by the curve, `RS256` for RSA, `EdDSA`, the AKP key's `alg` | RSA 2048 bits or more; EC P-256, P-384, P-521, secp256k1 (by the curve OID or `crv`; other curves refused); Ed25519, Ed448; ML-DSA (seed form), SLH-DSA, composites (RFC 10073 OIDs). X25519/X448 keys are refused as signing keys. PEM (PKCS #8, SEC 1 `EC PRIVATE KEY`, PKCS #1 `RSA PRIVATE KEY`) or a private JWK (its `kid` is kept) | `keyProof: "httpsig"` (the default when no `certificate` is given), `keyAlg` (any name above that fits the key; e.g. `PS512` for an RSA key). No `alg` parameter is sent (iya-sts forbids it); the key's public JWK, with that `alg` and `kid`, is what iya-sts registered as `gnapKey`. Covered components, in order: `"@method"`, `"@target-uri"`, `"content-digest"` when the request has a non-empty body (`Content-Digest: sha-256=:…:`, RFC 9530), and `"authorization"` when the request carries one (`GNAP <token>`). Parameters: `created`, `nonce` (16 random bytes, base64url), `keyid` (the JWK's `kid`: its RFC 7638 thumbprint unless the JWK named one) and `tag="gnap"`; no `expires` and no `alg` |
| GNAP request proof `jwsd`: detached JWS (RFC 9635 §7.3.3), header `Detached-JWS` | the list above | as above | as above | `keyProof: "jwsd"`, `keyAlg`. Protected header: `alg`, `kid`, `typ` `gnap-binding-jwsd`, `htm`, `uri`, `created`, and `ath` (base64url SHA-256 of the access token) when a token is sent. The payload is base64url(SHA-256(body)), empty for a request without a body |
| GNAP request proof `jws`: attached JWS (RFC 9635 §7.3.4), the body `application/jose` | the list above | as above | as above | `keyProof: "jws"`, `keyAlg`. The same protected header with `typ` `gnap-binding-jws`; the payload is the JSON request. A request without a body (and the application's own resource calls, `authorization_headers`) carries a `Detached-JWS` instead |
| GNAP request proof `mtls`: the TLS client certificate (RFC 9635 §7.3.1) | The TLS handshake's CertificateVerify, signed by rustls (`aws-lc-rs` provider, TLS 1.2 and 1.3) with the scheme the server and the key allow | Negotiated | RSA, EC P-256 or P-384, or Ed25519 (any other key is refused with `keyProof "mtls"`); the certificate must be the private key's public half | `keyProof: "mtls"` (the default when `certificate` is given) |
| Embedded PEP (`pep` or `local` Cargo feature; the `iya-pep` crate 0.1.x): the RFC 7523 JWT assertion at `/oauth2/token` (`typ` `JWT`) and the DPoP proof (RFC 9449, `typ` `dpop+jwt`, with `ath`) of each call | `ES256` or `RS256` | `ES256` for an EC key, `RS256` for an RSA key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey`; the algorithm follows the key. The library refuses a PEP key that is the client instance key. Without the feature there is no PEP and no such signature |

- **Tested:** `src/tests/outbound.rs` signs an `httpsig`, a `jwsd` and a `jws` proof with every algorithm above (Ed448 too) and verifies each with the crate's own verifier; an RSA key signs all six RSA algorithms through `keyAlg`; the curve comes from the key; an X25519 key is refused. With `OUTBOUND_ARTIFACTS=<dir>` it writes those proofs for sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`), which runs iya-sts's own verifiers: the 36 classical proofs are accepted in development and product mode (ES256K refused in product unless the realm lists it, as iya-sts documents), and the 36 post-quantum ones are refused as the known defect rcbj/iya-sts#2709 (`known_defect` in each).
- **Hardware keys:** none; the key is a PEM or JWK in a file, an environment variable or the configuration.

## Encryption algorithms

This library performs no encryption or decryption: GNAP and the Shared Signals stream carry no JWE here, and no key is encrypted or unwrapped by the library (the install script, not the library, decrypts a realm-issued client key with `openssl`). TLS is rustls with the `aws-lc-rs` provider (TLS 1.2 and 1.3), named on every configuration the library builds (`src/tlsprovider.rs`); key exchange prefers the hybrid X25519MLKEM768 and still offers X25519, then P-256 and P-384.

**Other cryptography:** the interaction finish hash (RFC 9635 §4.2.3, `sha-256`: base64url SHA-256 of client nonce, server nonce, `interact_ref` and grant endpoint, compared in constant time, each accepted hash recorded once); `Content-Digest` `sha-256`; the `jwsd` `ath` (SHA-256); JWK thumbprints (RFC 7638, SHA-256) as `kid` and to keep the PEP key apart from the client key; SHA-256 certificate fingerprints (`fingerprint`); client nonces (24 bytes) and HTTP signature nonces (16 bytes) from `rand::rng()`, a CSPRNG seeded from the operating system. The library keeps no session cookie: the demo's cookies are the demo's.
