# gnap-caep-risc

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client. The key is registered by value and proved with mutual TLS, an HTTP message signature, or a detached JWS. Access tokens are key-bound; a bearer token is refused. One Shared Signals poll stream carries CAEP and RISC events.

The private key stays in this process. The same `gnap.json` shape as the Python and Node libraries loads: the JSON keys are identical.

## Build and tests

```bash
docker build --target test .
```

The `test` stage runs `cargo test`, then `cargo test --all-features`, in `rust:1-bookworm`. GitHub Actions uses that command. Do not run Cargo on the host. The demo image does not run the suite.

With every feature, the suite also drives the demo's two PEP-protected pages through its real routes (`src/bin/demo.rs`, `mod tests::protected`): a `local` PEP holds the demo application's own policy (`src/tests/demo_orders_policy.xml`, the XACML iya-sts stores for the install script's ALFA) against a stub realm whose PIP answers `attr1` per person. A signed-in person with `attr1=abc123` and an `acr` gets 200 on `GET /attribute-protected` and `GET /orders/42`; `attr1` another value or absent gets 403 on `/attribute-protected`; `POST /orders/42` is 403; a sign-in without an `acr` gets 403 on `GET /orders/42`; signed out, both are 401. Each status is checked against the decision's `http_status()`.

Crate name: `gnap-caep-risc`. A pull request merged into `main` publishes the crate to crates.io after the test workflow succeeds on that commit. A direct push does not. The token is the `CARGO_REGISTRY_TOKEN` repository secret. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Three calls

```rust
let client = gnap_caep_risc::Client::from_file("gnap.json")?;
let started = client.request_grant()?;
let done = client.finish_redirect(query, &[started.pending.as_ref().unwrap().id.clone()])?;
```

`request_grant` returns a redirect and a pending grant. `finish_redirect` checks the interaction hash against grants this process started, then continues the grant with the key proof. Pass the pending ids this browser was given.

`Client::resolve` loads the same document without starting a grant.

## Threads and many users

The library is meant to be shared by every request thread of a web application.

- **`Client` is `Send + Sync`.** Build it once at start-up and share it, for example as `Arc<Client>`; every method takes `&self`. Grants in progress, the hashes already used and the discovered metadata are behind one lock. Never build a `Client` per request: grants in progress live in the instance that started them.
- **A finish is consumed once.** Of any number of concurrent `finish_redirect` or `finish_push` calls carrying the same `hash` and `interact_ref`, exactly one continues the grant; the rest fail with `validation`. The match, the removal of the grant in progress and the record of the hash are one critical section.
- **`finish_redirect` and `finish_push` block.** They make the continuation request on the caller's thread, and they SLEEP there for the continuation's `wait` and for each `too_fast` answer, never longer in all than `maxWaitSec`. So do `request_grant`, `request_client_grant`, `rotate`, `revoke` and `call`, which wait on the network. In an async server, call them from `spawn_blocking` (or the runtime's equivalent).
- **Grants in progress are capped at 1000**; past that, the oldest is dropped.
- **`Grant` is a value.** The library keeps no grant once it is returned. The application keeps each person's grant with that person's session and replaces it after `rotate` or `ensure_fresh` only while that session still exists, so a sign-out during a rotation stays signed out.
- **`request_client_grant`** asks for a grant for the client itself (no interaction, no subject, no user). A Shared Signals receiver authenticates with that grant, never with a signed-in person's. iya-sts issues it to a trusted client instance (`gnapSkipInteraction` TRUE, which the install script sets).
- **`SignalsReceiver` is `Clone + Send + Sync`**; clones share one receiver. `track`, `untrack`, `on`, `poll_once` and `verify` may be called from any thread. Concurrent `start` calls start one poll thread (the others return `Ok`), and `stop` waits for that thread; neither may be called from a handler or `on_end`, which run on the poll thread. `start` makes its network calls on the caller's thread, and a concurrent `stop` waits for it.
- **Track by your own session id.** `TrackedSession::local_id` is what `on_end` hands back, so use the id your session store is keyed by. An event ends only the tracked sign-ins whose `idp_session`, person or email matches its subject; another person's sessions are never handed to `on_end`. Set `TrackedSession::grant_id` to the sign-in's `Grant::grant_id`: iya-sts names a revoked grant's session `gnap-grant:<id>` (`GRANT_SESSION_PREFIX`), and that `session-revoked` ends exactly the sign-ins holding the grant. `tracked_sessions()` lists what is followed now.
- **Add and Remove Subject are decided per person, in order.** Each `track` and `untrack` decides from the tracked sign-ins as they are at that moment, under that person's own lock, so concurrent sign-ins and sign-outs of one person leave the transmitter following them exactly when a tracked sign-in of theirs remains.

## Signals

`signals` omitted or `true` keeps CAEP and RISC on. The resolved configuration omits the key, fills `ssf` from `ssf.transmitter` or `transmitterIssuer`, and asks for `ssf.read` and `ssf.manage` when `access` does not say otherwise.

`signals: false` does not start the Shared Signals receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the GNAP access. The resolved configuration includes `signals: false`. If those two rights were the only ones, configuration fails and asks for another right the authorization server grants. Any other value fails with `signals must be true or false`.

`ssf.pollIntervalMs` is the poll interval in milliseconds. `SignalsReceiver::stop` waits until the background poll has finished.

### Subjects: only the people signed in here

The receiver tells the transmitter which people it cares about (SSF 1.0 §8.1.3.2 and §8.1.3.3). The application then receives events only about people signed in to it, even from a transmitter whose `default_subjects` is `NONE`. iya-sts (rcbj/iya-sts#2234) also sends an application's stream events only about people with an active session or grant there.

- **Sign-in:** `SignalsReceiver::track` calls Add Subject (`add_subject_endpoint` from the transmitter's metadata) for a person it was not following yet. The subject is in the form events are matched on: `iss_sub` with the transmitter's issuer, or `email` when there is no subject identifier. The call is authenticated as stream management is. A person tracked before `start` is added by `start`.
- **Sign-out:** `untrack` (local sign-out or revoke), or an event that ends a sign-in, calls Remove Subject. It does so only when no other tracked sign-in of that person remains, and only for a subject the transmitter accepted.
- **Failures:** a refusal or failure goes to `ReceiverOpt::on_error` once, without the person's identifier, and is not retried. A 403 is iya-sts#2234's race, a person with no active session yet. A sign-in never fails because of it.
- **Threads:** there is no timer. The calls run inline: in `track`'s or `untrack`'s caller, in `start`, and on the poll thread for an event that ends a sign-in.
- **Turning it off:** `ssf.addSubjects: false` (default `true`; `ReceiverOpt::add_subjects`) turns it off. A transmitter without the endpoints is not called, and with `signals: false` there is no receiver.
- **The PEP's events:** with an embedded PEP that wants policy events, `start` also adds the application, `{format: opaque, id: <application>}`, first and never removes it. A stream that names people carries only events about them, and `pep-policies-changed` is about the application (the `application` member of its subject).
- **Expired sign-ins:** a tracked sign-in that expires without being untracked keeps its person subscribed until another of their sign-ins ends.
- **The demo:** it tracks every sign-in, not only the first, by the id its session cookie names.

## Signature algorithms

### Verified

`src/sigalg.rs` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through `verify_compact` (`src/ssf.rs`), which accepts exactly the algorithms in `JWS_ALGORITHMS` (`sigalg::JWS_ASYMMETRIC`):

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
- **Runtime:** the RustCrypto crates, all MIT OR Apache-2.0: `rsa` 0.10, `p256`/`p384`/`p521`/`k256` 0.14, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `shake` 0.1 (the SHAKE256 pre-hash of `ML-DSA-87-Ed448`) and `ed448-goldilocks` pinned `=0.14.0-pre.15` (a pre-release, but the only Ed448 crate on the `signature` 3 generation); Ed25519 is `ed25519-dalek` 3 (BSD-3-Clause). Rust edition 2021. The minimum supported Rust version is 1.88 (`rust-version` in `Cargo.toml`): `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need it. The test image is `rust:1-bookworm`.
- **Interop:** `src/tests/sig_interop.rs` runs every vector in `src/tests/sig_interop/` (made by iya-sts's own signer) through `verify_compact`: every valid one verifies, every invalid one is refused, and `every_listed_algorithm_has_a_vector_that_verifies` fails if an algorithm in `JWS_ALGORITHMS` has no passing vector (`Ed25519` as an `alg` is signed in the test, because iya-sts never emits it).

### Signed by the library

Read from the code. The library holds one key of its own, the GNAP client instance key (`privateKey`, with `certificate` for `mtls`), and signs every GNAP request with it (`src/keys.rs` `sign` on `src/sigsign.rs`, the same signer as oidc-caep-risc-rust and saml2-sp-rust); with the `pep` Cargo feature it also runs the embedded PEP, which holds a second key. Nothing else is signed: the library makes no client assertion, request object or DPoP proof for GNAP. No Cargo feature changes the list.

**Algorithms offered** for `httpsig`, `jwsd` and `jws` (`SIGNING_ALGORITHMS`): `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 or Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384` (draft -07 encoding), `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. The wire format is the JWS one (SPEC.md section 1): ECDSA `r || s`; ML-DSA and SLH-DSA pure, empty context, hedged; composites over M' with both halves. **Post-quantum GNAP proofs are pending rcbj/iya-sts#2709:** the library signs them and verifies them itself, but iya-sts refuses every post-quantum GNAP key proof (a pure ML-DSA key's signatures fail, a composite AKP key is refused) until that issue is fixed. Keep a classical key (the default `ES256`) for iya-sts until then.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP request proof `httpsig`: HTTP Message Signatures (RFC 9421), headers `Signature-Input` and `Signature` with label `sig1` | the list above, by its JWS name (RFC 9421 section 3.3.7: the algorithm is the key's JWK `alg`) | the key's own: `ES256` for P-256 (the demo's key), `ES384`/`ES512`/`ES256K` by the curve, `RS256` for RSA, `EdDSA`, the AKP key's `alg` | RSA 2048 bits or more; EC P-256, P-384, P-521, secp256k1 (by the curve OID or `crv`; other curves refused); Ed25519, Ed448; ML-DSA (seed form), SLH-DSA, composites (RFC 10073 OIDs). X25519/X448 keys are refused as signing keys. PEM (PKCS #8, SEC 1 `EC PRIVATE KEY`, PKCS #1 `RSA PRIVATE KEY`) or a private JWK (its `kid` is kept) | `keyProof: "httpsig"` (the default when no `certificate` is given), `keyAlg` (any name above that fits the key; e.g. `PS512` for an RSA key). No `alg` parameter is sent (iya-sts forbids it); the key's public JWK, with that `alg` and `kid`, is what iya-sts registered as `gnapKey`. Covered components, in order: `"@method"`, `"@target-uri"`, `"content-digest"` when the request has a non-empty body (`Content-Digest: sha-256=:…:`, RFC 9530), and `"authorization"` when the request carries one (`GNAP <token>`). Parameters: `created`, `nonce` (16 random bytes, base64url), `keyid` (the JWK's `kid`: its RFC 7638 thumbprint unless the JWK named one) and `tag="gnap"`; no `expires` and no `alg` |
| GNAP request proof `jwsd`: detached JWS (RFC 9635 §7.3.3), header `Detached-JWS` | the list above | as above | as above | `keyProof: "jwsd"`, `keyAlg`. Protected header: `alg`, `kid`, `typ` `gnap-binding-jwsd`, `htm`, `uri`, `created`, and `ath` (base64url SHA-256 of the access token) when a token is sent. The payload is base64url(SHA-256(body)), empty for a request without a body |
| GNAP request proof `jws`: attached JWS (RFC 9635 §7.3.4), the body `application/jose` | the list above | as above | as above | `keyProof: "jws"`, `keyAlg`. The same protected header with `typ` `gnap-binding-jws`; the payload is the JSON request. A request without a body (and the application's own resource calls, `authorization_headers`) carries a `Detached-JWS` instead |
| GNAP request proof `mtls`: the TLS client certificate (RFC 9635 §7.3.1) | The TLS handshake's CertificateVerify, signed by rustls (`ring` provider, TLS 1.2 and 1.3) with the scheme the server and the key allow | Negotiated | RSA, EC P-256 or P-384, or Ed25519 (what rustls with `ring` signs; any other key is refused with `keyProof "mtls"`); the certificate must be the private key's public half | `keyProof: "mtls"` (the default when `certificate` is given) |
| Embedded PEP (`pep` or `local` Cargo feature; the `iya-pep` crate 0.1.x): the RFC 7523 JWT assertion at `/oauth2/token` (`typ` `JWT`) and the DPoP proof (RFC 9449, `typ` `dpop+jwt`, with `ath`) of each call | `ES256` or `RS256` | `ES256` for an EC key, `RS256` for an RSA key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey`; the algorithm follows the key. The library refuses a PEP key that is the client instance key. Without the feature there is no PEP and no such signature |

- **Tested:** `src/tests/outbound.rs` signs an `httpsig`, a `jwsd` and a `jws` proof with every algorithm above (Ed448 too) and verifies each with the crate's own verifier; an RSA key signs all six RSA algorithms through `keyAlg`; the curve comes from the key; an X25519 key is refused. With `OUTBOUND_ARTIFACTS=<dir>` it writes those proofs for sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`), which runs iya-sts's own verifiers: the 36 classical proofs are accepted in development and product mode (ES256K refused in product unless the realm lists it, as iya-sts documents), and the 36 post-quantum ones are refused as the known defect rcbj/iya-sts#2709 (`known_defect` in each).
- **Hardware keys:** none; the key is a PEM or JWK in a file, an environment variable or the configuration.

## Encryption algorithms

This library performs no encryption or decryption: GNAP and the Shared Signals stream carry no JWE here, and no key is encrypted or unwrapped by the library (the install script, not the library, decrypts a realm-issued client key with `openssl`). TLS is rustls with the `ring` provider (TLS 1.2 and 1.3), the platform's transport, not a choice this section documents.

**Other cryptography:** the interaction finish hash (RFC 9635 §4.2.3, `sha-256`: base64url SHA-256 of client nonce, server nonce, `interact_ref` and grant endpoint, compared in constant time, each accepted hash recorded once); `Content-Digest` `sha-256`; the `jwsd` `ath` (SHA-256); JWK thumbprints (RFC 7638, SHA-256) as `kid` and to keep the PEP key apart from the client key; SHA-256 certificate fingerprints (`fingerprint`); client nonces (24 bytes) and HTTP signature nonces (16 bytes) from `rand::rng()`, a CSPRNG seeded from the operating system. The library keeps no session cookie: the demo's cookies are the demo's.

## Credentials

Every credential the library, its demo and its embedded PEP hold, who makes each one, and what it proves. No value of any of them is in this repository, in the demo image, or in a log line. The demo keeps its key material in `demo/generated/`, which `.gitignore` and `.dockerignore` keep out (only the public `tlsCa` chain enters the image).

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **Client instance key** and its certificate | EC P-256 (ES256) in the demo; the library loads every key type of [Signed by the library](#signed-by-the-library) (`keyAlg` picks among an RSA key's algorithms) | Development: you, with `openssl` (a self-signed certificate; `scripts/live_iya_sts.py` makes one the same way). Product: the realm's TLS client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate`, which the install script calls (below) | `privateKey` and `certificate` (`file:`, `env:` or inline PEM): the demo's are `file:generated/client.key` and `file:generated/client.crt`. Keep the key readable by you only; the install script writes an issued key 0600 | Proves every GNAP request: `keyProof` `mtls` (the TLS client certificate), `httpsig` (RFC 9421 signatures), `jwsd` (detached JWS) or `jws` (attached JWS). Every access token is bound to it; a bearer token is refused | The application entry's `gnapKey`, written when the install script registers the application: the certificate under `mtls`, the public JWK otherwise | Re-registering an existing application leaves `gnapKey` as it is. Under PKI trust, remove the certificate file and run the install script: it has a new one issued and sets `gnapKey`. It also replaces a self-signed certificate. Otherwise, set `gnapKey` to the new public key (`/admin-api/applications/set`) |
| **GNAP access token** | Key-bound token | iya-sts, at the end of a grant | In process memory only (the demo's session table); never written or shown (pages show a SHA-256 fingerprint) | The grant's access rights (`ssf.read`, `ssf.manage` in the demo), sent with the key proof | It issued it | `ensure_fresh` rotates it through the management URI when 60 s or less are left; `POST /session/rotate` in the demo |
| **Management access token** | Key-bound token | iya-sts, with the grant | Memory only | Rotating the access token (`rotate`) | It issued it | Comes back with each rotation |
| **Continuation access token** | Key-bound token | iya-sts, with the pending and the finished grant | Memory only | Continuing the grant after interaction (`finish_redirect`), and revoking it (`revoke`, a DELETE of the continuation URI at sign-out) | It issued it | Per grant |
| **The token for Shared Signals calls** | The GNAP access token above | — | Memory only | Stream discovery, creation, update, polls and verification (`ReceiverOpt::headers`): the demo signs each call with the latest grant's access token and the client instance key's proof | The `ssf.read` / `ssf.manage` rights on that token, which the install script lets the application grant (roles `SSF_READ`, `SSF_MANAGE`) | Follows the access token |
| **The test user's password** (demo only) | Password | iya-sts generates it, or you give `GNAP_DEMO_USER_PASSWORD` | `demo/generated/<user>.password`, created 0600, only when iya-sts generated it; only the path is printed | Signing in to iya-sts as `gnap-caep-risc-rust-demo-user` to try the demo | The directory | Set `GNAP_DEMO_USER_PASSWORD` and run the install script again: an existing user's password is set to it |

### The embedded PEP's credentials

The PEP is a principal of its own: the service account `pep-gnap-caep-risc-rust-demo` (`--pep-name`), created with no password (`credential: none`) as a service account and put in the `remote-peps` group.

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **PEP key** | EC P-256 (RSA of 2048 bits or more is accepted) | Made locally with `openssl` by the install script (or by you); only its certificate request is sent | `pep.assertionKey`, relative to the configuration's directory; the demo's is `generated/pep-key.pem`, created 0600, never printed, never in the image | Signs an RFC 7523 JWT assertion (`iss` and `sub` the PEP's name) at the realm's `/oauth2/token` (client `sts-remote-pep`), and the DPoP proof of every call. That yields DPoP-bound tokens for the PEP's three audiences: `xacml:pep` (registration, heartbeat, catalogue, policies, `POST /xacml/pip`), `xacml:pep-audit` and `authzen:evaluate` | `POST /admin-api/xacml/issue-pep-credential` certifies the request and registers the key for the PEP's entry, binding the PEP to the application (`set-pep-application` alone rebinds) | Remove the key file and run the install script with `--pep`: it makes a new key and certifies it. The PEP reads the file again when it changes, and a changed key drops every token it held |
| **The PEP's access tokens** | DPoP-bound | The realm's token endpoint | Memory only; never logged | The calls above, one token per audience, renewed 30 s before expiry | It issued them | Automatic |

**The library refuses a PEP key that is the client instance key** (same JWK thumbprint): `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. The two are different principals: the application proves GNAP requests and holds grants, while the PEP is a service account with its own entry, group and binding. A shared key would let either be taken for the other, and would tie a rotation or a compromise of one to both. See [docs/remote-pep.md](docs/remote-pep.md#credentials).

### Install-time only

| Credential | Where | Used for |
|---|---|---|
| `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) | The environment of `scripts/configure_iya_sts.py` only; never stored, printed or passed on a command line (the live script passes it as `-e NAME`) | The secret of iya-sts's `sts-api-client`. It is sent by HTTP Basic to the realm's `/oauth2/token` (`client_credentials`, resource `<realm>/admin-api`) for a token with `admin:read admin:write`, which every `/admin-api` call carries. For one call alone, defining the realm's custom attribute `attr1`, the script mints a second token with `admin:read admin:security`; that needs the client to hold `SECURITY_ADMIN`, which iya-sts seeds |
| `GNAP_DEMO_USER_PASSWORD` | Environment, optional | The test user's password (above) |

The tokens minted from the secret live only while the script runs. The running demo needs neither.

### Trust material

- **`tlsCa`** (demo: `generated/idp-ca.pem`) is the iya-sts TLS listener's CA trust chain, public material. The install script writes it on every run (`GET /tls/server-certificate`, else the handshake) and prints the anchor's SHA-256; the demo image carries it from build time. The library verifies every connection to iya-sts with it: the grant endpoint, discovery and the ID token issuer's JWKS, and the Shared Signals transmitter. The embedded PEP uses it too unless `pep.tlsCa` names another. Each certificate in the file is an anchor; a pinned certificate counts only as the presented leaf, and the host name is always checked. `allowInsecure` does not turn verification off.
- **What iya-sts verifies:** the client instance key's proof against `gnapKey` (and under PKI, the certificate's chain to the realm's client truststore and its binding to the application); the PEP's assertion and proofs against the key `issue-pep-credential` registered.
- **What the library verifies:** the ID token assertion against `idTokenIssuer`'s JWKS (issuer, audience, time), and each Security Event Token against the transmitter's JWKS (issuer, audience, `typ`), with any algorithm in [Signature algorithms](#signature-algorithms).

### Development and product iya-sts

- **GNAP mTLS trust**, `gnap.mtlsTrust`: `auto` is `pinned` in development and `pki` in product.
  - **`pinned`**: iya-sts accepts the exact certificate registered in `gnapKey`, so a self-signed client certificate works.
  - **`pki`**: a self-signed certificate is refused (`STS-GNAP-0287`). The certificate must chain to the realm's client truststore and be bound to the application.
  - **The install script** asks the realm which model it uses. With `keyProof` `mtls` under `pki`, it has the realm issue the client certificate: `issue-tls-client-certificate`, `ec-p256`, subject `urn:sts:application:<id>`. It decrypts the one-time encrypted key with `openssl` into `privateKey`'s file (0600), writes the certificate and chain to `certificate`'s file, and registers the key as `gnapKey`. A realm-issued certificate already there is kept.
  - **`httpsig` and `jwsd`** register a public JWK, and `gnap.mtlsTrust` does not apply to them.
- **The listener CA:** a development iya-sts makes a new listener CA when it restarts. Run the install script again (it rewrites `tlsCa`'s file) and rebuild the demo image, or let the demo's start-time refresh fetch it (`TLS_CA_REFRESH`, on by default). In product the chain is stable.
- **The PEP key** is certified by `issue-pep-credential` the same way in both modes.

## Embedded PEP (features `pep` and `local`)

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-rust) crate; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md) is the full guide**: setting up iya-sts, choosing `central` or `local`, every configuration member, obligations, policy-change events, operating it and troubleshooting.

```toml
gnap-caep-risc = { version = "…", features = ["pep"] }    # central: AuthZEN at iya-sts
gnap-caep-risc = { version = "…", features = ["local"] }  # local too: decided in process
```

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```rust
let decision = client.decide_grant(&grant, &Access::new("read", "order", "42"));
let status = decision.http_status(); // 200 for a Permit, 403 for anything else
match decision {
    Decision::Permit { obligations, .. } => { /* discharge them, then serve */ }
    Decision::Deny { .. } => { /* 403 */ }
    Decision::Unavailable { .. } => { /* 403: fail closed, never a Permit */ }
}
```

The section is off unless present, and a build without the feature refuses it. A section that names no `mode` is `local`, so a `pep`-only build must name `central`. The PEP's key must be its own, and only the claims the realm's AuthZEN catalogue declares are sent. Every PEP failure is a 403: `Unavailable` (no policy held, iya-sts unreachable, or a panic while deciding, which the PEP catches) is refused like a Deny, and in `central` mode a failed evaluation or heartbeat drops every cached Permit. The Shared Signals receiver tells the PEP how its stream is doing (`requested` or `excluded` while polls succeed, `down` after a failed poll or `stop()`), and the PEP polls its policies itself while it is `down`. The demo protects `GET /orders/<id>` and `GET /attribute-protected` with the PEP.

`src/tests/authzen_cases.json` is this library's AuthZEN table for the PEP. The unit suite runs it in `local` mode against a stub; `python3 scripts/live_iya_sts.py --authzen` runs every case through a `central` and a `local` PEP on a fresh iya-sts and fails unless both give the table's answer. All 58 cases agree against iya-sts `feature/2028` with iya-pep `c0d61ca`; see [docs/remote-pep.md](docs/remote-pep.md#test-that-central-and-local-agree), including the `authzen.returnReasons` setting the run turns on.

## Demo

```bash
docker compose up --build
```

`PORT` defaults to 3000 and is the bind port. Loopback finish and display URLs follow `PORT`. Any other host is left as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. The home page has a sign-in control; `/login` starts a grant and `/callback` finishes it.

Signed in, the top bar links the demo's pages (Demo home and, with the PEP, Attribute-protected and Order 42) and carries a user menu: the person's name, **Sign in with another account** and **Sign out** (`POST /logout`, which revokes the grant; it is nowhere else on the page). The name is the username the grant returned (the `account` subject identifier's user part, else the ID token assertion's `username` or `preferred_username`), else the email, and the subject identifier only when nothing else names the person. GNAP has no prompt to make iya-sts ask again, so **Sign in with another account** (`POST /login/another`) ends the sign-in here and returns to the sign-in page; iya-sts asks who you are unless it still holds a sign-on session for you.

Several people can use the demo at once. Each request is served on one of 32 worker threads; a burst beyond the 128-connection queue is answered 503 at once rather than starting more threads. Each browser holds ONE sign-in, a server-side session. The `gsid` cookie names the browser (`Secure` when the public URL or the finish URI is https), and the server maps it to the sign-in it holds now. A sign-in that finishes replaces the browser's previous one, which is ended, untracked and its grant revoked, so two sign-ins finishing at once in one browser leave exactly one, and both answers carry the same cookie. The Shared Signals receiver is started once and authenticates with its own grant, issued to the client with no person; it tracks each sign-in by that session's id and its grant's id, so a `session-revoked` about one person, or about one revoked grant, ends exactly those sessions and leaves everyone else signed in. A rotation never brings back a session that was signed out while it ran.

The signed-in page has three tabs, each block on them a collapsible pane, with a **Collapse all** / **Expand all** toggle:

- **Identity** (`/`): the protections in effect (the key proof, the client key's thumbprint, the interaction's hash and nonces, token binding, the subject's assertion, TLS, the server-side token cache, Shared Signals); the subject the grant names and every claim of its verified ID token assertion; the token cache (expiry, automatic rotation when 60 s or less are left, rotations, the token management and continuation URIs held, the access rights) with **Rotate now** (`POST /session/rotate`); and the grant's credentials. A credential's value never reaches the page: each is shown by a SHA-256 fingerprint, and a JWT by its decoded header and claims.
- **CAEP & RISC events** (`/?tab=events`): the stream's status, **Ask for a verification event** (`POST /signals/verify`) and the log, newest first, which `app.js` keeps current from `GET /api/signals?after=<id>`. The application has one stream, so this tab shows every user's events; it says so, and a real application must show a person only the events about their own session or account.
- **Policy enforcement** (`/?tab=pep`): the embedded PEP (below).

The shipped `demo/gnap.json` leaves `signals` on by omitting the key. Key material is `file:` or `env:` and is not in the tree. Register the application with:

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json
```

`--dry-run` prints the admin API calls and sends nothing.

The script never prints a password or secret. When it generates the test user's password it writes it to `demo/generated/<user>.password` (created 0600) and prints only that path.

### The demo with its embedded PEP

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json --pep central   # or --pep (local)
docker compose up --build
```

`--pep [central|local]` (local when the mode is left out; with `--pep-name`, default `pep-gnap-caep-risc-rust-demo`) also does [docs/remote-pep.md](docs/remote-pep.md)'s steps 2 to 6: the PEP's service account in `remote-peps`, a P-256 key made with your `openssl` in `demo/generated/pep-key.pem` (0600, never printed, never in the image), the key certified and the PEP bound to the demo's application, the catalogue row `subject.acr`, and the application's own policy (read on an order needs an `acr`; read on `attribute-protected` needs the directory attribute `attr1` to be `abc123`; anything else is denied), which it then enforces. The realm root is not touched. It writes the `pep` section into `demo/gnap.json`. Run it again, against the same iya-sts or a fresh one, to switch the mode: the account and the key are kept, and a kept key is certified again for a new account. The application's policy is written again on every run while it is this script's own (PolicyId `urn:example:gnapdemo-orders`), so a new rule reaches an existing install; a policy under any other PolicyId is left as it is. `--dry-run` lists these calls too. Then `GET /orders/42` is 200 and `POST /orders/42` 403. The **Policy enforcement** tab's panes (Decisions, Cached policy, The PEP, Control plane, and Try it, which links the two protected pages) draw the PEP's `status()`; `pep.js` redraws them every 2 seconds from `GET /pep-status.html` and keeps a pane you closed closed. `GET /pep-status` is the same as JSON; both answer 401 without a session.

**`GET /attribute-protected`** is decided on a directory attribute rather than a claim: the policy permits `read` on `attribute-protected` when the person's `attr1` is `abc123`, and the PEP asks iya-sts's PIP for it (`POST /xacml/pip`). 401 without a sign-in, 200 on a Permit, 403 on a Deny and on any PEP failure. The install script gives the test user `attr1=abc123`. Defining the realm's custom attribute `attr1` is a Security Administrator's act (it changes the attribute policy): it needs a token carrying `admin:security` whose subject holds `SECURITY_ADMIN`. iya-sts seeds `sts-api-client` in that role, so the script defines `attr1` itself, with an `admin:security` token minted for that one call (every other call carries `admin:read admin:write`). Where an operator has taken the client out of the role, the definition is refused; the value is still tried, and only when it cannot be set because `attr1` is not defined does the script say what a Security Administrator adds under **Directory > Policies > Attribute policy > Custom attributes** (label "Attribute 1", syntax string, one value).

Enforcing the demo application's policy decides nothing at GNAP issuance: its grant asks for plain access rights (`ssf.read`, `ssf.manage`), and iya-sts asks an application's policy only about an `authorization_details` type that application declares.

### The iya-sts trust chain: `tlsCa`

`tlsCa` (demo default `generated/idp-ca.pem`, relative to `demo/`) is the iya-sts TLS listener CA trust chain the library verifies the listener against. The install script, `scripts/configure_iya_sts.py`, writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that is missing. It prints the path, the trust anchor's subject and its SHA-256.

The library reads every certificate in the file as a trust anchor. A certificate in the file counts as pinned only when it is the leaf the server presents; anything else must verify to an anchor. The host name (DNS name, or an IP literal against an IP SAN) is checked either way. `allowInsecure` is not a TLS switch: there is no way to turn verification off from `gnap.json`.

The demo image carries that file from build time: the Dockerfile copies `demo/`, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated` (never the client key or certificate). Run the install script first, then build. After running it against a different iya-sts, rebuild the image. A build without the file (a fresh clone, CI) still succeeds. At start the demo also refreshes the file from the provider, unless `TLS_CA_REFRESH=0`. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`.

## Live test against iya-sts

```bash
python3 scripts/live_iya_sts.py
```

The script starts the latest `main` of iya-sts in memory mode (no persistence, no clustering, no request workers), registers the demo, signs in through it over GNAP with mutual TLS, emits a CAEP credential-change and then a session-revoked event, and requires the demo's `GET /live-status` to show both, with the second ending the local session. It prints JSON that ends `{"ok": true ...}`.

It needs only Docker and the host's `python3` standard library. The client key (openssl) and the registration (`scripts/configure_iya_sts.py`) run in the `tools` image as the invoking user; the demo runs in its own image. Cargo never runs on the host.

The trust chain goes in the way a user's does: the script copies the checkout (without `.git`, `target` and `demo/generated`) to a scratch build context, runs the install script there, which writes `tlsCa`'s file, then builds the demo image and checks that the image's `demo/generated` holds that chain and nothing else. The demo runs with only the client key and certificate mounted (one file each), no CA mount, and `TLS_CA_REFRESH=0`. `tlsCa` is never rewritten.

- `IYA_STS_URL` uses an iya-sts that is already running and does not stop it.
- `IYA_STS_IMAGE` starts a fresh container from that image.
- Otherwise the script clones and builds iya-sts `main`, which is what the nightly run does.
- `LIVE_STS_PORT` (default 18558) and `LIVE_DEMO_PORT` (default 18658) pick the ports. 3000, 8081 and 18481 to 18495 are refused.

The script starts a fresh iya-sts each time. `--pep` (or `LIVE_PEP=1`) sets the demo's PEP up with the install script (`--pep central`) and adds a second test user, `gnap-caep-risc-rust-demo-denied`, with `attr1=not-abc123`. In `central` and then `local` it requires `GET /orders/42` 200 and `POST` 403, and `GET /attribute-protected` 200 for the test user and 403 for the denied one (whose `GET /orders/42` stays 200). It requires that iya-sts stored exactly `src/tests/demo_orders_policy.xml` for the install script's ALFA (`storedXacmlIsTheUnitFixture`), the policy the unit tests use. Then it rewrites the application's own policy to deny read, which the `local` demo must apply by `pep-policies-changed` within `PEP_FLIP_TIMEOUT` seconds (30). Against iya-sts `feature/2028` at `a6cb55cb3` (image `iya-sts:local`) all of it passed, the flip by event in 1.2 s.

`--ui` (or `LIVE_UI=1`) is the same provisioning with `--pep local`, then a real headless browser: the Dockerfile's `ui-browser` stage (Playwright's `mcr.microsoft.com/playwright/python:v1.49.0-noble` with its Python package) runs `scripts/live_ui_browser.py` on the host network. Chromium clicks **Sign in**, completes iya-sts's sign-in and GNAP approval pages, comes back through `/callback`, and opens `/attribute-protected` and `/orders/42` from the top bar and by address, checking each response's status and the page text. The test user gets 200 on both and 403 on `POST /orders/42` (sent with the browser's cookies), signs out from the user menu, and then both pages are 401. The denied user signs in in a fresh browser context (GNAP cannot make iya-sts ask again; new cookies do) and gets 403 on `/attribute-protected`, 200 on `GET /orders/42` and 403 on `POST`. Screenshots and `summary.json` go to `LIVE_UI_OUT` (default: a new temporary directory, kept); the JSON summary is printed last and any mismatch fails the run. The browser trusts iya-sts's self-signed development listener (`ignore_https_errors`). All 31 checks passed against `iya-sts:local` (`feature/2028`). The nightly run does not pass `--pep`, because `main` lacks iya-sts #2026–#2028. `LIVE_KEEP=1` leaves the containers running for a post-mortem.

The Nightly workflow runs `docker build --target test .` and then this script every day at 06:59 UTC, and on demand.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
