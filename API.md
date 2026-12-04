# API

What a consumer needs. Pin a tag:

```toml
hmmly-auth-core   = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.6.0" }
hmmly-auth-opaque = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.6.0" }
hmmly-auth-axum   = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.6.0" }
```
`hmmly-auth-opaque` has features `server` (default), `conformance`. Use `default-features = false` for the client only.

## Tokens (`hmmly-auth-core`)

```rust
// Claims on the wire: { sub, role, tv?, iat, exp, jti?, ...your fields }
let claims = Claims::new(account_id, "user", Some(token_version), Duration::from_secs(3600), MyExt { .. });
let token  = user_keys.issue(&claims)?;                  // Err if MyExt reuses sub/role/tv/iat/exp/iss/aud/jti, or the role is "service"
let back: Claims<MyExt> = user_keys.verify_user(&token)?; // signature + expiry, algorithm pinned to HS256
```
- `UserKeys::hs256(secret: &[u8])`, `ServiceKeys::hs256(secret)`: separate types, so a user token never verifies as a service token. Secrets are yours to supply; the library reads no environment.
- Service tokens: `ServiceClaims::new(name, ttl)`, `service_keys.issue(&claims)`, `service_keys.verify_service(token)` (also requires `role == "service"`).
- The role `service` belongs to service tokens: a user token cannot carry it (issuing refuses, verifying refuses), so a service token never passes as a user token.
- `claims.jti` (optional) is a token id for per-token revocation; `new_jti()` makes one (128 random bits, 32 lowercase hex). See Authentication and policy.
- `bearer(header_value) -> &str` strips an optional `Bearer ` prefix.
- `Keys` (above) is the simple setup: one shared HS256 secret that signs and verifies. For Ed25519, key ids, rotation and services that must not be able to sign, use `Signer` and `Verifier` (next section). Everything in this section keeps working.

## Signing and verifying with separate keys (`Signer`, `Verifier`)

A `Signer<K>` issues tokens; a `Verifier<K>` only verifies and has no `issue` method (a compile-fail doctest guards that). `K` is `User`, `Service` or `Forwarded` (assertions).

```rust
let (private, public) = generate_ed25519()?;                     // pkcs8 private key, 32-byte public key
let signer = Signer::<User>::ed25519(&private, "k1")?.issuer("authority").audience("api");   // kid, iss and aud are written into every token
let token  = signer.issue(&claims)?;

let verifier = Verifier::<User>::new()
    .with_ed25519("k1", &public)?                                // key set: kid -> (algorithm, key)
    .expect_issuer("authority").expect_audience("api");
let claims: Claims<MyExt> = verifier.verify_user(&token)?;
```
- The algorithm is fixed by the key-set entry, never read from the token: a token whose header names another algorithm is refused (so an HS256 token "signed" with a public key is useless). The key is chosen by the token's `kid`; an unknown `kid` is refused.
- `Signer::hs256(secret)` and `Verifier::with_hs256(secret)` are the legacy shared-secret entry (no `kid`; it matches tokens that carry none, such as every token from 0.1). `signer.verifier()` gives the verify-only counterpart of a signer.
- `.leeway(Duration)` changes the clock leeway (default 60 s for user and service tokens, as in 0.1; 5 s for assertions).
- Extensions may not use `iss` or `aud` as field names (like `sub`, `role`, `tv`, `iat`, `exp`).

### Rolling out new keys without logging anyone out
1. Give the verifiers the new public key next to the old secret: `Verifier::new().with_ed25519("k1", &public)?.with_hs256(&old_secret)?`. Tokens without a `kid` match the HS256 entry, tokens with `kid: k1` the Ed25519 key.
2. Switch the issuers to `Signer::ed25519`.
3. After the longest token lifetime, drop `.with_hs256(..)`.
4. To rotate an Ed25519 key later, add the new public key under a new `kid` (both verify), switch the signer, then remove the old `kid`.
5. To start requiring `iss`/`aud`: add `.expect_issuer(..)`/`.expect_audience(..)` and `.accept_unscoped_until(deadline)`; until the deadline tokens with no `iss`/`aud` are still accepted, tokens with a wrong one never are.

### Per-service keys
Give each service its own key: `Signer::<Service>::ed25519(&private, "gateway")`. The key id is the service name, and `issue` refuses any `sub` other than it. A `Verifier<Service>` holding the public keys also refuses a token whose `sub` differs from the `kid` it was signed with, so a service that holds only its own key cannot mint a token claiming to be another. A token with no `kid` (the legacy shared secret) keeps any `sub`.

## Identity assertions (`Assertion`, `AssertionSigner`, `AssertionVerifier`)

A gateway that has already verified a user token can forward the identity to a service as a short-lived, signed assertion, instead of the service trusting plain headers.

```rust
// gateway: after verifying the user token
let assertion = Assertion::from_claims(claims, "users-service", Duration::from_secs(30));   // ttl is capped at MAX_ASSERTION_TTL (30 s)
let token = gateway_signer.issue(&assertion)?;       // AssertionSigner = Signer<Forwarded>; send in header `x-hmmly-assertion`

// service: public keys only, and its own audience (mandatory: without one every assertion is refused)
let verifier = AssertionVerifier::new().with_ed25519("gw1", &gateway_public)?.expect_issuer("gateway").expect_audience("users-service");
let assertion: Assertion<MyExt> = verifier.verify_assertion(&token)?;   // .into_claims() gives ordinary Claims for your Policy
```
- Assertions have their own token type (`typ: hmmly-assertion+jwt`): assertion verifiers refuse anything else, and user and service verifiers refuse assertions, even when the same key and issuer are used by mistake.
- The audience is the one service the assertion is for. The unscoped migration window never applies to assertions.
- The service does not look up revocation: the gateway did, and the 30 s lifetime (5 s leeway) bounds how long a revocation can lag. There is no replay store; the lifetime is the only limit.

## Attestations (`Attestation`, `AttestationSigner`, `AttestationVerifier`)

A signed proof, from one service to one consumer, that something was checked about a session that has no account yet (for example a live-human check before registration). It is not an identity: `sub` is an opaque session id the issuer chooses. Ed25519 only.

```rust
// issuer (the verification service): one key and key id of its own
let signer = AttestationSigner::ed25519(&private, "verification")?;            // Signer<Attested>
let attestation = Attestation::new("verification", session_id, "authority", Duration::from_secs(300), MyExt { .. })?;
let token = signer.issue(&attestation)?;   // attestation.jti is the random token id; Err if iss != the key id or MyExt reuses a registered name

// consumer (the authority): public keys only, and its own audience (mandatory: without one every attestation is refused)
let verifier = AttestationVerifier::new().with_ed25519("verification", &public)?.expect_audience("authority");
let a: Attestation<MyExt> = verifier.verify_attestation(&token)?;              // Err(AttestationInvalid)
let a: Attestation<MyExt> = consume_attestation(&verifier, &used, &token).await?; // verifies AND accepts it once
```
- Claims: `sub`, `iss` (must equal the key id the token is signed with, so one issuer cannot mint for another), `aud` (required), `jti` (required), `iat`, `exp`, plus your flattened extension.
- Type `hmmly-attestation+jwt`; user, service and assertion verifiers refuse it and it refuses theirs, even if one key were registered for all four kinds. There is no shared-secret (HS256) constructor and no unscoped migration window.
- Lifetime: at most `MAX_ATTESTATION_TTL` (30 minutes). `Attestation::new` refuses a longer or zero lifetime, and the verifier refuses any token whose `exp - iat` is above the limit, which `verifier.max_ttl(d)` can lower but never raise. Tokens issued in the future (beyond a 5 s leeway) and `exp <= iat` are refused. Leeway is 5 s.
- `jti`: 32 to 64 lowercase hex characters (at least 128 bits), checked by the verifier.
- Single use: implement `UsedTokens::first_use(&self, jti, expires_at) -> Result<bool, Error>` as ONE atomic insert-if-absent (a unique index or `SET NX`), returning `true` only for the first call; keep the id until `expires_at` plus a minute. `consume_attestation` then gives `AttestationUsed` for a second use and an error (never acceptance) if the store fails. A token that does not verify is not recorded, so a refused attempt does not burn a good attestation; a good one is burned even if your later steps fail. A read-then-write deny list is not enough: two parallel requests could both pass.
- Keep one key per kind. Never register the same key for attestations and for other token kinds.

## Authentication and policy

```rust
struct Mine;
impl App for Mine { type Ext = MyExt; type Versions = MyVersions; }   // MyVersions: TokenVersionStore

struct Admin;
impl Policy<Mine> for Admin {
    fn check(c: &Claims<MyExt>) -> Result<(), Denied> { if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) } }
    // fn revocable(c) -> bool { true }   // default: token version must match the store
}

let claims = authenticate::<Mine, Admin>(&user_keys, &versions, token).await?;              // refuses revoked AND locked sessions
let session = authenticate_session::<Mine, Any>(&user_keys, &versions, token).await?;       // lets a locked one through: session.claims, session.is_locked()
```
- `TokenVersionStore::token_version(&self, account) -> Result<Option<u32>, Error>`; `None` = account gone = revoked.
- Per-session state (optional): a token with a `jti` is also checked by `TokenVersionStore::token_status(&self, jti) -> Result<TokenStatus, Error>` with `TokenStatus::{Active, Locked, Revoked}`, after the version check, on every path through `authenticate` (so on every axum `Auth` extractor), even when the policy is not `revocable` (guests have no version). One lookup answers both questions. A token without a `jti` never causes the call, so apps that do not use it pay nothing; such a token cannot be revoked per token or locked. The method has a default that FAILS CLOSED: a store that does not implement it refuses tokens that carry a `jti` (`INTERNAL`), it never waves them through. A store error refuses the token. Writing the state (logout, lock, unlock) is your own store operation, keyed by `jti`; keep revoked ids until the token's own `exp`. Assertions carry no `jti` and are not looked up (their 30 s lifetime bounds the lag).
- Lock: `Revoked` is refused with `TOKEN_REVOKED`. `Locked` is refused with `SESSION_LOCKED` (403) by `authenticate` and by the axum `Auth` extractor, always (fail closed, nothing to configure). Only the explicit `authenticate_session` (axum: the `MaybeLocked` extractor) lets a locked session through, as a `Session` whose `is_locked()` says which case it is; use it only for the routes a locked session needs (re-authenticate, log out, report its state). Revoked sessions are refused by both. The lock is read from the store on every request, so locking takes effect at once; it is not carried in the token. Because a gateway forwards assertions only after `authenticate`, a locked session stops there, with at most the 30 s assertion lifetime of lag on services behind it.
- `auth_time`: `Claims::auth_time: Option<u64>` is when the password was last proven. `Claims::authenticated()` sets it to `iat` (use it for the token issued at login), `claims.authenticated_within(max_age: Duration) -> bool` is the max-age check (false when it is absent or older; a value up to 60 s in the future counts as just now, one further ahead is never recent), and `claims.reauthenticated(proof, ttl) -> Result<Claims, Error>` returns the same session (identity, `jti`, extension) with a fresh lifetime and `auth_time` now. It needs the `Reauthenticated` proof that `OpaqueServer::reauth_finish` returns, uses it up, and refuses a proof for another account. `auth_time` is a registered claim name (an extension field of that name is refused) and is omitted from the token when unset.
- `Any` allows every valid token and is revocable only if the token has `tv`.
- Order: signature and expiry, policy, then revocation. Failures are `Error` values (see codes below).

## axum (`hmmly-auth-axum`)

State must provide, via `FromRef`, only verify-only keys: `Arc<Verifier<User>>` and `Arc<Mine::Versions>` for `Auth`; `Arc<Verifier<Service>>` for `ServiceAuth`; `Arc<AssertionVerifier>` for `Asserted`. (A `Keys` setup passes `Arc::new(keys.verifier().clone())`.)

```rust
async fn me(Auth { claims, .. }: Auth<Mine, Any>) -> String { claims.sub }                  // `Authorization: Bearer`, revocation checked, locked sessions refused
async fn unlock(m: MaybeLocked<Mine, Any>) -> String { format!("{} {}", m.claims.sub, m.is_locked()) }   // same checks, but a locked session passes
async fn internal(ServiceAuth(service): ServiceAuth) -> String { service.sub }              // header `x-service-token`
async fn behind_gateway(Asserted { claims, .. }: Asserted<Mine, Any>) -> String { claims.sub }   // header `x-hmmly-assertion`, no revocation lookup
```
Rejections are `Rejection(Error)`: status from `Error::status()`, body `{ "code": "<CODE>" }`. Map `rejection.0` yourself for custom messages.

## OPAQUE server (`hmmly-auth-opaque`)

```rust
let setup = hmmly_auth_opaque::new_setup();        // once; keep as a secret; pass the same bytes every start
let server = OpaqueServer::new(&setup, credentials, MemorySessions::default(), MemoryAttempts::default(), Lockouts::default())?;
let pepper = HmacPepper::new(&secret_pepper)?;     // identifier = hex(HMAC-SHA256(pepper, client_input))
let id = pepper.derive(client_input);              // the same input must always map to the same account
```
All messages are standard base64 strings.

| Call | Does |
|---|---|
| `register_start(&id, request) -> String` | response for the client |
| `register_finish(upload) -> Vec<u8>` | record to store with the new account |
| `login_start(&id, request).await -> LoginChallenge { response, state_token }` | unknown identifiers get an indistinguishable dummy |
| `login_finish(state_token, finalization).await -> String` | the account id when the proof verifies |
| `reauth_start(account, request).await -> LoginChallenge { response, state_token }` | login challenge for an existing session, under the account's own stored identifier (see "Re-authentication") |
| `reauth_finish(account, state_token, finalization).await -> Reauthenticated` | the proof value, only if the proof of that account's password verifies |
| `change_password_start(account, credential_request, registration_request).await -> PasswordChallenge { credential_response, registration_response, state_token }` | |
| `change_password_finish(account, state_token, finalization, upload).await -> Vec<u8>` | new record, only if the current password was proven |

State tokens are single-use and expire after 120 seconds. Lockout: `Lockouts { login: None, current_password: Some(5 failures / 15 min) }` by default; login lockout is opt-in. `current_password` is one counter per account shared by password change and re-authentication, so the two endpoints do not each give an attacker a separate budget of guesses.

### Re-authentication, lock and unlock

A session is a token with a `jti`. Re-authentication proves the password again for that session, without the person typing an email:

1. Client: the ordinary `login_start(password)` and `login_finish(password, response)`, unchanged. The browser client never sees an email or identifier, so there is no separate re-authentication function, and `exportKey` comes back exactly as at login.
2. Server, start: `server.reauth_start(&session.claims.sub, request)`. The account comes from the verified session, never from client input; the identifier is the one stored with the account's credential. An account without a credential is `NO_CREDENTIAL`.
3. Server, finish: `server.reauth_finish(&session.claims.sub, state_token, finalization)`. A wrong proof is `INVALID_CURRENT_PASSWORD` (403, so a client does not mistake it for an invalid session); state started for another account, or by a login or password change, is `LOGIN_SESSION_EXPIRED`.
4. On `Ok(proof)`, the application issues `session.claims.reauthenticated(proof, ttl)?` (refreshed `auth_time`, same `jti`; the proof is used up and must be for the session's own account) and, if the session was locked, writes `Active` for that `jti` in its store. That is the only unlock: nothing else in the library changes a lock, and the library never writes to your store.

Run both routes with the `MaybeLocked` extractor (a plain `Auth` refuses a locked session). Locking is your store write (`Locked` for the `jti`); it takes effect on the next request.

Stores you implement (native `async fn`, no `dyn`):
- `CredentialStore::{by_identifier(&Identifier), by_account(&str)} -> Option<Credential { account, identifier, record }>`. Rebuild identifiers with `Identifier::from_stored(bytes)` and store `identifier.as_bytes()`.
- `SessionStore::{put(key, bytes, ttl), take(key)}`: `take` must return a value once. `AttemptStore::{count(key), fail(key, window), clear(key)}`.
- Check yours with `hmmly_auth_opaque::conformance::{sessions, attempts}` (feature `conformance`).
- For several replicas, back `SessionStore` and `AttemptStore` with shared storage; the in-memory ones are for one process.

## Browser (`hmmly-auth-wasm`)

Build with `scripts/build-wasm.sh [out-dir]` (needs `wasm-bindgen` CLI matching `Cargo.lock`, and `wasm-opt` from binaryen; it checks the version and says what to install). It runs cargo (release), `wasm-bindgen` with the name section removed, then `wasm-opt -Oz`. Options: `WASM_TARGET` (`web` default), `WASM_FEATURES=panic-hook` (readable panic messages, about 2 KB larger), `MAX_WASM_BYTES` (fail above a budget). Skipping the script and running a plain `wasm-bindgen` leaves the name section in and more than doubles the size (0.1.0: 310,966 bytes; 0.1.1 via the script: 129,896).

Exports: `init()`, `set_password_policy(min, max?)`, `set_password_denylist(callback | null)`, `register_start(password: Uint8Array) -> string`, `register_finish(password, serverResponse) -> string`, `register_finish_with_key(password, serverResponse) -> { upload, exportKey }`, `login_start(password) -> string`, `login_finish(password, serverResponse) -> { finalization, exportKey }`. A wrong password throws `"Incorrect password."`. `init()` installs the panic hook only when built with the `panic-hook` feature.

### The OPAQUE export key

`login_finish` returns an `exportKey`: 64 bytes that never leave the client and that the server cannot compute. It is fixed by the registration record, so it can protect data on the client (for example a wrapped private key). Facts, each covered by a test:
- The same password, record, server setup and identifier always give the same export key, at registration and at every later login.
- A **new registration gives a new export key, even for the same password**: a password change (or reset, or re-registration) changes it, so anything wrapped with the old key must be re-wrapped at that moment.
- Changing the server setup or the identifier derivation breaks login altogether (the envelope no longer opens), so both are master-key-grade secrets.
- The key of the frozen fixture record is pinned in the tests, so a dependency update cannot change how it is derived without failing the build.
- `login_finish` returns it at every login. At registration and at a password change use `register_finish_with_key` (`Client::register_finish_with_key` in Rust, returning the upload and the export key): the new key is only available from that call, and it equals what the next login returns. `register_finish` is unchanged and returns only the upload. Both check the new password against the policy.

### Password policy (client side)

```js
set_password_policy(8, null);                       // min 8..=128, optional max (min..=1024); call once at startup
set_password_denylist((pw) => commonPasswords.has(pw));   // optional; return true to refuse; a throwing callback refuses too
```
- `register_start` and `register_finish` (which a password change also uses) refuse until a policy was set, and check the new password at BOTH steps, so a weak password cannot be swapped in at the second one. Login needs no policy.
- Errors are thrown as these exact strings: `NO_PASSWORD_POLICY`, `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `PASSWORD_NOT_TEXT`, `PASSWORD_DENIED`, `INVALID_PASSWORD_POLICY: ...` (bounds out of range). Map them to your own messages.
- Length is counted in Unicode scalar values of the password exactly as typed: no trimming and no normalization (normalizing would change the derived keys and lock out users who typed the other form; decide that in your app before calling). An emoji counts once; "e" plus a combining accent counts twice.
- The denylist runs in the browser; the library makes no network request. Breach-lookup services are deliberately not built in (they would send a hash prefix to a third party).
- **Client-side only.** Passwords never reach the server, so only the client can enforce this; a modified client can skip it. It protects an honest app from forgetting its own rule. What protects weak passwords regardless is Argon2 key stretching and rate limiting.
- Rust: `PasswordPolicy::new(min, max)` validates the same bounds (a server can parse its configuration with it) and `Client::set_password_policy`; `Client::register_start` / `register_finish` return `ClientError::NoPolicy` or `ClientError::Policy(PolicyViolation)`.

## Building and verifying the browser client

Each release publishes the built files together with `SHA256SUMS` (sha256 of every file), `SRI` (sha384 integrity values) and `BUILD-INFO` (commit, `Cargo.lock` hash, rustc, wasm-bindgen and binaryen versions; no dates).

- **Use the hashes in the page.** `<script type="module" src="hmmly_auth_wasm.js" integrity="sha384-...">` and `fetch(url, { integrity: "sha384-..." })` for the wasm, with the values from `SRI`.
- **Rebuild and compare.** On the tagged commit, with the pinned tools, `scripts/verify-release.sh path/to/SHA256SUMS` rebuilds the client and fails if any file differs. The build is independent of the directory it runs in (tested: the same sources built from a different path give byte-identical files). It depends on the exact compiler (`rust-toolchain.toml`), `Cargo.lock` (which pins wasm-bindgen; the script checks the CLI version) and the pinned binaryen (`scripts/toolchain.env`, installed with `scripts/install-binaryen.sh`).
- **Provenance.** From 0.3.2 on, each release carries the built files, `SHA256SUMS`, `SRI` and `BUILD-INFO`, and a signed build-provenance attestation made by the release workflow (earlier tags have neither). Verify a downloaded file with the GitHub CLI: `gh attestation verify hmmly_auth_wasm_bg.wasm --repo biffjezos/hmmly-auth --signer-workflow biffjezos/hmmly-auth/.github/workflows/release.yml`. It checks the signature against the public Sigstore records and that the file was built by that workflow in this repository; the attestation also names the commit and the tag.
- **The binaryen pin.** Pinned to version 121 with its tarball checksum in `scripts/toolchain.env`; `scripts/install-binaryen.sh` installs it only if the checksum matches. The checksum comes from the same GitHub release as the file, so it guards against corruption, not against a compromised release. `release-assets.sh` refuses to build with any other binaryen unless `RELEASE_ALLOW_UNPINNED=1` (local trials only; the result says UNPINNED in `BUILD-INFO` and is not a reference build). The tags up to 0.3.1 predate the checksum and cannot run the pinned build.
- **What this does and does not protect.** Hashes and reproducible builds show that the files in a release are the ones the source produces, and catch tampering with the files or their hosting. They do NOT protect a user from a server that is compromised at the moment it serves the page, because that server can serve HTML naming different hashes. Only hashes that outsiders publish and compare, or a native or signed client, address that.
- Minimum supported Rust version: 1.88 (0.2.0 and earlier declared 1.85, which the dependencies never allowed). `cargo deny check` (advisories, licenses, sources) runs in CI; its two ignored advisories, with the reasons, are in `deny.toml`.

## Throttling (`Throttle`, `Admitted`)

Soft rate limits: over a limit the caller gets `429` with `Retry-After` and is admitted again when the window ends. Nothing locks an account for good, and only failed proofs count against an account, so a stranger who knows an identifier cannot lock its owner out.

```rust
let limits = Limits {
    per_ip:      Some(Limit { max: 30, window: Duration::from_secs(60) }),    // requests per client IP (IPv6 by /64)
    global:      Some(Limit { max: 600, window: Duration::from_secs(60) }),   // requests over all clients
    per_account: Some(Limit { max: 5,  window: Duration::from_secs(900) }),   // FAILED proofs per account/identifier
};
let throttle = Arc::new(Throttle::new(MemoryAttempts::default(), limits, TrustedProxies::hops(1)));

async fn login_start(_: Admitted<MemoryAttempts>, /* ... */) { /* per-IP and global are counted before the handler runs */ }

// in the handler, once the account is known:
throttle.check_account(&identifier_hex).await?.into_result()?;    // Decision -> Error::RateLimited (429)
// after the proof:
throttle.record_failure(&identifier_hex).await?;   // or record_success(..) to clear
```
- `Admitted<A>` needs `Arc<Throttle<A>>` in state and the server started with `into_make_service_with_connect_info::<SocketAddr>()`; without connection info all requests share one bucket (it limits too much, never too little). Rejections carry `Retry-After` (whole seconds, at least 1). A refused request is not counted, so being refused does not extend the wait.
- **Client address.** `TrustedProxies::none()` (the default) uses the socket address and ignores `X-Forwarded-For` entirely. `TrustedProxies::hops(n)` takes the `n`-th entry from the RIGHT of `X-Forwarded-For`: each trusted proxy appends the address it received the request from, so entries further left are client-supplied and ignored. Set `n` to the real number of proxies and make sure the service is reachable only through them, otherwise a client can forge the header. Too few entries or an unparseable entry falls back to the socket address.
- Unknown identifiers are counted exactly like known ones, so the limits reveal nothing about which accounts exist. Keys are `ip:<addr>`, `global` and `acct:<account>`; if the store is shared with OPAQUE lockouts (`login:`, `pw:`) the names do not collide.
- `AttemptStore` (count, fail, clear and the optional `retry_after`) now lives in `hmmly-auth-core`; `hmmly_auth_opaque::AttemptStore` and `MemoryAttempts` remain as re-exports. A store that cannot report the remaining window may keep the default `retry_after`; callers then wait the full window. `MemoryAttempts` caps its size (new keys are refused at the cap).
- Checks and increments are not atomic across processes: with several replicas the limits are approximate unless the store makes `fail` atomic. Counting every request in a shared database is a write per request; one replica with the in-memory store is fine until you need more.

## Error codes

| Code | Status | Meaning |
|---|---|---|
| `NO_TOKEN` | 401 | no bearer token |
| `TOKEN_INVALID` | 401 | bad signature, expired, malformed |
| `TOKEN_REVOKED` | 401 | version mismatch, account gone, or the session's `jti` is revoked |
| `SESSION_LOCKED` | 403 | the session is locked and the policy does not allow locked sessions |
| `NO_SERVICE_TOKEN` / `SERVICE_TOKEN_INVALID` | 401 | missing / invalid service token |
| `NOT_SERVICE_TOKEN` | 403 | valid token without role `service` |
| `NO_ASSERTION` / `ASSERTION_INVALID` | 401 | missing / invalid, expired, wrong-audience or wrong-type assertion |
| `ATTESTATION_INVALID` | 401 | invalid, expired, not yet valid, wrong-audience, too long-lived, wrong-issuer or wrong-type attestation |
| `ATTESTATION_USED` | 401 | the attestation was already accepted once |
| your `Denied(code)` | 403 | policy refusal |
| `MALFORMED_MESSAGE` | 400 | message did not parse; `Error::field()` names it (`registrationRequest`, `registrationUpload`, `credentialRequest`, `credentialFinalization`) |
| `LOGIN_SESSION_EXPIRED` | 400 | unknown, used, expired or wrong-flow state token (also: state belongs to another account) |
| `INVALID_CREDENTIALS` | 401 | login proof failed |
| `INVALID_CURRENT_PASSWORD` | 403 | password-change proof failed |
| `NO_CREDENTIAL` | 404 | account has no OPAQUE record |
| `LOCKED_OUT` | 429 | too many failures (opt-in OPAQUE lockout) |
| `RATE_LIMITED` | 429 | over a `Throttle` limit; `Retry-After` header |
| `INTERNAL` | 500 | store or crypto failure; log it with `{:?}`, never send it |

## Compatibility contracts

- Claim names `sub`, `role`, `tv`, `iat`, `exp`, `jti` (and `iss`, `aud` when scoped); header types `JWT` (user and service tokens), `hmmly-assertion+jwt`, `hmmly-attestation+jwt`; extension fields are flattened next to them. `Error` is `#[non_exhaustive]`: add a wildcard arm when matching.
- Cipher suite: Ristretto255, `TripleDh<Ristretto255, Sha512>`, `Argon2<'static>` default parameters (19 MiB, 2 passes, 1 lane); `opaque-ke` pinned exactly (`=4.1.0-pre.1`; a caret range would let a consumer without a lockfile float to a newer pre-release). Existing records and clients stay valid only while these stay fixed.
- The OPAQUE credential identifier is the bytes of the `Identifier`; for `HmacPepper` the lowercase hex of HMAC-SHA256.
- `ServerLoginParameters::default()` (no context string, no custom identifiers).
