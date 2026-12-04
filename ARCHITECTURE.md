# Architecture

hmmly-auth does identity mechanics and nothing else. Everything application-specific plugs in through traits and one generic type parameter.

## Crates

| Crate | Contents | Depends on |
|---|---|---|
| `hmmly-auth-core` | `Claims<E>`, `ServiceClaims`, `Assertion<E>`, `Attestation<E>`, `Keys`, `Signer`, `Verifier`, `Error`, `TokenVersionStore`, `App`, `Policy`, `authenticate`, `AttemptStore`, `Throttle` | serde, jsonwebtoken, ring |
| `hmmly-auth-opaque` | `DefaultCs`, wire (base64) helpers, `client::Client`; with `server`: `Identifier`, `HmacPepper`, `OpaqueServer`, store traits, in-memory stores; with `conformance`: store checks | opaque-ke, sha2, base64; `server` adds core, hmac, hex |
| `hmmly-auth-axum` | `Auth<A, P>`, `ServiceAuth`, `Asserted<A, P>`, `Admitted<A>`, `Rejection` | core, axum |
| `hmmly-auth-wasm` | `wasm-bindgen` wrapper around `client::Client`; optional `panic-hook` feature | opaque without `server` |

No crate depends on a database or on tokio at runtime, and none reads the environment. The browser build pulls in only the cipher suite and the client.

## Claims

```rust
pub struct Claims<E> {
    pub sub: String, pub role: String, pub tv: Option<u32>,
    pub iat: u64, pub exp: u64, pub jti: Option<String>, pub auth_time: Option<u64>,
    #[serde(flatten)] pub ext: E,          // application-defined fields
}
```
Registered claim names are fixed (`sub`, `role`, `tv`, `iat`, `exp`, `jti`, `auth_time`; `iss`, `aud` are stamped) so tokens issued by earlier systems with the same names keep verifying. `E` must not reuse those names; a test rejects colliding extension types. `tv` is the token version used for revocation; tokens without it (e.g. guests) are not revocable by version unless a policy says so. `jti` is an optional token id that names a session, for per-token revocation and locking (see below). `auth_time` is when the password was last proven (login or re-authentication).

`ServiceClaims { sub, role, exp, iat: Option<u64> }` is a separate type signed with `ServiceKeys`. User and service tokens use separate key types so a user token can never be verified as a service token or the reverse.

## Keys

Three parts, each doing one thing:
- `Signer<K>` issues tokens. It has one key and a pinned algorithm (HS256, or Ed25519 with a key id), and stamps `iss`/`aud`, the key id and the token type into what it signs.
- `Verifier<K>` verifies. It holds a small key set: entries of key id, algorithm and key. The token's `kid` picks the entry; the algorithm comes from the entry and a token whose header says otherwise is refused. A token with no `kid` matches the one legacy HS256 entry, which exists so a rollout can run without logging anyone out. A verifier has no way to issue, so a service that only verifies cannot be used to mint tokens.
- `Keys<K>` (`UserKeys`, `ServiceKeys`) is the original one-secret setup, built from a `Signer` and a `Verifier`.

`K` is a sealed marker: `User`, `Service`, `Forwarded` (assertions) or `Attested` (attestations). It fixes the JWT header `typ` (`JWT`, `JWT`, `hmmly-assertion+jwt`, `hmmly-attestation+jwt`), the default clock leeway (60 s, 60 s, 5 s, 5 s), an optional lifetime ceiling and the rules that differ below. `User` and `Service` share the type `JWT` (the format predates the library and is a compatibility contract), so they are separated by the role `service`, which only service tokens may carry (`User::bound` and `Signer<User>::issue` both refuse it), and by keeping one key per kind. The HS256 constructors exist only for kinds that implement the sealed `SharedSecret` marker; `Attested` does not, so attestations are Ed25519 only at compile time. `Signer::sign` and `Verifier::claims` are the only places a JWT is built or parsed.

- **Scope.** `iss`/`aud` are stamped by the signer and enforced when the verifier is given `expect_issuer`/`expect_audience`. `accept_unscoped_until(deadline)` also admits tokens that carry neither, until the deadline (a migration window); a wrong value is never admitted.
- **Per-service keys.** For `Service`, a token signed under a `kid` must carry `sub == kid`, enforced by both signer and verifier. A service holding only its own key cannot claim to be another.
- **Assertions.** `Assertion<E>` is a short-lived identity (`MAX_ASSERTION_TTL` 30 s) bound to one audience. `Forwarded` verifiers must be given an audience (otherwise every assertion is refused), never apply the migration window, and refuse tokens without the assertion type; user and service verifiers refuse assertions. The `Asserted` extractor applies a `Policy` but does not look up revocation: the gateway did, and the lifetime bounds the lag.

- **Attestations.** `Attestation<E>` is a proof, from one issuer to one consumer, that something was checked about a session that has no account: `sub` (opaque), `iss` (must equal the key id, enforced by signer and verifier through `Kind::bound`, like service tokens), `aud` (required), a random `jti` (128 bits as 32 lowercase hex, 32 to 64 accepted, also checked in `bound` so the generic `Verify` path cannot skip it), `iat`, `exp`. Lifetime ceiling `MAX_ATTESTATION_TTL` (30 min, `Kind::MAX_TTL_SECS`): `Attestation::new` refuses longer or zero, and `Verifier::claims` requires `iat <= now + leeway` and `0 < exp - iat <= limit` for any kind with a ceiling; `Verifier<Attested>::max_ttl` can only lower it. Single use is a separate, atomic store operation (`UsedTokens::first_use`, insert-if-absent) because a read-only deny list lets parallel requests both pass; `consume_attestation` verifies first (nothing is recorded for a bad token), then records, and a store error is an error.
- **Per-session state: revocation and lock.** An optional `jti` on user tokens names a session; `TokenVersionStore::token_status(jti) -> TokenStatus::{Active, Locked, Revoked}` is called by `authenticate` for tokens that carry one, after the version check and whatever the policy says about `revocable`. One lookup answers both questions, so the lock adds no request over revocation. Tokens without a `jti` cost nothing and cannot be revoked or locked per token. The default method fails closed (a store that was never taught about `jti` refuses such tokens). Assertions carry no `jti` and are not looked up. The library only reads this state; logout, lock and unlock are the application's own store writes.
- **Lock.** The lock lives in the store, not in the token, because a token already issued cannot be changed: a claim would leave a stolen unlocked token unlocked until it expires, while a store read takes effect on the next request. `Revoked` is `TOKEN_REVOKED`. `Locked` is `SESSION_LOCKED` for `authenticate` and the axum `Auth` extractor, always (fail closed, no per-policy switch to forget). Only `authenticate_session` and the axum `MaybeLocked` extractor let a locked session through, as a `Session` with `is_locked()`: the possibility is in the handler's signature, not a flag on a policy. Unlocking is the application writing `Active` after `OpaqueServer::reauth_finish` succeeded; a gateway that forwards assertions applies the lock when it authenticates, and services behind it lag by at most the assertion lifetime.
- **`auth_time`.** `Claims::authenticated()` (at login), `Claims::reauthenticated(proof, ttl)` (after re-authentication: same session, fresh lifetime) and `Claims::authenticated_within(max_age)`. A token without it is never recently authenticated; a value more than 60 s in the future is never recent either, so a faulty issuer cannot grant permanent freshness. `reauth_finish` returns a `Reauthenticated` proof for the account that proved its password; `reauthenticated` consumes it and refuses one for another account, so the refresh cannot be done by accident without a proof. It is a guard against mistakes, not a boundary: the application holds the signing key.

## Authentication and policy

```rust
pub trait App: 'static {
    type Ext: Serialize + DeserializeOwned + Send;
    type Versions: TokenVersionStore;       // revocation lookup
}
pub trait Policy<A: App> {
    fn check(claims: &Claims<A::Ext>) -> Result<(), Denied>;      // Denied(&'static str) = stable code
    fn revocable(claims: &Claims<A::Ext>) -> bool { true }       // fail closed by default
}
pub async fn authenticate<A: App, P: Policy<A>>(keys: &UserKeys, versions: &A::Versions, token: &str)
    -> Result<Claims<A::Ext>, Error>;    // refuses locked sessions
pub async fn authenticate_session<A: App, P: Policy<A>>(..) -> Result<Session<A::Ext>, Error>;   // Session { claims, is_locked() }
```
`authenticate` verifies signature and expiry, applies the policy, then (if `revocable`) requires the stored token version to equal `tv`. A missing account counts as revoked. The library ships `Any` (allows everything; revocable iff the token has `tv`). Applications define their own policies (admin, registered, ...) as zero-sized types.

`TokenVersionStore::token_version(&self, account) -> Result<Option<u32>, Error>`; `None` means the account no longer exists. Policy is checked before the store, so refused requests never cost a lookup.

axum: `Auth<A, P>` is the one extractor (destructure with `Auth { claims, .. }`). State must provide `Arc<UserKeys>` and `Arc<A::Versions>` through `FromRef`. `ServiceAuth` reads the `x-service-token` header, needs `Arc<ServiceKeys>`, and requires `role == "service"`. Both reject with `Rejection(Error)`, which answers with the error's status and `{ "code": ... }`; wrap or map it for your own messages (a newtype, because `Error` and axum's `IntoResponse` are both foreign to the axum crate).

## OPAQUE

Cipher suite (a compatibility contract, pinned in `opaque` and used by both server and WASM): Ristretto255 OPRF, `TripleDh<Ristretto255, Sha512>`, `Argon2<'static>` with the crate's default parameters, `ServerLoginParameters::default()`. `opaque-ke` is pinned to `4.1.0-pre.1` for byte compatibility with existing records; moving to a stable release is a tracked item.

Identifiers:
```rust
pub struct Identifier(/* bytes */);               // Identifier::from_stored(bytes) is for store implementations only
pub trait IdentifierDeriver { fn derive(&self, client_input: &str) -> Identifier; }
pub struct HmacPepper(..);                        // HmacPepper::new(pepper) rejects an empty pepper; identifier = hex(HMAC-SHA256(pepper, client_input))
```
The identifier is the OPAQUE credential identifier. Every server call takes an `&Identifier` (never raw bytes), and password change takes it from the stored credential, so ordinary code cannot register under one identifier and log in under another.

Stores (native `async fn` in traits; implemented once and used generically, no `dyn`):
```rust
pub struct Credential { pub account: String, pub identifier: Identifier, pub record: Vec<u8> }
pub trait CredentialStore { by_identifier(&Identifier) / by_account(&str) -> Result<Option<Credential>, StoreError> }
pub trait SessionStore    { put(key, bytes, ttl) / take(key) -> Result<Option<Vec<u8>>, StoreError> }   // one-time take
pub trait AttemptStore    { count(key) / fail(key, window) / clear(key) -> Result<_, StoreError> }
```
`SessionStore` holds serialized, one-time OPAQUE state, so a shared backend (for several replicas) is just a key-value table. `MemorySessions` and `MemoryAttempts` are provided and are correct for a single process.

```rust
pub struct OpaqueServer<C, S, A> { .. }
OpaqueServer::new(setup: &[u8], creds: C, sessions: S, attempts: A, lockouts: Lockouts) -> Result<Self, Error>
register_start(&self, &Identifier, request: &str) -> Result<String, Error>
register_finish(&self, upload: &str) -> Result<Vec<u8>, Error>                  // record to store with the new account
login_start(&self, &Identifier, request: &str) -> Result<LoginChallenge, Error> // unknown identifiers get a dummy response (no enumeration)
login_finish(&self, state_token: &str, finalization: &str) -> Result<String, Error>   // returns the account id
reauth_start(&self, account: &str, request: &str) -> Result<LoginChallenge, Error>      // account from the session
reauth_finish(&self, account: &str, state_token: &str, finalization: &str) -> Result<Reauthenticated, Error>
change_password_start(&self, account: &str, cred_request: &str, reg_request: &str) -> Result<PasswordChallenge, Error>
change_password_finish(&self, account: &str, state_token: &str, finalization: &str, upload: &str) -> Result<Vec<u8>, Error>
```
- All messages are base64 strings; the library owns the wire format on both ends (server and WASM). Decoding and deserialization failures are `Malformed(field)`.
- Login state is bound to the account found at `login_start`, so `login_finish` returns that account; no second lookup by identifier.
- `change_password_finish` returns the new record only if the proof of the current password verifies. State is one-time, bound to the account, TTL 120 s.
- **Re-authentication.** `reauth_start` is a login challenge for an existing session: the account is the verified session's `sub` (never client input) and the identifier comes from the stored credential (`by_account`), so the person types only the password. The state is its own flow (`REAUTH_FLOW`), bound to the account: a login or password-change state cannot be finished as a re-authentication, nor one account's as another's. The browser needs no new function: it is the ordinary client login, so the export key comes back as at login. Shared code with login and password change: `challenge` (start and park) and `prove` (take state, check owner, verify, count).
- `Lockouts { login: Option<Lockout>, current_password: Option<Lockout> }` with `Lockout { max_failures, window }`. Default: login off, current-password proofs (password change and re-authentication, one counter per account) 5 failures / 15 min. Login lockout is opt-in because it can be abused to lock out a victim; it is keyed by identifier, so it leaks nothing about which accounts exist.
- `ServerSetup` bytes are passed in by the application (`OpaqueServer::new`); `new_setup()` generates fresh ones. Never a global.
- Unparseable messages do not count as failed proofs for lockout (they are not password guesses), but they do consume the one-time state.
- The client side is `client::Client` (one registration and one login in flight); the WASM crate and the tests use it. Registration needs a `PasswordPolicy` (minimum length in Unicode scalar values as typed, optional maximum; client-side only, never normalized) and checks the new password at both steps. The browser build adds an optional denylist callback; no network lookups. `register_finish_with_key` also returns the OPAQUE export key (fixed by the registration record, replaced by every new registration), for data protected with it on the client. Messages that do not parse are `ClientError::Protocol`; a failed login proof is `ClientError::WrongPassword`.
- `MemorySessions` and `MemoryAttempts` are correct for one process. `MemorySessions` caps its size so unauthenticated starts cannot exhaust memory.
- `hmmly_auth_opaque::conformance::{sessions, attempts}` (feature `conformance`) are the checks every store implementation must pass.

## Throttling

`Throttle<A: AttemptStore>` applies soft limits per client IP, per account and globally over the same counter store the OPAQUE lockouts use (`AttemptStore`, in core). It never locks an account permanently: over a limit the caller waits (`Retry-After`) and is admitted when the window ends. A refused request is not counted, so being refused does not extend the wait; only failed proofs count against an account, and unknown identifiers are counted like known ones. The client address is the socket address unless `TrustedProxies::hops(n)` says `n` proxies sit in front, in which case it is the `n`-th `X-Forwarded-For` entry from the right (entries further left are client-supplied); IPv6 is grouped by /64. Checks and increments are not atomic across processes, so several replicas make the limits approximate. The OPAQUE `Lockouts` remain separate and opt-in; folding them into `Throttle` is a possible later simplification.

## Errors

One enum, `Error`, with `code() -> &'static str` and `status() -> u16`; `hmmly-auth-axum` implements `IntoResponse` with a body of `{ "code": ... }` only. No text.

| Code | Status | Meaning |
|---|---|---|
| `NO_TOKEN` | 401 | no bearer token |
| `TOKEN_INVALID` | 401 | bad signature, expired, malformed |
| `TOKEN_REVOKED` | 401 | token version mismatch, account gone, or the session's `jti` is revoked |
| `SESSION_LOCKED` | 403 | session is locked and the policy does not allow locked sessions |
| `NO_SERVICE_TOKEN` / `SERVICE_TOKEN_INVALID` | 401 | missing / invalid service token |
| `NOT_SERVICE_TOKEN` | 403 | valid token, role is not `service` |
| `NO_ASSERTION` / `ASSERTION_INVALID` | 401 | missing / invalid, expired, wrong-audience or wrong-type assertion |
| `ATTESTATION_INVALID` | 401 | invalid, expired, not yet valid, wrong-audience, too long-lived, wrong-issuer or wrong-type attestation |
| `ATTESTATION_USED` | 401 | the attestation was already accepted once |
| (policy code) | 403 | the code carried by `Denied(code)` |
| `MALFORMED_MESSAGE` | 400 | base64 or OPAQUE message did not parse (field name in `detail()`) |
| `LOGIN_SESSION_EXPIRED` | 400 | unknown, used or expired state token |
| `INVALID_CREDENTIALS` | 401 | login proof failed |
| `INVALID_CURRENT_PASSWORD` | 403 | password-change proof failed |
| `NO_CREDENTIAL` | 404 | account has no OPAQUE record |
| `LOCKED_OUT` | 429 | too many failures |
| `INTERNAL` | 500 | store or crypto failure; `Debug` shows the detail for your logs, `Display` and clients never do |

## Security rules baked into the design
- Algorithm pinned; tokens never choose it. Separate key types for user and service tokens; attestations have no shared-secret form.
- Fail closed: unknown account, missing version, store error all deny.
- Secrets are never logged or included in errors. State tokens come from the OS random generator (128 bits).
- No PII in claims by default: `E` is whatever the application chooses, and the docs recommend identifiers only.
- Stores return `Error`; wrap driver errors with `Error::internal(..)`. The detail is visible through `Debug` for the application's logs and never in `Display`, codes or responses.

## Testing
- Unit tests for claims (flatten, collision), keys (algorithm pinning, expiry), policy and revocation.
- A shared conformance suite for the session and attempt stores, run against the in-memory stores and available to applications for theirs (`conformance` feature).
- A test pins the Argon2 parameters, so a dependency update cannot silently change them.
- OPAQUE round trips in Rust (client and server) for register, login, wrong password, password change, replayed and expired state, lockout.
- Fixtures: tokens and records produced by the previous system must verify and log in, run by the consuming application.

## Out of scope
Authorization (tiers, features, quotas), routes and HTTP handlers (the library ships extractors, not a router), database code, trusting identity headers from a proxy (applications forward short-lived signed `Assertion`s instead), JavaScript glue beyond the `wasm-bindgen` output, other web frameworks, OAuth/OIDC.
