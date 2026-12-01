# API

What a consumer needs. Pin a tag:

```toml
hmmly-auth-core   = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.1.0" }
hmmly-auth-opaque = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.1.0" }
hmmly-auth-axum   = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.1.0" }
```
`hmmly-auth-opaque` has features `server` (default), `conformance`. Use `default-features = false` for the client only.

## Tokens (`hmmly-auth-core`)

```rust
// Claims on the wire: { sub, role, tv?, iat, exp, ...your fields }
let claims = Claims::new(account_id, "user", Some(token_version), Duration::from_secs(3600), MyExt { .. });
let token  = user_keys.issue(&claims)?;                  // Err if MyExt reuses sub/role/tv/iat/exp
let back: Claims<MyExt> = user_keys.verify_user(&token)?; // signature + expiry, algorithm pinned to HS256
```
- `UserKeys::hs256(secret: &[u8])`, `ServiceKeys::hs256(secret)`: separate types, so a user token never verifies as a service token. Secrets are yours to supply; the library reads no environment.
- Service tokens: `ServiceClaims::new(name, ttl)`, `service_keys.issue(&claims)`, `service_keys.verify_service(token)` (also requires `role == "service"`).
- `bearer(header_value) -> &str` strips an optional `Bearer ` prefix.

## Authentication and policy

```rust
struct Mine;
impl App for Mine { type Ext = MyExt; type Versions = MyVersions; }   // MyVersions: TokenVersionStore

struct Admin;
impl Policy<Mine> for Admin {
    fn check(c: &Claims<MyExt>) -> Result<(), Denied> { if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) } }
    // fn revocable(c) -> bool { true }   // default: token version must match the store
}

let claims = authenticate::<Mine, Admin>(&user_keys, &versions, token).await?;
```
- `TokenVersionStore::token_version(&self, account) -> Result<Option<u32>, Error>`; `None` = account gone = revoked.
- `Any` allows every valid token and is revocable only if the token has `tv`.
- Order: signature and expiry, policy, then revocation. Failures are `Error` values (see codes below).

## axum (`hmmly-auth-axum`)

State must provide, via `FromRef`: `Arc<UserKeys>`, `Arc<ServiceKeys>` (if you use `ServiceAuth`), `Arc<Mine::Versions>`.

```rust
async fn me(Auth { claims, .. }: Auth<Mine, Any>) -> String { claims.sub }
async fn internal(ServiceAuth(service): ServiceAuth) -> String { service.sub }   // header `x-service-token`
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
| `change_password_start(account, credential_request, registration_request).await -> PasswordChallenge { credential_response, registration_response, state_token }` | |
| `change_password_finish(account, state_token, finalization, upload).await -> Vec<u8>` | new record, only if the current password was proven |

State tokens are single-use and expire after 120 seconds. Lockout: `Lockouts { login: None, password_change: Some(5 failures / 15 min) }` by default; login lockout is opt-in.

Stores you implement (native `async fn`, no `dyn`):
- `CredentialStore::{by_identifier(&Identifier), by_account(&str)} -> Option<Credential { account, identifier, record }>`. Rebuild identifiers with `Identifier::from_stored(bytes)` and store `identifier.as_bytes()`.
- `SessionStore::{put(key, bytes, ttl), take(key)}`: `take` must return a value once. `AttemptStore::{count(key), fail(key, window), clear(key)}`.
- Check yours with `hmmly_auth_opaque::conformance::{sessions, attempts}` (feature `conformance`).
- For several replicas, back `SessionStore` and `AttemptStore` with shared storage; the in-memory ones are for one process.

## Browser (`hmmly-auth-wasm`)

Build with `scripts/build-wasm.sh [out-dir]` (needs `wasm-bindgen` CLI matching `Cargo.lock`, and `wasm-opt` from binaryen; it checks the version and says what to install). It runs cargo (release), `wasm-bindgen` with the name section removed, then `wasm-opt -Oz`. Options: `WASM_TARGET` (`web` default), `WASM_FEATURES=panic-hook` (readable panic messages, about 2 KB larger), `MAX_WASM_BYTES` (fail above a budget). Skipping the script and running a plain `wasm-bindgen` leaves the name section in and more than doubles the size (0.1.0: 310,966 bytes; 0.1.1 via the script: 129,896).

Exports: `init()`, `register_start(password: Uint8Array) -> string`, `register_finish(password, serverResponse) -> string`, `login_start(password) -> string`, `login_finish(password, serverResponse) -> { finalization, exportKey }`. A wrong password throws `"Incorrect password."`. `init()` installs the panic hook only when built with the `panic-hook` feature.

## Error codes

| Code | Status | Meaning |
|---|---|---|
| `NO_TOKEN` | 401 | no bearer token |
| `TOKEN_INVALID` | 401 | bad signature, expired, malformed |
| `TOKEN_REVOKED` | 401 | version mismatch or account gone |
| `NO_SERVICE_TOKEN` / `SERVICE_TOKEN_INVALID` | 401 | missing / invalid service token |
| `NOT_SERVICE_TOKEN` | 403 | valid token without role `service` |
| your `Denied(code)` | 403 | policy refusal |
| `MALFORMED_MESSAGE` | 400 | message did not parse; `Error::field()` names it (`registrationRequest`, `registrationUpload`, `credentialRequest`, `credentialFinalization`) |
| `LOGIN_SESSION_EXPIRED` | 400 | unknown, used, expired or wrong-flow state token (also: state belongs to another account) |
| `INVALID_CREDENTIALS` | 401 | login proof failed |
| `INVALID_CURRENT_PASSWORD` | 403 | password-change proof failed |
| `NO_CREDENTIAL` | 404 | account has no OPAQUE record |
| `LOCKED_OUT` | 429 | too many failures |
| `INTERNAL` | 500 | store or crypto failure; log it with `{:?}`, never send it |

## Compatibility contracts

- Claim names `sub`, `role`, `tv`, `iat`, `exp`; extension fields are flattened next to them.
- Cipher suite: Ristretto255, `TripleDh<Ristretto255, Sha512>`, `Argon2<'static>` default parameters (19 MiB, 2 passes, 1 lane); `opaque-ke` pinned exactly (`=4.1.0-pre.1`; a caret range would let a consumer without a lockfile float to a newer pre-release). Existing records and clients stay valid only while these stay fixed.
- The OPAQUE credential identifier is the bytes of the `Identifier`; for `HmacPepper` the lowercase hex of HMAC-SHA256.
- `ServerLoginParameters::default()` (no context string, no custom identifiers).
