# Changelog

Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.

## 0.6.0

Breaking (minor, while < 1.0). Three hardenings of the 0.5.0 lock and re-authentication, suggested by the standards review of 0.5.0. The OPAQUE cipher suite, Argon2 parameters, wire format and JWT claim names are unchanged, and the browser client is untouched.

Changed (migration)
- The lock is no longer a policy switch. `Policy::allow_locked` is removed. `authenticate` and the axum `Auth` extractor always refuse a locked session (`SESSION_LOCKED`); `authenticate` returns `Claims<E>` again, as before 0.5.0. For the routes a locked session needs (re-authenticate, log out, report state) use the new `authenticate_session` (returns `Session<E>`, `is_locked()`) or the new axum extractor `MaybeLocked<A, P>` (`claims`, `is_locked()`). `Auth::is_locked()` is removed: an `Auth` is never locked.
- `OpaqueServer::reauth_finish` returns a `Reauthenticated` proof instead of `()`, and `Claims::reauthenticated(proof, ttl)` now takes it, uses it up, and returns `Result<Claims, Error>` (an error for a proof of another account). Without a proof, `auth_time` cannot be refreshed by accident.
- `Claims::authenticated_within`: an `auth_time` more than 60 s in the future is never recent (up to 60 s of clock skew still counts as just now). Before, any future value counted as just now, so a faulty issuer could grant permanent freshness.
- Tests: the new guards are covered and were mutation-checked (the skew bound in both directions, the proof's account check, `Session::unlocked`, the `Auth` and `MaybeLocked` extractors, the account named by the proof).

## 0.5.0

Breaking (minor, while < 1.0). Session lock, re-authentication and `auth_time`; migration notes below. The OPAQUE cipher suite, Argon2 parameters, wire format and the existing JWT claim names are unchanged, and the browser client gains no function (re-authentication uses the existing login functions).

Added
- Lock: `TokenStatus::{Active, Locked, Revoked}`, `Policy::allow_locked` (default false), `Session<E>` with `is_locked()`, `Auth::is_locked()` in axum, error `SESSION_LOCKED` (403). The lock is read from the store on every request (no extra lookup: it is the same call as per-token revocation) and a locked session is refused unless the policy allows it.
- `auth_time` claim: `Claims::auth_time`, `Claims::authenticated()`, `Claims::reauthenticated(ttl)`, `Claims::authenticated_within(max_age)`.
- Re-authentication of an existing session: `OpaqueServer::reauth_start(account, request)` and `reauth_finish(account, state_token, finalization)`. The account comes from the session, so only the password is typed; the client side is the ordinary login (the export key is returned as at login). See "Re-authentication, lock and unlock" in API.md.

Changed (migration)
- `TokenVersionStore::token_revoked(jti) -> bool` is replaced by `token_status(jti) -> TokenStatus` (same default that fails closed). Map your revoked ids to `Revoked` and return `Active` otherwise; add `Locked` where you lock.
- `authenticate` returns `Session<E>` instead of `Claims<E>`: use `session.claims`. The axum `Auth` extractor is unchanged for handlers that destructure `Auth { claims, .. }`.
- `Claims` has a new public field `auth_time: Option<u64>`: code that builds `Claims { .. }` by struct literal must add `auth_time: None`; `Claims::new` is unchanged. `auth_time` is now a registered claim name: an extension field called `auth_time` is refused when issuing.
- `Lockouts::password_change` is renamed `current_password` and now also counts failed re-authentications (one counter per account), so password change and re-authentication share one guess budget.
- Tests: locked sessions refused by default and allowed only by the policy (core and through the axum router), the lock never applying to tokens without a `jti`, `auth_time` semantics, re-authentication bound to the account and its own flow, same export key as login, shared lockout; each new guard was mutation-checked.

## 0.4.0

Breaking (minor, while < 1.0). Two features and two hardenings; migration notes below.

Added
- Attestations: `Attestation<E>`, `AttestationSigner` (`Signer<Attested>`), `AttestationVerifier`, `MAX_ATTESTATION_TTL` (30 min), `Verifier<Attested>::{verify_attestation, max_ttl}`, `UsedTokens`, `consume_attestation`, errors `ATTESTATION_INVALID` and `ATTESTATION_USED` (401). A proof from one issuer to one consumer about a session with no account: own header type `hmmly-attestation+jwt`, EdDSA only (no HS256 constructor exists), `aud` and `jti` required, `iss` must equal the key id, 5 s leeway, lifetime ceiling enforced by issuer and verifier, single use through an atomic store operation. See API.md.
- Per-token revocation: `Claims::jti` (optional), `new_jti()`, and the defaulted `TokenVersionStore::token_revoked(jti)`, called by `authenticate` (so by every axum `Auth` extractor) for tokens that carry a `jti`. Optional and free for apps that do not use it. The default fails closed.

Changed (migration)
- `Claims` has a new public field `jti: Option<String>`: code that builds `Claims { .. }` by struct literal must add `jti: None`; `Claims::new` is unchanged. `jti` is now a registered claim name: an extension field called `jti` is refused when issuing (and a token carrying one no longer deserializes into that extension), so remove it and use `claims.jti`.
- The role `service` is reserved for service tokens: `Signer<User>`/`UserKeys` refuse to issue a user token with it and user verifiers refuse one. Service and user tokens share the header type `JWT` (a compatibility contract), so this closes the case where a key registered for both kinds let a token pass as the other. Keep one key per kind regardless.
- `Signer::hs256`, `Verifier::with_hs256` and `Keys<K>` are available for `User`, `Service` and `Forwarded` only (the new sealed `SharedSecret` marker); no existing call changes.
- Tests: attestation guards with a mutation check for each (one kind never verifies as another with one key shared by all four, algorithm confusion, forged kid/iss, `jti` shape, lifetime, leeway, single use under parallel requests), per-token revocation including the axum extractors.

## 0.3.3

Additive; no break.

- `Client::register_finish_with_key` and the browser export `register_finish_with_key(password, serverResponse) -> { upload, exportKey }`: finishing a registration (or a password change) also returns the OPAQUE export key, for data that is protected with it on the client. The new key equals what every later login returns. `register_finish` is unchanged (now a thin wrapper). Both check the new password against the policy.
- Tests: the export key is fixed by the registration (equal at registration and at every login), changes with every new registration even for the same password, and the export key of the frozen fixture record is pinned (old-code and library derivations must agree). Documented in API.md.

## 0.3.2

No API or wire-format change. The first release built and attested by CI.

- Release workflow enabled (`.github/workflows/release.yml`): when a release is published it rebuilds the browser client with the pinned tools, attaches the built files with `SHA256SUMS`, `SRI` and `BUILD-INFO`, and publishes a signed build-provenance attestation. A manual test run on commit `a8af2fb` produced files byte-identical to independent builds made in two other environments (the build is reproducible across machines). Earlier tags (up to 0.3.1) have no attached files and no attestation.
- `scripts/toolchain.env`: the binaryen 121 tarball checksum is filled in (provenance in the file). A consumer exercised `install-binaryen.sh` and a pinned build end to end. At the earlier tags the checksum is empty and the pinned build refuses to run.
- `BUILD-INFO` records the tag being built in CI (it said `none` on a detached checkout).
- `ci/workflows/release.yml` gained a manual test-run trigger (builds and attests, attaches nothing).

## 0.3.1

Throttling. Additive; the one move keeps the old paths working.

Added
- `Throttle<A>` with `Limits` (per IP, global, per account), `Limit`, `Decision`, `TrustedProxies` (`none()` by default, `hops(n)`): soft limits, 429 with `Retry-After`, IPv6 grouped by /64, refused requests not counted, only failed proofs count against an account, unknown identifiers treated like known ones.
- axum `Admitted<A>` extractor and the `Retry-After` header on rate-limit rejections; `Error::RateLimited { retry_after_secs }` (`RATE_LIMITED`, 429).
- `AttemptStore::retry_after` (optional, defaulted); `MemoryAttempts` now caps its size.

Changed
- `AttemptStore` and `MemoryAttempts` moved to `hmmly-auth-core`; `hmmly_auth_opaque::{AttemptStore, MemoryAttempts}` re-export them, so existing paths and implementations keep working.

## 0.3.0

Password policy (client side). Breaking for the browser client by one added call.

Added
- `PasswordPolicy::new(min, max)` (min 8..=128, optional max up to 1024), `PolicyViolation` with stable codes, `Client::set_password_policy`, `Client::check_new_password`. Length is counted in Unicode scalar values as typed; no trimming, no normalization.
- Browser exports `set_password_policy(min, max?)` and `set_password_denylist(callback | null)` (an optional in-browser callback; no network breach check by design).
- `scripts/test-wasm.sh` and `wasm/tests/smoke.cjs`: runs the compiled client under Node (policy errors, denylist, the second-step check, the existing exports).

Breaking
- Registration (and so a password change) refuses until a policy was set: `register_start` / `register_finish` throw `NO_PASSWORD_POLICY` in the browser, `ClientError::NoPolicy` in Rust. Add one `set_password_policy(...)` call at startup. Login is unaffected.
- The new password is checked at both `register_start` and `register_finish`. A violation throws `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `PASSWORD_NOT_TEXT` or `PASSWORD_DENIED`.
- `ClientError` is `#[non_exhaustive]` and has new variants (`NoPolicy`, `Policy`).
- Browser client size: 133,787 bytes (trial build with binaryen 108), 4 KB more than 0.2.1.

## 0.2.1

No API or wire-format change.

- Release integrity tooling for the browser client: `scripts/release-assets.sh` (writes `SHA256SUMS`, `SRI`, `BUILD-INFO`), `scripts/verify-release.sh` (rebuild and compare), a pinned compiler (`rust-toolchain.toml`), `scripts/install-binaryen.sh` with `scripts/toolchain.env`. The build now uses `--locked` and remaps absolute paths, so it is independent of the directory it is built in (tested); its output differs from the 0.1.1 and 0.2.0 builds.
- Binaryen is pinned to version 121, but the tarball checksum is NOT filled in yet: the install script and the release script refuse to work with an unverified one until it is. The size and hashes of a pinned build may therefore differ from the trial builds made so far (129,703 bytes with binaryen 108).
- Minimum supported Rust version corrected to 1.88 (it was declared 1.85, which the dependency tree never allowed); verified building and testing with 1.88.
- `deny.toml` and `cargo deny check` (advisories, licenses, sources). Two advisories in the pinned `opaque-ke` pre-release's dependencies are ignored with written reasons (RUSTSEC-2026-0620 curve25519-dalek AVX-512 backend: not used on stable or in the browser build; RUSTSEC-2026-0387 crypto-bigint timing: not reached by the Ristretto255 suite, judged from the code). The real fix is a newer `opaque-ke`.
- Ready-made CI and release workflows in `ci/workflows/` (not active: they must be copied into `.github/workflows/` by someone with that permission). No license file yet (the owner has not chosen one).

## 0.2.0

Security hardening. Core is additive (every 0.1 call still works, and the 0.1 tests pass unchanged); the breaking points are listed below.

Added
- `Signer<K>` / `Verifier<K>` / `Verify<K>` for `K` in `User`, `Service`, `Forwarded`: HS256 or Ed25519 (`generate_ed25519`), key ids, key sets with a per-entry algorithm (the algorithm is never taken from the token), rotation, verify-only keys that cannot issue, and a legacy `kid`-less HS256 entry so rollouts do not log anyone out.
- `iss` / `aud`: stamped by the signer, enforced by the verifier (`expect_issuer`, `expect_audience`), with `accept_unscoped_until(deadline)` for a migration window.
- Per-service keys: a service signer may only name itself as `sub`, and a `Verifier<Service>` refuses a token whose `sub` differs from its `kid`.
- Identity assertions: `Assertion<E>`, `AssertionSigner`, `AssertionVerifier`, `MAX_ASSERTION_TTL` (30 s), their own token type, mandatory audience, 5 s leeway; axum `Asserted<A, P>` (header `x-hmmly-assertion`, no revocation lookup).
- `Verifier::leeway`, `authorize`, `Error::NoAssertion` / `Error::AssertionInvalid`.

Breaking
- axum: `Auth` and `ServiceAuth` read `Arc<Verifier<User>>` / `Arc<Verifier<Service>>` from state instead of `Arc<UserKeys>` / `Arc<ServiceKeys>`, so services need no signing key. With `Keys`: `Arc::new(keys.verifier().clone())`.
- `Error` is `#[non_exhaustive]`.
- `iss` and `aud` are reserved claim names for extensions.

## 0.1.1

No API or wire-format change.

- Browser client size: 129,896 bytes with the new script, against 310,966 bytes for 0.1.0 built with a plain `wasm-bindgen` run. New `scripts/build-wasm.sh` builds it the recommended way: `wasm-bindgen --remove-name-section --remove-producers-section`, then `wasm-opt -Oz`. Removing the name section is most of the saving.
- Release profile: `panic = "abort"`, `codegen-units = 1`.
- `console_error_panic_hook` is now the optional `panic-hook` feature of `hmmly-auth-wasm`. `init()` is still exported and does nothing without it.
- Interop tests: records and messages cross between the previous browser client / server code and the library in both directions, and a record frozen from the old code must keep logging in.

## 0.1.0

First release.

- `hmmly-auth-core`: `Claims<E>` (registered claims `sub`, `role`, `tv`, `iat`, `exp` plus a flattened application extension), `ServiceClaims`, `UserKeys` / `ServiceKeys` (HS256, algorithm pinned), `App`, `Policy`, `Any`, `authenticate`, `TokenVersionStore`, `Error` with stable codes.
- `hmmly-auth-opaque`: pinned cipher suite (Ristretto255, TripleDH/SHA-512, Argon2 default parameters), base64 wire format, `client::Client`, `OpaqueServer` (register, login, password change), `Identifier` / `HmacPepper`, `CredentialStore` / `SessionStore` / `AttemptStore`, `MemorySessions` / `MemoryAttempts`, `conformance` checks, `Lockouts` (login off by default, password change 5 failures / 15 minutes).
- `hmmly-auth-axum`: `Auth<A, P>`, `ServiceAuth`, `Rejection`.
- `hmmly-auth-wasm`: browser client exporting `init`, `register_start`, `register_finish`, `login_start`, `login_finish`.
- Pins `opaque-ke` exactly (`=4.1.0-pre.1`) for byte compatibility with existing records.
