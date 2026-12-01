# Changelog

Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.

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
