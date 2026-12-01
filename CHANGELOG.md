# Changelog

Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.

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
