# Changelog

Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.

## 0.1.0

First release.

- `hmmly-auth-core`: `Claims<E>` (registered claims `sub`, `role`, `tv`, `iat`, `exp` plus a flattened application extension), `ServiceClaims`, `UserKeys` / `ServiceKeys` (HS256, algorithm pinned), `App`, `Policy`, `Any`, `authenticate`, `TokenVersionStore`, `Error` with stable codes.
- `hmmly-auth-opaque`: pinned cipher suite (Ristretto255, TripleDH/SHA-512, Argon2 default parameters), base64 wire format, `client::Client`, `OpaqueServer` (register, login, password change), `Identifier` / `HmacPepper`, `CredentialStore` / `SessionStore` / `AttemptStore`, `MemorySessions` / `MemoryAttempts`, `conformance` checks, `Lockouts` (login off by default, password change 5 failures / 15 minutes).
- `hmmly-auth-axum`: `Auth<A, P>`, `ServiceAuth`, `Rejection`.
- `hmmly-auth-wasm`: browser client exporting `init`, `register_start`, `register_finish`, `login_start`, `login_finish`.
- Pins `opaque-ke` exactly (`=4.1.0-pre.1`) for byte compatibility with existing records.
