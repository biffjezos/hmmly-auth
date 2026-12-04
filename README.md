# hmmly-auth

Small, reusable authentication building blocks for Rust (axum) services and WASM clients:

- JWT claims, HS256 and Ed25519 keys with rotation, service tokens, gateway identity assertions, attestations (single-use proofs for sessions without an account) and revocation by account version or per token, session lock and `auth_time` (`hmmly-auth-core`)
- OPAQUE password-authenticated key exchange: register, login, password change, re-authentication of an existing session (`hmmly-auth-opaque`)
- axum extractors (`hmmly-auth-axum`)
- a browser OPAQUE client (`hmmly-auth-wasm`)

The library has no database code, no app routes and no user-facing text. Applications plug in storage through traits.

- Design: [ARCHITECTURE.md](ARCHITECTURE.md)
- Public API for consumers: [API.md](API.md)
- Releases: [CHANGELOG.md](CHANGELOG.md), semver git tags `vX.Y.Z`
- Proposals (not implemented): [docs/proposals/hmmly-keys.md](docs/proposals/hmmly-keys.md), with the final key-fingerprint design in [docs/proposals/hmmly-keys-b2.md](docs/proposals/hmmly-keys-b2.md)

**Status: pre-release, under development.** The API can still change between 0.x versions (see the changelog), the authentication code has not had an independent human review (it was reviewed only by AI agents, which share blind spots), and no license has been chosen yet. The same applies to the proposed `hmmly-keys` formats.

Depend on a tag, never a branch:

```toml
hmmly-auth-core = { git = "https://github.com/biffjezos/hmmly-auth", tag = "v0.6.0" }
```
