# hmmly-auth

A small, self-contained, reusable authentication library for Rust services (axum) and browsers (WASM).
Public repository. This session owns ONLY this library. Never reference or assume anything about a particular application.

## Goals
- As small as possible: no repeated code, strong abstractions, minimal public surface.
- Identity mechanics only: tokens, guards, OPAQUE flows, identifier derivation, WASM client.
- No authorization or product policy (tiers, features, quotas), no app routes, no database code.
- Security first. When two designs compete, the one with the smaller attack surface and less data exposure wins.

## Layout (cargo workspace)
- `core/`   (`hmmly-auth-core`)   claims, `Keys`, `Signer`/`Verifier` (HS256, Ed25519, key ids), service tokens, assertions, Policy, TokenVersionStore, errors. No HTTP, no OPAQUE.
- `opaque/` (`hmmly-auth-opaque`) pinned cipher suite, wire format, shared `client::Client`; with the default `server` feature also identifiers, server flows, stores and in-memory stores; `conformance` feature for store checks.
- `axum/`   (`hmmly-auth-axum`)   extractors `Auth<A, P>`, `ServiceAuth` and `Asserted<A, P>`. Nothing else.
- `wasm/`   (`hmmly-auth-wasm`)   `wasm-bindgen` wrapper around `client::Client` (cdylib). The generated JS is the JS API.

See `ARCHITECTURE.md` for the design and the stable error codes.

## Rules
- Storage only through traits. No database dependency anywhere.
- No user-facing text. Errors carry stable codes; applications map them to messages.
- Secrets and keys are handed in by the application. No globals, no environment reads.
- The OPAQUE cipher suite, Argon2 parameters, JWT claim names and base64 wire format are compatibility contracts. Never change them without a major version and a migration note.
- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, clippy pedantic clean (`cargo clippy --all-targets -- -D warnings`).
- No duplicated code: extract it. No dead code or speculative features.
- Do not log secrets, tokens, identifiers or user data.
- axum is the only supported web framework.

## Contract with consumers
- `API.md` is the only thing consumers read. Keep it accurate with every change.
- `CHANGELOG.md` for every release. Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.
- Consumers pin a tag, never a branch.
- Change requests arrive as GitHub issues. This repo is public: never put secrets, peppers, real emails or user data in code, tests, issues or commits.

## Working rules
- `cargo fmt`, `cargo clippy`, `cargo test --workspace`, a plain `cargo build --workspace --locked` (dev-dependencies hide missing features) and `cargo doc` must pass before every commit.
- Every session and attempt store implementation must pass `hmmly_auth_opaque::conformance`.
- Before a release also run `cargo deny check` and `scripts/release-assets.sh`; the minimum supported Rust version is tested with `cargo +1.88.0 check --workspace --locked`. An ignored advisory needs a written reason in `deny.toml`.
- The wasm crate must keep building via `scripts/build-wasm.sh`, and `scripts/test-wasm.sh` (Node smoke test) must pass. Watch its size (about 130 KB at 0.1.1); a dependency or feature that grows it needs a reason.
