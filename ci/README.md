# CI workflows (not active yet)

`ci/workflows/*.yml` are ready-made GitHub Actions workflows. They live here, outside `.github/`, because
pushing files into `.github/workflows/` needs a permission the build bot does not have. To enable them,
someone with that permission copies them:

    mkdir -p .github/workflows && cp ci/workflows/*.yml .github/workflows/

The release workflow runs the workflow file as it exists at the tagged commit (as far as I know), so the
first attested release must be a NEW tag made after these files are on `main`; the existing tags will not be
attested. Test first with Actions -> release -> "Run workflow" (builds and attests, attaches nothing).

Before the release workflow can succeed:
1. `BINARYEN_SHA256` in `scripts/toolchain.env` must be filled in (done on `main` after v0.3.1). The install step
   refuses to run while it is empty, so the release and wasm jobs fail closed until then.
2. Enable GitHub Actions for the repository.

What they do: `ci.yml` runs fmt, clippy, tests, a build with the minimum supported Rust version (1.88),
`cargo deny` (advisories, licenses, sources) and the size-budgeted browser build. `release.yml` runs when a
release is published: it rebuilds the client with the pinned tools, attaches the files plus `SHA256SUMS`, `SRI`
and `BUILD-INFO`, and publishes a build-provenance attestation. Actions are pinned by commit hash; update the
hashes deliberately.

Verify a downloaded file against its attestation: `gh attestation verify <file> --repo biffjezos/hmmly-auth`.
