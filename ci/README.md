# CI workflows

`ci/workflows/*.yml` are the reference copies of the GitHub Actions workflows. The copies GitHub actually runs live in
`.github/workflows/`; pushing there needs a permission the build bot does not have, so the repository owner copies
them:

    mkdir -p .github/workflows && cp ci/workflows/*.yml .github/workflows/

Status:
- `release.yml` is enabled (since commit `a8af2fb`). When a release is published it rebuilds the browser client with
  the pinned tools, attaches the built files plus `SHA256SUMS`, `SRI` and `BUILD-INFO`, and publishes a signed
  build-provenance attestation. A manual test run (Actions -> release -> "Run workflow") builds and attests but
  attaches nothing. GitHub runs the workflow file as it exists at the tagged commit (as far as I know), so only
  tags made after the file was added are built and attested: 0.3.2 is the first.
- `ci.yml` is not enabled. It runs fmt, clippy, tests, a plain build and the docs, a build with the minimum supported
  Rust version (1.88), `cargo deny` (advisories, licenses, sources) and the size-budgeted browser build. Enable it
  by copying it as above.

The pinned `binaryen` checksum is in `scripts/toolchain.env`; the install step refuses to run without it. Actions are
pinned by commit hash; update the hashes deliberately.

Verify a downloaded file against its attestation:
`gh attestation verify <file> --repo biffjezos/hmmly-auth --signer-workflow biffjezos/hmmly-auth/.github/workflows/release.yml`.
