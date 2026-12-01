# Proposal: `hmmly-keys` (not implemented)

**Status:** design for review. No repository, code or release exists. It would be a separate repository with its own release train, because it is cryptographic format design and must not ride on the authentication library's releases. Nothing here is built until the owner approves it and an independent cryptographic review is arranged.

Two parts, in this order: **(B2) key fingerprints and key-change detection** (small, no format risk), then **(B1) a versioned, password-wrapped private-key format** (larger, needs review).

## 1. Problem and threat model

An end-to-end encrypted app keeps each user's private key on the server, wrapped with a key derived from the user's password, and the server hands out other users' public keys.

| Adversary | Has | What we want |
|---|---|---|
| A. Database leak | wrapped-key blobs only | Cracking a password offline should cost as much as the best practical KDF allows, and with the OPAQUE export key (B1) should be impossible without the server's secret. |
| B. Server compromise | database plus server secrets (including the OPAQUE server setup) | Offline guessing costs the full KDF price (Argon2id), nothing less. |
| C. Malicious server | can serve any public key | Clients should be able to notice a changed key. They cannot prevent substitution on first contact (see B2 limits). |
| D. Network attacker | traffic | Out of scope here (TLS and the existing protocol). |
| E. Compromised device or delivered code | the user's browser | Out of scope: it breaks everything. Release integrity of the client is a separate topic. |

**Non-goals:** a messaging protocol, ratcheting or forward secrecy, key transparency logs, group keys, changing any existing message envelope.

## 2. B2: fingerprints and key-change detection

### API (Rust, also exposed through WASM; storage-agnostic)

```rust
pub struct KeyRef<'a> { pub account: &'a str, pub public_key: &'a [u8] }   // bytes exactly as the app uses them
pub fn fingerprint(a: &KeyRef, b: &KeyRef) -> Fingerprint;   // symmetric: both sides compute the same value
impl Fingerprint { pub fn digits(&self) -> String; /* grouped decimal, for reading aloud or comparing */ }

pub trait KeyPins {                        // implemented by the app (browser storage, a database, ...)
    fn get(&self, contact: &str) -> Result<Option<Pin>, Error>;
    fn put(&self, contact: &str, pin: Pin) -> Result<(), Error>;
}
pub enum Observation { First, Same, Changed { previous: Pin } }
pub fn observe(pins: &impl KeyPins, contact: &str, key: &[u8]) -> Result<Observation, Error>;
pub fn accept_change(..); pub fn mark_verified(..);   // explicit user decisions
```

### Design
- `Fingerprint = SHA-256("hmmly-keys/fingerprint/v1" || the two (account, key) pairs, length-prefixed, ordered by byte comparison)`. Domain separation and ordering make it symmetric and unambiguous. Both accounts are bound in, so a fingerprint for one conversation is not valid for another.
- Displayed length: at least 100 bits (about 31 decimal digits), because an attacker substituting a key can grind candidate keys until the displayed part matches. The exact encoding is fixed during review, with test vectors.
- `observe` pins the first key it sees (trust on first use). A different key later is reported as `Changed` and is **never accepted automatically**: the app must show a warning and stop sending until the user confirms (`accept_change`) or compares fingerprints (`mark_verified`).

### Honest limits
- Trust on first use: a malicious server can substitute a key at first contact and nothing in the client can tell. Comparing fingerprints out of band is the only defence, and it needs the user to do it.
- It makes substitution detectable later; it does not stop a server from withholding keys or from showing different users different keys, which only a transparency log would address (out of scope).
- Account identifiers must be stable and not server-reassignable, or the binding means nothing.

### Effort and tests
About 2 to 3 days after design approval. Known-answer vectors, symmetry and ordering tests, a collision check on the framing, `observe` state-machine tests (first, same, changed, accept, verify, concurrent pin), WASM smoke test.

## 3. B1: versioned, password-wrapped private key

### What exists today (as observed in the first consumer)
PBKDF2-HMAC-SHA256 with 200,000 iterations, a 16-byte random salt, AES-256-GCM over the PKCS#8 private key, stored as `{ salt, iv, ciphertext }`. 200,000 is below current guidance (about 600,000 for PBKDF2-SHA256, or Argon2id), and nothing records the parameters in the blob.

### Proposed v1 format
`{ v: 1, kdf: { alg: "argon2id", m, t, p, salt }, nonce, ciphertext }`

- **Key derivation, two options (decide in review):**
  - **Option A, export key only:** `wrap_key = HKDF-SHA256(export_key, info = "hmmly-keys/wrap/v1" || account)`. The OPAQUE export key is already stretched (Argon2 inside OPAQUE) and depends on the server's secret. No extra KDF cost at login. Strength equals OPAQUE's own.
  - **Option B, export key plus password:** `wrap_key = HKDF-SHA256(len||Argon2id(password, salt, m, t, p) || len||export_key, info = ...)`. Defence in depth, slower: a second Argon2id on the client (about 0.5 to 1 s at 64 MiB).
  Recommendation: B, with parameters chosen for the slowest supported device, unless login time is judged unacceptable.
- **AEAD:** AES-256-GCM with a random 96-bit nonce (one blob per re-wrap, so nonce collision risk is negligible), through the browser's WebCrypto, so the WASM size does not grow. XChaCha20-Poly1305 is the alternative if WebCrypto is not wanted (adds WASM size).
- **Associated data:** `"hmmly-keys/wrap/v1" || account || canonical(kdf parameters)`. The blob is bound to the account and its parameters.
- **Downgrade protection:** the client enforces minimum parameters and refuses a blob below them. Otherwise a malicious server could hand back a blob with weak parameters.
- **Re-wrap** on every password change, and whenever the stored parameters are below the current minimum.

### Migration from the old format
At a successful login the client already has the password: decrypt the old blob, wrap as v1, **verify by decrypting the new blob locally**, upload it, and only then let the server drop the old one. The old decrypt path stays read-only until everyone has migrated, then is removed in a major version. A failed step leaves the old blob untouched.

### Caveats the app must accept
1. **The export key depends on the OPAQUE server setup** (the OPRF seed) **and on the credential identifier.** Losing or regenerating the server setup, or changing the identifier derivation (for example rotating the pepper), changes every export key and makes every v1 blob undecryptable. The setup secret needs master-key-grade backup and must never be regenerated.
2. A password reset therefore loses the old private key and so the message history, unless the app adds a recovery key (a random 256-bit key shown to the user once, wrapping a second copy of the private key). That is an app decision with its own risks (the user must keep it).
3. What it buys: an attacker with only the database cannot guess passwords offline without the server's OPRF key. An attacker with the database and the server secrets is back to the Argon2id cost. A weak password is still weak. A compromised device or delivered code is not addressed.

### Effort and tests
About a week including migration tooling, plus review lead time. Known-answer vectors for HKDF, Argon2id and AES-GCM; cross-implementation tests (Rust against WebCrypto in Node); blob fuzzing; downgrade and tampering tests (parameters, account, version); migration tests with blobs produced by the old code.

## 4. Repository and release

- New repository `hmmly-keys`: one crate with modules `fingerprint`, `pins`, `wrap`, plus a WASM crate. Own `CHANGELOG`, semver tags, and the same release-integrity tooling as `hmmly-auth` (checksums, pinned toolchain, reproducible build, dependency audit).
- It takes the OPAQUE export key as plain bytes and does not depend on `hmmly-auth`.
- Marked pre-release until an independent review has covered the key-wrapping format.

## 5. Decisions needed before any code
1. Approve the scope (B2 first, B1 second) and the separate repository.
2. B1: Option A or B; whether to offer a recovery key; the Argon2id parameter budget for the slowest supported device; AEAD choice.
3. Fingerprint display format and length.
4. Who performs or commissions the independent review, and when.
5. For B1 migration: the exact current blob and message-envelope specifications, and fixtures made by the old code.
