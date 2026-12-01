# hmmly-keys part B2: key fingerprints and key-change detection (final design, not implemented)

**Status:** finalized design for review, with known-answer test vectors. No repository, code or release exists. Nothing is built until the owner approves it. Part B1 (wrapped private keys) is separate and still open (see `hmmly-keys.md`).

Reference implementation for the vectors: [`hmmly-keys-b2-reference.py`](hmmly-keys-b2-reference.py) (Python, standard library only). The vectors below were also reproduced by an independent Rust implementation written from this text, using a different hash library and different arithmetic for the digits; all values agreed. The first consumer then implemented sections 3 and 4 from this text alone (without the script) in a separate Python script: F1 to F6, P1 to P3 and A1 all matched, and it found no ambiguous sentence. A consumer should implement from this text and compare with the vectors rather than copy the script.

## 1. What it is for, and what it is not

Two users of an end-to-end encrypted app each hold a public key that the server hands to the other. A malicious or compromised server could hand out a substitute key and read the messages. B2 gives clients two things:
1. a **fingerprint** (safety number) for a pair of users, which the two users can compare out of band (in person, by phone) to confirm that they see the same keys;
2. **pins**: the client remembers which key it first saw for a contact and reports when the key changes, instead of silently accepting the new one.

**Limits, stated plainly.**
- Trust on first use: a substitution at the very first contact is invisible to the client. Only comparing fingerprints out of band defends against that, and only if users do it.
- It makes substitution detectable; it does not prevent a server from withholding keys or from showing different users different keys.
- Pins live on the device. If the browser's storage is cleared, every contact becomes "first" again, and a substitution made in the meantime is not detected.
- This is not a messaging protocol: no ratchet, no forward secrecy, no change to any message format.

## 2. What the application must guarantee

1. **One canonical byte string per key.** The library hashes the key bytes exactly as given and never converts or normalizes them. The bytes a user holds for their *own* key must be identical to the bytes the server hands to their contacts (same export format, same encoding, no re-encoding in between); if one side used raw and the other SPKI, the two users would compute different fingerprints for the same key. Pass raw bytes, not the base64 text.
2. **Stable, never-reassigned account identifiers** (non-empty UTF-8). They are part of what is hashed.
3. **Pins stored per viewer.** The viewer's own identifier is part of the pin (section 4), so another account on the same browser cannot reuse or overwrite a pin: such a mix-up reads as "changed" (a warning), never as "same".

## 3. Fingerprint

All integers are 4-byte big-endian. `lp(x)` means `len(x) as u32` followed by `x`.

1. For each of the two parties build `entry = lp(account_utf8) || lp(key)`. An empty account or an empty key is an error (`EMPTY_ACCOUNT`, `EMPTY_KEY`).
2. Order the two entries by plain lexicographic byte comparison of the whole entry, `lp(account) || lp(key)` taken as raw bytes (smaller first). Because of the ordering, both users compute the same value whichever of them is "own".
3. `digest = SHA-256( lp("hmmly-keys/fingerprint/v1") || smaller_entry || larger_entry )`.
4. `digits`: read `digest` as a big-endian 256-bit number, take it modulo 10^32, write it as exactly 32 decimal digits (leading zeros kept) and split into 8 groups of 4, separated by a single space: `6464 9787 4274 8374 5348 2607 9570 2961`.

Why this shape:
- Length prefixes make the encoding unambiguous: account `ab` with key `c` and account `a` with key `bc` hash differently (vectors F4, F5).
- Both accounts and both keys are bound in, so the number is specific to this pair. A server that substitutes keys for both directions gives the two users different numbers (each sees a fingerprint computed from different keys), which is exactly what the comparison reveals.
- 32 decimal digits display log2(10^32) ≈ 106 bits. Substituting a key without changing the displayed number needs a preimage on a 106-bit truncation: about 2^106 work for one target, still about 2^76 against a billion simultaneous targets. The digit count is part of the versioned format; a longer display needs a new version label.
- Reducing a 256-bit number modulo 10^32 has a bias of about 10^-45, which is negligible.

## 4. Pins

`pin_hash = SHA-256( lp("hmmly-keys/pin/v1") || lp(viewer_utf8) || lp(contact_utf8) || lp(key) )`

A stored pin is the string `hk1:` + 64 lowercase hex digits of `pin_hash` + `:v` (verified) or `:u` (unverified). Applications store it as an opaque string. A pin never contains the key itself.

### State machine (per viewer and contact)

| Stored state | Call | Result | Stored state afterwards |
|---|---|---|---|
| none | `observe(key)` | `first`, new pin returned for storing | pinned, unverified |
| pinned `k` | `observe(k)` | `same` (reports whether verified) | unchanged |
| pinned `k` | `observe(k')`, `k'` ≠ `k` | `changed` (reports whether the old pin was verified) | **unchanged** (never accepted automatically) |
| pinned `k` | `accept_change(k')` | new pin for `k'` | pinned `k'`, unverified |
| pinned `k` | `mark_verified(k)` | pin with `:v` | pinned `k`, verified |
| pinned `k` | `mark_verified(k')`, `k'` ≠ `k` | error `KEY_MISMATCH` | unchanged |
| unparseable string | any | error `BAD_PIN` | unchanged |

Rules:
- `changed` leaves the stored pin untouched. Only an explicit `accept_change` (a user decision) replaces it, and the replacement is unverified again.
- `mark_verified` only succeeds for the key that is currently pinned, so a user cannot "verify" a key that was never pinned.
- A `changed` result on a previously verified pin deserves a stronger warning than on an unverified one; the result carries that flag.
- Applications should treat `BAD_PIN` like `changed`.
- Concurrent tabs may race on the first pin (last writer wins). That does not help an attacker: both writes are keys the server really served.

## 5. Interfaces

Rust (pure functions; no storage trait, because the logic is a function of strings the app stores itself):

```rust
pub struct KeyRef<'a> { pub account: &'a str, pub key: &'a [u8] }
pub fn fingerprint(own: KeyRef<'_>, theirs: KeyRef<'_>) -> Result<Fingerprint, Error>;
impl Fingerprint { pub fn digits(&self) -> String; pub fn digest(&self) -> [u8; 32]; }

pub enum Observation { First, Same { verified: bool }, Changed { previous_verified: bool } }
pub fn observe(stored: Option<&str>, viewer: &str, contact: &str, key: &[u8]) -> Result<(Observation, Option<String>), Error>; // Some(pin) only for First
pub fn accept_change(viewer: &str, contact: &str, key: &[u8]) -> Result<String, Error>;
pub fn mark_verified(stored: &str, viewer: &str, contact: &str, key: &[u8]) -> Result<String, Error>;
```

Browser (WASM) exports, storage stays in JavaScript (for example `localStorage`):
- `fingerprint(ownAccount, ownKey: Uint8Array, theirAccount, theirKey: Uint8Array) -> string` (the grouped digits)
- `observe_key(stored: string | null, viewer, contact, key: Uint8Array) -> { outcome: "first" | "same" | "changed", verified: boolean, pin: string | null }` (`pin` is set only for `first`; store it)
- `accept_key_change(viewer, contact, key) -> string`
- `mark_key_verified(stored, viewer, contact, key) -> string` (throws `KEY_MISMATCH` or `BAD_PIN`)

Errors are thrown as exactly these strings: `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN`, `KEY_MISMATCH`.

What the application still owns: showing the warning, stopping sends to a contact whose key changed until the user accepts or verifies, showing the digits, and deciding what "verified" requires (the user has compared the digits). The library cannot make a user compare them.

## 6. Test vectors (from the reference script)

Inputs: `key_a` = bytes `0..=64` (65 bytes); `key_b` = bytes `100..=164` (65 bytes); `key_b_flipped` = `key_b` with the lowest bit of its first byte flipped; `alice = ("alice-id", key_a)`, `bob = ("bob-id", key_b)`. The unicode party is account `zoë-ü` (UTF-8) with a 65-byte key: the byte `0x04` followed by the bytes `0x01` through `0x40`.

| Id | What | Value |
|---|---|---|
| F1 | `fingerprint(alice, bob)` digits | `6464 9787 4274 8374 5348 2607 9570 2961` |
| F1 | its SHA-256 digest | `31bc30a86227a5ee933b93a5379c37d15f8049f87d7db08e2b0a3321903adeb1` |
| F2 | `fingerprint(bob, alice)` | identical to F1 |
| F3 | bob's key with one bit flipped | `1747 6144 8974 2890 0402 7323 8919 4618` |
| F4 | `(alice, ("ab", b"c"))` | `5214 4607 0049 1442 1633 2436 8984 7791` |
| F5 | `(alice, ("a", b"bc"))` | `0870 9888 9047 0369 7612 7149 1574 0786` |
| F6 | `(("zoë-ü", unicode key), bob)` | `1592 0419 4607 9897 1536 3110 7588 1360` |
| P1 | pin: alice views bob, unverified | `hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:u` |
| P2 | same, verified | `hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:v` |
| P3 | pin: carol views bob, unverified | `hk1:896b92f551892b1d148bd1f1b7d334951d980f161d4960265c180a37f5611e5f:u` |
| A1 | `accept_change(alice, bob, key_b_flipped)` | `hk1:3e7dd3a40c396fa0fcba84cc3be99a0a28685c4b5a5d00aa0943cb91335f754e:u` |

Behaviour vectors: `observe(None, alice, bob, key_b)` → `first` and pin P1. `observe(P1, alice, bob, key_b)` → `same`, unverified, nothing to store. `observe(P1, alice, bob, key_b_flipped)` → `changed`, stored pin unchanged. `observe(P1, carol, bob, key_b)` → `changed` (a pin read under the wrong viewer). `mark_verified(P1, alice, bob, key_b)` → P2. `mark_verified(P1, alice, bob, key_b_flipped)` → `KEY_MISMATCH`. F2 equals F1, F3 through F5 all differ from F1 and from each other.

## 7. Test plan for the implementation

Known-answer vectors above (Rust and WASM, both must produce them); symmetry and ordering; framing ambiguity (F4/F5); empty inputs; every row of the state machine; pins from another viewer or contact; malformed pin strings (wrong prefix, wrong length, bad flag, non-hex); a fuzz test that no input panics; the WASM exports exercised under Node as the browser client's smoke test is; the build and release tooling of `hmmly-auth` (pinned toolchain, reproducible build, checksums, attestation) reused unchanged.

## 8. Open points

1. **Digit count and grouping:** 32 digits in groups of 4 as above (about 106 bits). Anyone wanting more must raise the count in a new version label.
2. **Key bytes:** the application confirms that its own-key bytes and the bytes served to contacts are identical (section 2.1).
3. **Where the app keeps pins:** per viewer, as an opaque string; clearing storage resets all contacts to "first".
4. **Review:** an independent reviewer should read sections 3 and 4 and the vectors before any production reliance. The construction is deliberately plain (SHA-256 with domain separation and length prefixes), but it is still a new format.
5. **Effort after approval:** about 2 to 3 days for the Rust crate, the WASM exports, the tests and the Node smoke test.
