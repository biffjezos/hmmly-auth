#!/usr/bin/env python3
"""Reference implementation of hmmly-keys part B2 (fingerprints and key pins), standard library only.

It exists to produce the known-answer vectors in hmmly-keys-b2.md and to let anyone cross-check an
implementation from the spec. Run it: `python3 hmmly-keys-b2-reference.py` prints the vectors.
"""
import hashlib
import struct

FINGERPRINT_LABEL = b"hmmly-keys/fingerprint/v1"
PIN_LABEL = b"hmmly-keys/pin/v1"
DIGITS = 32  # 10**32 > 2**106: at least 100 bits are displayed


def lp(data: bytes) -> bytes:
    """Length-prefix: 4-byte big-endian length, then the bytes."""
    return struct.pack(">I", len(data)) + data


def entry(account: str, key: bytes) -> bytes:
    account_bytes = account.encode("utf-8")
    if not account_bytes:
        raise ValueError("EMPTY_ACCOUNT")
    if not key:
        raise ValueError("EMPTY_KEY")
    return lp(account_bytes) + lp(key)


def fingerprint_digest(own: tuple, theirs: tuple) -> bytes:
    """SHA-256(lp(label) || smaller entry || larger entry); entries compared as raw bytes, so both sides agree."""
    first, second = sorted([entry(*own), entry(*theirs)])
    return hashlib.sha256(lp(FINGERPRINT_LABEL) + first + second).digest()


def fingerprint_digits(own: tuple, theirs: tuple) -> str:
    """The digest as a big-endian integer, modulo 10**32, zero-padded, in groups of four."""
    number = int.from_bytes(fingerprint_digest(own, theirs), "big") % 10**DIGITS
    text = str(number).zfill(DIGITS)
    return " ".join(text[i : i + 4] for i in range(0, DIGITS, 4))


def pin_hash(viewer: str, contact: str, key: bytes) -> bytes:
    """SHA-256(lp(label) || lp(viewer) || lp(contact) || lp(key)): binds a pin to who is looking and at whom."""
    for part in (viewer, contact):
        if not part:
            raise ValueError("EMPTY_ACCOUNT")
    if not key:
        raise ValueError("EMPTY_KEY")
    return hashlib.sha256(lp(PIN_LABEL) + lp(viewer.encode()) + lp(contact.encode()) + lp(key)).digest()


def pin(viewer: str, contact: str, key: bytes, verified: bool) -> str:
    return "hk1:" + pin_hash(viewer, contact, key).hex() + (":v" if verified else ":u")


def observe(stored, viewer: str, contact: str, key: bytes):
    """Returns (outcome, verified, pin_to_store). The pin only changes on first contact."""
    if stored is None:
        return ("first", False, pin(viewer, contact, key, False))
    version, digest, flag = stored.split(":")  # malformed input raises: callers treat that as 'changed'
    if version != "hk1" or flag not in ("v", "u") or len(digest) != 64:
        raise ValueError("BAD_PIN")
    verified = flag == "v"
    if digest == pin_hash(viewer, contact, key).hex():
        return ("same", verified, None)
    return ("changed", verified, None)


def accept_change(viewer: str, contact: str, key: bytes) -> str:
    return pin(viewer, contact, key, False)


def mark_verified(stored: str, viewer: str, contact: str, key: bytes) -> str:
    outcome, _, _ = observe(stored, viewer, contact, key)
    if outcome != "same":
        raise ValueError("KEY_MISMATCH")
    return pin(viewer, contact, key, True)


if __name__ == "__main__":
    key_a = bytes(range(0, 65))      # stand-ins for 65-byte uncompressed P-256 public keys
    key_b = bytes(range(100, 165))
    key_b_flipped = bytes([key_b[0] ^ 1]) + key_b[1:]
    alice, bob = ("alice-id", key_a), ("bob-id", key_b)

    print("F1 fingerprint(alice, bob)        =", fingerprint_digits(alice, bob))
    print("F1 sha-256 digest                 =", fingerprint_digest(alice, bob).hex())
    print("F2 fingerprint(bob, alice)        =", fingerprint_digits(bob, alice), "(must equal F1)")
    print("F3 one bit of bob's key flipped   =", fingerprint_digits(alice, ("bob-id", key_b_flipped)))
    print("F4 accounts 'ab'+key 'c'          =", fingerprint_digits(alice, ("ab", b"c")))
    print("F5 accounts 'a' +key 'bc'         =", fingerprint_digits(alice, ("a", b"bc")), "(must differ from F4)")
    print("F6 unicode account                =", fingerprint_digits(("zoë-ü", b"\x04" + bytes(range(1, 65))), bob))
    print()
    print("P1 pin(alice views bob, unverified) =", pin("alice-id", "bob-id", key_b, False))
    print("P2 pin(alice views bob, verified)   =", pin("alice-id", "bob-id", key_b, True))
    print("P3 pin(carol views bob, unverified) =", pin("carol-id", "bob-id", key_b, False), "(differs from P1)")
    stored = pin("alice-id", "bob-id", key_b, False)
    print("O1 observe(None)            =", observe(None, "alice-id", "bob-id", key_b))
    print("O2 observe(P1, same key)    =", observe(stored, "alice-id", "bob-id", key_b))
    print("O3 observe(P1, flipped key) =", observe(stored, "alice-id", "bob-id", key_b_flipped))
    print("O4 observe(P1 as carol)     =", observe(stored, "carol-id", "bob-id", key_b), "(storage mix-up reads as changed)")
    print("V1 mark_verified(P1)        =", mark_verified(stored, "alice-id", "bob-id", key_b))
    try:
        mark_verified(stored, "alice-id", "bob-id", key_b_flipped)
    except ValueError as error:
        print("V2 mark_verified(P1, flipped key) raises", error)
    print("A1 accept_change(flipped)   =", accept_change("alice-id", "bob-id", key_b_flipped))
