//! The cipher suite and wire format. Both are compatibility contracts: changing either breaks
//! every stored record and every deployed client.

use opaque_ke::{CipherSuite, Ristretto255, TripleDh, argon2::Argon2};
use sha2::Sha512;

/// Ristretto255 OPRF, `TripleDH` key exchange with SHA-512, Argon2id key stretching with the
/// argon2 crate's default parameters (19 MiB, 2 passes, 1 lane). Server and client must agree.
#[derive(Debug, Clone, Copy)]
pub struct DefaultCs;

impl CipherSuite for DefaultCs {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

/// Standard base64 with padding: how every OPAQUE message travels.
pub mod wire {
    use base64::{DecodeError, Engine, prelude::BASE64_STANDARD};

    /// Encode bytes for the wire.
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        BASE64_STANDARD.encode(bytes)
    }

    /// Decode a wire string.
    pub fn decode(text: &str) -> Result<Vec<u8>, DecodeError> {
        BASE64_STANDARD.decode(text)
    }
}
