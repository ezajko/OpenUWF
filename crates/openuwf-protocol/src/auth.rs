//! Salted PBKDF2-HMAC-SHA256 Authentication Verifiers & Challenge-Response Primitives
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use alloc::format;
use alloc::string::String;
#[cfg(feature = "std")]
use alloc::vec::Vec;

use crate::error::ConfigError;

/// Canonical verifier scheme identifier stored in `AuthConfig.passphrase_hash`.
pub const AUTH_VERIFIER_SCHEME: &str = "pbkdf2-sha256";
/// Cryptographic domain separator bound into IPC challenge-response MACs.
pub const AUTH_DOMAIN_SEPARATOR: &[u8] = b"OPENUWF-IPC-AUTH-V1";
/// Default PBKDF2-HMAC-SHA256 iteration count (OWASP 2023+ guidance).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
/// Minimum permitted PBKDF2-HMAC-SHA256 iteration count accepted by validation.
pub const MIN_PBKDF2_ITERATIONS: u32 = 10_000;
/// Default validity window (in seconds) for issued server authentication challenge nonces.
pub const DEFAULT_CHALLENGE_TTL_SECONDS: u64 = 60;
/// Salt length in bytes for stored PBKDF2-HMAC-SHA256 passphrase verifiers.
pub const AUTH_SALT_LEN: usize = 16;
/// Maximum passphrase payload length (excluding trailing `\r`/`\n`) accepted by `--password-stdin`.
pub const DEFAULT_MAX_PASSWORD_STDIN_BYTES: usize = 4096;

/// Parsed salted PBKDF2-HMAC-SHA256 passphrase verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseVerifier {
    pub iterations: u32,
    pub salt: [u8; AUTH_SALT_LEN],
    pub derived_key: [u8; 32],
}

impl PassphraseVerifier {
    /// Constructs a verifier from pre-derived components after checking minimum iteration policy.
    pub fn from_derived(
        iterations: u32,
        salt: [u8; AUTH_SALT_LEN],
        derived_key: [u8; 32],
    ) -> Result<Self, ConfigError> {
        if iterations < MIN_PBKDF2_ITERATIONS {
            return Err(ConfigError::InvalidValue(
                "pbkdf2_iterations must be at least 10000",
            ));
        }
        Ok(Self {
            iterations,
            salt,
            derived_key,
        })
    }

    /// Parses `"pbkdf2-sha256$<iterations>$<32_hex_salt>$<64_hex_derived_key>"`.
    pub fn parse(encoded: &str) -> Result<Self, ConfigError> {
        let mut parts = encoded.split('$');
        let scheme = parts.next().ok_or(ConfigError::InvalidValue(
            "Invalid passphrase_hash verifier format",
        ))?;
        let iter_str = parts.next().ok_or(ConfigError::InvalidValue(
            "Invalid passphrase_hash verifier format",
        ))?;
        let salt_hex = parts.next().ok_or(ConfigError::InvalidValue(
            "Invalid passphrase_hash verifier format",
        ))?;
        let dk_hex = parts.next().ok_or(ConfigError::InvalidValue(
            "Invalid passphrase_hash verifier format",
        ))?;
        if parts.next().is_some() || scheme != AUTH_VERIFIER_SCHEME {
            return Err(ConfigError::InvalidValue(
                "passphrase_hash must use pbkdf2-sha256$<iterations>$<salt_hex>$<dk_hex>",
            ));
        }

        let iterations: u32 = iter_str.parse().map_err(|_| {
            ConfigError::InvalidValue("passphrase_hash has invalid PBKDF2 iteration count")
        })?;
        let salt = decode_hex_fixed::<AUTH_SALT_LEN>(salt_hex).ok_or(ConfigError::InvalidValue(
            "passphrase_hash has invalid 16-byte hex salt",
        ))?;
        let derived_key = decode_hex_fixed::<32>(dk_hex).ok_or(ConfigError::InvalidValue(
            "passphrase_hash has invalid 32-byte hex derived key",
        ))?;

        Self::from_derived(iterations, salt, derived_key)
    }

    /// Formats the verifier as `"pbkdf2-sha256$<iterations>$<salt_hex>$<dk_hex>"`.
    pub fn encode(&self) -> String {
        format!(
            "{}${}${}${}",
            AUTH_VERIFIER_SCHEME,
            self.iterations,
            encode_hex(&self.salt),
            encode_hex(&self.derived_key),
        )
    }

    /// Derives a salted PBKDF2-HMAC-SHA256 verifier from a non-empty passphrase.
    #[cfg(feature = "std")]
    pub fn from_passphrase(
        passphrase: &str,
        salt: [u8; AUTH_SALT_LEN],
        iterations: u32,
    ) -> Result<Self, ConfigError> {
        if passphrase.is_empty() {
            return Err(ConfigError::InvalidValue(
                "Administrative passphrase cannot be empty",
            ));
        }
        if iterations < MIN_PBKDF2_ITERATIONS {
            return Err(ConfigError::InvalidValue(
                "pbkdf2_iterations must be at least 10000",
            ));
        }
        let derived_key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations);
        Ok(Self {
            iterations,
            salt,
            derived_key,
        })
    }
}

/// Computes RFC 2104 HMAC-SHA256 over `message` using `key`.
#[cfg(feature = "std")]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5Cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Derives a 32-byte key via RFC 8018 PBKDF2-HMAC-SHA256.
#[cfg(feature = "std")]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    if iterations == 0 {
        return [0u8; 32];
    }

    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut dk = u;

    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, byte) in dk.iter_mut().zip(u.iter()) {
            *dst ^= *byte;
        }
    }

    dk
}

/// Computes the domain-separated HMAC-SHA256 challenge response proof from a derived key and nonce.
#[cfg(feature = "std")]
pub fn compute_auth_response_mac(derived_key: &[u8; 32], challenge_nonce: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(AUTH_DOMAIN_SEPARATOR.len() + challenge_nonce.len());
    payload.extend_from_slice(AUTH_DOMAIN_SEPARATOR);
    payload.extend_from_slice(challenge_nonce);
    hmac_sha256(derived_key, &payload)
}

/// Derives the salted PBKDF2-HMAC-SHA256 key from `passphrase` and signs `challenge_nonce`.
#[cfg(feature = "std")]
pub fn compute_challenge_proof(
    passphrase: &str,
    challenge_nonce: &[u8; 32],
    salt: &[u8; AUTH_SALT_LEN],
    iterations: u32,
) -> [u8; 32] {
    let dk = pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations);
    compute_auth_response_mac(&dk, challenge_nonce)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
