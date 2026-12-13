//! AES-256-GCM envelope encryption and keyed hashing helpers.
//!
//! Every record gets a fresh random 256-bit data key (DEK). The payload is
//! encrypted under the DEK; the DEK is wrapped (encrypted) under the master key
//! (KEK) from `ENCRYPTION_MASTER_KEY`. Both layers are bound to a caller-chosen
//! *associated data* string (e.g. `oauth:github:12345`), so a ciphertext copied
//! into another row or column fails authentication.
//!
//! Stored layout (the `bytea` column):
//! `version(1) || dek_nonce(12) || wrapped_dek(32+16) || payload_ciphertext+tag`
//! and the separate `nonce` column holds the 12-byte payload nonce.
//! Rotating the master key only requires re-wrapping DEKs, never payloads.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const WRAPPED_DEK_LEN: usize = 32 + 16;
const HEADER_LEN: usize = 1 + NONCE_LEN + WRAPPED_DEK_LEN;
const DEK_AAD_PREFIX: &[u8] = b"shipgate:dek:v1:";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid key")]
    InvalidKey,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
}

/// Ciphertext + nonce, matching the `(encrypted_*, *_nonce)` column pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
}

pub struct EnvelopeCipher {
    kek: Aes256Gcm,
}

impl EnvelopeCipher {
    pub fn new(master_key: &[u8; 32]) -> Result<Self, CryptoError> {
        let kek = Aes256Gcm::new_from_slice(master_key).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { kek })
    }

    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
        let dek = Aes256Gcm::generate_key(&mut OsRng);
        let data_cipher = Aes256Gcm::new(&dek);
        let data_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload_ct = data_cipher
            .encrypt(
                &data_nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;

        let dek_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let dek_aad = [DEK_AAD_PREFIX, aad].concat();
        let wrapped = self
            .kek
            .encrypt(
                &dek_nonce,
                Payload {
                    msg: dek.as_slice(),
                    aad: &dek_aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        debug_assert_eq!(wrapped.len(), WRAPPED_DEK_LEN);

        let mut out = Vec::with_capacity(HEADER_LEN + payload_ct.len());
        out.push(VERSION);
        out.extend_from_slice(&dek_nonce);
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(&payload_ct);

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&data_nonce);
        Ok(Sealed {
            ciphertext: out,
            nonce,
        })
    }

    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != NONCE_LEN
            || ciphertext.len() < HEADER_LEN + 16
            || ciphertext[0] != VERSION
        {
            return Err(CryptoError::Decrypt);
        }
        let dek_nonce = Nonce::from_slice(&ciphertext[1..1 + NONCE_LEN]);
        let wrapped = &ciphertext[1 + NONCE_LEN..HEADER_LEN];
        let dek_aad = [DEK_AAD_PREFIX, aad].concat();
        let dek = self
            .kek
            .decrypt(
                dek_nonce,
                Payload {
                    msg: wrapped,
                    aad: &dek_aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        let data_cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| CryptoError::Decrypt)?;
        data_cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &ciphertext[HEADER_LEN..],
                    aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }
}

/// Derives an independent 32-byte subkey from a root secret (HKDF-SHA256), so a
/// single configured secret never gets reused across purposes.
pub fn derive_subkey(root: &[u8], purpose: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"shipgate-kdf-v1"), root);
    let mut okm = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    hk.expand(purpose.as_bytes(), &mut okm)
        .expect("32-byte HKDF output");
    okm
}

/// Hex HMAC-SHA256 — used to store refresh tokens and IPs without keeping the
/// raw values (a DB leak alone cannot be replayed or de-anonymized).
pub fn hmac_hex(key: &[u8; 32], data: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    hex(&mac.finalize().into_bytes())
}

pub fn hmac_bytes(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time HMAC verification.
pub fn hmac_verify(key: &[u8; 32], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut buf = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> EnvelopeCipher {
        EnvelopeCipher::new(&random_bytes::<32>()).unwrap()
    }

    #[test]
    fn aes_gcm_round_trip() {
        let c = cipher();
        let sealed = c
            .encrypt(b"gho_live_token_value", b"oauth:github:42")
            .unwrap();
        assert_ne!(&sealed.ciphertext[HEADER_LEN..], b"gho_live_token_value");
        let pt = c
            .decrypt(&sealed.ciphertext, &sealed.nonce, b"oauth:github:42")
            .unwrap();
        assert_eq!(pt, b"gho_live_token_value");
    }

    #[test]
    fn aes_gcm_rejects_tampered_ciphertext() {
        let c = cipher();
        let sealed = c.encrypt(b"secret", b"ctx").unwrap();
        for idx in [
            0usize,
            5,
            HEADER_LEN - 1,
            HEADER_LEN,
            sealed.ciphertext.len() - 1,
        ] {
            let mut bad = sealed.ciphertext.clone();
            bad[idx] ^= 0x01;
            assert_eq!(
                c.decrypt(&bad, &sealed.nonce, b"ctx"),
                Err(CryptoError::Decrypt),
                "byte {idx}"
            );
        }
        let mut bad_nonce = sealed.nonce;
        bad_nonce[0] ^= 0x01;
        assert_eq!(
            c.decrypt(&sealed.ciphertext, &bad_nonce, b"ctx"),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn aes_gcm_binds_associated_data() {
        let c = cipher();
        let sealed = c.encrypt(b"byok-key", b"org:A:byok").unwrap();
        assert_eq!(
            c.decrypt(&sealed.ciphertext, &sealed.nonce, b"org:B:byok"),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn aes_gcm_wrong_master_key_fails() {
        let sealed = cipher().encrypt(b"x", b"ctx").unwrap();
        assert_eq!(
            cipher().decrypt(&sealed.ciphertext, &sealed.nonce, b"ctx"),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn aes_gcm_nonces_and_ciphertexts_are_unique() {
        let c = cipher();
        let a = c.encrypt(b"same", b"ctx").unwrap();
        let b = c.encrypt(b"same", b"ctx").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn subkeys_are_purpose_separated() {
        let root = b"root-secret-material";
        assert_ne!(derive_subkey(root, "a"), derive_subkey(root, "b"));
        assert_eq!(derive_subkey(root, "a"), derive_subkey(root, "a"));
    }

    #[test]
    fn hmac_verify_is_exact() {
        let k = random_bytes::<32>();
        let tag = hmac_bytes(&k, b"payload");
        assert!(hmac_verify(&k, b"payload", &tag));
        assert!(!hmac_verify(&k, b"payload!", &tag));
    }
}
