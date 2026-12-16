use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::block_padding::NoPadding;
use pbkdf2::pbkdf2_hmac;
use rand::RngExt;
use sha1::Sha1;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Iteration count for the on-disk key derivation. Do not change this in a
/// patch that still has to open existing vault files.
pub const PBKDF2_ITERATIONS: u32 = 1_000_000;

pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = 0;
    }
}

pub(crate) fn zeroize_string(value: &mut String) {
    // SAFETY: 0x00 is valid UTF-8, so the string stays well-formed until clear.
    unsafe {
        for byte in value.as_mut_vec() {
            *byte = 0;
        }
    }
    value.clear();
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Cryptographic operations compatible with the Python PCrypt class
pub struct PCrypt {
    key: Option<[u8; 32]>,
    salt: Option<[u8; 16]>,
}

impl PCrypt {
    pub fn new() -> Self {
        Self {
            key: None,
            salt: None,
        }
    }

    /// Generate a random 16-byte salt
    pub fn generate_salt(&mut self) -> String {
        let salt: [u8; 16] = rand::rng().random();
        self.salt = Some(salt);
        BASE64.encode(salt)
    }

    /// Set the salt from a base64-encoded string
    pub fn set_salt(&mut self, salt_b64: &str) -> bool {
        if let Ok(salt_bytes) = BASE64.decode(salt_b64) {
            if salt_bytes.len() == 16 {
                let mut salt = [0u8; 16];
                salt.copy_from_slice(&salt_bytes);
                self.salt = Some(salt);
                return true;
            }
        }
        false
    }

    /// Derive a 256-bit key using PBKDF2 with SHA1
    /// Uses the stored salt (or static salt for legacy files) and 1,000,000 iterations
    pub fn derive_key(&mut self, pin: &str) {
        let salt = self.salt.unwrap_or([0u8; 16]); // Use stored salt or legacy static salt
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha1>(pin.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
        self.key = Some(key);
    }

    /// Derive key with legacy static salt (for migration purposes)
    pub fn derive_key_legacy(&mut self, pin: &str) {
        let salt = [0u8; 16]; // Static salt for legacy files
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha1>(pin.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
        self.key = Some(key);
    }

    /// Check a master password against the key already in memory.
    ///
    /// Used when the desktop session is unlocked and the browser asks to
    /// unlock the same vault. A mismatch leaves the current key in place.
    pub fn verify_pin(&self, pin: &str) -> bool {
        let Some(current) = self.key else {
            return false;
        };
        let salt = self.salt.unwrap_or([0u8; 16]);
        let mut derived = [0u8; 32];
        pbkdf2_hmac::<Sha1>(pin.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut derived);
        let matches = constant_time_eq(&derived, &current);
        zeroize_bytes(&mut derived);
        matches
    }

    /// Drop the key and salt, overwriting the bytes first.
    pub fn clear(&mut self) {
        if let Some(key) = self.key.as_mut() {
            zeroize_bytes(key);
        }
        if let Some(salt) = self.salt.as_mut() {
            zeroize_bytes(salt);
        }
        self.key = None;
        self.salt = None;
    }

    pub(crate) fn key_material(&self) -> (Option<[u8; 32]>, Option<[u8; 16]>) {
        (self.key, self.salt)
    }

    pub(crate) fn restore_key_material(&mut self, key: Option<[u8; 32]>, salt: Option<[u8; 16]>) {
        self.clear();
        self.key = key;
        self.salt = salt;
    }

    #[cfg(test)]
    pub(crate) fn set_raw_key(&mut self, key: [u8; 32]) {
        self.key = Some(key);
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Encrypt data using AES-256-CBC with PKCS7 padding
    /// Returns (iv_base64, ciphertext_base64)
    pub fn encrypt_data(&self, data: &str) -> Option<(String, String)> {
        let key = self.key?;

        // Generate random IV
        let iv: [u8; 16] = rand::rng().random();

        // PKCS7 padding
        let mut data_bytes = data.as_bytes().to_vec();
        let pad_len = 16 - (data_bytes.len() % 16);
        data_bytes.extend(std::iter::repeat(pad_len as u8).take(pad_len));

        // Encrypt - data is already padded, so encrypt in place
        let cipher = Aes256CbcEnc::new(&key.into(), &iv.into());
        let len = data_bytes.len();
        let ciphertext = cipher
            .encrypt_padded_mut::<NoPadding>(&mut data_bytes, len)
            .ok()?
            .to_vec();

        // Encode to base64
        let iv_b64 = BASE64.encode(iv);
        let ct_b64 = BASE64.encode(&ciphertext);

        Some((iv_b64, ct_b64))
    }

    /// Decrypt data using AES-256-CBC
    pub fn decrypt_data(&self, iv_b64: &str, ct_b64: &str) -> Option<String> {
        let key = self.key?;

        // Decode from base64
        let iv = BASE64.decode(iv_b64).ok()?;
        let ciphertext = BASE64.decode(ct_b64).ok()?;

        if iv.len() != 16 {
            return None;
        }

        // Decrypt
        let cipher = Aes256CbcDec::new(&key.into(), iv.as_slice().into());
        let mut buf = ciphertext.clone();
        let decrypted = cipher
            .decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
            .ok()?;

        // Remove PKCS7 padding
        if decrypted.is_empty() {
            zeroize_bytes(&mut buf);
            return Some(String::new());
        }
        let pad_len = *decrypted.last()? as usize;
        if pad_len > 16 || pad_len > decrypted.len() {
            zeroize_bytes(&mut buf);
            return None;
        }
        let unpadded = &decrypted[..decrypted.len() - pad_len];

        let text = String::from_utf8(unpadded.to_vec()).ok();
        zeroize_bytes(&mut buf);
        text
    }
}

impl Default for PCrypt {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyed() -> PCrypt {
        let mut crypto = PCrypt::new();
        crypto.set_raw_key([7u8; 32]);
        crypto
    }

    #[test]
    fn iteration_count_stays_compatible_with_existing_vaults() {
        assert_eq!(PBKDF2_ITERATIONS, 1_000_000);
    }

    #[test]
    fn encrypt_roundtrip_covers_padding_lengths() {
        let crypto = keyed();
        for plaintext in [
            "",
            "a",
            "0123456789abcde",
            "0123456789abcdef",
            "päss wörd 🔑",
        ] {
            let (iv, ciphertext) = crypto.encrypt_data(plaintext).unwrap();
            assert_eq!(
                crypto.decrypt_data(&iv, &ciphertext).as_deref(),
                Some(plaintext)
            );
        }
    }

    #[test]
    fn wrong_key_does_not_return_the_plaintext() {
        let crypto = keyed();
        let (iv, ciphertext) = crypto.encrypt_data("correct horse").unwrap();
        let mut other = PCrypt::new();
        other.set_raw_key([8u8; 32]);
        assert_ne!(
            other.decrypt_data(&iv, &ciphertext).as_deref(),
            Some("correct horse")
        );
    }

    #[test]
    fn clear_removes_the_key() {
        let mut crypto = keyed();
        crypto.clear();
        assert!(!crypto.has_key());
        assert!(crypto.encrypt_data("x").is_none());
    }
}
