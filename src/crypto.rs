use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use cbc::cipher::block_padding::NoPadding;
use pbkdf2::pbkdf2_hmac;
use rand::RngExt;
use sha1::Sha1;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Cryptographic operations compatible with the Python PCrypt class
pub struct PCrypt {
    key: Option<[u8; 32]>,
    salt: Option<[u8; 16]>,
}

impl PCrypt {
    pub fn new() -> Self {
        Self { key: None, salt: None }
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
        pbkdf2_hmac::<Sha1>(pin.as_bytes(), &salt, 1_000_000, &mut key);
        self.key = Some(key);
    }

    /// Derive key with legacy static salt (for migration purposes)
    pub fn derive_key_legacy(&mut self, pin: &str) {
        let salt = [0u8; 16]; // Static salt for legacy files
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha1>(pin.as_bytes(), &salt, 1_000_000, &mut key);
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
            return Some(String::new());
        }
        let pad_len = *decrypted.last()? as usize;
        if pad_len > 16 || pad_len > decrypted.len() {
            return None;
        }
        let unpadded = &decrypted[..decrypted.len() - pad_len];

        String::from_utf8(unpadded.to_vec()).ok()
    }
}

impl Default for PCrypt {
    fn default() -> Self {
        Self::new()
    }
}

