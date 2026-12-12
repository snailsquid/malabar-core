use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, Result};

const SECRET_ENVELOPE_KEY: &str = "__malabar_secret_v1";
const NONCE_LEN: usize = 12;
const KDF_DOMAIN_SALT: &[u8] = b"malabar-kdf-v1!!";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBox {
    key: [u8; 32],
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBox")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SecretBox {
    pub fn from_raw_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn from_passphrase(passphrase: &str) -> Result<Self> {
        if passphrase.trim().is_empty() {
            return Err(CoreError::SecretError(
                "secret master passphrase must not be empty".into(),
            ));
        }
        let params = Params::new(19 * 1024, 2, 1, Some(32))
            .map_err(|e| CoreError::SecretError(format!("kdf params error: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), KDF_DOMAIN_SALT, &mut key)
            .map_err(|e| CoreError::SecretError(format!("kdf derivation failed: {e}")))?;
        Ok(Self { key })
    }

    pub fn from_base64_key(encoded: &str) -> Result<Self> {
        let bytes = Zeroizing::new(
            BASE64
                .decode(encoded.trim())
                .map_err(|e| CoreError::SecretError(format!("invalid base64 master key: {e}")))?,
        );
        if bytes.len() != 32 {
            return Err(CoreError::SecretError(format!(
                "master key must decode to 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(Self { key })
    }

    pub fn generate_random() -> Self {
        let key = random_bytes::<32>().expect("OS CSPRNG unavailable");
        Self { key }
    }

    pub fn is_encrypted_value(value: &Value) -> bool {
        value
            .as_object()
            .is_some_and(|obj| obj.len() == 1 && obj.get(SECRET_ENVELOPE_KEY).is_some())
    }

    pub fn encrypt_value(
        &self,
        room_id: &str,
        plugin_id: &str,
        config_key: &str,
        plaintext_value: &Value,
    ) -> Result<Value> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(plaintext_value)
                .map_err(|e| CoreError::SecretError(format!("serialize secret: {e}")))?,
        );
        let aad = build_aad(room_id, plugin_id, config_key);
        let nonce_bytes = random_bytes::<NONCE_LEN>()?;
        let cipher = Aes256Gcm::new(&self.key.into());
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| CoreError::SecretError(format!("encryption failed: {e}")))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(json!({
            SECRET_ENVELOPE_KEY: BASE64.encode(combined)
        }))
    }

    pub fn decrypt_value(
        &self,
        room_id: &str,
        plugin_id: &str,
        config_key: &str,
        stored_value: &Value,
    ) -> Result<Value> {
        let encoded = stored_value
            .as_object()
            .and_then(|obj| obj.get(SECRET_ENVELOPE_KEY))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CoreError::SecretError("stored value is not an encrypted secret envelope".into())
            })?;

        let combined = BASE64
            .decode(encoded)
            .map_err(|e| CoreError::SecretError(format!("invalid secret base64: {e}")))?;

        if combined.len() <= NONCE_LEN {
            return Err(CoreError::SecretError(
                "encrypted secret payload is truncated".into(),
            ));
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&combined[..NONCE_LEN]);
        let ciphertext = &combined[NONCE_LEN..];

        let aad = build_aad(room_id, plugin_id, config_key);
        let cipher = Aes256Gcm::new(&self.key.into());
        let nonce = Nonce::from(nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    CoreError::SecretError(
                        "decryption failed (wrong master key, tampered ciphertext, or scope mismatch)"
                            .into(),
                    )
                })?,
        );

        serde_json::from_slice(&plaintext)
            .map_err(|e| CoreError::SecretError(format!("corrupted decrypted JSON: {e}")))
    }
}

pub fn mask_secret(is_set: bool) -> &'static str {
    if is_set { "••••" } else { "(unset)" }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|e| CoreError::SecretError(format!("OS randomness failed: {e}")))?;
    Ok(buf)
}

fn build_aad(room_id: &str, plugin_id: &str, config_key: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(room_id.len() + plugin_id.len() + config_key.len() + 32);
    aad.extend_from_slice(b"malabar:secret:v1");
    for part in [
        room_id.as_bytes(),
        plugin_id.as_bytes(),
        config_key.as_bytes(),
    ] {
        aad.extend_from_slice(&(part.len() as u32).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_unique_nonces() {
        let secrets = SecretBox::from_passphrase("unit-test-kdf-input").unwrap();
        let plain = json!("sample-value-alpha-001");

        let enc1 = secrets
            .encrypt_value("room-1", "weather", "api_key", &plain)
            .unwrap();
        let enc2 = secrets
            .encrypt_value("room-1", "weather", "api_key", &plain)
            .unwrap();

        assert!(SecretBox::is_encrypted_value(&enc1));
        assert_ne!(enc1, enc2, "each encryption must use a fresh random nonce");
        assert!(!enc1.to_string().contains("sample-value-alpha"));

        let dec = secrets
            .decrypt_value("room-1", "weather", "api_key", &enc1)
            .unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn rejects_tampered_ciphertext_wrong_key_and_cross_room_transplant() {
        let key1 = SecretBox::from_raw_key([0x11; 32]);
        let key2 = SecretBox::from_raw_key([0x22; 32]);

        let enc = key1
            .encrypt_value("room-a", "plugin-x", "field", &json!("opaque-test-data"))
            .unwrap();

        assert!(
            key2.decrypt_value("room-a", "plugin-x", "field", &enc)
                .is_err()
        );
        assert!(
            key1.decrypt_value("room-b", "plugin-x", "field", &enc)
                .is_err()
        );
        assert!(
            key1.decrypt_value("room-a", "plugin-y", "field", &enc)
                .is_err()
        );
        assert!(
            key1.decrypt_value("room-a\0plugin-x", "", "field", &enc)
                .is_err()
        );

        let b64 = enc[SECRET_ENVELOPE_KEY].as_str().unwrap();
        let mut raw = BASE64.decode(b64).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = json!({ SECRET_ENVELOPE_KEY: BASE64.encode(raw) });
        assert!(
            key1.decrypt_value("room-a", "plugin-x", "field", &tampered)
                .is_err()
        );
    }

    #[test]
    fn base64_key_validation_and_masking() {
        let bad = SecretBox::from_base64_key(&BASE64.encode([1u8; 16]));
        assert!(bad.is_err());

        let good = SecretBox::from_base64_key(&BASE64.encode([42u8; 32])).unwrap();
        let enc = good.encrypt_value("r", "p", "k", &json!(1234)).unwrap();
        assert_eq!(
            good.decrypt_value("r", "p", "k", &enc).unwrap(),
            json!(1234)
        );

        assert_eq!(mask_secret(true), "••••");
        assert_eq!(mask_secret(false), "(unset)");
    }
}
