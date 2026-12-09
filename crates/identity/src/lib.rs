//! Device identity validation and public-key fingerprinting.
//! This is not yet device authentication: key generation, signing, rotation,
//! proof-of-possession and secure private-key storage remain future work.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tomos_common::DeviceId;

pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("Ed25519 public keys must contain exactly 32 bytes")]
    InvalidPublicKeyLength,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: DeviceId,
    /// Public key bytes only. Private key material must never enter this type.
    pub public_key: Vec<u8>,
}

impl DeviceIdentity {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.public_key.len() != ED25519_PUBLIC_KEY_LENGTH {
            return Err(IdentityError::InvalidPublicKeyLength);
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<String, IdentityError> {
        self.validate()?;
        let digest = Sha256::digest(&self.public_key);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_key_length() {
        let id = DeviceIdentity {
            device_id: DeviceId::new(),
            public_key: vec![0; 31],
        };
        assert_eq!(id.validate(), Err(IdentityError::InvalidPublicKeyLength));
    }

    #[test]
    fn fingerprint_has_expected_length() {
        let id = DeviceIdentity {
            device_id: DeviceId::new(),
            public_key: vec![7; 32],
        };
        assert_eq!(id.fingerprint().unwrap().len(), 64);
    }
}
