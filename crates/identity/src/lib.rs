//! Device identity validation, fingerprints and registration proof verification.
//!
//! This crate deliberately handles public identity material only. Private keys
//! belong in the customer agent's OS-backed secure storage and must never be
//! serialised into or logged by this crate.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tomos_common::DeviceId;

pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub const ED25519_SIGNATURE_LENGTH: usize = 64;
pub const REGISTRATION_CHALLENGE_LENGTH: usize = 32;
const REGISTRATION_DOMAIN: &[u8] = b"TOMOS-REMOTE-SUPPORT-DEVICE-REGISTRATION-V1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("Ed25519 public keys must contain exactly 32 bytes")]
    InvalidPublicKeyLength,
    #[error("the supplied Ed25519 public key is invalid")]
    InvalidPublicKey,
    #[error("registration signatures must contain exactly 64 bytes")]
    InvalidSignatureLength,
    #[error("the registration proof signature is invalid")]
    InvalidSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: DeviceId,
    /// Public key bytes only. Private key material must never enter this type.
    pub public_key: Vec<u8>,
}

impl DeviceIdentity {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.verifying_key().map(|_| ())
    }

    pub fn fingerprint(&self) -> Result<String, IdentityError> {
        self.validate()?;
        let digest = Sha256::digest(&self.public_key);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Verify proof that the registering device controls the private key for
    /// this public identity. The challenge must be fresh, random, single-use,
    /// and bound to the pending registration by the API layer.
    pub fn verify_registration_proof(
        &self,
        challenge: &[u8; REGISTRATION_CHALLENGE_LENGTH],
        signature_bytes: &[u8],
    ) -> Result<(), IdentityError> {
        if signature_bytes.len() != ED25519_SIGNATURE_LENGTH {
            return Err(IdentityError::InvalidSignatureLength);
        }

        let signature = Signature::from_slice(signature_bytes)
            .map_err(|_| IdentityError::InvalidSignature)?;
        let verifying_key = self.verifying_key()?;
        let message = registration_proof_message(self.device_id, challenge);
        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }

    fn verifying_key(&self) -> Result<VerifyingKey, IdentityError> {
        if self.public_key.len() != ED25519_PUBLIC_KEY_LENGTH {
            return Err(IdentityError::InvalidPublicKeyLength);
        }

        let bytes: [u8; ED25519_PUBLIC_KEY_LENGTH] = self
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidPublicKeyLength)?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| IdentityError::InvalidPublicKey)
    }
}

/// Construct the domain-separated bytes a device must sign for registration.
/// The API must issue a fresh 32-byte challenge and bind it to the pending
/// device ID, organisation, expiry and one-time registration attempt.
pub fn registration_proof_message(
    device_id: DeviceId,
    challenge: &[u8; REGISTRATION_CHALLENGE_LENGTH],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        REGISTRATION_DOMAIN.len() + 16 + REGISTRATION_CHALLENGE_LENGTH,
    );
    message.extend_from_slice(REGISTRATION_DOMAIN);
    message.extend_from_slice(device_id.0.as_bytes());
    message.extend_from_slice(challenge);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn identity_and_key() -> (DeviceIdentity, SigningKey) {
        let secret = [7_u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let identity = DeviceIdentity {
            device_id: DeviceId::new(),
            public_key: signing_key.verifying_key().to_bytes().to_vec(),
        };
        (identity, signing_key)
    }

    #[test]
    fn rejects_wrong_key_length() {
        let identity = DeviceIdentity {
            device_id: DeviceId::new(),
            public_key: vec![0; 31],
        };
        assert_eq!(
            identity.validate(),
            Err(IdentityError::InvalidPublicKeyLength)
        );
    }

    #[test]
    fn fingerprint_has_expected_length() {
        let (identity, _) = identity_and_key();
        assert_eq!(identity.fingerprint().unwrap().len(), 64);
    }

    #[test]
    fn accepts_valid_registration_proof() {
        let (identity, signing_key) = identity_and_key();
        let challenge = [9_u8; REGISTRATION_CHALLENGE_LENGTH];
        let message = registration_proof_message(identity.device_id, &challenge);
        let signature = signing_key.sign(&message);

        assert_eq!(
            identity.verify_registration_proof(&challenge, &signature.to_bytes()),
            Ok(())
        );
    }

    #[test]
    fn rejects_proof_for_a_different_challenge() {
        let (identity, signing_key) = identity_and_key();
        let challenge = [9_u8; REGISTRATION_CHALLENGE_LENGTH];
        let different_challenge = [8_u8; REGISTRATION_CHALLENGE_LENGTH];
        let message = registration_proof_message(identity.device_id, &challenge);
        let signature = signing_key.sign(&message);

        assert_eq!(
            identity.verify_registration_proof(&different_challenge, &signature.to_bytes()),
            Err(IdentityError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_proof_for_a_different_device_id() {
        let (identity, signing_key) = identity_and_key();
        let challenge = [9_u8; REGISTRATION_CHALLENGE_LENGTH];
        let other_device_id = DeviceId::new();
        let message = registration_proof_message(other_device_id, &challenge);
        let signature = signing_key.sign(&message);

        assert_eq!(
            identity.verify_registration_proof(&challenge, &signature.to_bytes()),
            Err(IdentityError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_wrong_signature_length() {
        let (identity, _) = identity_and_key();
        let challenge = [9_u8; REGISTRATION_CHALLENGE_LENGTH];

        assert_eq!(
            identity.verify_registration_proof(&challenge, &[0; 63]),
            Err(IdentityError::InvalidSignatureLength)
        );
    }

    #[test]
    fn rejects_a_signature_from_another_key() {
        let (identity, _) = identity_and_key();
        let other_signing_key = SigningKey::from_bytes(&[8_u8; 32]);
        let challenge = [9_u8; REGISTRATION_CHALLENGE_LENGTH];
        let message = registration_proof_message(identity.device_id, &challenge);
        let signature = other_signing_key.sign(&message);

        assert_eq!(
            identity.verify_registration_proof(&challenge, &signature.to_bytes()),
            Err(IdentityError::InvalidSignature)
        );
    }
}
