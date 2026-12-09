use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const EVENT_DOMAIN: &[u8] = b"TOMOS-REMOTE-SUPPORT-AUDIT-EVENT-V1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"TOMOS-REMOTE-SUPPORT-AUDIT-CHECKPOINT-V1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventPayload {
    pub id: i64,
    pub organisation_id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub subject_user_id: Option<Uuid>,
    pub event_type: String,
    pub metadata: Value,
    pub occurred_at: String,
}

pub fn event_hash(
    previous_hash: &[u8; 32],
    payload: &AuditEventPayload,
) -> Result<[u8; 32], serde_json::Error> {
    let encoded = serde_json::to_vec(payload)?;
    let mut digest = Sha256::new();
    digest.update(EVENT_DOMAIN);
    digest.update(previous_hash);
    digest.update(encoded);
    Ok(digest.finalize().into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCheckpointPayload {
    pub version: u32,
    pub anchor_id: Uuid,
    pub organisation_id: Uuid,
    pub first_event_id: i64,
    pub last_event_id: i64,
    pub event_count: u64,
    pub first_previous_hash: String,
    pub last_event_hash: String,
    pub previous_checkpoint_hash: Option<String>,
    pub created_at: String,
    pub signing_key_id: String,
}

pub fn checkpoint_hash(
    payload: &AuditCheckpointPayload,
) -> Result<[u8; 32], serde_json::Error> {
    let encoded = serde_json::to_vec(payload)?;
    let mut digest = Sha256::new();
    digest.update(CHECKPOINT_DOMAIN);
    digest.update(encoded);
    Ok(digest.finalize().into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAuditCheckpoint {
    pub payload: AuditCheckpointPayload,
    pub checkpoint_hash: String,
    pub public_key: String,
    pub signature: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_hash_is_bound_to_previous_hash_and_payload() {
        let payload = AuditEventPayload {
            id: 7,
            organisation_id: Uuid::nil(),
            actor_user_id: None,
            subject_user_id: None,
            event_type: "auth.login_succeeded".to_string(),
            metadata: serde_json::json!({"source": "test"}),
            occurred_at: "2026-12-09T12:00:00.000000Z".to_string(),
        };
        let first = event_hash(&[0; 32], &payload).unwrap();
        let second = event_hash(&[1; 32], &payload).unwrap();
        assert_ne!(first, second);

        let mut changed = payload.clone();
        changed.event_type = "auth.login_failed".to_string();
        assert_ne!(first, event_hash(&[0; 32], &changed).unwrap());
    }

    #[test]
    fn checkpoint_hash_is_deterministic() {
        let payload = AuditCheckpointPayload {
            version: 1,
            anchor_id: Uuid::nil(),
            organisation_id: Uuid::nil(),
            first_event_id: 1,
            last_event_id: 3,
            event_count: 3,
            first_previous_hash: "00".repeat(32),
            last_event_hash: "11".repeat(32),
            previous_checkpoint_hash: None,
            created_at: "2026-12-09T12:00:00.000000Z".to_string(),
            signing_key_id: "test-key".to_string(),
        };
        assert_eq!(
            checkpoint_hash(&payload).unwrap(),
            checkpoint_hash(&payload).unwrap()
        );
    }
}
