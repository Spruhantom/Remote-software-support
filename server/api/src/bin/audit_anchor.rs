#[path = "../audit_chain.rs"]
mod audit_chain;

use audit_chain::{
    checkpoint_hash, event_hash, AuditCheckpointPayload, AuditEventPayload, SignedAuditCheckpoint,
};
use ed25519_dalek::{Signer, SigningKey, Signature, Verifier, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, types::Json, FromRow};
use std::{env, error::Error, fs, path::Path};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(FromRow)]
struct AuditDbRow {
    id: i64,
    organisation_id: Uuid,
    actor_user_id: Option<Uuid>,
    subject_user_id: Option<Uuid>,
    event_type: String,
    metadata: Json<serde_json::Value>,
    occurred_at: String,
    previous_hash: Vec<u8>,
    event_hash: Vec<u8>,
    chain_version: i16,
}

#[derive(Deserialize)]
struct ExportArgs {
    anchor_id: Uuid,
    external_uri: String,
    external_version_id: String,
    object_sha256: String,
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("expected {} bytes of hexadecimal data", N).into())
}

fn signing_key_from_env() -> Result<SigningKey> {
    let encoded = env::var("TOMOS_AUDIT_SIGNING_KEY")?;
    let bytes = decode_hex::<32>(&encoded)?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn database_url() -> Result<String> {
    Ok(env::var("DATABASE_URL")?)
}

async fn create_checkpoint(organisation_id: Uuid, output: &Path) -> Result<()> {
    let signing_key = signing_key_from_env()?;
    let signing_key_id = env::var("TOMOS_AUDIT_SIGNING_KEY_ID")?;
    if signing_key_id.trim().is_empty() || signing_key_id.len() > 128 {
        return Err("TOMOS_AUDIT_SIGNING_KEY_ID must contain 1 to 128 characters".into());
    }

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url()?)
        .await?;
    let mut tx = pool.begin().await?;

    sqlx::query(
        "INSERT INTO security_audit_chain_heads (organisation_id)
         VALUES ($1) ON CONFLICT (organisation_id) DO NOTHING",
    )
    .bind(organisation_id)
    .execute(&mut *tx)
    .await?;

    let (head_event_id, head_hash): (Option<i64>, Vec<u8>) = sqlx::query_as(
        "SELECT last_event_id, last_event_hash
         FROM security_audit_chain_heads
         WHERE organisation_id = $1 FOR UPDATE",
    )
    .bind(organisation_id)
    .fetch_one(&mut *tx)
    .await?;

    let previous_anchor: Option<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT last_event_id, checkpoint_hash, last_event_hash
         FROM security_audit_anchors
         WHERE organisation_id = $1
         ORDER BY last_event_id DESC LIMIT 1",
    )
    .bind(organisation_id)
    .fetch_optional(&mut *tx)
    .await?;

    let previous_event_id = previous_anchor.as_ref().map(|anchor| anchor.0);
    let expected_start_hash: [u8; 32] = match previous_anchor.as_ref() {
        Some(anchor) => anchor.2.as_slice().try_into()
            .map_err(|_| "previous audit anchor contains an invalid event hash")?,
        None => [0; 32],
    };
    let previous_checkpoint_hash = previous_anchor
        .as_ref()
        .map(|anchor| hex::encode(&anchor.1));

    let rows: Vec<AuditDbRow> = sqlx::query_as(
        "SELECT id, organisation_id, actor_user_id, subject_user_id, event_type,
                metadata, to_char(occurred_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                previous_hash, event_hash, chain_version
         FROM security_audit_events
         WHERE organisation_id = $1 AND chain_version = 1
           AND id > COALESCE($2, 0)
         ORDER BY id ASC",
    )
    .bind(organisation_id)
    .bind(previous_event_id)
    .fetch_all(&mut *tx)
    .await?;

    if rows.is_empty() {
        return Err("there are no new chained audit events to anchor".into());
    }

    let mut expected_hash = expected_start_hash;
    for row in &rows {
        if row.chain_version != 1 || row.previous_hash.as_slice() != expected_hash {
            return Err(format!("audit chain link mismatch at event {}", row.id).into());
        }
        let payload = AuditEventPayload {
            id: row.id,
            organisation_id: row.organisation_id,
            actor_user_id: row.actor_user_id,
            subject_user_id: row.subject_user_id,
            event_type: row.event_type.clone(),
            metadata: row.metadata.0.clone(),
            occurred_at: row.occurred_at.clone(),
        };
        let computed = event_hash(&expected_hash, &payload)?;
        if row.event_hash.as_slice() != computed {
            return Err(format!("audit event hash mismatch at event {}", row.id).into());
        }
        expected_hash = computed;
    }

    let last = rows.last().ok_or("no audit events available")?;
    if head_event_id != Some(last.id) || head_hash.as_slice() != expected_hash {
        return Err("audit chain head does not match the verified event stream".into());
    }

    let anchor_id = Uuid::new_v4();
    let created_at: String = sqlx::query_scalar(
        "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC',
            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .fetch_one(&mut *tx)
    .await?;
    let payload = AuditCheckpointPayload {
        version: 1,
        anchor_id,
        organisation_id,
        first_event_id: rows[0].id,
        last_event_id: last.id,
        event_count: rows.len() as u64,
        first_previous_hash: hex::encode(&rows[0].previous_hash),
        last_event_hash: hex::encode(expected_hash),
        previous_checkpoint_hash,
        created_at,
        signing_key_id,
    };
    let digest = checkpoint_hash(&payload)?;
    let signature = signing_key.sign(&digest);
    let public_key = hex::encode(signing_key.verifying_key().to_bytes());
    let envelope = SignedAuditCheckpoint {
        payload: payload.clone(),
        checkpoint_hash: hex::encode(digest),
        public_key,
        signature: hex::encode(signature.to_bytes()),
    };

    let output_bytes = serde_json::to_vec_pretty(&envelope)?;
    fs::write(output, output_bytes)?;
    let payload_json = serde_json::to_value(&payload)?;

    sqlx::query(
        "INSERT INTO security_audit_anchors
            (anchor_id, organisation_id, first_event_id, last_event_id, event_count,
             last_event_hash, previous_checkpoint_hash, checkpoint_hash, signature,
             signing_key_id, checkpoint_payload)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(anchor_id)
    .bind(organisation_id)
    .bind(payload.first_event_id)
    .bind(payload.last_event_id)
    .bind(payload.event_count as i64)
    .bind(expected_hash.as_slice())
    .bind(previous_anchor.as_ref().map(|anchor| anchor.1.as_slice()))
    .bind(digest.as_slice())
    .bind(signature.to_bytes().as_slice())
    .bind(&payload.signing_key_id)
    .bind(payload_json)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    println!(
        "Created signed audit checkpoint {anchor_id} for organisation {organisation_id}: events {}..{} ({} events).",
        payload.first_event_id, payload.last_event_id, payload.event_count
    );
    println!("Checkpoint file: {}", output.display());
    Ok(())
}

fn verify_checkpoint(path: &Path, trusted_public_key: &str) -> Result<()> {
    let envelope: SignedAuditCheckpoint = serde_json::from_slice(&fs::read(path)?)?;
    let trusted_bytes = decode_hex::<32>(trusted_public_key)?;
    let embedded_bytes = decode_hex::<32>(&envelope.public_key)?;
    if trusted_bytes != embedded_bytes {
        return Err("checkpoint public key does not match the trusted key supplied".into());
    }

    let verifying_key = VerifyingKey::from_bytes(&trusted_bytes)?;
    let computed_hash = checkpoint_hash(&envelope.payload)?;
    let supplied_hash = decode_hex::<32>(&envelope.checkpoint_hash)?;
    if computed_hash != supplied_hash {
        return Err("checkpoint payload hash does not match".into());
    }
    let signature_bytes = decode_hex::<64>(&envelope.signature)?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key.verify(&computed_hash, &signature)?;

    println!(
        "VALID: signed checkpoint {} covers organisation {} events {}..{}.",
        envelope.payload.anchor_id,
        envelope.payload.organisation_id,
        envelope.payload.first_event_id,
        envelope.payload.last_event_id
    );
    Ok(())
}

async fn record_export(args: ExportArgs) -> Result<()> {
    if !args.external_uri.starts_with("s3://") {
        return Err("external export URI must use the s3:// scheme".into());
    }
    if args.external_version_id.trim().is_empty() || args.external_version_id == "None" {
        return Err("S3 did not return an immutable object version ID".into());
    }
    let object_hash = decode_hex::<32>(&args.object_sha256)?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url()?)
        .await?;
    let result = sqlx::query(
        "INSERT INTO security_audit_anchor_exports
            (anchor_id, external_uri, external_version_id, object_sha256)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(args.anchor_id)
    .bind(args.external_uri)
    .bind(args.external_version_id)
    .bind(object_hash.as_slice())
    .execute(&pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err("external export receipt was not recorded".into());
    }
    println!("Recorded immutable external export for anchor {}.", args.anchor_id);
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage:\n  audit_anchor keygen\n  audit_anchor create <organisation-uuid> <output.json>\n  audit_anchor verify <checkpoint.json> <trusted-public-key-hex>\n  audit_anchor mark-exported <anchor-uuid> <s3-uri> <version-id> <object-sha256-hex>"
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 1 => {
            let mut secret = [0_u8; 32];
            OsRng.fill_bytes(&mut secret);
            let signing_key = SigningKey::from_bytes(&secret);
            println!("PRIVATE_KEY_HEX={}", hex::encode(secret));
            println!("PUBLIC_KEY_HEX={}", hex::encode(signing_key.verifying_key().to_bytes()));
            println!("Keep PRIVATE_KEY_HEX in a secrets manager; never commit it.");
        }
        Some("create") if args.len() == 3 => {
            let organisation_id = Uuid::parse_str(&args[1])?;
            create_checkpoint(organisation_id, Path::new(&args[2])).await?;
        }
        Some("verify") if args.len() == 3 => {
            verify_checkpoint(Path::new(&args[1]), &args[2])?;
        }
        Some("mark-exported") if args.len() == 5 => {
            record_export(ExportArgs {
                anchor_id: Uuid::parse_str(&args[1])?,
                external_uri: args[2].clone(),
                external_version_id: args[3].clone(),
                object_sha256: args[4].clone(),
            })
            .await?;
        }
        _ => {
            print_usage();
            return Err("invalid command arguments".into());
        }
    }
    Ok(())
}
