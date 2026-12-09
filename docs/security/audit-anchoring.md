# Tamper-evident audit chain and external anchoring

New security audit events are chained per organisation with SHA-256. Each event includes the previous event hash, and the chain head is advanced in the same PostgreSQL transaction as the insert. A row lock serialises concurrent writers for the same organisation.

The event hash is calculated over a versioned domain separator, the previous hash and a deterministic JSON representation of the event identity, organisation, actor, subject, type, metadata and UTC timestamp. The audit row is append-only. Hash chaining makes changes, reordering and deletion detectable when checked against a checkpoint held outside the database.

## Migration boundary

Events written before migration `0005_tamper_evident_audit_anchors.sql` are retained as `chain_version = 0` legacy records. They are not silently represented as cryptographically verified. The first checkpoint begins with the zero hash and covers new version-1 chained events only. Historical legacy rows remain available for audit review but are outside the new cryptographic chain.

## Create a signing key

Build the audit CLI and generate a dedicated Ed25519 key pair on a trusted administration machine:

```sh
cargo run -p tomos-api --bin audit_anchor -- keygen
```

The command prints `PRIVATE_KEY_HEX` and `PUBLIC_KEY_HEX`. Store the private key in a secrets manager or hardware-backed secret store; never commit it, put it in the database, or include it in a backup that is accessible to the database administrators. Store the public key and key ID separately in your security documentation and offline recovery material.

Set these API/CLI environment variables in the protected job environment:

```env
TOMOS_AUDIT_SIGNING_KEY=<64 hex characters; private key>
TOMOS_AUDIT_SIGNING_KEY_ID=tomos-audit-ed25519-2026-01
```

Use a different key from the MFA encryption key. Restrict access to the signing secret to the audit-anchor job. Rotate keys deliberately: retain each old public key and key ID for as long as checkpoints signed by it must remain verifiable.

## Create and verify a checkpoint

Create a checkpoint for one organisation:

```sh
cargo run -p tomos-api --bin audit_anchor -- create <organisation-uuid> /secure/path/checkpoint.json
```

The command locks that organisation's chain head, verifies every not-yet-anchored event against its predecessor and the stored event hash, checks that the computed result matches the database chain head, signs a checkpoint and stores its metadata in PostgreSQL. It refuses to create a checkpoint if the chain is inconsistent or there are no new events.

The scheduled exporter uses `prepare-export`: it reuses the oldest pending checkpoint if an earlier upload failed, otherwise it creates a new checkpoint. This makes upload retries safe and avoids leaving an unexported checkpoint that blocks the next run.

Verify a checkpoint independently using the trusted public key obtained out of band:

```sh
cargo run -p tomos-api --bin audit_anchor -- verify /secure/path/checkpoint.json <trusted-public-key-hex>
```

This verifies the checkpoint payload digest and Ed25519 signature without trusting PostgreSQL. To additionally replay the event range against the database and compare the stored checkpoint record:

```sh
cargo run -p tomos-api --bin audit_anchor -- verify-db /secure/path/checkpoint.json <trusted-public-key-hex>
```

The database verification checks every event hash in the signed range and compares the final hash and stored signature metadata. Run signature verification on a separate machine with only the public key to retain an independent check.

## Export to immutable Amazon S3 storage

The included script uploads a signed checkpoint to an S3 bucket with versioning and Object Lock enabled:

```env
TOMOS_AUDIT_S3_BUCKET=company-tomos-audit
TOMOS_AUDIT_RETENTION_UNTIL=2036-12-09T00:00:00Z
```

The job requires Cargo, the AWS CLI, `jq` and `sha256sum`. The AWS identity used by the job should have only the bucket Object Lock/versioning inspection and object-write/retention permissions needed for the designated audit prefix. It must not have permission to delete objects or change bucket Object Lock configuration. The bucket must have Object Lock enabled at creation and versioning enabled.

Run:

```sh
bash scripts/export-audit-anchor-s3.sh <organisation-uuid>
```

The script checks Object Lock and versioning, reuses a pending checkpoint or creates and signs one, uploads it with S3 Object Lock **COMPLIANCE** retention, verifies the stored object's lock mode, requires an S3 version ID, then records an append-only export receipt in PostgreSQL. A compliance-retained object cannot be overwritten or deleted before its retention date, including by the account root user. Choose the retention period to match legal and business requirements; it cannot be shortened after the object is locked.

Run this script from a separate, tightly controlled scheduled job (for example every 5–15 minutes), not from the API request path. Alert on failed exports, missing recent checkpoints and unexpected changes to the bucket's Object Lock configuration. A run with no new events exits without producing an anchor.

## Independent verification and recovery

- Keep the trusted public key, key ID, S3 bucket identity and AWS account details outside the application database.
- Periodically download retained S3 object versions and run the `verify` command with the trusted public key.
- Compare the checkpoint's organisation, event range and last hash with the database during incident response. The audit CLI verifies the unanchored database range when creating the next checkpoint; an independent full-range verifier is a follow-up hardening task.
- Keep S3 version IDs and export receipts. The receipt is append-only in PostgreSQL, but the S3 object is the independent trust anchor.
- Back up PostgreSQL and signing-key metadata separately. Losing the signing private key does not invalidate existing signatures if the trusted public key is retained, but it prevents creation of new checkpoints until a replacement key is provisioned.
- The database hash chain and triggers protect against ordinary application-level edits. A PostgreSQL superuser or infrastructure administrator can alter database contents and triggers; the external compliance-locked checkpoint is what makes such tampering detectable.

## Important limitations

- Hash chaining detects tampering only when verified against a trusted checkpoint or an independently verified chain head.
- S3 Object Lock protects stored object versions. It does not protect the AWS account, IAM configuration, DNS, the signing workstation or the signing key itself.
- This implementation does not yet include a full independent verifier that replays every historical database event against every retained checkpoint. Preserve external checkpoints and public keys, and include independent verification in the production security review.
- Use a separate AWS account or security boundary for the archive where practical. Do not grant the application runtime general bucket administration permissions.
