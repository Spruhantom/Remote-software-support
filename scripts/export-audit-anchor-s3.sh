#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?Set DATABASE_URL for the TomOS audit database}"
: "${TOMOS_AUDIT_SIGNING_KEY:?Set the 32-byte Ed25519 private key as 64 hex characters}"
: "${TOMOS_AUDIT_SIGNING_KEY_ID:?Set the stable audit signing key identifier}"
: "${TOMOS_AUDIT_S3_BUCKET:?Set the S3 bucket with Object Lock enabled}"
: "${TOMOS_AUDIT_RETENTION_UNTIL:?Set an ISO-8601 UTC retention date, e.g. 2036-12-09T00:00:00Z}"

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <organisation-uuid>" >&2
    exit 2
fi
organisation_id="$1"

for command in cargo aws jq sha256sum; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "Required command not found: $command" >&2
        exit 1
    }
done

lock_enabled="$(aws s3api get-object-lock-configuration \
    --bucket "$TOMOS_AUDIT_S3_BUCKET" \
    --query 'ObjectLockConfiguration.ObjectLockEnabled' --output text)"
[[ "$lock_enabled" == "Enabled" ]] || {
    echo "The target S3 bucket must have Object Lock enabled." >&2
    exit 1
}

versioning="$(aws s3api get-bucket-versioning \
    --bucket "$TOMOS_AUDIT_S3_BUCKET" --query Status --output text)"
[[ "$versioning" == "Enabled" ]] || {
    echo "The target S3 bucket must have versioning enabled." >&2
    exit 1
}

checkpoint_file="$(mktemp)"
trap 'rm -f "$checkpoint_file"' EXIT

cargo run --quiet -p tomos-api --bin audit_anchor -- \
    prepare-export "$organisation_id" "$checkpoint_file"

anchor_id="$(jq -r '.payload.anchor_id' "$checkpoint_file")"
object_key="tomos-audit/v1/$organisation_id/$anchor_id.json"
object_uri="s3://$TOMOS_AUDIT_S3_BUCKET/$object_key"
object_sha256="$(sha256sum "$checkpoint_file" | awk '{print $1}')"

version_id="$(aws s3api put-object \
    --bucket "$TOMOS_AUDIT_S3_BUCKET" \
    --key "$object_key" \
    --body "$checkpoint_file" \
    --content-type application/json \
    --server-side-encryption AES256 \
    --object-lock-mode COMPLIANCE \
    --object-lock-retain-until-date "$TOMOS_AUDIT_RETENTION_UNTIL" \
    --checksum-algorithm SHA256 \
    --query VersionId --output text)"

[[ -n "$version_id" && "$version_id" != "None" ]] || {
    echo "S3 did not return a version ID; refusing to mark the checkpoint exported." >&2
    exit 1
}

object_lock_mode="$(aws s3api head-object \
    --bucket "$TOMOS_AUDIT_S3_BUCKET" \
    --key "$object_key" \
    --version-id "$version_id" \
    --query ObjectLockMode --output text)"
[[ "$object_lock_mode" == "COMPLIANCE" ]] || {
    echo "Uploaded object is not protected in COMPLIANCE mode; refusing to record export." >&2
    exit 1
}

cargo run --quiet -p tomos-api --bin audit_anchor -- \
    mark-exported "$anchor_id" "$object_uri" "$version_id" "$object_sha256"

echo "Immutable audit checkpoint stored: $object_uri (version $version_id)"
