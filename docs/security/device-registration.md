# Device registration protocol

TomOS Remote Support now has a first server-side registration flow. It uses short-lived, tenant- and device-scoped enrollment grants. Grant creation is deliberately an administrator-only database operation for this phase; there is no public grant-issuance endpoint until technician authentication and authorisation exist.

## Provision an enrolment grant

Generate a high-entropy bearer token on a trusted administrator workstation. Keep the token private and deliver it to the intended customer agent over a separate trusted channel.

```sh
TOKEN="$(openssl rand -hex 32)"
TOKEN_HASH="$(printf '%s' "$TOKEN" | sha256sum | awk '{print $1}')"
printf 'One-time enrollment token: %s\n' "$TOKEN"
printf 'Store this hash in PostgreSQL: %s\n' "$TOKEN_HASH"
```

Choose an organisation UUID that already exists and a fresh device UUID. Insert only the SHA-256 hash, never the bearer token itself:

```sql
INSERT INTO device_enrollment_grants
    (id, organisation_id, device_id, token_hash, expires_at)
VALUES
    ('<grant-uuid>', '<organisation-uuid>', '<device-uuid>',
     decode('<sha256-token-hash>', 'hex'), NOW() + INTERVAL '30 minutes');
```

The grant reserves one device ID in one organisation. It can be used to complete one registration only. Revoke an unused grant with:

```sql
UPDATE device_enrollment_grants
SET revoked_at = NOW()
WHERE id = '<grant-uuid>' AND consumed_at IS NULL;
```

## HTTP flow

All production traffic must use HTTPS. The API defaults to loopback binding and should be placed behind a TLS-terminating reverse proxy with request-size limits, rate limits and access logging configured to redact the Authorization header.

### 1. Request a challenge

`POST /v1/device-registrations/challenges`

Header: `Authorization: Bearer <one-time-enrollment-token>`

The response contains `challenge_id`, the preassigned `device_id`, a 32-byte random challenge encoded as lowercase hex, and a 300-second expiry. Only one unexpired challenge may exist per grant. Expired challenges are retired when a new challenge is requested.

### 2. Sign the challenge on the customer device

The agent creates an Ed25519 key pair locally and stores the private key in the operating system's protected key store. It signs the bytes returned by `tomos_identity::registration_proof_message(device_id, challenge)`. The helper applies the protocol domain separator and binds the signature to the device ID.

The private key must never be sent to the server, written to logs, or included in diagnostic bundles.

### 3. Complete registration

`POST /v1/device-registrations/complete`

JSON body:

```json
{
  "challenge_id": "<challenge-uuid>",
  "public_key": "<32-byte-public-key-as-hex>",
  "signature": "<64-byte-ed25519-signature-as-hex>",
  "display_name": "Customer workstation",
  "operating_system": "linux"
}
```

Supported operating-system values are `linux` and `windows`. On success the API returns the organisation and device IDs plus the SHA-256 public-key fingerprint. It never returns private key material.

The API locks the challenge and grant in a database transaction, checks expiry/revocation/consumption, verifies proof-of-possession, inserts the device and consumes both the challenge and grant atomically. A replay, invalid proof, expired challenge, revoked grant or already-consumed grant cannot create a device.

## API configuration and local startup

The API loads a local `.env` file when present. On startup it connects to PostgreSQL and applies the embedded SQL migrations.

```sh
cp .env.example .env
# Edit .env and replace the example PostgreSQL password with a strong secret.
docker compose up -d postgres
cargo run -p tomos-api
```

The API listens on `127.0.0.1:8080` by default. Set `TOMOS_API_BIND` in `.env` to change the bind address. Do not bind to a public interface without a TLS reverse proxy, strict firewalling, rate limits and secret-redacting request logs.

## Security boundary and remaining work

- The enrollment token is a bearer capability. Anyone holding it can attempt to enrol the one device reserved by that grant until it expires, is revoked or is consumed.
- Grant issuance is not yet tied to a technician login because technician authentication and MFA are not implemented. Only trusted administrators should provision grants directly in the database.
- Put the API behind TLS, rate limiting and request logging that redacts secrets. The API currently does not implement application-level rate limiting.
- The API does not yet implement device key rotation, device revocation, audit-event persistence, or the customer agent's secure key generation/storage.
- A successful device registration does not enable unattended access or grant remote-control permissions.
- Run database-backed integration tests and a security review before production use.
