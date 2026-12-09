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
- Put the API behind the supplied Nginx TLS edge configuration. It enforces per-IP/global request limits and stricter authentication throttles; the API additionally enforces per-account lockout. See [Nginx edge protection](../deployment/nginx-rate-limits.md).
- The API does not yet implement device key rotation, device revocation, or the customer agent's secure key generation/storage.
- A successful device registration does not enable unattended access or grant remote-control permissions.
- New security events are hash-chained and can be signed and exported to S3 Object Lock. See [audit anchoring](audit-anchoring.md).
- Run database-backed integration tests and a security review before production use.

## Technician authentication and organisation administration

### Required server secret

Generate a dedicated 32-byte encryption key and store it in the API environment (not in source control):

```sh
openssl rand -hex 32
```

Set the result as `TOMOS_MFA_ENCRYPTION_KEY` in `.env`. Back it up securely: losing it makes stored MFA seeds undecryptable. The API refuses to start if the key is absent or malformed. Never reuse the PostgreSQL password as this key.

### Create the first organisation administrator

After configuring `.env` and starting PostgreSQL, run the local bootstrap command. It prompts for the password without echoing it, enforces a 12-character minimum, hashes it with Argon2id and creates the organisation plus its first administrator in one transaction:

```sh
docker compose up -d postgres
cargo run -p tomos-api --bin bootstrap_admin -- "Your organisation" admin@example.com
cargo run -p tomos-api
```

Run the bootstrap command only on a trusted host with access to the intended database. It is an operator command, not an HTTP endpoint. Do not run it again for an existing organisation.

### Enrol TOTP MFA

Every active technician must enrol MFA before login. Use an authenticator app that supports standard six-digit TOTP:

1. Send `POST /v1/auth/mfa/enrol` with JSON `{"organisation_id":"<organisation-uuid-from-bootstrap>","email":"admin@example.com","password":"<password>"}`.
2. The API returns a Base32 secret. Add it manually to the authenticator app as a TOTP account named TomOS Remote Support. The secret is shown only in this setup response.
3. Send `POST /v1/auth/mfa/confirm` with `{"organisation_id":"<organisation-uuid-from-bootstrap>","email":"admin@example.com","code":"123456"}` using the current authenticator code.
4. On successful confirmation the API enables MFA and returns an eight-hour bearer session.

The server encrypts TOTP seeds at rest using ChaCha20-Poly1305 and the separate `TOMOS_MFA_ENCRYPTION_KEY`. TOTP verification accepts the current 30-second time step plus one adjacent step on either side.

### Login and logout

`POST /v1/auth/login` accepts `organisation_id`, `email`, `password` and the current six-digit `code`. It returns an eight-hour opaque bearer token. Only a SHA-256 hash of the token is stored in PostgreSQL. Send it as `Authorization: Bearer <access-token>` to protected endpoints.

`POST /v1/auth/logout` revokes the current session. Disabled accounts, accounts without MFA, expired sessions and revoked sessions are rejected.

### Manage technicians

An organisation administrator can create accounts using `POST /v1/admin/technicians`:

```json
{
  "email": "technician@example.com",
  "password": "use-a-unique-password-of-12-or-more",
  "role": "technician"
}
```

The role may be `technician` or `organisation_admin`. The password is hashed using Argon2id. The new user must enrol TOTP MFA before logging in.

### Create and revoke enrolment grants

Only a logged-in `organisation_admin` can call `POST /v1/admin/enrollment-grants`:

```json
{
  "device_id": "<new-device-uuid>",
  "expires_in_seconds": 1800
}
```

The API derives the organisation from the authenticated session; callers cannot supply or override it. The raw one-time token is returned once and is never stored. The expiry must be between 60 seconds and 24 hours. Revoke an unused grant with `DELETE /v1/admin/enrollment-grants/<grant-uuid>`. The same organisation scoping is applied to revocation.

## Authentication security limitations

- MFA is mandatory for technician login. TOTP seeds are encrypted at rest; the encryption key is external configuration and must be protected and backed up.
- Access tokens are opaque, stored only as hashes, expire after eight hours and can be revoked by logout.
- Passwords use Argon2id. New technician passwords must be 12–128 characters.
- This iteration does not yet implement account recovery, MFA reset/recovery codes, session refresh, centralised rate limiting, login lockout, or immutable authentication audit events. Protect authentication endpoints with reverse-proxy rate limits and monitoring.
- The first administrator is provisioned locally with the bootstrap command. Keep that command and database access restricted to trusted operators.
- Do not treat this as a production security certification; complete database-backed integration tests, operational hardening and an independent security review before deployment.


## Authentication hardening and account recovery

### Login throttling and lockout

Login failures are tracked in PostgreSQL per organisation and normalised email address. Five failed password/MFA attempts within a 15-minute window lock that account key for 15 minutes. A successful login clears the failure counter. While locked, the API returns HTTP 429. Unknown account names are also counted so the endpoint does not reveal whether an account exists.

This is an application-level account lockout, not a substitute for edge protection. Put the API behind a reverse proxy or gateway that also applies per-IP and global request limits, bot protection where appropriate, TLS, and redaction of credentials and recovery codes from logs.

### TOTP replay prevention

TOTP accepts the current 30-second time step and one adjacent step on either side to allow modest clock drift. The matched time-step counter is stored on the user record and consumed with a conditional database update. A code from an already-used time step is rejected, including concurrent replay attempts. Enrolment confirmation also consumes its matched time step.

### One-time MFA recovery codes

Successful MFA enrolment now returns ten random recovery codes alongside the session response. Each code is shown only once; the server stores only its SHA-256 hash. Store the codes somewhere protected and separate from the technician's authenticator device. Each code can be used once with the password at:

`POST /v1/auth/mfa/recover`

Request body:

```json
{
  "organisation_id": "<organisation-uuid>",
  "email": "technician@example.com",
  "password": "<account-password>",
  "recovery_code": "<one-unused-recovery-code>"
}
```

A successful recovery consumes the code atomically, creates a normal eight-hour session, and records an audit event. The same login lockout policy applies. Recovery codes cannot be retrieved or displayed again. If all codes are lost, an organisation administrator must reset MFA.

### Administrator MFA reset

An organisation administrator can reset another active technician's MFA:

`POST /v1/admin/technicians/<user-uuid>/mfa-reset`

The operation is organisation-scoped, clears the encrypted TOTP seed and recovery codes, deletes pending enrolment, revokes every active session for that technician, and writes an audit event. The technician must enrol MFA again before logging in. The reset endpoint does not reveal whether a user exists outside the administrator's organisation.

### Disable a technician and revoke sessions

An organisation administrator can disable a technician:

`POST /v1/admin/technicians/<user-uuid>/disable`

The operation is organisation-scoped, changes the account status to disabled, revokes all active sessions, removes pending MFA enrolment and recovery codes, and writes an audit event. Authentication checks account status on every request, so disabled users cannot continue using existing bearer tokens. Re-enabling an account is an operator/database administration task in this iteration.

### Security audit events

The API records authentication successes/failures, logout, technician creation, MFA enrolment/recovery/reset, and technician disablement. Events are organisation-scoped and include actor/subject identifiers where available. Event metadata must never contain passwords, bearer tokens, TOTP secrets, or recovery codes.

The database migration adds update/delete triggers to the audit table to prevent ordinary row modification. This is append-only protection against application-level mutation, not tamper-proof storage against a database owner or superuser. Production deployments should export events to a separately administered append-only or externally anchored system and monitor gaps in delivery.

### Operational limitations

- Account lockout is keyed by organisation and email; it does not replace IP/global edge rate limiting.
- Recovery codes are displayed only at initial MFA confirmation. If they are lost, an administrator must reset MFA.
- An administrator MFA reset immediately invalidates that technician's sessions; the technician must re-enrol.
- Disabling a technician invalidates all their sessions. Re-enablement is not exposed as an HTTP endpoint yet.
- Audit row triggers protect against normal UPDATE/DELETE statements, not privileged database operators.
- These controls have integration coverage, but the system still needs independent security review, backup/restore testing, deployment hardening and production monitoring.
