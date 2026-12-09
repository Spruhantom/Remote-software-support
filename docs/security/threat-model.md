# Security threat model

## Assets
- Customer device data and screen contents.
- Device private keys and technician credentials.
- Session permissions and consent records.
- Organisation/customer records and audit events.

## Threats
- Unauthenticated clients attempting to create or join sessions.
- Compromised technician accounts attempting cross-tenant access.
- Excessive permission requests by an authorised technician.
- Network attackers observing or modifying signalling.
- Stolen or revoked customer device identities.
- Malicious files or commands supplied during support.
- Replay of an intercepted device-registration proof.

## Required controls
- Strong technician authentication and MFA before production.
- Per-device asymmetric identity keys; protect private keys with OS facilities where available.
- Registration proof-of-possession using Ed25519 and a domain-separated message bound to the device ID.
- Registration challenges generated with a cryptographically secure random source, bound to organisation/device/pending registration, expiring quickly and consumed atomically once.
- Short-lived, audience-bound tokens with revocation.
- Explicit customer approval for attended sessions.
- Separate, visible, revocable unattended enrolment.
- Server-side organisation scoping and negative cross-tenant tests.
- Permission checks at operation boundaries, not only in the UI.
- Encrypted transport and authenticated peer/session establishment.
- Audit authentication, consent, permission changes, file transfers, privileged actions and termination.
- Per-IP and aggregate edge rate limits, account lockout, abuse monitoring, secure defaults, dependency scanning and signed releases.
- Per-organisation audit hash chains, signed checkpoints and external immutable retention.

## Current implementation

Technician authentication uses Argon2id passwords, TOTP MFA with encrypted seeds, opaque hashed bearer sessions, per-account lockout, TOTP replay prevention and one-time recovery codes. Organisation administration is tenant-scoped and security events are persisted in PostgreSQL.

New audit events are chained per organisation using SHA-256, with the chain head advanced in the same transaction as each insert. Audit events, signed checkpoint records and external-export receipts reject ordinary UPDATE, DELETE and TRUNCATE operations. The audit CLI verifies unanchored event ranges, signs checkpoint payloads with Ed25519 and can independently verify checkpoint signatures against a trusted public key. An S3 export script requires bucket versioning and Object Lock and uploads checkpoints in COMPLIANCE retention mode.

The Nginx reference edge configuration applies per-IP and aggregate global request limits, stricter authentication endpoint limits, connection caps, TLS and secret-safe access logging. The API remains loopback-bound by default. Per-IP controls depend on Nginx seeing the true client address; any upstream proxy must be explicitly trusted and configured.

These controls do not make a database superuser, cloud account owner or compromised signing workstation harmless. External checkpoints and trusted public keys must be retained outside the application database and independently verified. Pre-chain audit rows remain marked as legacy and are not retroactively treated as verified.

The customer agent still does not generate or persist private keys in OS-backed storage, and remote-control, consent delivery and signalling are not implemented.
 
## Release gate
Security review, threat-model update, penetration testing, cross-tenant isolation tests, consent-flow tests and signed release process are mandatory before customer use.
