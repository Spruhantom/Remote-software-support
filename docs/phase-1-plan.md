# Phase 1 plan: secure infrastructure foundation

## Work packages
- [x] Rust workspace and shared domain identifiers.
- [x] Device identity data model, public-key validation and SHA-256 fingerprints.
- [x] Ed25519 registration proof verification with domain-separated, device-bound messages.
- [x] Session state machine requiring approval before activation.
- [x] API health endpoint.
- [x] Initial organisation-scoped PostgreSQL schema.
- [x] Tenant- and device-scoped enrolment grants stored as token hashes.
- [x] PostgreSQL-backed random registration challenges with five-minute expiry.
- [x] One-outstanding-challenge-per-grant and atomic one-time grant/challenge consumption.
- [x] Device registration API with Ed25519 proof-of-possession and organisation binding.
- [x] Linux and Windows CI workflow.
- [x] Argon2id technician password authentication and first-administrator bootstrap command.
- [x] TOTP MFA enrolment and verification with encrypted secret storage.
- [x] Eight-hour opaque bearer sessions with hashed storage and logout revocation.
- [x] Organisation-admin-only technician creation and tenant-scoped enrolment grant creation/revocation.
- [ ] Customer-agent key generation and OS-backed private-key storage.
- [ ] Device key rotation and revocation.
- [x] Database-backed per-account login throttling and temporary lockout.
- [x] One-time TOTP time-step consumption to prevent replay.
- [x] One-time MFA recovery codes with hashed storage and recovery login.
- [x] Administrator MFA reset with session revocation.
- [x] Technician account disablement with immediate session revocation.
- [x] Organisation-scoped append-only security audit events and mutation guards.
- [x] Nginx per-IP/global request limits, authentication throttles and connection caps.
- [x] Per-organisation SHA-256 audit event chains with transactionally advanced heads.
- [x] Ed25519-signed audit checkpoints and independent signature verification.
- [x] S3 Object Lock COMPLIANCE export script and append-only export receipts.
- [ ] Production S3 bucket provisioning, scheduled export monitoring and independent full-history verification.
- [x] PostgreSQL integration coverage for cross-organisation grant isolation, tenant-scoped revocation and one-time consumption.
- [ ] Session API and consent delivery to the customer agent.
- [ ] Signalling service with short-lived credentials.
- [x] Security audit persistence for authentication and technician administration.
- [x] Signed checkpoint generation and external S3 Object Lock export tooling.
- [ ] Production archive provisioning, independent full-history verification and alerting.
- [x] Nginx TLS/rate-limit deployment example and audit archive operating documentation.
- [ ] Deployment hardening, backup/restore and operational documentation.

## Acceptance criteria
- Arbitrary public keys cannot register a device without proof-of-possession.
- Registration challenges are cryptographically random, short-lived, single-use and bound to the pending organisation and device.
- A session cannot activate without valid approval or a separately enrolled unattended policy.
- Organisation A cannot read or mutate Organisation B resources.
- Revoked devices and expired tokens cannot join sessions.
- Session termination invalidates active session credentials.
- CI passes on Linux and Windows.
- A clean self-hosted deployment can be installed, backed up and restored.

## Scope boundary
Remote screen capture, remote input, file transfer, remote terminal, AI repair execution and technician UI are out of scope for Phase 1.
