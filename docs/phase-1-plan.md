# Phase 1 plan: secure infrastructure foundation

## Work packages
- [x] Rust workspace and shared domain identifiers.
- [x] Device identity data model, public-key validation and SHA-256 fingerprints.
- [x] Ed25519 registration proof verification with domain-separated, device-bound messages.
- [x] Session state machine requiring approval before activation.
- [x] API health endpoint.
- [x] Initial organisation-scoped PostgreSQL schema.
- [x] Linux and Windows CI workflow.
- [ ] Customer-agent key generation and OS-backed private-key storage.
- [ ] Registration challenge issuance, persistence, expiry and one-time consumption.
- [ ] Authenticated device registration API and organisation-scoped ownership checks.
- [ ] Technician authentication and MFA.
- [ ] Device key rotation and revocation.
- [ ] Session API and consent delivery to the customer agent.
- [ ] Signalling service with short-lived credentials.
- [ ] Audit persistence and tamper-evident export.
- [ ] Integration tests and deployment documentation.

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
