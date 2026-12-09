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
- Rate limits, abuse detection, secure defaults, dependency scanning and signed releases.

## Current implementation
The identity crate validates Ed25519 public keys, computes SHA-256 fingerprints and verifies a registration proof over a domain-separated message containing the device ID and a 32-byte challenge. Unit tests cover valid proofs, wrong keys, altered challenges, altered device IDs and malformed signature lengths.

The crate does not generate or persist private keys. The API still exposes only a health endpoint; there is no registration challenge store, registration endpoint, technician authentication or device revocation flow. A caller must not treat proof verification alone as a complete registration protocol.

## Release gate
Security review, threat-model update, penetration testing, cross-tenant isolation tests, consent-flow tests and signed release process are mandatory before customer use.
