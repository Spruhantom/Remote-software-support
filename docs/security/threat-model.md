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

## Required controls
- Strong technician authentication and MFA before production.
- Per-device asymmetric identity keys; protect private keys with OS facilities where available.
- Short-lived, audience-bound tokens with revocation.
- Explicit customer approval for attended sessions.
- Separate, visible, revocable unattended enrolment.
- Server-side organisation scoping and negative cross-tenant tests.
- Permission checks at operation boundaries, not only in the UI.
- Encrypted transport and authenticated peer/session establishment.
- Audit authentication, consent, permission changes, file transfers, privileged actions and termination.
- Rate limits, abuse detection, secure defaults, dependency scanning and signed releases.

## Current limitations
This foundation is not production-ready authentication. The identity crate validates public-key shape and computes a fingerprint; it does not generate keys, verify signatures, authenticate a device or store secrets. The API currently exposes only a health endpoint. No remote control endpoint exists.

## Release gate
Security review, threat-model update, penetration testing, cross-tenant isolation tests, consent-flow tests and signed release process are mandatory before customer use.
