# Device registration protocol — implementation contract

This document defines the server-side work required to safely use the Ed25519 proof verifier in `tomos-identity`. The verifier is a cryptographic primitive, not a complete registration service.

## Intended flow

1. An authenticated technician or authorised customer workflow creates a pending device registration scoped to one organisation.
2. The server generates a 32-byte challenge using an operating-system cryptographically secure random source. The challenge record stores the organisation ID, proposed device ID, expiry, creation purpose and a unique registration-attempt ID.
3. The customer agent generates an Ed25519 key pair locally. The private key never leaves the device and is stored using the platform's protected key store where available.
4. The agent signs the verifier's domain-separated registration message, which includes the device ID and challenge.
5. The server loads the pending challenge, verifies that it is unexpired and unused, checks the organisation and device binding, and calls `DeviceIdentity::verify_registration_proof`.
6. The server atomically consumes the challenge and creates the organisation-scoped device record in one database transaction. A failed or replayed attempt must not create or modify a device.
7. The server returns a receipt containing the device ID and public-key fingerprint. It must not return private key material.

## Mandatory safeguards

- Challenge generation must use a cryptographically secure random source, never a timestamp, UUID alone, counter or predictable PRNG.
- Challenges must be short-lived, single-use and consumed atomically to prevent replay races.
- The challenge must be bound to the organisation, device ID and registration attempt; do not accept a challenge issued for another tenant or device.
- Apply rate limits to challenge issuance and proof failures.
- Do not log challenges, signatures, private keys, authentication tokens or other reusable secrets.
- Use TLS for the registration exchange.
- Enforce tenant authorisation in the API and database transaction; a valid signature does not authorise cross-tenant access.
- Key rotation and revocation must invalidate the prior key for subsequent authentication.
- Return generic external errors where detailed verification errors could aid enumeration; retain safe structured audit events.
- Do not enable unattended access as a side effect of device registration.

## Current status

The Ed25519 verification primitive and focused unit tests are implemented. The API challenge store, persistent one-time challenge consumption, agent key management and registration endpoint remain unimplemented. Do not deploy this protocol for customer use until those parts and integration tests are complete.
