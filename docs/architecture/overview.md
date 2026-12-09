# Architecture overview

## Design goals
- Shared Rust domain model and protocol for hosted and self-hosted deployments.
- Organisation-scoped access at every backend boundary.
- Customer approval before attended support becomes active.
- UI and platform adapters remain separate from the core.
- No remote-control capability is exposed until permission and audit paths exist.

## Services
- API/coordinator: organisations, users, devices, sessions and policy.
- Signalling: exchanges short-lived connection offers; it does not grant device permissions.
- Relay: forwards encrypted peer traffic when direct connectivity fails.
- Customer agent: visible endpoint process; platform screen/input adapters are future work.
- Technician client: Linux-first operator interface.
- AI diagnostics: recommends actions from explicitly selected diagnostics; never executes repairs autonomously.

## Session lifecycle
awaiting_customer_approval -> active -> ended

A customer may reject a pending session. Pending sessions may expire. Unattended sessions require a separate device-enrolment flow and revocable policy grant.

## Network model
Use ICE/STUN for direct connectivity where appropriate and an authenticated TURN relay when direct connectivity fails. Signalling and relay credentials must be short-lived. Remote payloads must be encrypted independently of signalling.

## Deployment modes
Hosted and self-hosted deployments use the same service binaries and schema. Hosted mode adds tenant provisioning, metering, monitoring and stronger isolation controls. Secrets are injected at runtime and never committed.
