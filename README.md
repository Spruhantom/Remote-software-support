# TomOS Remote Support

A secure, cross-platform remote assistance platform for technicians and customers.

## Project status

Early foundation stage. The current milestone establishes the Rust workspace, service boundaries, identity primitives, session state model, database schema, and CI. It does **not** yet provide remote screen capture, remote input, unattended access, or production-ready authentication.

## Targets

- Technician application: Linux first.
- Customer agent: Linux and Windows.
- Deployment: self-hosted and hosted.
- Product model: organisation-isolated, multi-technician support.

## Security principles

- Customer approval is required before attended remote access.
- Unattended access must be separately enrolled, visible, scoped, and revocable.
- Least privilege; privileged operations are isolated behind explicit authorisation.
- Organisation boundaries are enforced server-side.
- Secrets and authentication tokens must never be logged.
- Every sensitive action produces an auditable event.

## Repository layout

See [docs/architecture/overview.md](docs/architecture/overview.md) and [docs/security/threat-model.md](docs/security/threat-model.md).

## Development

Requirements: stable Rust toolchain.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace
```

This repository is under active development. Do not deploy it to support real customers until the security review and release-readiness checklist are complete.
