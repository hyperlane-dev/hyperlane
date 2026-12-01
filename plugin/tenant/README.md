# hyperlane-plugin-tenant

Multi-tenant resolution and isolation middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Extracts tenant identifiers from `X-Tenant-Id` header, Host subdomains (`<tenant>.example.com`), or path prefixes (`/t/<tenant>/...`).
- Static `XxHash3_64` tenant directory plus pluggable `TenantResolver` trait.
- Prebuilt `400`, `403`, and `404` wire responses for missing, suspended, and unknown tenants.
- Attaches `TenantContext` to Hyperlane `Context`.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`#[hyperlane::request_middleware(-98)]`).
