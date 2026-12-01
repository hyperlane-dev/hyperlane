# hyperlane-plugin-openapi

OpenAPI 3.1.0 specification builder and zero-allocation interactive docs plugin for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Fluent OpenAPI 3.1.0 builder (`OpenApiSpec`, `OpenApiOperation`, `OpenApiParameter`, `OpenApiResponse`).
- Pre-serialized JSON wire response with strong `XxHash3_64` ETag and prebuilt `304 Not Modified` reply.
- Self-contained zero-CDN interactive HTML explorer served at `/docs`.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`#[hyperlane::request_middleware(-52)]`).
