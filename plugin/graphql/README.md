# hyperlane-plugin-graphql

Zero-external-parser GraphQL over HTTP plugin for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Zero-dependency recursive-descent GraphQL query/mutation parser supporting aliases, arguments, variables, and sub-field projection.
- Configurable query byte cap, nesting depth cap, and field complexity cap against DoS queries.
- `XxHash3_64` query and mutation resolver registries (`with_query` / `with_mutation`).
- Supports `POST` JSON and read-only `GET ?query=...` per GraphQL-over-HTTP.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`#[hyperlane::request_middleware(-62)]`).
