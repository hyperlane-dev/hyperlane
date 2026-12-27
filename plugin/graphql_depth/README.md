<div align="center">

# hyperlane-plugin-graphql-depth

**Zero-Allocation Single-Pass Streaming GraphQL Query Depth, Complexity, Alias & Introspection DoS Guard for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-graphql-depth)](https://crates.io/crates/hyperlane-plugin-graphql-depth)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md)

</div>

---

## Overview

`hyperlane-plugin-graphql-depth` protects GraphQL HTTP endpoints against deeply nested selection-set bombs, alias amplification attacks, directive flooding, wide selection sets, expensive pagination fields, oversized JSON query batches, cyclic fragment spreads, and unauthorized schema introspection — all in a single zero-allocation streaming pass without building an AST.

## Features

- **All GraphQL HTTP Transports**: Inspects `POST application/json` (single operations and JSON batch arrays), `POST application/graphql`, and `GET ?query=...` on configured paths and prefixes (256-bit first-byte and 64-bit length prefilters).
- **Zero-Allocation Streaming Lexer**: 16-byte ARM64 NEON / x86_64 SSE2 whitespace, comment, and string scanning with stack-only selection-set tracking and named fragment spread resolution (including bitmask cycle detection).
- **Comprehensive DoS Caps**: Enforces `max_depth`, `max_complexity` (with per-field weighted multipliers), `max_aliases`, `max_directives`, `max_root_fields`, `max_total_fields`, `max_batch_operations`, `max_tokens`, `max_query_bytes`, and `block_introspection` (with optional `allow_typename`).
- **Pre-Frozen HTTP/1.1 Wire Frames**: Emits GraphQL-spec-compliant `{"errors":[{"message":"...","extensions":{"code":"..."}}]}` responses with pre-frozen full and `HEAD` HTTP/1.1 wire frames plus HTTP/2 and HTTP/3 fallback.
- **Flexible Modes & Presets**: `Block`, `TagOnly` (`X-GraphQL-Depth`, `X-GraphQL-Complexity`, `X-GraphQL-Aliases`, `X-GraphQL-Decision`), and `monitor_only` dry-run mode, plus 5 enterprise presets (`strict_public_api`, `federated_gateway`, `anti_alias_and_introspection`, `permissive_internal`, `monitor_audit`).
- **Zero-Future Sync Hooks & Lock-Free Telemetry**: Registers at `#[request_middleware(-167)]` and `#[response_middleware(-72)]` with keep-alive `Context` slot reuse and 32-stripe 128-byte-aligned atomic telemetry.
