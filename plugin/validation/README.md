<div align="center">

# hyperlane-plugin-validation

**Compiled Zero-DOM HTTP Request & Streaming JSON Schema Validation Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-validation)](https://crates.io/crates/hyperlane-plugin-validation)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-validation?style=flat-square)](https://docs.rs/hyperlane-plugin-validation)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-validation` provides ultra-fast, zero-DOM HTTP request header, query parameter, and streaming JSON body schema validation for [`hyperlane`](../../README.md) with zero regex engine usage (ReDoS-proof) and structured RFC 9457 (`application/problem+json`) error responses.

## Hook Priority

- **Request Middleware (`ValidationHook`)**: `-74` (runs after `hyperlane-plugin-multipart` at `-76` and before `hyperlane-plugin-etag` at `-72`, `hyperlane-plugin-rpc` at `-70`, `hyperlane-plugin-grpc` at `-65`, `hyperlane-plugin-graphql` at `-62`, and `hyperlane-plugin-mcp` at `-60`).
- **Opt-In Transparency**: Uninitialized hooks return `Status::Continue` synchronously with zero overhead.

## Capabilities

- **Compiled Flat Route-Schema Table**: `O(1)` exact-route `HashMapXxHash3_64` lookup plus longest segment-bounded prefix matching with precomputed method bitmasks and zero allocations on lookup.
- **Branchless Header & Query Validators**: Required/optional checks, byte length bounds, ASCII-only checks, `i64`/`f64` range checks, `O(1)` allowlists (`HashSetXxHash3_64`), prefix/suffix checks, and LUT-based format validators (`Uuid`, `Email`, `IsoDate`, `AlphaNum`).
- **Streaming Zero-DOM JSON Body Validator**: Single-pass recursive-descent RFC 8259 scanner directly over `&[u8]` without allocating a `serde_json::Value` DOM, enforcing `max_depth`, `max_body_bytes`, root type (`Object`/`Array`), required properties, property types, numeric/length bounds, format/enum checks, and `additional_properties: false`.
- **RFC 9457 `application/problem+json` Responses**: Emits structured `400`/`422` JSON problem details safely across HTTP/1.1, HTTP/2, HTTP/3, and `HEAD` requests while keeping valid and bypassed requests on a zero-future `try_handle_sync` fast path.
- **32-Stripe Cache-Line-Isolated Telemetry**: `#[repr(align(128))]` per-thread counter stripes track `validated_ok`, `rejected_header`, `rejected_query`, `rejected_body`, `rejected_json_syntax`, and `bypassed`.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
