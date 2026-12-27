<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-msgpack-codec logo" height="120">

# hyperlane-plugin-msgpack-codec

**Zero-Dependency MessagePack HTTP Content-Negotiation, Streaming Validator & Bidirectional JSON Bridge for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-msgpack-codec)](https://crates.io/crates/hyperlane-plugin-msgpack-codec)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-msgpack-codec?style=flat-square)](https://docs.rs/hyperlane-plugin-msgpack-codec)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-msgpack-codec/latest/)

</div>

---

## Overview

`hyperlane-plugin-msgpack-codec` provides zero-dependency MessagePack binary HTTP content negotiation, full-spec streaming structural validation, nesting/element/ext-type/payload DoS defense, and lossless stack-assisted MessagePack <-> JSON bidirectional transcoding with zero-future synchronous hooks (`#[request_middleware(-175)]` and `#[response_middleware(-83)]`).

## Key Capabilities

- **Zero-Alloc SIMD Content-Type & Accept Negotiation**: Recognizes `application/msgpack`, `application/x-msgpack`, `application/vnd.msgpack`, and `application/json` using NEON/SSE2/SWAR delimiter scanning with fixed-point `u16` `q`-value negotiation and optional `406 Not Acceptable` / `415 Unsupported Media Type` enforcement.
- **Full MessagePack Specification Streaming Validator**: Zero-DOM iterative validator supporting every MessagePack type (`fixint`, `fixmap`, `fixarray`, `fixstr`, `nil`, `bool`, `bin8/16/32`, `ext8/16/32`, `float32/64`, `uint/int8/16/32/64`, `fixext1/2/4/8/16`, `str8/16/32`, `array16/32`, `map16/32`) with strict UTF-8 verification, `0xc1` rejection, trailing-byte rejection, max payload size, max nesting depth, max container elements, and O(1) 256-bit `ext` type allowlist/rejection.
- **Bidirectional MessagePack <-> JSON Transcoding**: Stack-assisted inbound MessagePack-to-JSON and outbound JSON-to-MessagePack transcoding (including full JSON escape/surrogate handling, shortest-form MessagePack integer/string/container encoding, and automatic `Content-Type`/`Content-Length` rewriting).
- **Per-Route Overrides, Wire Safety & Telemetry**: Segment-bounded path rules with 256-bit prefilter masks, `Vary: Accept` merging, `X-MsgPack-Codec` diagnostic headers, `monitor_only` audit mode, keep-alive summary slot reuse, frozen HTTP/1.1 `400`/`406`/`413`/`415` full and `HEAD` wire frames with H2/H3 fallback, five enterprise presets (`strict_rpc`, `api_bridge`, `low_latency_telemetry`, `passthrough_validate`, `monitor_audit`), and 32-stripe cache-line-aligned atomic telemetry.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
