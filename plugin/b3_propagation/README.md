<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane logo" height="120">

# hyperlane-plugin-b3-propagation

**Zero-Allocation Hot-Path Zipkin B3 Distributed Trace Propagation Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-b3-propagation)](https://crates.io/crates/hyperlane-plugin-b3-propagation)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-b3-propagation?style=flat-square)](https://docs.rs/hyperlane-plugin-b3-propagation)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-b3-propagation` implements **Zipkin B3 Distributed Trace Propagation** (Single-Header `b3` and Multi-Header `X-B3-TraceId`/`X-B3-SpanId`/`X-B3-ParentSpanId`/`X-B3-Sampled`/`X-B3-Flags`) with optional **bidirectional W3C `traceparent` interop** for Hyperlane applications. It validates 64-bit and 128-bit lowercase hexadecimal trace and span identifiers using 16-byte NEON/SSE2 (8-byte SWAR fallback) routines, supports deterministic or thread-local `SplitMix64` basis-point sampling, enforces invalid-header policies with frozen HTTP/1.1 `400 Bad Request` wire responses, reuses keep-alive `Context` slots in place, formats outbound headers on an uninitialized 96-byte stack buffer, and tracks 32-stripe cache-line-aligned atomic telemetry.

## Key Capabilities

- **Single-Header & Multi-Header Zipkin B3**: Parses and emits canonical `b3` single headers (`{TraceId}-{SpanId}[-{SamplingState}[-{ParentSpanId}]]` and deny/accept/debug short forms `"0"`, `"1"`, `"d"`) as well as multi-header `X-B3-TraceId`, `X-B3-SpanId`, `X-B3-ParentSpanId`, `X-B3-Sampled`, and `X-B3-Flags` (`Single`, `Multi`, or `Both`).
- **SIMD Lowercase Hex Validation**: 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR fallback lowercase hex and non-zero validation for 64-bit (16-char) and 128-bit (32-char) trace/span identifiers.
- **Bidirectional W3C `traceparent` Interop**: Optional `w3c_traceparent_bridge` parses incoming W3C `traceparent` headers into B3 context when B3 headers are absent, injects a synthesized `traceparent` header for downstream W3C consumers, and emits `traceparent` on responses (automatically zero-padding 64-bit trace IDs to 128-bit).
- **Deterministic & Fast `SplitMix64` Sampling**: Configurable basis-point sampling (`0..=10_000`) with deterministic trace-ID hashing or lock-free thread-local `SplitMix64` PRNG, plus optional `X-B3-Flags: 1` / `b3: d` debug flag enforcement.
- **Strict Enforcement vs Graceful Fallback**: `B3InvalidPolicy::Enforce` rejects malformed B3 headers with a frozen pre-serialized HTTP/1.1 `400 Bad Request` wire frame (plus HTTP/2 and HTTP/3 fallback), while `B3InvalidPolicy::FallbackNew` mints a fresh trace context.
- **Keep-Alive `Context` Reuse & Zero-Alloc Stack Formatting**: Reuses `B3Context` `Arc` and `String` buffers in place across keep-alive connections and formats outbound `b3` and `traceparent` headers on `MaybeUninit<[u8; 96]>` stack buffers.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `B3PropagationRequestHook` (`#[request_middleware(-131)]`) and `B3PropagationResponseHook` (`#[response_middleware(-35)]`) execute synchronously via `ServerHook::try_handle_sync` with 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Middleware Priorities

- `B3PropagationRequestHook`: `#[request_middleware(-131)]` (runs before `TracingRequestHook` at `-130` so bridged W3C `traceparent` headers are visible downstream)
- `B3PropagationResponseHook`: `#[response_middleware(-35)]`

## License

MIT — see [LICENSE](../../LICENSE).
