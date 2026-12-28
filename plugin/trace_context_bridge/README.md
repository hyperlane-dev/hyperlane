# hyperlane-plugin-trace-context-bridge

Zero-allocation multi-vendor distributed tracing context translator middleware plugin for the Hyperlane HTTP framework.

## Features

- **Multi-Vendor Wire Protocol Bridge**: Parses and translates W3C `traceparent`/`tracestate`, Zipkin B3 single-header (`b3`) and multi-header (`X-B3-TraceId`, `X-B3-SpanId`, `X-B3-Sampled`, `X-B3-Flags`), AWS X-Ray (`X-Amzn-Trace-Id`), GCP Cloud Trace (`X-Cloud-Trace-Context`), and Datadog (`x-datadog-trace-id`, `x-datadog-parent-id`, `x-datadog-sampling-priority`).
- **SIMD & SWAR Zero-Allocation Hot Path**: 16-byte ARM64 NEON / x86_64 SSE2 and 64-bit SWAR hex/decimal parsers and stack-allocated zero-alloc wire formatters (`[u8; 55]` W3C `traceparent`, `[u8; 64]` B3/GCP, `[u8; 80]` AWS X-Ray).
- **Strict Validation & Deterministic Head Sampling**: Rejects all-zero 128-bit trace IDs and 64-bit span IDs, respects configurable inbound precedence, preserves upstream sampling decisions, and applies deterministic `XxHash3_64` basis-point (`0..=10_000`) sampling on undecided/root ingress.
- **Root Generation & `tracestate` Governance**: Mints fresh non-zero 128-bit trace IDs and 64-bit span IDs on root ingress, merges/deduplicates configured vendor `tracestate` entries, and clamps members and total bytes per W3C Trace Context Level 1.
- **Bidirectional Response Echo & Keep-Alive Reuse**: Optionally echoes canonical `traceparent`, `X-Trace-Id`, and source headers on responses, reuses keep-alive `Context` summary slots, runs zero-future synchronous hooks (`#[request_middleware(-178)]` and `#[response_middleware(-86)]`), and tracks 32-stripe cache-line-aligned atomic telemetry.
- **Five Enterprise Presets**: `w3c_canonical_mesh`, `aws_xray_to_w3c`, `gcp_to_w3c`, `datadog_b3_bridge`, and `monitor_audit`.

## Quick Start

```rust
use hyperlane::Server;
use hyperlane_plugin_trace_context_bridge::{
    TraceContextBridgeConfig, TraceContextBridgePlugin, TraceContextBridgeRequestHook,
    TraceContextBridgeResponseHook,
};

let engine = TraceContextBridgePlugin::init(TraceContextBridgeConfig::aws_xray_to_w3c()).unwrap();
let mut server: Server = Server::default();
server.request_middleware::<TraceContextBridgeRequestHook>();
server.response_middleware::<TraceContextBridgeResponseHook>();
```
