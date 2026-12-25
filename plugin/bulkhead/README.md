<div align="center">

# hyperlane-plugin-bulkhead

**Partitioned Adaptive Semaphore & Bounded-Queue Bulkhead Isolation Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-bulkhead)](https://crates.io/crates/hyperlane-plugin-bulkhead)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-bulkhead?style=flat-square)](https://docs.rs/hyperlane-plugin-bulkhead)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-bulkhead` isolates concurrent request execution into independent named bulkhead partitions routed by tenant header (`O(1)` hash lookup) or longest segment-bounded path prefix, preventing slow or abusive tenants and routes from exhausting shared server capacity in [`hyperlane`](../../README.md).

## Hook Priority

- **Request Middleware (`BulkheadRequestHook`)**: `-93` (runs after `hyperlane-plugin-rate-limit` at `-95` and before `hyperlane-plugin-circuit-breaker` at `-92`).
- **Response Middleware (`BulkheadResponseHook`)**: `86` (releases permits and emits optional diagnostic headers before `hyperlane-plugin-circuit-breaker` at `88`, `hyperlane-plugin-tracing` at `90`, and `hyperlane-plugin-metrics` at `95`).
- **Opt-In Transparency**: Uninitialized hooks return `Status::Continue` synchronously with zero overhead.

## Capabilities

- **Partitioned Concurrency Isolation**: Route traffic into isolated named partitions by `O(1)` tenant header lookup, longest segment-bounded path prefix, or the default fallback partition, with exact exempt-path bypasses.
- **Wait-Free CAS Fast Path**: `#[repr(align(128))]` cache-line-isolated per-partition permit counters admit uncontended traffic synchronously inside `try_handle_sync` with zero mutexes and zero async futures.
- **Bounded FIFO Wait Queue & Deadline Eviction**: Optional per-partition bounded FIFO queue wakes at most one waiting request per release (zero thundering herd), fails fast with prebuilt HTTP/1.1 `503 Service Unavailable` + `Retry-After` (plus HTTP/2, HTTP/3, and `HEAD` safe fallback) when saturated, and evicts waiters cleanly on timeout or future cancellation.
- **Optional AIMD / Vegas Adaptive Concurrency Ceiling**: Smoothly adapts effective per-partition concurrency within `[min_limit, max_limit]` based on EWMA request latency and queue-saturation feedback.
- **RAII Drop-Safe Permits & Sharded Telemetry**: Panic- and disconnect-safe `BulkheadPermit` release, optional `X-Bulkhead-Partition` / `X-Bulkhead-Inflight` headers, and 32-way `#[repr(align(128))]` sharded atomic telemetry (`acquired_immediate`, `acquired_queued`, `rejected_full`, `rejected_timeout`, `released`).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
