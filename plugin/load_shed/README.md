<div align="center">

# hyperlane-plugin-load-shed

**CoDel (Controlled Delay) & Priority-Aware Deterministic RED Adaptive Load Shedding Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-load-shed)](https://crates.io/crates/hyperlane-plugin-load-shed)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-load-shed?style=flat-square)](https://docs.rs/hyperlane-plugin-load-shed)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-load-shed` protects [`hyperlane`](../../README.md) services against tail-latency collapse and overload cascades by combining a lock-free Nichols-Jacobson **CoDel (Controlled Delay)** sojourn-time state machine, a mutex-free **deterministic RED (Random Early Detection)** smooth drop curve, and **priority-class progressive shedding** (`Critical`, `High`, `Normal`, `Low`, `Background`).

## Hook Priority

- **Request Middleware (`LoadShedRequestHook`)**: `-107` (runs right after `hyperlane-plugin-concurrency` at `-108` and before `hyperlane-plugin-body-limit` at `-106`, `hyperlane-plugin-compression` at `-104`, and `hyperlane-plugin-waf` at `-103`).
- **Response Middleware (`LoadShedResponseHook`)**: `84` (records request sojourn latency and releases the active ticket before `hyperlane-plugin-concurrency` at `85`, `hyperlane-plugin-bulkhead` at `86`, `hyperlane-plugin-circuit-breaker` at `88`, `hyperlane-plugin-tracing` at `90`, and `hyperlane-plugin-metrics` at `95`).
- **Opt-In Transparency**: Uninitialized hooks return `Status::Continue` synchronously with zero overhead.

## Capabilities

- **Lock-Free CoDel Sojourn-Time Control Law**: Tracks continuous above-target request latency intervals (`target_sojourn_ms`, `interval_ms`) and advances the `interval / sqrt(count)` drop schedule with integer square roots and zero background threads.
- **Priority-Class Progressive Shedding**: Classifies every request via longest-prefix route priority rules (authoritative) or `X-Request-Priority` header (`Critical` / `High` / `Normal` / `Low` / `Background`), progressively shedding `Background -> Low -> Normal -> High` while protecting `Critical` endpoints.
- **Deterministic RED Smooth Drop Curve**: Lock-free SplitMix64 thread-local sequence hashing smoothly sheds traffic between `soft_inflight` and `hard_inflight` with zero RNG lock contention.
- **Zero-Future Synchronous Hot Path & Prebuilt `503` Wire**: Admitted requests execute purely inside `try_handle_sync` with RAII panic-safe `LoadShedTicket` tracking; shed requests flush prebuilt HTTP/1.1 `503 Service Unavailable` + `Retry-After` wire bytes (with HTTP/2, HTTP/3, and `HEAD`-safe fallback).
- **32-Stripe Cache-Line-Isolated Telemetry**: `#[repr(align(128))]` per-thread counter stripes track `admitted`, `shed_codel`, `shed_red`, `shed_overload`, and `protected_critical` without cross-core false sharing.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
