<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane logo" height="120">

# hyperlane-plugin-priority-hints

**Zero-Allocation Hot-Path RFC 9218 Extensible Prioritization Scheme for HTTP (`Priority`) Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-priority-hints)](https://crates.io/crates/hyperlane-plugin-priority-hints)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-priority-hints?style=flat-square)](https://docs.rs/hyperlane-plugin-priority-hints)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-priority-hints` implements **RFC 9218 (Extensible Prioritization Scheme for HTTP)** for Hyperlane applications. It parses client `Priority` Structured Fields Dictionary headers (`u=<0..=7>`, `i`), resolves effective scheduling priority using path rules, `Content-Type`, and file-extension classification under configurable merge policies (`ClientPreferred`, `ServerOverride`, `ClampUrgency`), exposes a zero-allocation per-request `Context` handle, emits canonical `Priority` response headers via an `O(1)` 16-entry static table, optionally merges `Vary: Priority` and `X-Priority-Class`, and tracks 32-stripe cache-line-aligned atomic telemetry including per-urgency counters (`0..=7`).

## Key Capabilities

- **RFC 9218 `Priority` Dictionary Parser**: Zero-allocation parser for `u=<0..=7>`, `i`, `i=?1`, `i=?0`, optional Structured Field parameters, and extension keys with 16-byte NEON/SSE2 (8-byte SWAR fallback) ASCII validation.
- **Zero-Allocation `O(1)` Canonical Header Lookup**: Pre-baked `[&'static str; 16]` table covering all 16 canonical `(urgency, incremental)` states (`"u=0"` through `"u=7, i"`).
- **Multi-Source Priority Classification**: Segment-bounded longest-prefix `PriorityPathRule`, `Content-Type` auto-classification and custom MIME rules, file-extension auto-classification and custom extension rules, plus per-request manual override (`PriorityHintsPlugin::set_priority`).
- **Flexible Merge Policies**: `ClientPreferred`, `ServerOverride`, and `ClampUrgency` (bounding client urgency within `[min_urgency, max_urgency]`).
- **Keep-Alive `Context` Slot Reuse**: Stores `PriorityDecision` in `Context` via in-place `Arc::get_mut` reuse avoiding per-request heap allocations on keep-alive connections.
- **Deduplicated `Vary: Priority` & `X-Priority-Class`**: 16-byte NEON/SSE2 comma scanning and 512-byte stack `MaybeUninit` assembly for `Vary` header merging without heap churn.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `PriorityHintsRequestHook` (`#[request_middleware(-126)]`) and `PriorityHintsResponseHook` (`#[response_middleware(-38)]`) execute synchronously via `ServerHook::try_handle_sync` with 32 cache-line-aligned (`#[repr(align(128))]`) telemetry stripes.

## Middleware Priorities

- `PriorityHintsRequestHook`: `#[request_middleware(-126)]`
- `PriorityHintsResponseHook`: `#[response_middleware(-38)]`

## License

MIT — see [LICENSE](../../LICENSE).
