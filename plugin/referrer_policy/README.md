<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-referrer-policy logo" height="120">

# hyperlane-plugin-referrer-policy

**Zero-Allocation W3C Referrer Policy & Inbound Referer Origin Guard Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-referrer-policy)](https://crates.io/crates/hyperlane-plugin-referrer-policy)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-referrer-policy?style=flat-square)](https://docs.rs/hyperlane-plugin-referrer-policy)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-referrer-policy/latest/)

</div>

---

## Overview

`hyperlane-plugin-referrer-policy` implements W3C Referrer Policy response header management (`Referrer-Policy`) and an optional inbound `Referer` origin/hotlink guard for [`hyperlane`](../../README.md):

- **All 8 W3C Directives & Multi-Token Fallback Chains**: Supports `no-referrer`, `no-referrer-when-downgrade`, `origin`, `origin-when-cross-origin`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`, and `unsafe-url`, precompiled once into frozen `Arc<str>` values for zero hot-path formatting.
- **Presets & Segment-Bounded Path Overrides**: Includes `StrictPrivacy`, `BalancedDefault`, `SameOriginOnly`, and `LegacyFallback` presets plus exact and segment-bounded prefix path overrides (`ReferrerPolicyPathRule`), `skip_if_present`, and `only_on_html_or_redirect`.
- **Optional Inbound `Referer` Origin / Hotlink Guard**: Evaluates inbound `Referer` headers using 16-byte NEON/SSE2 (+ 8-byte SWAR) URL origin extraction, same-host matching, normalized origin allowlists, and pre-baked frozen HTTP/1.1 `403 Forbidden` responses with HTTP/2, HTTP/3, and `HEAD` fallbacks.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Registers `ReferrerPolicyRequestHook` at `#[request_middleware(-132)]` and `ReferrerPolicyResponseHook` at `#[response_middleware(-34)]`, both implementing `ServerHook::try_handle_sync` with keep-alive `Context` slot reuse and 32 cache-line-aligned atomic telemetry stripes.

## Registered Middleware Hooks

- `ReferrerPolicyRequestHook`: `#[request_middleware(-132)]`
- `ReferrerPolicyResponseHook`: `#[response_middleware(-34)]`

## Verification

```sh
cargo clippy -p hyperlane-plugin-referrer-policy --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-referrer-policy --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
