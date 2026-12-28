<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane logo" height="140">

# Hyperlane

**High-Performance Multi-Protocol Asynchronous Rust HTTP/1.x · HTTP/2 · HTTP/3 Web Framework & Plugin Ecosystem**

_Tokio-Powered · Strict RFC 9110/9112 Wire Conformance · 140 Opt-In Zero-Overhead Plugins · Cross-Platform_

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane)][crate]
[![Crates.io Downloads](https://flat.badgen.net/crates/d/hyperlane)][downloads]
[![Docs.rs](https://img.shields.io/docsrs/hyperlane?style=flat-square)][api]
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)][ci]
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](./LICENSE)

[API Docs][api] · [Quick Start](#quick-start) · [Workspace Architecture](#workspace-architecture) · [Plugin Ecosystem](./plugin/README.md) · [Benchmarks](#benchmarks)

</div>

---

## Overview

**Hyperlane** is a high-performance asynchronous Rust web framework built on Tokio. It serves HTTP/1.0, HTTP/1.1, HTTP/2 (`h2c`/`h2`), HTTP/3 (QUIC), WebSocket, Server-Sent Events (SSE), gRPC, JSON-RPC, GraphQL, and Model Context Protocol (MCP) workloads with explicit lifecycle hooks, strict RFC 9110/9112 wire conformance, and 140 opt-in zero-overhead plugins across Linux, macOS, and Windows.

```mermaid
flowchart LR
    App["User Service\nRoutes · Middleware · Hooks"] --> Facade["hyperlane\nFacade Crate"]
    Facade --> Core["hyperlane-core\nHTTP/1.x · HTTP/2 · HTTP/3 · io_uring"]
    Facade --> Macros["hyperlane-macros\n#[route] · #[send] · #[hyperlane]"]
    Core --> Wire["http-type · http-constant · http-compress"]
    App --> Plugins["140 Opt-In Plugins\nAccept-Language Redirect · Accept-Patch · ACME · Adaptive Timeout · Alt-Svc · API Version · Auth · B3 Propagation · Baggage · Bandwidth Limit · Blue-Green · Bot Guard · Bulkhead · Cache · Cache Status · Canary Header · CBOR Codec · Chaos · Clear-Site-Data · Clickjacking Guard · Client Hints · Content Negotiation · Content-Security-Nonce · Content-Type Guard · Cookie Prefix Guard · CORS · Cost Attribution · Cross-Origin Isolation · Cross-Origin-Resource-Policy · CSP · CSRF · Decompression · Dedup · Deprecation · DNS Prefetch Control · Early Data · Early Hints · Feature Flags · Fetch Metadata · Forwarded · Gateway · Geo-Fence · GeoIP · Graceful Drain · GraphQL · GraphQL Depth · gRPC · Header Size Guard · Header Transform · Hedged Request · HSTS · HTTP Digest · HTTP Signatures · i18n · IP Reputation · JSON Depth Guard · JWKS Verifier · Link Canonical · Link Preload · Load Shed · MessagePack Codec · Method Override · MIME Sniff Guard · mTLS Guard · OAuth2 · Open Redirect Guard · OpenAPI · Origin Shield · Path Traversal Guard · Payload Encrypt · Permissions Policy · Priority Hints · Proxy Protocol · Query Limit Guard · Quota · Range · Rate Limit · RBAC · Redirect · Referrer Policy · Replay Guard · Reporting API · Request Coalesce · Request ID · Response Digest · Response Mask · Robots · Server-Timing · Shadow · Signed Cookies · Signing · Slowloris Guard · SSE Backpressure · SSRF Guard · Stale-While-Revalidate · Sticky Session · Strict Origin Check · Subresource Integrity · Surrogate Control · Trace Context Bridge · Trailing Slash · TUS · URL Normalize · Validation · Vary Normalize · WAF · WS Rate Limit · X-Robots-Tag ..."]
    Plugins --> Client["http-request\nSync & Async H1/H2 Client"]
    Tooling["hyperlane-cli (hyperlane fmt) · hyperlane-performance"] -.-> Facade
```

---

## Quick Start

Create a Rust edition 2024 binary crate and add `hyperlane`:

```sh
cargo new hello-hyperlane
cd hello-hyperlane
cargo add hyperlane
```

Replace `src/main.rs` with:

```rust
use hyperlane::*;

const ADDRESS: &str = "127.0.0.1:3000";
const ROOT_PATH: &str = "/";
const GREET_PATH: &str = "/hello/{name}";
const GREETING: &str = "Hello from Hyperlane!\n";

#[request_middleware]
struct ServerHeader;

impl ServerHook for ServerHeader {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(response_header(SERVER => HYPERLANE))]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        Status::Continue
    }
}

#[route(ROOT_PATH)]
struct Hello;

impl ServerHook for Hello {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(
        is_get_method,
        response_status_code(200),
        response_header(CONTENT_TYPE => TEXT_PLAIN),
        response_body(GREETING)
    )]
    #[epilogue_macros(try_send)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Status::Reject
    }
}

#[route(GREET_PATH)]
struct Greet;

impl ServerHook for Greet {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(
        is_get_method,
        route_param("name" => name),
        response_status_code(200),
        response_header(CONTENT_TYPE => TEXT_PLAIN),
        response_body(&format!("Hello, {name}!\n"))
    )]
    #[epilogue_macros(try_send)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Status::Reject
    }
}

#[hyperlane(server: Server, config: ServerConfig)]
#[tokio::main]
async fn main() -> Result<(), Box<ServerError>> {
    config.set_address(ADDRESS);
    server.server_config(config);

    let control: ServerControlHook = server.run().await?;
    println!("Listening on http://{ADDRESS}");
    control.wait().await;
    Ok(())
}
```

Run `cargo run` and query the endpoints:

```sh
curl -fsS http://127.0.0.1:3000/
curl -fsS http://127.0.0.1:3000/hello/hyperlane
```

`#[request_middleware]` and `#[route]` register hooks automatically via inventory; `#[hyperlane(server: Server, config: ServerConfig)]` initializes `server` with every discovered hook and constructs `config`; `#[prologue_macros(...)]` and `#[epilogue_macros(try_send)]` guard HTTP methods, extract route parameters, populate status/headers/body, and flush the response without manual boilerplate.

---

## Workspace Architecture

All 149 crates share a unified version in root [`Cargo.toml`](./Cargo.toml) (Rust edition `2024`):

### Core, Wire & Tooling Crates (9)

| Crate                                              | Path           | Responsibility                                                                                                             |
| :------------------------------------------------- | :------------- | :------------------------------------------------------------------------------------------------------------------------- |
| [`hyperlane`][api]                                 | `src/`         | Facade crate re-exporting `hyperlane-core` and `hyperlane-macros`                                                          |
| [`hyperlane-core`](./core/README.md)               | `core/`        | Multi-protocol async server (`HTTP/1.x`, `HTTP/2`, `HTTP/3`), radix router, `Context`, `ServerHook`, Linux `io_uring`      |
| [`hyperlane-macros`](./macros/README.md)           | `macros/`      | Procedural attribute macros (`#[route]`, `#[hyperlane]`, `#[send]`, `#[host]`, `#[referer]`, middleware registration)      |
| [`http-type`](./type/README.md)                    | `type/`        | RFC 9110/9112 wire parsers/builders, `Request`, `Response`, `Stream`, `Cookie`, `WebSocket`, `Status`, concurrent wrappers |
| [`http-constant`](./constant/README.md)            | `constant/`    | Zero-dependency canonical HTTP header, method, status, MIME, and protocol constants                                        |
| [`http-compress`](./compress/README.md)            | `compress/`    | Bounded gzip, deflate, and brotli codecs (`64 MiB` cap) and `Accept-Encoding` negotiation                                  |
| [`http-request`](./request/README.md)              | `request/`     | Standalone sync & async HTTP/1.1 + HTTP/2 client with connection pooling, TLS resumption, retries, and proxy support       |
| [`hyperlane-cli`](./cli/README.md)                 | `cli/`         | Developer CLI (`hyperlane fmt`, `watch`, `new`, `template`)                                                                |
| [`hyperlane-performance`](./performance/README.md) | `performance/` | Reproducible CPU-pinned native & Docker loadgen and deterministic `alloc-count` benchmark harness                          |

### Opt-In Plugin Ecosystem (140)

Every plugin is opt-in and transparent (`Status::Continue`) when unconfigured (see the [Plugin Catalog](./plugin/README.md)):

| Plugin Crate                                                                                       | Path                                   | Responsibility                                                                                                                                               |
| :------------------------------------------------------------------------------------------------- | :------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`hyperlane-plugin-accept-language-redirect`](./plugin/accept_language_redirect/README.md)         | `plugin/accept_language_redirect/`     | Zero-alloc RFC 9110/BCP 47 `Accept-Language` locale negotiation & redirect (`301`/`302`/`307`/`308`), SIMD parser, cookie/query override & telemetry         |
| [`hyperlane-plugin-accept-patch`](./plugin/accept_patch/README.md)                                 | `plugin/accept_patch/`                 | Zero-alloc RFC 5789 `Accept-Patch` / `Accept-Post` / `Allow` enforcement & discovery, SIMD media-type parsing, frozen `415`/`204` wire & telemetry           |
| [`hyperlane-plugin-acme`](./plugin/acme/README.md)                                                 | `plugin/acme/`                         | Zero-alloc RFC 8555 ACME HTTP-01 challenge middleware, SIMD Base64URL token guard, 16-shard store, thumbprint mode & frozen wire                             |
| [`hyperlane-plugin-adaptive-timeout`](./plugin/adaptive_timeout/README.md)                         | `plugin/adaptive_timeout/`             | Lock-free EWMA/p99 rolling-histogram dynamic request timeout & deadline budget controller, client clamping, frozen `504` wire, presets & telemetry           |
| [`hyperlane-plugin-alt-svc`](./plugin/alt_svc/README.md)                                           | `plugin/alt_svc/`                      | Zero-alloc RFC 7838 `Alt-Svc` HTTP/3 discovery & `Alt-Used` host allowlist guard, SIMD authority scan, frozen `421` & telemetry                              |
| [`hyperlane-plugin-api-version`](./plugin/api_version/README.md)                                   | `plugin/api_version/`                  | Zero-alloc RFC 8594 `Deprecation`/`Sunset`/`Link`/`Vary` & multi-strategy API versioning (path/header/`Accept` SIMD/query)                                   |
| [`hyperlane-plugin-audit`](./plugin/audit/README.md)                                               | `plugin/audit/`                        | Tamper-evident SHA-256 hash-chained audit trail, bounded ring buffer, pluggable `AuditSink`, header redaction                                                |
| [`hyperlane-plugin-auth`](./plugin/auth/README.md)                                                 | `plugin/auth/`                         | Pure-Rust HS256 JWT (`kid` rotation), API key, HTTP Basic, RBAC `AuthPrincipal`, `AuthHook`                                                                  |
| [`hyperlane-plugin-b3-propagation`](./plugin/b3_propagation/README.md)                             | `plugin/b3_propagation/`               | Zero-alloc Zipkin B3 (`b3`/`X-B3-*`) & W3C `traceparent` bridge, SIMD hex validation, bps sampling, frozen `400` & telemetry                                 |
| [`hyperlane-plugin-baggage`](./plugin/baggage/README.md)                                           | `plugin/baggage/`                      | Zero-alloc W3C Baggage (`baggage`) context propagation, SIMD token/%XX validation, 512B stack serializer, frozen `400` & telemetry                           |
| [`hyperlane-plugin-bandwidth-limit`](./plugin/bandwidth_limit/README.md)                           | `plugin/bandwidth_limit/`              | Lock-free 32-stripe GCRA byte-rate limiter & response pacing, SIMD MIME filter, segment path rules, frozen `429`/`509` wire & telemetry                      |
| [`hyperlane-plugin-blue-green`](./plugin/blue_green/README.md)                                     | `plugin/blue_green/`                   | Lock-free Blue/Green cutover & ramp router, `XxHash3_64` sticky cohorts, DIR-16/token preview guard, auto `5xx` rollback, route pins & telemetry             |
| [`hyperlane-plugin-body-limit`](./plugin/body_limit/README.md)                                     | `plugin/body_limit/`                   | Granular global, segment-bounded prefix, and MIME request payload size limits with prebuilt `413` responses                                                  |
| [`hyperlane-plugin-bot-guard`](./plugin/bot_guard/README.md)                                       | `plugin/bot_guard/`                    | Zero-alloc Aho-Corasick `User-Agent` DFA, `O(1)` bitmask header/browser fingerprint scoring, 64-shard rate tracker & `403`                                   |
| [`hyperlane-plugin-bulkhead`](./plugin/bulkhead/README.md)                                         | `plugin/bulkhead/`                     | Partitioned wait-free CAS bulkhead isolation, bounded FIFO wait queue, AIMD adaptive ceiling & prebuilt `503`                                                |
| [`hyperlane-plugin-cache`](./plugin/cache/README.md)                                               | `plugin/cache/`                        | 64-way sharded bounded cache, single-flight coalescing, `CacheRequestHook`/`CacheResponseHook`                                                               |
| [`hyperlane-plugin-cache-status`](./plugin/cache_status/README.md)                                 | `plugin/cache_status/`                 | Zero-alloc RFC 9211 `Cache-Status` structured header middleware, 512B stack serializer, SIMD escaping & auto-derivation                                      |
| [`hyperlane-plugin-canary`](./plugin/canary/README.md)                                             | `plugin/canary/`                       | Feature flags, A/B testing & deterministic `XxHash3_64` basis-point sticky rollouts, `X-Variant` + `Vary`                                                    |
| [`hyperlane-plugin-canary-header`](./plugin/canary_header/README.md)                               | `plugin/canary_header/`                | Zero-alloc canary traffic tagging, `XxHash3_64` bps cohort bucketing, override header/cookie routing, `Vary` merge, sticky `Set-Cookie` & telemetry          |
| [`hyperlane-plugin-cbor-codec`](./plugin/cbor_codec/README.md)                                     | `plugin/cbor_codec/`                   | Zero-alloc RFC 8949 CBOR content negotiation, deterministic validator, DoS/dup-key guard, CBOR<->JSON transcoding, frozen 400/406/413/415 & telemetry        |
| [`hyperlane-plugin-chaos`](./plugin/chaos/README.md)                                               | `plugin/chaos/`                        | Zero-alloc chaos fault injection, bps `xoroshiro128++`/`XxHash3_64`, lock-free kill-switch, latency/abort/corrupt & wire                                     |
| [`hyperlane-plugin-circuit-breaker`](./plugin/circuit_breaker/README.md)                           | `plugin/circuit_breaker/`              | Route/prefix-scoped lock-free atomic sliding-window 5xx circuit breaker with half-open probe gating & `503`                                                  |
| [`hyperlane-plugin-clear-site-data`](./plugin/clear_site_data/README.md)                           | `plugin/clear_site_data/`              | Zero-alloc W3C `Clear-Site-Data` directive bitflags, exact/prefix method rules, HTTPS/2xx guards, dynamic triggers & SIMD                                    |
| [`hyperlane-plugin-clickjacking-guard`](./plugin/clickjacking_guard/README.md)                     | `plugin/clickjacking_guard/`           | Zero-alloc OWASP clickjacking guard (`X-Frame-Options` + CSP `frame-ancestors`), Fetch Metadata `403` wire, stack CSP merge & stats                          |
| [`hyperlane-plugin-client-hints`](./plugin/client_hints/README.md)                                 | `plugin/client_hints/`                 | Zero-alloc RFC 8942 Client Hints negotiation (`Accept-CH`/`Critical-CH`/`Vary`), SIMD hint parser, presets & HTTPS guard                                     |
| [`hyperlane-plugin-compression`](./plugin/compression/README.md)                                   | `plugin/compression/`                  | Full-duplex bounded request decompression (`br`/`gzip`/`deflate`) and `Accept-Encoding` response negotiation                                                 |
| [`hyperlane-plugin-concurrency`](./plugin/concurrency/README.md)                                   | `plugin/concurrency/`                  | Lock-free atomic global & per-prefix in-flight concurrency limiter, RAII `Context` permits, load shedding `503`                                              |
| [`hyperlane-plugin-content-negotiation`](./plugin/content_negotiation/README.md)                   | `plugin/content_negotiation/`          | Zero-alloc RFC 9110 proactive negotiation (`Accept`, `Accept-Language`, `Accept-Encoding`, `Accept-Charset`), SIMD & `406`                                   |
| [`hyperlane-plugin-content-security-nonce`](./plugin/content_security_nonce/README.md)             | `plugin/content_security_nonce/`       | Zero-overhead per-request CSP nonce generator (ChaCha20/SIMD Base64URL), HTML `<script>`/`<style>` stamper, `Enforce`/`ReportOnly`/`MonitorOnly` stats       |
| [`hyperlane-plugin-content-type-guard`](./plugin/content_type_guard/README.md)                     | `plugin/content_type_guard/`           | Zero-alloc RFC 9110 `Content-Type` media-type & charset guard, SIMD parser, `X-Content-Type-Options: nosniff`, `Accept-Post` & 415                           |
| [`hyperlane-plugin-cookie-prefix-guard`](./plugin/cookie_prefix_guard/README.md)                   | `plugin/cookie_prefix_guard/`          | Enterprise RFC 6265bis `__Host-`/`__Secure-` cookie prefix guard & `Set-Cookie` hardener, 16B SIMD scan, frozen `400` & telemetry                            |
| [`hyperlane-plugin-cors`](./plugin/cors/README.md)                                                 | `plugin/cors/`                         | Precompiled zero-alloc CORS headers, origin policies, preflight `OPTIONS`, `Vary` merging                                                                    |
| [`hyperlane-plugin-cost-attribution`](./plugin/cost_attribution/README.md)                         | `plugin/cost_attribution/`             | Lock-free 64-shard per-tenant FinOps metering & chargeback, fixed-point `u64` credits, route/byte/compute/status weights, `402`/`429` budget guard           |
| [`hyperlane-plugin-cross-origin-isolation`](./plugin/cross_origin_isolation/README.md)             | `plugin/cross_origin_isolation/`       | Zero-alloc W3C/WHATWG `COOP`/`COEP`/`CORP`/`Origin-Agent-Cluster` & `-Report-Only` middleware, `report-to` SIMD & SAB presets                                |
| [`hyperlane-plugin-cross-origin-resource-policy`](./plugin/cross_origin_resource_policy/README.md) | `plugin/cross_origin_resource_policy/` | Zero-alloc Fetch/WHATWG `Cross-Origin-Resource-Policy` (`same-origin`/`same-site`/`cross-origin`), SIMD `Sec-Fetch-*`/`Origin`/`Referer`, frozen `403`/`400` |
| [`hyperlane-plugin-csp`](./plugin/csp/README.md)                                                   | `plugin/csp/`                          | Zero-alloc CSP Level 3 templates, 128-bit ChaCha20 stack Base64URL nonces, `'strict-dynamic'`, `Reporting-Endpoints` & collector                             |
| [`hyperlane-plugin-csrf`](./plugin/csrf/README.md)                                                 | `plugin/csrf/`                         | Zero-alloc constant-time CSRF middleware, Fetch Metadata/Origin guards, HKDF-HMAC-SHA256 & BREACH XOR token masking                                          |
| [`hyperlane-plugin-decompression`](./plugin/decompression/README.md)                               | `plugin/decompression/`                | Zero-alloc bypass request decompression & zip-bomb defense (`gzip`/`deflate`/`br`/`zstd`), byte/ratio/chain caps & wire                                      |
| [`hyperlane-plugin-dedup`](./plugin/dedup/README.md)                                               | `plugin/dedup/`                        | 64-shard singleflight HTTP `GET`/`HEAD` coalescing, lock-free `OnceLock` broadcast, prebuilt H1.1 wire & RAII guard                                          |
| [`hyperlane-plugin-deprecation`](./plugin/deprecation/README.md)                                   | `plugin/deprecation/`                  | Zero-alloc RFC 9745 `Deprecation` + RFC 8594 `Sunset` + RFC 8288 `Link` lifecycle governance, frozen `410 Gone` & SIMD                                       |
| [`hyperlane-plugin-dns-prefetch-control`](./plugin/dns_prefetch_control/README.md)                 | `plugin/dns_prefetch_control/`         | Zero-alloc OWASP browser hardening bundle (`X-DNS-Prefetch-Control`/`X-Permitted-Cross-Domain-Policies`/`X-Download-Options`/`nosniff`/`?1`)                 |
| [`hyperlane-plugin-early-data`](./plugin/early_data/README.md)                                     | `plugin/early_data/`                   | Zero-alloc RFC 8470 TLS 0-RTT Early Data replay guard, bitmask safe methods, path rules, frozen `425` wire & `Vary` merge                                    |
| [`hyperlane-plugin-early-hints`](./plugin/early_hints/README.md)                                   | `plugin/early_hints/`                  | Zero-alloc HTTP `103 Early Hints` & RFC 8288 `Link` preload engine, exact/prefix trie, frozen `103` wire & SIMD guard                                        |
| [`hyperlane-plugin-env`](./plugin/env/README.md)                                                   | `plugin/env/`                          | Zero-dep `.env` parser, layered typed config loader, redacting `SecretValue` & `HYPERLANE_*` `ServerConfig`                                                  |
| [`hyperlane-plugin-etag`](./plugin/etag/README.md)                                                 | `plugin/etag/`                         | Automatic strong/weak `XxHash3_64` ETag, zero-alloc `If-None-Match` (`304`) & `If-Match` (`412`) concurrency                                                 |
| [`hyperlane-plugin-feature-flags`](./plugin/feature_flags/README.md)                               | `plugin/feature_flags/`                | Zero-alloc deterministic `XxHash3_64` progressive rollouts, targeting rules, hot-reload snapshots & prebuilt gates                                           |
| [`hyperlane-plugin-fetch-metadata`](./plugin/fetch_metadata/README.md)                             | `plugin/fetch_metadata/`               | Zero-alloc W3C Fetch Metadata (`Sec-Fetch-*`) isolation presets, SIMD parser, path exemptions, frozen `403` wire & `Vary` merge                              |
| [`hyperlane-plugin-forwarded`](./plugin/forwarded/README.md)                                       | `plugin/forwarded/`                    | Zero-alloc RFC 7239 `Forwarded`, `X-Forwarded-*` & `X-Real-IP` trusted-proxy chain resolution, anti-spoofing CIDR & SIMD                                     |
| [`hyperlane-plugin-gateway`](./plugin/gateway/README.md)                                           | `plugin/gateway/`                      | Reverse proxy & API gateway over pooled `http-request` with balancing, circuit breaker, GCRA limiter                                                         |
| [`hyperlane-plugin-geo-fence`](./plugin/geo_fence/README.md)                                       | `plugin/geo_fence/`                    | Zero-alloc CDN/edge geographic perimeter, embargo & GDPR residency guard, 676-bit country bitmap, DIR-16 proxy gate & frozen `451`/`403`/`3xx` wire          |
| [`hyperlane-plugin-geoip`](./plugin/geoip/README.md)                                               | `plugin/geoip/`                        | Zero-alloc DIR-16 IPv4/IPv6 CIDR GeoIP & ASN policy/enrichment engine, 88-byte L1 country bitset & frozen `451`/`403`                                        |
| [`hyperlane-plugin-graceful-drain`](./plugin/graceful_drain/README.md)                             | `plugin/graceful_drain/`               | Lock-free atomic graceful drain lifecycle (`Serving`/`Soft`/`Hard`/`Drained`), H1.1 `Connection: close`, frozen `503` wire & 32-stripe telemetry             |
| [`hyperlane-plugin-graphql`](./plugin/graphql/README.md)                                           | `plugin/graphql/`                      | Zero-external-parser GraphQL over HTTP (`POST`/`GET`), depth/complexity DoS caps, `XxHash3_64` resolver registry                                             |
| [`hyperlane-plugin-graphql-depth`](./plugin/graphql_depth/README.md)                               | `plugin/graphql_depth/`                | Zero-AST streaming SIMD GraphQL depth, complexity, alias, directive, batch & introspection DoS guard, fragment cycle check, frozen wire & stats              |
| [`hyperlane-plugin-grpc`](./plugin/grpc/README.md)                                                 | `plugin/grpc/`                         | gRPC over HTTP/2 5-byte framing, bounded compression, status codes `0..=16`, `grpc-timeout`                                                                  |
| [`hyperlane-plugin-header-size-guard`](./plugin/header_size_guard/README.md)                       | `plugin/header_size_guard/`            | Zero-alloc RFC 9110/OWASP header, cookie, URI & query budget guard, SIMD CTL smuggling defense, frozen `431`/`414`/`400` & metrics                           |
| [`hyperlane-plugin-header-transform`](./plugin/header_transform/README.md)                         | `plugin/header_transform/`             | Zero-alloc request/response header transformation, normalization & redaction, `O(1)` scoping, SIMD validation & telemetry                                    |
| [`hyperlane-plugin-health`](./plugin/health/README.md)                                             | `plugin/health/`                       | `/healthz`, `/livez`, `/readyz` concurrent async probes, snapshot TTL cache, lock-free drain flag                                                            |
| [`hyperlane-plugin-hedged-request`](./plugin/hedged_request/README.md)                             | `plugin/hedged_request/`               | Lock-free Tail-at-Scale hedged request coordinator, 32-bucket adaptive latency histogram, bps token-budget & in-flight circuit breaker & telemetry           |
| [`hyperlane-plugin-hsts`](./plugin/hsts/README.md)                                                 | `plugin/hsts/`                         | Zero-alloc RFC 6797 HSTS & Preload, HTTP-to-HTTPS redirect (`301`/`308`), SIMD CRLF guard, frozen H1.1 wire & `Alt-Svc` H3                                   |
| [`hyperlane-plugin-http-digest`](./plugin/http_digest/README.md)                                   | `plugin/http_digest/`                  | Zero-alloc RFC 9530 `Content-Digest`/`Repr-Digest` & `Want-*-Digest` verification/signing, SHA-256/512 & telemetry                                           |
| [`hyperlane-plugin-http-signatures`](./plugin/http_signatures/README.md)                           | `plugin/http_signatures/`              | Zero-alloc RFC 9421 HTTP Message Signatures (`Signature`/`Signature-Input`), HMAC-SHA256/512 & Ed25519 key ring, replay cache                                |
| [`hyperlane-plugin-i18n`](./plugin/i18n/README.md)                                                 | `plugin/i18n/`                         | Zero-alloc RFC 4647/BCP 47 locale negotiation, SIMD `Accept-Language`, RTL detection, `I18nCatalog` & frozen `Vary`                                          |
| [`hyperlane-plugin-idempotency`](./plugin/idempotency/README.md)                                   | `plugin/idempotency/`                  | HTTP `Idempotency-Key` middleware, `XxHash3_64` payload fingerprint, 64-shard replay store & in-flight lock                                                  |
| [`hyperlane-plugin-ip-filter`](./plugin/ip_filter/README.md)                                       | `plugin/ip_filter/`                    | Trusted-proxy right-to-left real IP extraction, `/8` radix IPv4/IPv6 CIDR allow/denylist & prebuilt `403`                                                    |
| [`hyperlane-plugin-ip-reputation`](./plugin/ip_reputation/README.md)                               | `plugin/ip_reputation/`                | Zero-alloc DIR-16 IPv4 & `/8` CSR IPv6 threat-intelligence, Tor/VPN/proxy/botnet scoring, allowlist bypass, frozen `429`/`403` wire & telemetry              |
| [`hyperlane-plugin-json-depth-guard`](./plugin/json_depth_guard/README.md)                         | `plugin/json_depth_guard/`             | Zero-DOM streaming SIMD RFC 8259 JSON depth/key/array/string/payload & duplicate-key DoS guard, 32B bitset stack, frozen `400`/`413`/`422` & telemetry       |
| [`hyperlane-plugin-jwks-verifier`](./plugin/jwks_verifier/README.md)                               | `plugin/jwks_verifier/`                | Zero-overhead 64-shard JWKS & JWT verifier (`HS256`/`RS256`/`PS256`/`ES256`/`EdDSA`), `alg:none`/confusion guard, `kid` rotation, frozen `401`/`403`         |
| [`hyperlane-plugin-link-canonical`](./plugin/link_canonical/README.md)                             | `plugin/link_canonical/`               | Zero-alloc RFC 6596 canonical `Link` header, SIMD/SWAR URL safety, tracking-param strip, segment path rules, smart `Link` merge & telemetry                  |
| [`hyperlane-plugin-link-preload`](./plugin/link_preload/README.md)                                 | `plugin/link_preload/`                 | Zero-alloc RFC 8288 `Link` preload, preconnect, canonical & pagination middleware, frozen rules, SIMD sanitize & stack merge                                 |
| [`hyperlane-plugin-load-shed`](./plugin/load_shed/README.md)                                       | `plugin/load_shed/`                    | Lock-free CoDel sojourn-time & priority-aware RED adaptive load shedding (`Critical`..`Background`) & prebuilt `503`                                         |
| [`hyperlane-plugin-logger`](./plugin/logger/README.md)                                             | `plugin/logger/`                       | Non-blocking buffered console/file logger with Plain/JSON formats and CRLF/ANSI sanitization                                                                 |
| [`hyperlane-plugin-maintenance`](./plugin/maintenance/README.md)                                   | `plugin/maintenance/`                  | Lock-free atomic live `Active`/`ReadOnly`/`Maintenance` gate, path/token bypasses, prebuilt `503` wire responses                                             |
| [`hyperlane-plugin-mcp`](./plugin/mcp/README.md)                                                   | `plugin/mcp/`                          | Streamable HTTP Model Context Protocol server with session TTLs and `Origin` DNS-rebinding guard                                                             |
| [`hyperlane-plugin-method-override`](./plugin/method_override/README.md)                           | `plugin/method_override/`              | Zero-alloc HTTP Method Override middleware, source/target bitmasks, SIMD token validator, frozen `405`/`400`, `Vary` & telemetry                             |
| [`hyperlane-plugin-metrics`](./plugin/metrics/README.md)                                           | `plugin/metrics/`                      | Lock-free atomic counters, gauges, latency histograms, and Prometheus OpenMetrics `/metrics` endpoint                                                        |
| [`hyperlane-plugin-mime-sniff-guard`](./plugin/mime_sniff_guard/README.md)                         | `plugin/mime_sniff_guard/`             | Zero-alloc `X-Content-Type-Options: nosniff` & SIMD magic-byte polyglot/executable upload defense, frozen `415` wire & 32-stripe telemetry                   |
| [`hyperlane-plugin-mq`](./plugin/mq/README.md)                                                     | `plugin/mq/`                           | Async `MessageBroker` trait and 64-shard `InMemoryBroker` with consumer groups, TTL, retries, DLQ                                                            |
| [`hyperlane-plugin-msgpack-codec`](./plugin/msgpack_codec/README.md)                               | `plugin/msgpack_codec/`                | Zero-dep MessagePack HTTP negotiation, streaming validator, depth/ext DoS guard, bidirectional MessagePack/JSON transcoding, frozen wire & telemetry         |
| [`hyperlane-plugin-mtls-guard`](./plugin/mtls_guard/README.md)                                     | `plugin/mtls_guard/`                   | Zero-alloc zero-trust mTLS client cert guard (`XFCC` & `X-SSL-Client-*`), DIR-16 proxy gate, SPIFFE/pinning/CRL/CN/SAN, frozen `401`/`403` & stats           |
| [`hyperlane-plugin-multipart`](./plugin/multipart/README.md)                                       | `plugin/multipart/`                    | Bounded RFC 7578 `multipart/form-data` guard, filename sanitization, magic-byte MIME sniffing & prebuilt errors                                              |
| [`hyperlane-plugin-negotiate`](./plugin/negotiate/README.md)                                       | `plugin/negotiate/`                    | `Accept-Encoding` compression and conditional `304 Not Modified` ETag middlewares                                                                            |
| [`hyperlane-plugin-oauth2`](./plugin/oauth2/README.md)                                             | `plugin/oauth2/`                       | Zero-alloc RFC 6749/6750/7662/7636 OAuth 2.0 & OIDC Resource Server, SIMD Bearer, 128-bit scope bitmasks & 32-shard cache                                    |
| [`hyperlane-plugin-open-redirect-guard`](./plugin/open_redirect_guard/README.md)                   | `plugin/open_redirect_guard/`          | Zero-alloc OWASP open-redirect guard for request params/headers & `3xx` `Location`, SIMD smuggling defense, `Block`/`SanitizeFallback` & telemetry           |
| [`hyperlane-plugin-openapi`](./plugin/openapi/README.md)                                           | `plugin/openapi/`                      | OpenAPI 3.1.0 spec builder, ETag-cached `/openapi.json` (`304`) & self-contained zero-CDN `/docs` explorer                                                   |
| [`hyperlane-plugin-origin-shield`](./plugin/origin_shield/README.md)                               | `plugin/origin_shield/`                | Zero-overhead CDN origin-shielding & bypass guard: DIR-16 IPv4/IPv6 CIDR gate, dual-key secret/HMAC-SHA256 verification, frozen `403`/`404` & stats          |
| [`hyperlane-plugin-path-traversal-guard`](./plugin/path_traversal_guard/README.md)                 | `plugin/path_traversal_guard/`         | Zero-alloc OWASP path traversal & URL smuggling guard, 16B SIMD prefilter, encoded/overlong/semicolon defense & frozen `400`/`403`                           |
| [`hyperlane-plugin-payload-encrypt`](./plugin/payload_encrypt/README.md)                           | `plugin/payload_encrypt/`              | Zero-dep RFC 8439 ChaCha20-Poly1305 AEAD payload encryption, kid rotation, AAD binding, replay guard, frozen `400`/`401`/`413`/`422` & stats                 |
| [`hyperlane-plugin-permissions-policy`](./plugin/permissions_policy/README.md)                     | `plugin/permissions_policy/`           | Zero-alloc W3C `Permissions-Policy`, Cross-Origin Isolation (`COOP`/`COEP`/`CORP`), `Document-Policy` & Fetch Metadata `403`                                 |
| [`hyperlane-plugin-priority-hints`](./plugin/priority_hints/README.md)                             | `plugin/priority_hints/`               | Zero-alloc RFC 9218 `Priority` (`u=0..=7`, `i`) parser, `O(1)` 16-entry table, path/MIME/ext rules, `Vary` merge & telemetry                                 |
| [`hyperlane-plugin-problem-details`](./plugin/problem_details/README.md)                           | `plugin/problem_details/`              | RFC 9457 (`application/problem+json`) error response builder and automatic `4xx`/`5xx` normalizer                                                            |
| [`hyperlane-plugin-proxy-protocol`](./plugin/proxy_protocol/README.md)                             | `plugin/proxy_protocol/`               | Zero-alloc HAProxy PROXY Protocol v1/v2 parser, CRC32C TLV validator, CIDR prefix-mask & trusted `Forwarded`/`XFF`                                           |
| [`hyperlane-plugin-query-limit-guard`](./plugin/query_limit_guard/README.md)                       | `plugin/query_limit_guard/`            | Zero-alloc OWASP query-string & HPP DoS guard, SIMD CTL/`%XX` scan, stack 64-slot `XxHash3_64` dup table, frozen `400`/`414`/`422` & stats                   |
| [`hyperlane-plugin-quota`](./plugin/quota/README.md)                                               | `plugin/quota/`                        | 64-shard lock-free multi-tier cost-weighted sliding quota, soft-warn/overage, response byte metering & prebuilt `429`                                        |
| [`hyperlane-plugin-range`](./plugin/range/README.md)                                               | `plugin/range/`                        | Zero-alloc RFC 9110 `Range` (`206` single/`multipart/byteranges`), strong ETag/date `If-Range`, SIMD check & frozen `416`                                    |
| [`hyperlane-plugin-rate-limit`](./plugin/rate_limit/README.md)                                     | `plugin/rate_limit/`                   | 64-way sharded lock-free atomic GCRA & fixed-window rate limiter with RFC `RateLimit-*` headers                                                              |
| [`hyperlane-plugin-rbac`](./plugin/rbac/README.md)                                                 | `plugin/rbac/`                         | Compiled transitive-DAG 256-bit bitset RBAC/ABAC policy engine, deny-overrides-allow, ABAC guards & prebuilt `401`/`403`                                     |
| [`hyperlane-plugin-redirect`](./plugin/redirect/README.md)                                         | `plugin/redirect/`                     | Zero-alloc exact & prefix trie URL redirect, frozen H1.1 `3xx` wire, HTTPS/WWW/apex/slash canonicalization & open-redirect                                   |
| [`hyperlane-plugin-referrer-policy`](./plugin/referrer_policy/README.md)                           | `plugin/referrer_policy/`              | Zero-alloc W3C `Referrer-Policy` chains, path rules, SIMD `Referer` origin/hotlink guard, frozen H1.1 `403` & 32-stripe telemetry                            |
| [`hyperlane-plugin-replay-guard`](./plugin/replay_guard/README.md)                                 | `plugin/replay_guard/`                 | Zero-alloc anti-replay nonce & timestamp window defense, NEON/SSE2 nonce validation, SWAR timestamps, 64-shard WYHASH table & frozen `400`/`401`/`409`       |
| [`hyperlane-plugin-reporting-api`](./plugin/reporting_api/README.md)                               | `plugin/reporting_api/`                | Zero-alloc W3C `Reporting-Endpoints`, `NEL` presets, SIMD validation, report collector (`reports+json`/`csp-report`) & telemetry                             |
| [`hyperlane-plugin-request-coalesce`](./plugin/request_coalesce/README.md)                         | `plugin/request_coalesce/`             | Zero-overhead 64-shard singleflight request coalescing & thundering-herd shield, `XxHash3_64` Vary/tenant keys, micro-TTL sharing, frozen `503`/`429`        |
| [`hyperlane-plugin-request-id`](./plugin/request_id/README.md)                                     | `plugin/request_id/`                   | Monotonic UUIDv7/ULID/prefixed request & correlation ID middleware with 16-byte SIMD sanitization, frozen H1.1 `400` & telemetry                             |
| [`hyperlane-plugin-response-digest`](./plugin/response_digest/README.md)                           | `plugin/response_digest/`              | RFC 9530 `Repr-Digest`/`Content-Digest` & `Want-*-Digest` negotiation stamper, hardware SHA-256/SHA-512, stack Base64 & 32-stripe telemetry                  |
| [`hyperlane-plugin-response-mask`](./plugin/response_mask/README.md)                               | `plugin/response_mask/`                | Zero-overhead SIMD PII/PCI-DSS/secret response body & header redaction, Luhn PAN/SSN/email/JWT/JSON field masking, MIME & audit mode & 32-stripe stats       |
| [`hyperlane-plugin-rewrite`](./plugin/rewrite/README.md)                                           | `plugin/rewrite/`                      | Zero-alloc URL normalization, HTTPS/canonical-host redirects, `XxHash3_64` exact/prefix/regex rewrites                                                       |
| [`hyperlane-plugin-robots`](./plugin/robots/README.md)                                             | `plugin/robots/`                       | Zero-alloc RFC 9309 `/robots.txt` frozen wire, host overrides, AI crawler presets, `X-Robots-Tag` & SIMD enforcement                                         |
| [`hyperlane-plugin-rpc`](./plugin/rpc/README.md)                                                   | `plugin/rpc/`                          | JSON-RPC 2.0 `XxHash3_64` router with concurrent batch/notification dispatch and payload caps                                                                |
| [`hyperlane-plugin-scheduler`](./plugin/scheduler/README.md)                                       | `plugin/scheduler/`                    | Background async interval & 5-field UTC cron job scheduler with overlap guard, panic isolation & atomic metrics                                              |
| [`hyperlane-plugin-security`](./plugin/security/README.md)                                         | `plugin/security/`                     | Prebuilt HSTS/CSP/COOP/COEP/CORP headers, stateless HMAC-SHA256 CSRF, host/URI/traversal guards                                                              |
| [`hyperlane-plugin-server-timing`](./plugin/server_timing/README.md)                               | `plugin/server_timing/`                | Zero-alloc W3C `Server-Timing` & `Timing-Allow-Origin`, fixed-point stack formatter, SIMD token/desc scan & 32-stripe telemetry                              |
| [`hyperlane-plugin-session`](./plugin/session/README.md)                                           | `plugin/session/`                      | 64-shard bounded session store, HMAC-SHA256 signed cookies, dirty-tracked zero-write reads                                                                   |
| [`hyperlane-plugin-shadow`](./plugin/shadow/README.md)                                             | `plugin/shadow/`                       | Zero-alloc traffic shadowing & dark-launch mirroring, `XxHash3_64`/`xoroshiro128++` bps sampling & lock-free bounded queue                                   |
| [`hyperlane-plugin-shutdown`](./plugin/shutdown/README.md)                                         | `plugin/shutdown/`                     | Graceful shutdown coordinator with `SIGINT`/`SIGTERM` arming, RAII drain guards, LIFO callbacks                                                              |
| [`hyperlane-plugin-signed-cookies`](./plugin/signed_cookies/README.md)                             | `plugin/signed_cookies/`               | Zero-alloc RFC 6265bis HMAC-SHA256 signed cookies, key rotation, `__Host-`/`__Secure-` hardening, SIMD scan & telemetry                                      |
| [`hyperlane-plugin-signing`](./plugin/signing/README.md)                                           | `plugin/signing/`                      | Pure-Rust HMAC-SHA256 request signing, precomputed midstates, `O(1)` key rotation, streaming base & 64-shard replay                                          |
| [`hyperlane-plugin-slowloris-guard`](./plugin/slowloris_guard/README.md)                           | `plugin/slowloris_guard/`              | 64-shard lock-free per-IP Slowloris/Slow-POST guard, strike bans, header/throughput budgets, frozen `408`/`429` (`Connection: close`) & telemetry            |
| [`hyperlane-plugin-sse`](./plugin/sse/README.md)                                                   | `plugin/sse/`                          | WHATWG SSE framing, CRLF sanitization, 64-way sharded topic pub/sub, `Last-Event-ID` replay                                                                  |
| [`hyperlane-plugin-sse-backpressure`](./plugin/sse_backpressure/README.md)                         | `plugin/sse_backpressure/`             | Zero-alloc 64-shard SSE stream admission, slow-consumer backpressure & queue watermarks, DIR-16 proxy IP, SIMD `Last-Event-ID` & frozen `429`/`503`          |
| [`hyperlane-plugin-ssrf-guard`](./plugin/ssrf_guard/README.md)                                     | `plugin/ssrf_guard/`                   | Zero-alloc OWASP SSRF & cloud metadata guard, 16B SIMD prefilter, anti-obfuscation IPv4/IPv6/NAT64 & frozen `400`/`403` wire                                 |
| [`hyperlane-plugin-stale-while-revalidate`](./plugin/stale_while_revalidate/README.md)             | `plugin/stale_while_revalidate/`       | Zero-alloc RFC 5861 `stale-while-revalidate`/`stale-if-error` `Cache-Control` compiler, SIMD directive scan, path/ext rules & telemetry                      |
| [`hyperlane-plugin-static-files`](./plugin/static_files/README.md)                                 | `plugin/static_files/`                 | Traversal-proof static server, MIME table, hot-file cache, `.br`/`.gz` sidecars, `Range` (`206`/`416`)                                                       |
| [`hyperlane-plugin-sticky-session`](./plugin/sticky_session/README.md)                             | `plugin/sticky_session/`               | Zero-alloc HMAC-SHA256 signed consistent-hash sticky upstream affinity cookies, `O(1)` key rotation, SIMD `Cookie` scan, failover & 32-stripe stats          |
| [`hyperlane-plugin-strict-origin-check`](./plugin/strict_origin_check/README.md)                   | `plugin/strict_origin_check/`          | Zero-alloc modern browser CSRF/origin guard (`Sec-Fetch-Site`/`Origin`/`Referer`/proxy `Host`), wildcard allowlist, frozen `403` wire & telemetry            |
| [`hyperlane-plugin-subresource-integrity`](./plugin/subresource_integrity/README.md)               | `plugin/subresource_integrity/`        | Zero-alloc W3C Subresource Integrity & `Integrity-Policy` guard, SIMD SHA-256/384/512 Base64, 64-shard `XxHash3_64` cache, frozen `400`/`403`/`422`          |
| [`hyperlane-plugin-surrogate-control`](./plugin/surrogate_control/README.md)                       | `plugin/surrogate_control/`            | Zero-alloc W3C `Surrogate-Control`, `Surrogate-Key`/`Cache-Tag`, RFC 9213 `CDN-Cache-Control`, SIMD sanitization & telemetry                                 |
| [`hyperlane-plugin-tenant`](./plugin/tenant/README.md)                                             | `plugin/tenant/`                       | Multi-tenant header/subdomain/path isolation, `XxHash3_64` registry, `TenantResolver` & `TenantContext`                                                      |
| [`hyperlane-plugin-timeout`](./plugin/timeout/README.md)                                           | `plugin/timeout/`                      | Global & per-prefix request deadline budgets, `X-Request-Timeout` clamping, `TimeoutPlugin::timeout_future` & `504`                                          |
| [`hyperlane-plugin-trace-context-bridge`](./plugin/trace_context_bridge/README.md)                 | `plugin/trace_context_bridge/`         | Zero-alloc multi-vendor trace bridge (W3C/B3/X-Ray/GCP/Datadog), NEON/SSE2 hex/dec, XxHash3_64 bps sampling, tracestate & echo                               |
| [`hyperlane-plugin-tracing`](./plugin/tracing/README.md)                                           | `plugin/tracing/`                      | Lock-free 128-bit W3C Trace Context (`traceparent`/`tracestate`), `X-Request-Id`, `Server-Timing`                                                            |
| [`hyperlane-plugin-trailing-slash`](./plugin/trailing_slash/README.md)                             | `plugin/trailing_slash/`               | Zero-alloc SEO trailing-slash normalizer (`Strip`/`Append`), open-redirect/SIMD guard, stack H1.1 `301`/`308` & canonical `Link`                             |
| [`hyperlane-plugin-tus`](./plugin/tus/README.md)                                                   | `plugin/tus/`                          | Zero-alloc bypass TUS 1.0.0 resumable upload engine, 32-shard store, `sha256`/`crc32` checksums, expiration & SIMD                                           |
| [`hyperlane-plugin-url-normalize`](./plugin/url_normalize/README.md)                               | `plugin/url_normalize/`                | Zero-alloc RFC 3986 URL normalizer & canonicalizer, 16B SIMD/SWAR fast path, slash/dot/percent/query rules, frozen `3xx` wire & telemetry                    |
| [`hyperlane-plugin-validation`](./plugin/validation/README.md)                                     | `plugin/validation/`                   | Zero-DOM streaming JSON body schema & header/query validator, compiled routes, LUT formats & RFC 9457 `400`/`422`                                            |
| [`hyperlane-plugin-vary-normalize`](./plugin/vary_normalize/README.md)                             | `plugin/vary_normalize/`               | Zero-alloc CDN cache-key & `Vary` normalizer (`Accept-Encoding`/`Accept-Language`/`Save-Data`/device class), SIMD scan & telemetry                           |
| [`hyperlane-plugin-waf`](./plugin/waf/README.md)                                                   | `plugin/waf/`                          | Zero-allocation compiled Aho-Corasick flat-table DFA WAF with streaming percent-decoding & prebuilt `403` responses                                          |
| [`hyperlane-plugin-webhook`](./plugin/webhook/README.md)                                           | `plugin/webhook/`                      | Constant-time pure-Rust HMAC-SHA256 webhook verification (hex/base64/Stripe), skew guard & 64-shard replay cache                                             |
| [`hyperlane-plugin-websocket`](./plugin/websocket/README.md)                                       | `plugin/websocket/`                    | Room-based WebSocket broadcast with lag recovery, lifecycle hooks, and opt-in `WebSocketPlugin`                                                              |
| [`hyperlane-plugin-ws-ratelimit`](./plugin/ws_ratelimit/README.md)                                 | `plugin/ws_ratelimit/`                 | Lock-free 64-shard WebSocket handshake, connection, message & byte rate limiter, SIMD upgrade/compression-bomb guard, frozen wire & telemetry                |
| [`hyperlane-plugin-x-robots-tag`](./plugin/x_robots_tag/README.md)                                 | `plugin/x_robots_tag/`                 | Zero-alloc `X-Robots-Tag` search & AI crawler directives, path/ext/staging-host rules, multi-bot headers, 256-bit prefilter & telemetry                      |

---

## Benchmarks

The [performance workflow][perf] runs [`hyperlane-performance`](./performance/README.md) in a CPU-pinned Docker harness comparing baseline and candidate revisions in the same measurement window across `h1`, `h1-tls`, `h2c`, `h2-tls`, `h3`, and deterministic `alloc-count`.

---

## Documentation

- **[API Reference][api]** — Complete rustdoc reference on docs.rs.
- **[Plugin Ecosystem Guide](./plugin/README.md)** — Hook execution order, configuration model, and all 137 official plugins.
- **[Production Starter Template][example]** — Ready-to-run service template (`hyperlane-quick-start`).
- **[Release Notes][releases]** — Version history and protocol migration notes.

---

## Contributing

https://github.com/hyperlane-dev/hyperlane/pulls

## License

This project is licensed under the MIT License. See the [LICENSE](./LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).

[api]: https://docs.rs/hyperlane/latest/hyperlane/
[ci]: https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml
[crate]: https://crates.io/crates/hyperlane
[downloads]: https://crates.io/crates/hyperlane
[example]: https://github.com/hyperlane-dev/hyperlane-quick-start
[perf]: https://github.com/hyperlane-dev/hyperlane/actions/workflows/perf.yml
[releases]: https://github.com/hyperlane-dev/hyperlane/releases
