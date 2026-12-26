<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane Plugin Ecosystem logo" height="120">

# Hyperlane Plugin Ecosystem

**54 Opt-In Zero-Overhead Middleware, Protocol & Infrastructure Plugins**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane)](https://crates.io/crates/hyperlane)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane?style=flat-square)](https://docs.rs/hyperlane)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/hyperlane/latest/)

</div>

---

## Overview

Hyperlane plugins are standalone opt-in crates that extend [`hyperlane`](../README.md) with production security, observability, traffic shaping, caching, RPC/protocol servers, and operational controls. Every plugin registers its hooks into the framework inventory automatically while remaining completely transparent (`Status::Continue`) until explicitly initialized by the application.

## Plugin Contract

- **Automatic Inventory Registration**: Plugins implement `ServerHook` and register via `#[route]`, `#[request_middleware]`, or `#[response_middleware]`; `#[hyperlane(server: Server)]` collects, validates unique explicit priorities, sorts, and installs them automatically.
- **Deterministic Priority Ordering**: Request plugins run from smallest to largest priority (negative priorities run before application middleware; positive priorities run after). Response reporters such as logging, tracing, and metrics run late so they observe the final response.
- **Process-Wide Initialization**: Plugin configuration lives in a process-wide `OnceLock` initialized once before `server.run().await` via `<Plugin>::init(...)`.
- **Opt-In Transparency**: Adding a plugin as a dependency without calling `init(...)` never alters server behavior — unconfigured hooks return `Status::Continue` with zero side effects.

## Official Plugins (54)

| Crate                                                                     | Path                         | Hook Order (Req / Resp) | Capabilities                                                                                                                                                      |
| :------------------------------------------------------------------------ | :--------------------------- | :---------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`hyperlane-plugin-tracing`](./tracing/README.md)                         | `plugin/tracing`             | `-130` / `90`           | Lock-free 128-bit W3C `traceparent`/`tracestate`, `X-Request-Id`, `Server-Timing`, pluggable `SpanExporter`                                                       |
| [`hyperlane-plugin-proxy-protocol`](./proxy_protocol/README.md)           | `plugin/proxy_protocol`      | `-128` / —              | Zero-alloc HAProxy PROXY Protocol v1/v2 binary & ASCII parser, CRC32C TLV validator, CIDR prefix-mask table, trusted `Forwarded`/`XFF` attribution                |
| [`hyperlane-plugin-ip-filter`](./ip_filter/README.md)                     | `plugin/ip_filter`           | `-125` / —              | Anti-spoofing right-to-left proxy peeling (`XFF`/`Forwarded`/`X-Real-IP`), `ClientIp` `Context` attr, `/8` radix IPv4/IPv6 CIDR filter, prebuilt `403`            |
| [`hyperlane-plugin-logger`](./logger/README.md)                           | `plugin/logger`              | `-120` / `100`          | Non-blocking buffered console/file logging, Plain/JSON formats, `LogSink` trait, CRLF/ANSI sanitization                                                           |
| [`hyperlane-plugin-audit`](./audit/README.md)                             | `plugin/audit`               | `-118` / `92`           | Tamper-evident SHA-256 hash-chained security audit trail, bounded ring buffer, pluggable `AuditSink`, header redaction                                            |
| [`hyperlane-plugin-metrics`](./metrics/README.md)                         | `plugin/metrics`             | `-115` / `95`           | Lock-free atomic counters, gauges, latency histograms, Prometheus OpenMetrics `/metrics` scrape endpoint                                                          |
| [`hyperlane-plugin-timeout`](./timeout/README.md)                         | `plugin/timeout`             | `-112` / `82`           | Global + per-prefix request deadline budgets, `X-Request-Timeout` clamping, `TimeoutPlugin::timeout_future`, automatic `504` conversion                           |
| [`hyperlane-plugin-health`](./health/README.md)                           | `plugin/health`              | `-110` / —              | `/healthz`, `/livez`, `/readyz` probes with concurrent async `HealthCheck`, timeouts, snapshot cache, drain flag                                                  |
| [`hyperlane-plugin-maintenance`](./maintenance/README.md)                 | `plugin/maintenance`         | `-109` / —              | Lock-free atomic live `Active`/`ReadOnly`/`Maintenance` mode toggle, path & constant-time bypass tokens, prebuilt `503`                                           |
| [`hyperlane-plugin-concurrency`](./concurrency/README.md)                 | `plugin/concurrency`         | `-108` / `85`           | Lock-free atomic global + prefix concurrency limiter, AIMD adaptive load shedding, optional `Semaphore` wait queue, RAII `Context` permit, prebuilt `503`         |
| [`hyperlane-plugin-load-shed`](./load_shed/README.md)                     | `plugin/load_shed`           | `-107` / `84`           | Lock-free CoDel sojourn-time + priority-aware RED adaptive load shedding (`Critical`..`Background`), RAII latency tracking, prebuilt `503` + `Retry-After`        |
| [`hyperlane-plugin-body-limit`](./body_limit/README.md)                   | `plugin/body_limit`          | `-106` / —              | Global, segment-bounded per-prefix & per-MIME request payload limits checking body + `Content-Length`, prebuilt `413`                                             |
| [`hyperlane-plugin-security`](./security/README.md)                       | `plugin/security`            | `-105` / `-75`          | Prebuilt HSTS/CSP/COOP/COEP/CORP/Referrer headers, stateless HMAC-SHA256 CSRF, host/URI/body/traversal guards, `SecurityRule`                                     |
| [`hyperlane-plugin-compression`](./compression/README.md)                 | `plugin/compression`         | `-104` / `-55`          | Full-duplex bounded request decompression (`br`/`gzip`/`deflate`) + `Accept-Encoding` response negotiation, MIME exclusions, `Vary` merging                       |
| [`hyperlane-plugin-waf`](./waf/README.md)                                 | `plugin/waf`                 | `-103` / —              | Zero-allocation alphabet-compressed Aho-Corasick flat-table DFA WAF with streaming URL-decoding, SQLi/XSS/LFI/CMDi/SSRF/XXE/scanner rules, prebuilt `403`         |
| [`hyperlane-plugin-rewrite`](./rewrite/README.md)                         | `plugin/rewrite`             | `-102` / —              | Canonical host/HTTPS redirect (`X-Forwarded-Proto`), slash normalization, `O(1)` `XxHash3_64` static table, segment-bounded prefix & regex rules                  |
| [`hyperlane-plugin-cors`](./cors/README.md)                               | `plugin/cors`                | `-100` / `-80`          | Precompiled zero-alloc CORS headers, exact/suffix/predicate origin matching, credentials safety guard, `OPTIONS` preflight                                        |
| [`hyperlane-plugin-csrf`](./csrf/README.md)                               | `plugin/csrf`                | `-99` / `-74`           | Zero-alloc constant-time CSRF middleware with Fetch Metadata (`Sec-Fetch-Site`/`Origin`/`Referer`) guards, HKDF-HMAC-SHA256 tokens & BREACH XOR masking           |
| [`hyperlane-plugin-tenant`](./tenant/README.md)                           | `plugin/tenant`              | `-98` / —               | Multi-tenant header/subdomain/path isolation, `XxHash3_64` registry, `TenantResolver`, `TenantContext`, prebuilt `400`/`403`/`404`                                |
| [`hyperlane-plugin-rate-limit`](./rate_limit/README.md)                   | `plugin/rate_limit`          | `-95` / —               | 64-shard lock-free atomic GCRA & fixed-window limiter, bounded key store, `KeyExtractor`/`RateLimitStore` traits, RFC `RateLimit-*` headers                       |
| [`hyperlane-plugin-bulkhead`](./bulkhead/README.md)                       | `plugin/bulkhead`            | `-93` / `86`            | Partitioned wait-free CAS bulkhead isolation, bounded FIFO wait queue with deadline eviction, AIMD/Vegas adaptive ceiling, RAII permits, prebuilt `503`           |
| [`hyperlane-plugin-circuit-breaker`](./circuit_breaker/README.md)         | `plugin/circuit_breaker`     | `-92` / `88`            | Route/prefix-scoped lock-free atomic sliding-window HTTP circuit breaker (`Closed`/`Open`/`HalfOpen` probe gating), status predicate, prebuilt `503`              |
| [`hyperlane-plugin-signing`](./signing/README.md)                         | `plugin/signing`             | `-91` / —               | Pure-Rust FIPS 180-4 HMAC-SHA256 request signature verification, precomputed midstates, `O(1)` key rotation, streaming canonical base, 64-shard replay guard      |
| [`hyperlane-plugin-auth`](./auth/README.md)                               | `plugin/auth`                | `-90` / —               | Pure-Rust HS256 JWT (`kid` rotation), API key, HTTP Basic, RBAC `AuthPrincipal`, extensible async `Authenticator`                                                 |
| [`hyperlane-plugin-rbac`](./rbac/README.md)                               | `plugin/rbac`                | `-89` / —               | Compiled transitive-DAG 256-bit bitset RBAC/ABAC policy engine, deny-overrides-allow, `O(1)` exact/prefix routes, zero-alloc CSV roles, prebuilt `401`/`403`      |
| [`hyperlane-plugin-canary`](./canary/README.md)                           | `plugin/canary`              | `-88` / `-68`           | Feature flags, A/B experiments & deterministic `XxHash3_64` basis-point sticky rollouts, forced overrides, `X-Variant` + `Vary`                                   |
| [`hyperlane-plugin-feature-flags`](./feature_flags/README.md)             | `plugin/feature_flags`       | `-87` / `-67`           | Zero-alloc deterministic `XxHash3_64` progressive rollouts, weighted variants, allow/blocklists, targeting rules, hot-reload snapshots & prebuilt gates           |
| [`hyperlane-plugin-quota`](./quota/README.md)                             | `plugin/quota`               | `-86` / `80`            | 64-shard lock-free atomic dual-window multi-tier sliding quota, weighted route costs, soft-warn/overage, response byte metering, prebuilt `429` + `Retry-After`   |
| [`hyperlane-plugin-session`](./session/README.md)                         | `plugin/session`             | `-85` / `-70`           | 64-shard bounded `InMemorySessionStore` + pluggable `SessionStore`, HMAC-SHA256 signed cookies, dirty-tracked reads, `regenerate_id()`                            |
| [`hyperlane-plugin-cache`](./cache/README.md)                             | `plugin/cache`               | `-80` / `-65`           | 64-shard bounded cache, single-flight stampede coalescing, pluggable `CacheStore`, HTTP `Cache-Control`/`Age`/`X-Cache`                                           |
| [`hyperlane-plugin-dedup`](./dedup/README.md)                             | `plugin/dedup`               | `-79` / `-64`           | 64-shard singleflight HTTP `GET`/`HEAD` coalescing, lock-free `OnceLock` broadcast, prebuilt HTTP/1.1 wire sharing, RAII panic cleanup, `X-Dedup-Status`          |
| [`hyperlane-plugin-idempotency`](./idempotency/README.md)                 | `plugin/idempotency`         | `-78` / `-60`           | HTTP `Idempotency-Key` middleware, `XxHash3_64` payload fingerprint (`422`), 64-shard bounded + async store, `InFlight` guard (`409`), zero-copy replay           |
| [`hyperlane-plugin-multipart`](./multipart/README.md)                     | `plugin/multipart`           | `-76` / —               | Bounded RFC 7578 `multipart/form-data` guard, traversal-proof filename sanitization, magic-byte MIME sniffing, prebuilt `400`/`413`/`415`                         |
| [`hyperlane-plugin-validation`](./validation/README.md)                   | `plugin/validation`          | `-74` / —               | Zero-DOM streaming JSON body schema & header/query validator, compiled exact/prefix routes, branchless LUT formats, RFC 9457 `400`/`422`                          |
| [`hyperlane-plugin-content-negotiation`](./content_negotiation/README.md) | `plugin/content_negotiation` | `-73` / `-57`           | Zero-alloc RFC 9110 proactive negotiation (`Accept`, BCP-47 `Accept-Language`, `Accept-Encoding`, `Accept-Charset`), fixed-point `u16` q-values, SIMD scan, `406` |
| [`hyperlane-plugin-etag`](./etag/README.md)                               | `plugin/etag`                | `-72` / `-58`           | Strong/weak `XxHash3_64` ETags, zero-alloc `If-None-Match` (`304`) & `If-Match` (`412`) optimistic concurrency via `EtagValidator`                                |
| [`hyperlane-plugin-early-hints`](./early_hints/README.md)                 | `plugin/early_hints`         | `-71` / `-56`           | Zero-alloc HTTP `103 Early Hints` & RFC 8288 `Link` preload engine, exact/prefix trie, frozen `103` wire, SIMD CTL guard, client gating & 32-stripe telemetry     |
| [`hyperlane-plugin-rpc`](./rpc/README.md)                                 | `plugin/rpc`                 | `-70` / —               | JSON-RPC 2.0 `XxHash3_64` router, concurrent batch/notification dispatch, DoS caps, `RpcInterceptor`, `RpcHook`                                                   |
| [`hyperlane-plugin-grpc`](./grpc/README.md)                               | `plugin/grpc`                | `-65` / —               | gRPC over HTTP/2 5-byte framing, bounded compression, status codes `0..=16`, `grpc-timeout`, `GrpcInterceptor`, `GrpcHook`                                        |
| [`hyperlane-plugin-graphql`](./graphql/README.md)                         | `plugin/graphql`             | `-62` / —               | Zero-external-parser GraphQL over HTTP (`POST`/`GET`), depth/complexity DoS caps, `XxHash3_64` query/mutation resolvers                                           |
| [`hyperlane-plugin-problem-details`](./problem_details/README.md)         | `plugin/problem_details`     | — / `-62`               | RFC 9457 (`application/problem+json`) error response builder and automatic `4xx`/`5xx` normalizer with `2xx`/`3xx` fast path                                      |
| [`hyperlane-plugin-mcp`](./mcp/README.md)                                 | `plugin/mcp`                 | `-60` / —               | Model Context Protocol Streamable HTTP server, `XxHash3_64` registries, 16-shard TTL sessions, `Origin` guard, `McpHook`                                          |
| [`hyperlane-plugin-webhook`](./webhook/README.md)                         | `plugin/webhook`             | `-58` / —               | Inbound HTTP webhook verifier, precomputed-midstate pure-Rust HMAC-SHA256 (Hex/Base64/Stripe), skew guard, 64-shard TTL replay cache                              |
| [`hyperlane-plugin-static-files`](./static_files/README.md)               | `plugin/static_files`        | `-55` / —               | Traversal-proof static server, `FileExtension` MIME table, 64-shard hot-file cache, `.br`/`.gz` sidecars, `ETag`/`304`, `Range` `206`/`416`, SPA fallback         |
| [`hyperlane-plugin-range`](./range/README.md)                             | `plugin/range`               | — / `-54`               | Zero-alloc RFC 9110 `Range` (`206` single/`multipart/byteranges`), `Accept-Ranges`, strong ETag/date `If-Range`, Range-DoS cap, SIMD check, frozen `416` wire     |
| [`hyperlane-plugin-openapi`](./openapi/README.md)                         | `plugin/openapi`             | `-52` / —               | OpenAPI 3.1.0 builder, pre-serialized ETag-cached `/openapi.json` (`304`) & self-contained zero-CDN `/docs` HTML API explorer                                     |
| [`hyperlane-plugin-gateway`](./gateway/README.md)                         | `plugin/gateway`             | `-50` / —               | Reverse proxy & API gateway with pooled H1/H2 `http-request`, RR/Weighted/LC/P2C balancing, circuit breaker, lock-free GCRA limiter, `GatewayInterceptor`         |
| [`hyperlane-plugin-negotiate`](./negotiate/README.md)                     | `plugin/negotiate`           | Explicit                | `Accept-Encoding` compression negotiation and conditional `304 Not Modified` strong/weak ETag validation                                                          |
| [`hyperlane-plugin-shutdown`](./shutdown/README.md)                       | `plugin/shutdown`            | Control hook            | Graceful shutdown coordinator with `SIGINT`/`SIGTERM` arming, RAII `ShutdownGuard` draining, LIFO async `ShutdownCallback` hooks                                  |
| [`hyperlane-plugin-websocket`](./websocket/README.md)                     | `plugin/websocket`           | Route helper            | WebSocket room broadcast with lag recovery, connection lifecycle hooks, and opt-in `WebSocketPlugin`                                                              |
| [`hyperlane-plugin-sse`](./sse/README.md)                                 | `plugin/sse`                 | Route helper            | WHATWG Server-Sent Events framing, CRLF sanitization, 64-shard topic pub/sub, `Last-Event-ID` replay, heartbeats                                                  |
| [`hyperlane-plugin-mq`](./mq/README.md)                                   | `plugin/mq`                  | Broker                  | Pluggable `MessageBroker` trait and 64-shard `InMemoryBroker` with consumer groups, TTL, retries, deadline heap, DLQ                                              |
| [`hyperlane-plugin-env`](./env/README.md)                                 | `plugin/env`                 | Startup config          | Zero-dep `.env` parser, layered typed environment loader, redacting `SecretValue` & `HYPERLANE_*` `ServerConfig` builder                                          |
| [`hyperlane-plugin-scheduler`](./scheduler/README.md)                     | `plugin/scheduler`           | Background jobs         | Async interval & 5-field UTC cron job scheduler with lock-free overlap guard, panic isolation, atomic metrics & graceful shutdown                                 |

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
