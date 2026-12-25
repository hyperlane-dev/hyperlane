<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-rbac logo" height="120">

# hyperlane-plugin-rbac

**Compiled Transitive-DAG 256-Bit Bitset RBAC & ABAC Policy Authorization Engine for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-rbac)](https://crates.io/crates/hyperlane-plugin-rbac)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-rbac?style=flat-square)](https://docs.rs/hyperlane-plugin-rbac)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-rbac/latest/)

</div>

---

## Overview

`hyperlane-plugin-rbac` is an opt-in, zero-inter-plugin-dependency authorization middleware for [`hyperlane`](../../README.md) running at request priority `-89` (immediately after authentication at `-90`). It compiles arbitrary, cycle-safe role inheritance DAGs into fixed-width 256-bit (`[u64; 4]`) permission bitsets so runtime permission evaluation executes in four bitwise instructions with zero heap allocation.

## Features

- **Compile-Time Transitive DAG Closure**: Resolves arbitrarily deep or diamond role hierarchies (`superadmin -> admin -> editor -> viewer`, cycle-safe) into precompiled effective allow/deny 256-bit [`PermissionSet`] bitsets.
- **Deny-Overrides-Allow + ABAC Predicates**: Explicit deny permissions override allow transitively; optional zero-allocation ABAC guards validate `HeaderEquals`, `QueryEquals`, `TenantMatches`, and `PathParamMatchesHeader` (e.g., `/users/{id}` matches `X-Subject-Id`).
- **`O(1)` Exact & Segment-Bounded Prefix Matcher**: Combines `HashMapXxHash3_64` exact route lookup with longest-prefix-first segment-bounded matching and HTTP method bitmasks (`METHOD_GET`..`METHOD_OPTIONS`).
- **Zero-Future Synchronous Hot Path**: `RbacHook::try_handle_sync` completes allowed, bypassed, and `Monitor`-mode requests with zero future allocations, falling back to prebuilt HTTP/1.1 `401`/`403` wire buffers (and H2/H3/HEAD-safe framing) only on rejections.
- **32-Stripe 128-Byte Cache-Line-Isolated Telemetry**: Lock-free counters for `allowed`, `denied_unauthenticated`, `denied_forbidden`, `denied_explicit`, and `bypassed`.

## Installation

```toml
[dependencies]
hyperlane = "24.9.0"
hyperlane-plugin-rbac = "24.9.0"
```

## Quick Start

```rust
use hyperlane::{Server, ServerConfig};
use hyperlane_plugin_rbac::{
    AbacCondition, METHOD_DELETE, METHOD_GET, RbacConfig, RbacHook, RbacPlugin, RoleDefinition,
    RoutePolicy,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config: RbacConfig = RbacConfig::default()
        .with_exempt_prefix("/healthz")
        .with_role(RoleDefinition::new("viewer").allow("docs:read"))
        .with_role(
            RoleDefinition::new("admin")
                .inherits("viewer")
                .allow("docs:delete"),
        )
        .with_route(
            RoutePolicy::prefix("/users")
                .with_methods(METHOD_GET)
                .require_permission("docs:read")
                .with_abac(AbacCondition::PathParamMatchesHeader {
                    param_index: 1,
                    header: "x-subject-id".to_owned(),
                }),
        )
        .with_route(
            RoutePolicy::exact("/docs")
                .with_methods(METHOD_DELETE)
                .require_permission("docs:delete"),
        );
    let _: &'static RbacPlugin = RbacPlugin::init(config)?;
    let mut server: Server = Server::default();
    server
        .server_config(ServerConfig::default())
        .request_middleware::<RbacHook>();
    let _ = server.run().await?;
    Ok(())
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
