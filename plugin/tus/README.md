<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-tus logo" height="120">

# hyperlane-plugin-tus

**Zero-Allocation Bypass TUS 1.0.0 Resumable Upload Protocol Engine for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-tus)](https://crates.io/crates/hyperlane-plugin-tus)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-tus?style=flat-square)](https://docs.rs/hyperlane-plugin-tus)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-tus/latest/)

</div>

---

## Overview

`hyperlane-plugin-tus` implements the [TUS 1.0.0](https://tus.io/protocols/resumable-upload) resumable upload protocol as a zero-allocation bypass middleware for [`hyperlane`](../../README.md). Non-TUS requests bypass immediately inside `ServerHook::try_handle_sync` via an `O(1)` segment-bounded prefix check with zero heap allocations.

### Capabilities

- **Full TUS 1.0.0 Core + Extensions**: `creation`, `creation-with-upload`, `termination`, `checksum` (`sha256` and `crc32`), and `expiration` (`Upload-Expires` in RFC 9110 IMF-fixdate format).
- **Protocol Discovery & Enforcement**: `OPTIONS` capability discovery, `POST` upload creation (supporting `Upload-Length`, `Upload-Defer-Length: 1`, `Upload-Metadata` base64 key-value validation, and inline `creation-with-upload`), `HEAD` offset queries (`Cache-Control: no-store`), `PATCH` strict offset-verified chunk appends (`409 Conflict`, `415 Unsupported Media Type`, `460 Checksum Mismatch`, `413 Payload Too Large`, `412 Precondition Failed`), and `DELETE` termination (`204 No Content`).
- **32-Shard Cache-Aligned Session Store**: `#[repr(align(128))]` sharded in-memory store with `XxHash3_64` shard routing, TTL expiration sweeping, bounded active upload cap, and pluggable `TusObserver` lifecycle callbacks.
- **SIMD Validation & Telemetry**: 16-byte NEON/SSE2 (+ 8-byte SWAR fallback) header and base64 validation, `Enforce`/`Monitor` operating modes, lock-free runtime kill-switch, and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Order

- `TusRequestHook`: `#[request_middleware(-75)]` (runs immediately after `MultipartHook` at `-76` and before `ValidationHook` at `-74`).

## Usage

```rust
use hyperlane::*;
use hyperlane_plugin_tus::*;

#[hyperlane(server: Server, config: ServerConfig)]
#[tokio::main]
async fn main() -> Result<(), Box<ServerError>> {
    let mut tus_config: TusConfig = TusConfig::default();
    tus_config
        .set_endpoint_prefix("/files".to_owned())
        .set_max_upload_size(64 * 1024 * 1024)
        .set_upload_ttl_secs(3600);
    TusPlugin::init(tus_config).expect("valid TUS config");

    config.set_address("127.0.0.1:8080");
    server.server_config(config);
    let control: ServerControlHook = server.run().await?;
    control.wait().await;
    Ok(())
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-tus --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-tus --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
