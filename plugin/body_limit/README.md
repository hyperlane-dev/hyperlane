# hyperlane-plugin-body-limit

Zero-allocation granular request payload size guard for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Global default body cap plus longest-prefix segment-bounded path overrides (including `0` = unlimited).
- Case-insensitive MIME media-type prefix overrides (for example `application/json` vs `multipart/`).
- Checks both buffered body length and declared `Content-Length`.
- Prebuilt `413 Payload Too Large` HTTP wire response buffer (zero allocations on reject).
- Opt-in and transparent (`Status::Continue`) when unconfigured (`#[hyperlane::request_middleware(-106)]`).

## Quick Start

```rust
use hyperlane_plugin_body_limit::{BodyLimitConfig, BodyLimitPlugin};

BodyLimitPlugin::init(
    BodyLimitConfig::default()
        .with_default_max_bytes(1024 * 1024)
        .with_prefix_limit("/upload", 32 * 1024 * 1024)
        .with_mime_limit("application/json", 256 * 1024),
);
```
