<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-macros logo" height="120">

# hyperlane-macros

**Procedural Attribute Macros for Hyperlane Routing, Middleware & Hooks**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-macros)](https://crates.io/crates/hyperlane-macros)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-macros?style=flat-square)](https://docs.rs/hyperlane-macros)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/hyperlane-macros/latest/)

</div>

---

## Overview

`hyperlane-macros` provides hygienic procedural attribute macros for the [`hyperlane`](../README.md) framework. It eliminates boilerplate around route/middleware inventory registration, HTTP method/host/version guards, response flushing, and typed `Context` extraction.

## Installation

```sh
cargo add hyperlane-macros
```

## Usage

```rust
use hyperlane::*;

#[route("/health")]
struct HealthRoute;

impl ServerHook for HealthRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(
        is_get_method,
        response_status_code(200),
        response_header(CONTENT_TYPE => TEXT_PLAIN),
        response_body("ok")
    )]
    #[epilogue_macros(try_send)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Status::Reject
    }
}

#[hyperlane(server: Server, config: ServerConfig)]
async fn start_server() -> Result<(), Box<ServerError>> {
    config.set_address("127.0.0.1:3000");
    server.server_config(config);
    server.run().await?.wait().await;
    Ok(())
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-macros --all-features --all-targets -- -D warnings
cargo test -p hyperlane-macros --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
