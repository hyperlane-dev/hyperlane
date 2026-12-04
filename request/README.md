<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="http-request logo" height="120">

# http-request

**Standalone Sync & Async HTTP/1.1 & HTTP/2 Client**

[![Crates.io Version](https://flat.badgen.net/crates/v/http-request)](https://crates.io/crates/http-request)
[![Docs.rs](https://img.shields.io/docsrs/http-request?style=flat-square)](https://docs.rs/http-request)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/http-request/latest/)

</div>

---

## Overview

`http-request` is the standalone synchronous and asynchronous HTTP/1.1 and HTTP/2 client in the [`hyperlane`](../README.md) workspace, built directly on [`http-type`](../type/README.md) with zero server-core coupling.

## Installation

```sh
cargo add http-request
```

## Usage

```rust
use http_request::RequestBuilder;

fn build_get_client() -> RequestBuilder {
    let mut builder: RequestBuilder = RequestBuilder::new();
    builder.get("https://example.com/");
    builder
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p http-request --all-features --all-targets -- -D warnings
cargo test -p http-request --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
