<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="http-type logo" height="120">

# http-type

**RFC-Compliant HTTP Wire Types, Parsers, Builders & Concurrent Primitives**

[![Crates.io Version](https://flat.badgen.net/crates/v/http-type)](https://crates.io/crates/http-type)
[![Docs.rs](https://img.shields.io/docsrs/http-type?style=flat-square)](https://docs.rs/http-type)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/http-type/latest/)

</div>

---

## Overview

`http-type` defines the core HTTP wire types, parsers, builders, WebSocket frames, and concurrency helpers shared across [`hyperlane`](../README.md) servers, clients, and plugins.

## Installation

```sh
cargo add http-type
```

## Usage

```rust
use http_type::{HttpStatus, Response};

fn build_ok_response() -> Response {
    let mut response: Response = Response::default();
    response.set_status_code(HttpStatus::Ok.code());
    response.set_body("ok");
    response
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p http-type --all-features --all-targets -- -D warnings
cargo test -p http-type --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
