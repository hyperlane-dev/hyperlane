<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-cli logo" height="120">

# hyperlane-cli

**Hyperlane Developer CLI, Project Scaffolding & Unified Formatter**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-cli)](https://crates.io/crates/hyperlane-cli)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-cli?style=flat-square)](https://docs.rs/hyperlane-cli)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/hyperlane-cli/latest/)

</div>

---

## Overview

`hyperlane-cli` is the official command-line developer toolchain for [`hyperlane`](../README.md), providing deterministic workspace formatting, project/template scaffolding, and live reload workflows.

## Installation

```sh
cargo install hyperlane-cli
```

## Usage

```sh
hyperlane new my-service
hyperlane fmt --check
hyperlane watch
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-cli --all-features --all-targets -- -D warnings
cargo test -p hyperlane-cli --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
