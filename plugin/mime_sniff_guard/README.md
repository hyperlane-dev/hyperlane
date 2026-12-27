<div align="center">

# hyperlane-plugin-mime-sniff-guard

**Zero-Allocation MIME-Sniffing, `X-Content-Type-Options: nosniff` & Polyglot Upload Defense Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-mime-sniff-guard)](https://crates.io/crates/hyperlane-plugin-mime-sniff-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-mime-sniff-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-mime-sniff-guard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-mime-sniff-guard` protects Hyperlane HTTP servers against browser MIME-sniffing XSS attacks, HTML-in-image / SVG-script polyglots, and executable files disguised as media uploads.

- **Automatic `X-Content-Type-Options: nosniff` Stamping**: Stamps `X-Content-Type-Options: nosniff` on responses with configurable `overwrite_existing` and `skip_if_present` controls.
- **O(1) Prefix + 16-Byte SIMD/SWAR Magic-Byte & Polyglot Detection**: Identifies `Png`, `Jpeg`, `Gif`, `Webp`, `Pdf`, `Zip`, `Gzip`, `Wasm`, `Elf`, `MachO`, `PeExecutable`, `HtmlScript`, `SvgXml`, `PlainText`, and `Unknown`, plus 16-byte NEON/SSE2/SWAR scanning within `max_inspect_bytes` to catch embedded `<script` / `<html` / `<svg` polyglot tags inside declared media uploads.
- **Frozen HTTP/1.1 `415 Unsupported Media Type` Wire Frames**: Emits precompiled full and `HEAD` `415` wire buffers on HTTP/1.1 with automatic structured `Response` fallback for HTTP/2 and HTTP/3.
- **Zero-Allocation Hot Path**: Segment-bounded `excluded_paths`, `excluded_prefixes`, and `path_rules` accelerated by 256-bit mixed prefix prefilter masks, keep-alive `MimeSniffGuardSummary` slot reuse, zero-future `try_handle_sync`, 5 enterprise presets, and 32-stripe `#[repr(align(128))]` atomic telemetry.
- **Unique Middleware Priorities**: Request middleware `#[request_middleware(-154)]` and response middleware `#[response_middleware(-12)]`.

## Quick Start

```rust
use hyperlane_plugin_mime_sniff_guard::{
    MimeSniffGuardConfig, MimeSniffGuardPlugin, MimeSniffGuardPreset,
};

let config = MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse);
MimeSniffGuardPlugin::init(config).expect("initialize mime-sniff-guard");
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
