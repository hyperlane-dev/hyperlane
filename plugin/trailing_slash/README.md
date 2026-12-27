<div align="center">

# hyperlane-plugin-trailing-slash

**Zero-Allocation SEO Canonical URL Trailing-Slash Normalizer & Open-Redirect-Safe Redirector Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-trailing-slash)](https://crates.io/crates/hyperlane-plugin-trailing-slash)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-trailing-slash?style=flat-square)](https://docs.rs/hyperlane-plugin-trailing-slash)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-trailing-slash` is an official opt-in SEO canonicalization and URL-hygiene middleware plugin for [`hyperlane`](../../README.md). It normalizes trailing slashes across routes (`Strip` or `Append`), preserves root `/` and file-extension paths, defends against `//host` open-redirect smuggling and HTTP control-character/backslash injection using 16-byte NEON/SSE2 and 8-byte SWAR validation, emits stack-buffered HTTP/1.1 `301`/`302`/`307`/`308` redirect wire frames (with full query-string preservation and HTTP/2/HTTP/3/HEAD fallbacks), injects optional RFC 8288 `Link: <...>; rel="canonical"` and `X-Canonical-Path` headers, reuses keep-alive `Context` attribute slots, and tracks 32-stripe cache-line-aligned atomic telemetry.

## Hook Priorities

- `TrailingSlashRequestHook`: `#[request_middleware(-138)]`
- `TrailingSlashResponseHook`: `#[response_middleware(-28)]`

Both hooks remain transparent (`Status::Continue`) until [`TrailingSlashPlugin::init`] is called.

## Features

- **Canonical Strip & Append Modes**: Redirects `/docs/` to `/docs` (`Strip`) or `/docs` to `/docs/` (`Append`), collapsing redundant trailing slashes while always preserving root `/`.
- **Open-Redirect & Control-Byte Safety**: Uses 16-byte NEON/SSE2 and 8-byte SWAR scanning to reject control bytes (`\r`, `\n`, `\0`, `< 0x20`, `0x7F`) and backslashes (`\`) with a frozen `400 Bad Request` frame, and blocks or safely collapses leading `//` paths so `Location: //evil.com` is never emitted.
- **File-Extension & Method Awareness**: Fast reverse byte scan skips file-like paths (`/app.js`, `/style.css`) while rejecting `.`, `..`, and dotfiles; method bitmasks default to `GET | HEAD` to prevent silent `POST` body drops unless `307`/`308` is explicitly configured.
- **Stack-Buffered Wire Frames & Canonical Response Hints**: Builds complete HTTP/1.1 `301`/`302`/`307`/`308` frames on a 1024-byte stack buffer, preserves query parameters, emits optional `Link: <canonical>; rel="canonical"`, `X-Canonical-Path`, and `Cache-Control` headers, and ships with `SeoStrip301`, `SeoAppend301`, `StrictStrip308`, and `Disabled` presets.

## License

Licensed under the [MIT License](../../LICENSE).
