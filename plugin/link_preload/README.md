# hyperlane-plugin-link-preload

Zero-allocation hot-path RFC 8288 Web Linking (`Link` header) preload, preconnect, canonical, and pagination middleware plugin for [`hyperlane`](../../README.md).

## Features

- **Typed RFC 8288 Link Model**: Full typed support for `LinkRelation` (`Preload`, `Preconnect`, `DnsPrefetch`, `ModulePreload`, `Prefetch`, `Canonical`, `Alternate`, `First`, `Prev`, `Next`, `Last`, `Custom`), `LinkAs` (`Script`, `Style`, `Font`, `Image`, `Fetch`, `Document`, `Worker`, `Audio`, `Video`, `Track`), `CrossOriginPolicy`, `FetchPriority`, and `type`, `media`, `hreflang`, `integrity`, and `nopush` parameters.
- **Precompiled Frozen Rules & Path Overrides**: Exact-match and segment-bounded longest-prefix `LinkPathRule` tables with pre-rendered frozen `Link` strings, `only_on_success` (`2xx`), `only_on_html` (`Content-Type: text/html` / `application/xhtml+xml`), `append_to_existing`, `skip_if_present`, and `max_links_per_response`.
- **Dynamic Request & Pagination Helpers**: `LinkPreloadRequestHook` (`#[request_middleware(-66)]`) parses incoming `Link` headers into `Context` attributes, while `LinkPreloadPlugin::add_link` and `LinkPreloadPlugin::set_pagination_links` let route handlers emit dynamic RFC 8288 preload and `first`/`prev`/`next`/`last` pagination links effortlessly.
- **16-Byte SIMD Sanitization & Stack Merge**: NEON (`aarch64`), SSE2 (`x86_64`), and 8-byte SWAR sanitization rejects CRLF, angle-bracket injection, and control bytes, while a 512-byte stack buffer merges existing, static, and dynamic `Link` entries without duplicate entries.
- **Zero-Future Sync Fast Path & Telemetry**: Implements `ServerHook::try_handle_sync` on both `LinkPreloadRequestHook` (`-66`) and `LinkPreloadResponseHook` (`-44`) with 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Order

- `LinkPreloadRequestHook`: `#[request_middleware(-66)]`
- `LinkPreloadResponseHook`: `#[response_middleware(-44)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
