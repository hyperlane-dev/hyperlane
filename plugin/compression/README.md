# hyperlane-plugin-compression

Full-duplex opt-in compression middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Bounded request body decompression (`gzip`, `deflate`, `br`) with configurable max decompressed size (`413`) and unsupported codec rejection (`415`).
- Automatic `Accept-Encoding` response negotiation (`br`, `gzip`, `deflate`) respecting `min_body_bytes`, `Cache-Control: no-transform`, and incompressible MIME exclusions.
- Deduplicated `Vary: Accept-Encoding` merging.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`-104` / `-55`).
