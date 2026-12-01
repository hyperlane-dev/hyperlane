# hyperlane-plugin-multipart

Bounded, traversal-proof RFC 7578 `multipart/form-data` upload parser and guard for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Enforces `max_total_bytes`, `max_parts`, `max_files`, `max_file_bytes`, and `max_field_bytes`.
- Strips directory traversal (`../`, `\`, control characters) from client-supplied filenames.
- Magic-byte MIME sniffing (`PNG`, `JPEG`, `GIF`, `WEBP`, `PDF`, `ZIP`, `GZIP`) with MIME allowlist enforcement.
- Stores validated `ParsedMultipart` in `Context`; zero-overhead bypass for non-multipart requests (`#[hyperlane::request_middleware(-76)]`).
