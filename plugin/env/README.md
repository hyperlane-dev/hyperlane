# hyperlane-plugin-env

Zero-dependency `.env` parser, layered environment loader, redacting `SecretValue`, and `HYPERLANE_*` `ServerConfig` builder for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Parses `.env` files with single/double quotes, escapes, `export`, comments, and `${VAR}` interpolation.
- Builds Hyperlane `ServerConfig` directly from `HYPERLANE_ADDRESS`/`HOST`/`PORT`, `NODELAY`, `TTL`, `PROTOCOL`, and `TLS_CERT`/`TLS_KEY`.
- Typed extraction (`get_parse`, `get_bool`, `get_duration`, `require_string`) and redacting `SecretValue`.
- Zero per-request middleware overhead.
