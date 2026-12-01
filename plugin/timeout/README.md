# hyperlane-plugin-timeout

Global and per-route request deadline budgets for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Longest-prefix route timeout overrides with optional `0` (disabled) exemption for streaming routes.
- Optional `X-Request-Timeout` header clamping (clients may tighten but never extend server budgets).
- Attaches `RequestDeadline` to `Context` for handlers and exposes `timeout_future(ctx, fut)`.
- Automatic `504 Gateway Timeout` conversion when deadlines expire before response serialization.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`-112` / `82`).
