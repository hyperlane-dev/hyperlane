# hyperlane-plugin-canary

Deterministic feature-flag, A/B testing, and progressive canary rollout middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Deterministic `XxHash3_64` `0..10_000` basis-point sticky bucketing by header, cookie, or path.
- Forced QA/ops override header (`X-Canary-Override`).
- Longest-prefix route scoping with weighted multi-arm experiments.
- Injects `CanaryDecision` into `Context` and emits `X-Variant` + `Vary` response headers.
- Opt-in and transparent (`Status::Continue`) when unconfigured (`-88` / `-68`).
