# hyperlane-plugin-client-hints

Zero-allocation hot-path RFC 8942 HTTP Client Hints negotiation and responsive-delivery middleware for Hyperlane.

## Features

- **Typed RFC 8942 Client Hint Model**: Strongly typed `ClientHint` enum covering User-Agent (`Sec-CH-UA*`), user-preference (`Sec-CH-Prefers-Color-Scheme`, `Sec-CH-Prefers-Reduced-Motion`), device/responsive-media (`DPR`, `Width`, `Viewport-Width`, `Device-Memory`), and network (`Save-Data`, `RTT`, `Downlink`, `ECT`) hints plus validated `Custom(Arc<str>)` extensions.
- **Built-In Presets**: Ready-to-use `Standard`, `ResponsiveMedia`, `UserAgentHighEntropy`, and `Minimal` configuration presets.
- **Precompiled Frozen Response Headers**: Zero-allocation pre-joined `Accept-CH`, `Critical-CH`, and `Accept-CH-Lifetime` response header values compiled once at startup.
- **Zero-Alloc Incoming Hint Parsing**: Request hook (`priority = -67`) parses incoming `Sec-CH-*`, `DPR`, `Width`, `Viewport-Width`, `Device-Memory`, `Save-Data`, `RTT`, `Downlink`, and `ECT` headers using zero-allocation ASCII/Structured-Field parsers and stores a typed `ClientHintsSnapshot` in `Context` attributes (`ClientHintsPlugin::snapshot`).
- **Deduplicated `Vary` Header Merging**: Response hook (`priority = -45`) merges negotiated hints into `Vary` using 16-byte NEON/SSE2 SIMD comma scanning and a stack `MaybeUninit` merge buffer while respecting `Vary: *`.
- **Secure-Context Guard & Path Overrides**: Enforces RFC 8942 §3.1 `only_on_https`, optional `skip_if_present`, and longest-prefix segment-bounded `ClientHintsPathRule` overrides (including per-path bypasses).
- **Zero-Future Synchronous Hooks & 32-Stripe Telemetry**: Both `ClientHintsRequestHook` and `ClientHintsResponseHook` execute completely inside `ServerHook::try_handle_sync`, backed by 32 cache-line-aligned `#[repr(align(128))]` atomic counter stripes.

## License

MIT
