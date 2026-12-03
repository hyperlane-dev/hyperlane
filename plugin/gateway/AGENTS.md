# AGENTS.md — `hyperlane-plugin-gateway`

Concise engineering and iteration guidelines for `hyperlane-plugin-gateway` (`plugin/gateway/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Reverse proxy and API gateway backed by pooled `http-request` with RR/Weighted/LC/P2C balancing, per-upstream circuit breaking, lock-free GCRA rate limiting, and `GatewayInterceptor`.
- **Dependencies**: Internal `hyperlane`, `http-request`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait}.rs` (`GATEWAY_PLUGIN`, `CompiledRoute`, `UpstreamRuntime`, `TokenBucket`, `FastModU64` stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `GatewayHook` (`#[hyperlane::request_middleware(-50)]`) MUST return `Status::Continue` when unconfigured or unmatched, and send the upstream/error response before returning `Status::Reject` on matched routes.
- **Bidirectional RFC 9110 hop-by-hop stripping**: Strip standard hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`), `Connection`-nominated header tokens, `Content-Length`, and inbound `Host` (preserving `X-Forwarded-Host` and appending `peer_ip` to `X-Forwarded-For`).
- **Route matching & pre-dispatch gating**: Sort routes by descending `normalized_prefix.len()` then `normalized_host.is_some()` with segment-bounded matching; enforce GCRA `TokenBucket` (`429`), `max_body_size` (`413`), and upstream health (`503`) before invoking `GatewayInterceptor::before_forward` or upstream I/O.
- **Atomic upstream accounting & O(1) LB**: Wrap `send_async().await` with `active_conns` tracking, open upstream circuits on transport errors (`502`) or `502..=504` responses, and keep inline `UpstreamRuntime` arrays, `FastModU64`, `weighted_ring`, and P2C selection allocation-free.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/gateway/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-gateway --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-gateway --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
