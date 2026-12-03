# AGENTS.md — `hyperlane-plugin-grpc`

Concise engineering and iteration guidelines for `hyperlane-plugin-grpc` (`plugin/grpc/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: gRPC over HTTP/2 5-byte length-prefixed framing (`GrpcFrame`), bounded compression, status codes `0..=16` (`GrpcStatus`), `grpc-timeout`, `GrpcInterceptor`, `GrpcRouter`, and `GrpcHook`.
- **Dependencies**: Internal `hyperlane`, `http-compress`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`GRPC_PLUGIN`, SWAR encoder, and stack wire helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `GrpcHook` (`#[hyperlane::request_middleware(-65)]`) MUST stay transparent (`Status::Continue`) when unconfigured or when `Content-Type` is not gRPC; reject non-`POST` gRPC requests with HTTP `405` and return HTTP `200` + `content-type: application/grpc` + `grpc-status` before `Status::Reject`.
- **5-byte LPM framing & bomb limits**: Validate `len >= 5`, `flag <= 1`, `declared_len <= max_message_size` (`ResourceExhausted`), complete payload, known encoding when `flag == 1` (`Unimplemented`), post-decompression `decoded.len() <= max_message_size`, and `decode_many` `max_frames`.
- **Media-type & header injection safety**: `is_grpc_content_type` MUST accept only `application/grpc`, `+suffix`, or `;params`; `percent_encode_grpc_message` (8-byte SWAR) MUST uppercase-percent-encode bytes outside `0x20..=0x7E` plus `%`.
- **Timeout & hot-path invariants**: `parse_grpc_timeout` accepts `<1..8 ASCII digits><H|M|S|m|u|n>` and maps expiry to `GrpcStatus::DeadlineExceeded`; preserve small-router linear scan (`<= 4` methods), in-place 5-byte header prepend, and stack fast-path OK wire serialization.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/grpc/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-grpc --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-grpc --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
