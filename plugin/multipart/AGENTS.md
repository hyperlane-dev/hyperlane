# AGENTS.md — `hyperlane-plugin-multipart`

Concise engineering and iteration guidelines for `hyperlane-plugin-multipart` (`plugin/multipart/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Bounded RFC 7578 `multipart/form-data` parser (`MultipartPlugin`, `ParsedMultipart`, `UploadedFile`), traversal-proof filename sanitization, magic-byte MIME sniffing, and `MultipartHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct}.rs` (`MULTIPART_PLUGIN` and framing helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `MultipartHook` (`#[hyperlane::request_middleware(-76)]`) MUST return `Status::Continue` with zero allocations when unconfigured or when `Content-Type` is not `multipart/form-data`, and flush prebuilt `400`/`413`/`415` wire bytes before `Status::Reject` on parse/policy errors.
- **Pre-parse resource caps**: Check `max_total_bytes` BEFORE boundary scanning, then enforce `max_parts`, `max_files`, `max_file_bytes`, and `max_field_bytes` (`0` disables a cap), mapping limits to `413`, `DisallowedMime` to `415`, and framing errors to `400`.
- **Traversal-proof filename sanitization**: `sanitize_filename` strips directory prefixes (`/` and `\`), control chars, `:`, and `\0`, trims leading/trailing `.` (blocking `.`/`..`/dotfiles), caps length to 128 chars, and falls back to `"upload"`.
- **Magic-byte sniffing & RFC 7578 strictness**: When `sniff_mime` is enabled, override client-declared `Content-Type` with magic-byte detection (`PNG`/`JPEG`/`GIF`/`WEBP`/`PDF`/`ZIP`/`GZIP`) BEFORE `allowed_mime_prefixes` checks; reject empty/`> 70`-byte boundaries, missing `name`, missing `\r\n\r\n`, missing closing `--boundary--`, and non-UTF-8 text fields.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/multipart/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-multipart --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-multipart --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
