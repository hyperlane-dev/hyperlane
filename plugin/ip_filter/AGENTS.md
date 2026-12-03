# AGENTS.md — `hyperlane-plugin-ip-filter`

Concise engineering and iteration guidelines for `hyperlane-plugin-ip-filter` (`plugin/ip_filter/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Anti-spoofing right-to-left trusted-proxy IP extraction (`X-Forwarded-For`, RFC 7239 `Forwarded`, `X-Real-IP`), `ClientIp` `Context` injection, `/8` CSR radix IPv4/IPv6 CIDR filtering, and prebuilt `403` rejection.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct}.rs` (`IP_FILTER_PLUGIN` and internal parsers/radix helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `IpFilterHook` (`#[hyperlane::request_middleware(-125)]`, immediately after `TracingRequestHook` `-130`) MUST stay transparent (`Status::Continue`) when unconfigured, inject `ATTR_CLIENT_IP` before exempt checks, and flush prebuilt `403` bytes before returning `Status::Reject` on denial.
- **Anti-spoofing proxy peeling**: Ignore ALL forwarding headers unless the direct `peer_ip` matches `trusted_proxies`; peel `X-Forwarded-For` / `Forwarded` strictly right-to-left capped by `max_trusted_hops.max(1)`, stopping at the first untrusted or invalid token to block forged leftmost entries.
- **IPv4-mapped IPv6 canonicalization**: Always canonicalize `::ffff:a.b.c.d` (and `::ffff:0:0/96` prefixes `>= /96`) to `IpAddr::V4` so IPv4 rules cannot be bypassed via mapped IPv6 addresses.
- **Denylist precedence & strict IPv4 parsing**: Denylist ALWAYS overrides allowlist, missing `peer_ip` fails closed when `!allowlist.is_empty()`, and `parse_ipv4_or_port_fast` MUST reject leading zeros (`"01"`) to prevent octal-IP spoofing.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/ip_filter/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-ip-filter --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-ip-filter --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
