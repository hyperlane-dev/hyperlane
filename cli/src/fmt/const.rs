/// Cargo manifest filename detected when running workspace `cargo fmt`.
pub(crate) const FMT_CARGO_TOML: &str = "Cargo.toml";

/// Cargo executable name.
pub(crate) const FMT_BIN_CARGO: &str = "cargo";

/// Cargo `fmt` subcommand argument.
pub(crate) const FMT_ARG_FMT: &str = "fmt";

/// Cargo `--all` workspace formatting flag.
pub(crate) const FMT_ARG_ALL: &str = "--all";

/// Separator preceding rustfmt flags.
pub(crate) const FMT_ARG_DOUBLE_DASH: &str = "--";

/// Dry-run verification flag forwarded to rustfmt.
pub(crate) const FMT_ARG_CHECK: &str = "--check";

/// Rust source file suffix bytes used to filter directory entries before `PathBuf` allocation.
pub(crate) const FMT_EXT_RS_SUFFIX: &[u8] = b".rs";

/// Rust source file extension scanned for Hyperlane attribute formatting.
pub(crate) const FMT_EXT_RS: &str = "rs";

/// Minimum number of flattened subdirectories required to fan out parallel workspace traversal and formatting.
pub(crate) const FMT_PARALLEL_MIN_DIRS: usize = 4;

/// Maximum worker threads spawned for parallel workspace attribute formatting.
pub(crate) const FMT_MAX_WORKERS: usize = 16;

/// Initial read buffer capacity allocated per CLI attribute-formatting worker.
pub(crate) const FMT_WORKER_READ_BUF_CAP: usize = 65_536;

/// Subdirectory names flattened one extra level so large workspace crates distribute evenly across workers.
pub(crate) const FMT_FLATTEN_SUBDIRS: &[&str] = &["src", "tests"];

/// ASCII high-bit mask used to detect non-ASCII UTF-8 bytes in a single SIMD pass.
pub(crate) const FMT_ASCII_HIGH_BIT: u8 = 0x80;

/// Directories skipped during recursive Rust source traversal.
pub(crate) const FMT_SKIP_DIRS: &[&str] = &[
    ".git",
    ".cargo",
    ".codegraph",
    "target",
    "node_modules",
    "dist",
    "build",
    "vendor",
];

/// Hyperlane procedural attribute names (sorted for binary search) whose single-line parameter whitespace is normalized.
pub(crate) const HYPERLANE_ATTR_NAMES: &[&str] = &[
    "aborted",
    "attribute",
    "attributes",
    "clear_response_headers",
    "closed",
    "epilogue",
    "epilogue_hooks",
    "epilogue_macros",
    "filter",
    "flush",
    "h2c",
    "host",
    "http",
    "hyperlane",
    "import",
    "is_connect_method",
    "is_delete_method",
    "is_get_method",
    "is_h2c_upgrade_type",
    "is_head_method",
    "is_http0_9_version",
    "is_http1_0_version",
    "is_http1_1_or_higher_version",
    "is_http1_1_version",
    "is_http2_version",
    "is_http3_version",
    "is_http_version",
    "is_options_method",
    "is_patch_method",
    "is_post_method",
    "is_put_method",
    "is_tls_upgrade_type",
    "is_trace_method",
    "is_unknown_method",
    "is_unknown_upgrade_type",
    "is_unknown_version",
    "is_ws_upgrade_type",
    "methods",
    "openapi",
    "prologue",
    "prologue_hooks",
    "prologue_macros",
    "referer",
    "reject",
    "reject_host",
    "reject_referer",
    "request_body",
    "request_body_json",
    "request_body_json_result",
    "request_cookie",
    "request_cookies",
    "request_error",
    "request_error_data",
    "request_header",
    "request_headers",
    "request_middleware",
    "request_path",
    "request_query",
    "request_querys",
    "request_version",
    "response_body",
    "response_header",
    "response_middleware",
    "response_reason_phrase",
    "response_status_code",
    "response_version",
    "route",
    "route_param",
    "route_params",
    "send",
    "task_panic",
    "task_panic_data",
    "try_flush",
    "try_get_attribute",
    "try_get_http_request",
    "try_get_request_cookie",
    "try_get_request_error_data",
    "try_get_request_header",
    "try_get_request_query",
    "try_get_route_param",
    "try_get_task_panic_data",
    "try_get_websocket_request",
    "try_send",
    "ws",
];

/// 64-entry bitmask table (`256 B`, L1-resident) encoding valid `(b0, b1)` two-byte prefixes inside `#[...]` for Hyperlane attributes, whitespace, and `::` paths.
pub(crate) const HYPERLANE_ATTR_PAIR_MASK: [u32; 64] = {
    let mut table: [u32; 64] = [0u32; 64];
    table[(b' ' & 63) as usize] = u32::MAX;
    table[(b'\t' & 63) as usize] = u32::MAX;
    table[(b':' & 63) as usize] = u32::MAX;
    let mut idx: usize = 0;
    while idx < HYPERLANE_ATTR_NAMES.len() {
        let bytes: &[u8] = HYPERLANE_ATTR_NAMES[idx].as_bytes();
        let b0: usize = (bytes[0] & 63) as usize;
        let b1_bit: u32 = 1u32 << (bytes[1] & 31);
        table[b0] |= b1_bit;
        idx += 1;
    }
    table
};

/// Error prefix returned when `hyperlane fmt --check` detects unformatted Hyperlane attributes.
pub(crate) const ERR_HYPERLANE_ATTR_CHECK_FAILED: &str =
    "unformatted Hyperlane attributes found in";

/// Error prefix returned when `cargo fmt` fails.
pub(crate) const ERR_CARGO_FMT_FAILED: &str = "cargo fmt exited with non-zero status";

/// ASCII `#` byte starting Rust attributes.
pub(crate) const FMT_BYTE_HASH: u8 = b'#';

/// ASCII `\r` carriage return byte normalized by the formatter.
pub(crate) const FMT_BYTE_CR: u8 = b'\r';

/// ASCII `[` byte following `#` in outer Rust attributes.
pub(crate) const FMT_BYTE_LBRACKET: u8 = b'[';
