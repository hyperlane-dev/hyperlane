/// Operating mode governing whether [`HeaderTransformEngine`](crate::HeaderTransformEngine) mutates headers or only records telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HeaderTransformMode {
    /// Applies every matching header transformation rule in place and records telemetry.
    #[default]
    Active,
    /// Evaluates scopes and rules and records telemetry counters without mutating request or response headers.
    Monitor,
}

/// Execution phase during which a [`HeaderTransformRule`](crate::HeaderTransformRule) is applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderTransformPhase {
    /// Applied to incoming request headers during [`RequestHeaderTransformHook`](crate::RequestHeaderTransformHook).
    Request,
    /// Applied to outgoing response headers during [`ResponseHeaderTransformHook`](crate::ResponseHeaderTransformHook).
    Response,
}

/// Header mutation or redaction action executed when a [`HeaderTransformRule`](crate::HeaderTransformRule) matches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderAction {
    /// Sets or replaces a header with a single canonical value.
    Set {
        /// Target HTTP header name (validated as RFC 9110 `tchar`).
        name: String,
        /// Header value (validated to reject CRLF and forbidden CTL bytes).
        value: String,
    },
    /// Appends a value to an existing header or creates it if absent.
    Add {
        /// Target HTTP header name.
        name: String,
        /// Header value to append.
        value: String,
    },
    /// Sets a header only when no value currently exists for that header name.
    SetIfMissing {
        /// Target HTTP header name.
        name: String,
        /// Fallback header value to insert when missing.
        value: String,
    },
    /// Removes a header matching `name` (case-insensitively).
    Remove {
        /// Header name to delete.
        name: String,
    },
    /// Removes every header whose ASCII-lowercased name begins with `prefix` (e.g., `x-internal-`).
    RemovePrefix {
        /// Case-insensitive header name prefix to strip.
        prefix: String,
    },
    /// Moves all values from `from` into `to` (case-insensitively), overwriting `to` when `from` is present.
    Rename {
        /// Source header name.
        from: String,
        /// Destination header name.
        to: String,
    },
    /// Masks or replaces every value of a sensitive header (such as tokens, API keys, or PII).
    Redact {
        /// Sensitive header name to redact.
        name: String,
        /// Number of trailing Unicode scalar values to keep visible when `replacement` is `None`.
        preserve_last: usize,
        /// ASCII printable masking character repeated over hidden prefix characters.
        mask_char: char,
        /// Optional static replacement string replacing the entire value unconditionally.
        replacement: Option<String>,
    },
}

/// Configuration and initialization errors returned by [`HeaderTransformEngine::compile`](crate::HeaderTransformEngine::compile) and [`HeaderTransformPlugin::init`](crate::HeaderTransformPlugin::init).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderTransformError {
    /// A configured header name was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderName(String),
    /// A configured header value or replacement contained forbidden control bytes (`NUL`, `CR`, `LF`, `DEL`, or non-HTAB CTL).
    InvalidHeaderValue(String),
    /// A configured header prefix was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderPrefix(String),
    /// A configured route path or prefix did not start with `/` or contained control bytes.
    InvalidPath(String),
    /// A configured exact HTTP status code was outside `100..=599`.
    InvalidStatusCode(usize),
    /// A redaction `mask_char` was not a valid printable ASCII header byte.
    InvalidMaskChar,
    /// A `Rename` rule specified identical source and destination names (case-insensitively).
    SameRenameTarget,
    /// A configuration was compiled with zero transformation rules.
    EmptyRules,
    /// [`HeaderTransformPlugin::init`](crate::HeaderTransformPlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Pre-compiled internal representation of a validated [`HeaderAction`].
pub(crate) enum CompiledAction {
    /// Pre-validated set action with lowercase request key and canonical display key.
    Set {
        /// Lowercased header name for `O(1)` request/response lookup.
        lower_name: String,
        /// Original validated header name preserved for response header insertion.
        wire_name: String,
        /// Validated replacement value.
        value: String,
    },
    /// Pre-validated append action.
    Add {
        /// Lowercased header name for `O(1)` lookup.
        lower_name: String,
        /// Original validated header name preserved for response header insertion.
        wire_name: String,
        /// Validated value to append.
        value: String,
    },
    /// Pre-validated insert-if-absent action.
    SetIfMissing {
        /// Lowercased header name for `O(1)` lookup.
        lower_name: String,
        /// Original validated header name preserved for response header insertion.
        wire_name: String,
        /// Validated fallback value.
        value: String,
    },
    /// Pre-validated single-header removal action.
    Remove {
        /// Lowercased header name to remove.
        lower_name: String,
    },
    /// Pre-validated prefix removal action.
    RemovePrefix {
        /// Lowercased header prefix bytes for fast `O(1)` prefix check.
        lower_prefix: String,
    },
    /// Pre-validated rename action.
    Rename {
        /// Lowercased source header name.
        from_lower: String,
        /// Lowercased destination header name.
        to_lower: String,
        /// Original validated destination header name preserved on response headers.
        to_wire: String,
    },
    /// Pre-validated redaction action.
    Redact {
        /// Lowercased sensitive header name.
        lower_name: String,
        /// Trailing scalar count preserved when `replacement` is `None`.
        preserve_last: usize,
        /// Validated ASCII masking character.
        mask_char: char,
        /// Optional static replacement string.
        replacement: Option<String>,
    },
}
