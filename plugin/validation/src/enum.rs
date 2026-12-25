/// Built-in zero-regex branchless LUT string format validators.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StringFormat {
    /// RFC 4122 36-character hexadecimal UUID (`8-4-4-4-12`).
    Uuid,
    /// Practical RFC-safe email address (`local@domain.tld`).
    Email,
    /// Strict ISO-8601 calendar date (`YYYY-MM-DD`) with leap-year bounds.
    IsoDate,
    /// Non-empty ASCII alphanumeric string (`[A-Za-z0-9]+`).
    AlphaNum,
}

/// Expected JSON value type checked during streaming zero-DOM body validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonValueType {
    /// Accepts any valid JSON value.
    Any,
    /// Accepts JSON strings only.
    String,
    /// Accepts integral JSON numbers only (no fractional or negative-exponent decimal part).
    Integer,
    /// Accepts any finite JSON number (integer or floating-point).
    Number,
    /// Accepts JSON booleans (`true` or `false`).
    Boolean,
    /// Accepts JSON arrays (`[...]`).
    Array,
    /// Accepts JSON objects (`{...}`).
    Object,
    /// Accepts JSON `null`.
    Null,
}

/// Classification of an HTTP request validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationErrorKind {
    /// Failure occurred while validating a request header.
    Header,
    /// Failure occurred while validating a query parameter.
    Query,
    /// Failure occurred while validating JSON body schema constraints.
    Body,
    /// Failure occurred due to malformed JSON syntax or nesting depth violation.
    JsonSyntax,
}
