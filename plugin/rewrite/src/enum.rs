use super::*;

/// Supported HTTP redirect status codes for short-circuit rewrite rules.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RedirectStatus {
    /// `301 Moved Permanently`
    MovedPermanently301,
    /// `302 Found`
    Found302,
    /// `307 Temporary Redirect` (preserves HTTP method and body).
    Temporary307,
    /// `308 Permanent Redirect` (preserves HTTP method and body).
    #[default]
    Permanent308,
}

/// Action taken when a rewrite rule matches an incoming request path.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RewriteAction {
    /// Mutates `Request::set_path` internally and continues routing.
    #[default]
    InternalRewrite,
    /// Short-circuits the pipeline with an HTTP redirect and `Location` header.
    Redirect(RedirectStatus),
}

/// Trailing-slash normalization policy applied to non-root paths (`path != "/"`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TrailingSlashMode {
    /// Leave trailing slashes untouched.
    #[default]
    Keep,
    /// Remove trailing slashes (`/docs/` -> `/docs`).
    Strip,
    /// Ensure a trailing slash (`/docs` -> `/docs/`).
    Enforce,
}

/// Outcome returned by [`CompiledRewrite::apply`] when evaluating a request context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RewriteOutcome {
    /// No canonical redirect or rewrite rule matched (zero-allocation fast path).
    Unchanged,
    /// Request path was internally rewritten via `Request::set_path`.
    Rewritten(String),
    /// Response was populated with a redirect status and `Location` header ready to send.
    Redirected {
        /// HTTP redirect status code (`301`/`302`/`307`/`308`).
        status_code: usize,
        /// Target `Location` header value.
        location: String,
    },
}

/// Errors produced when compiling [`RewriteConfig`] into [`CompiledRewrite`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RewriteError {
    /// A configured regex pattern failed to compile.
    InvalidRegex {
        /// Source pattern string.
        pattern: String,
        /// Underlying regex parser diagnostic.
        message: String,
    },
    /// A configured canonical host or target contained forbidden CR/LF control characters.
    UnsafeLocation(String),
}

/// Character class validated by a regex-free single-capture matcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CaptureKind {
    /// Matches zero or more characters without newlines (`.*`).
    Any,
    /// Matches one or more characters without newlines (`.+`).
    NonEmpty,
    /// Matches one or more non-slash characters (`[^/]+`).
    NonSlash,
    /// Matches one or more ASCII decimal digits (`[0-9]+`).
    Digits,
}

/// Compiled matcher for a regex rule, selecting regex-free fast paths when safe.
#[derive(Clone, Debug)]
pub(crate) enum CompiledRegexMatcher {
    /// Exact anchored literal (`^literal$`) with static replacement containing no `$`.
    ExactLiteral {
        /// Exact path string to match.
        needle: String,
        /// Static replacement string.
        replacement: String,
    },
    /// Anchored `^prefix(<cap>)suffix$` with a single `$1` or `${1}` capture substitution.
    PrefixSuffixCapture {
        /// Literal prefix before the capture group.
        prefix: String,
        /// Literal suffix after the capture group.
        suffix: String,
        /// Capture validation rule.
        kind: CaptureKind,
        /// Literal replacement text before `$1`.
        repl_prefix: String,
        /// Literal replacement text after `$1`.
        repl_suffix: String,
    },
    /// General precompiled regular expression fallback.
    General {
        /// Precompiled regex engine.
        regex: Regex,
        /// Replacement template.
        replacement: String,
        /// Whether `replacement` contains `$` capture expansion syntax.
        has_expand: bool,
    },
}

/// Stashed redirect response passed from `RewriteHook::try_handle_sync` to `RewriteHook::handle`.
#[derive(Clone, Debug)]
pub(crate) enum PendingRedirect {
    /// Index into [`CompiledRewrite::prebuilt_exact_wires`] for zero-allocation static redirects.
    PrebuiltExact(usize),
    /// Pre-serialized HTTP redirect wire bytes.
    Wire(Vec<u8>),
}
