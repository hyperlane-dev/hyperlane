/// Built-in enterprise deployment presets for `hyperlane-plugin-mime-sniff-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MimeSniffGuardPreset {
    /// Strict upload polyglot/executable blocking, response MIME verification, and `nosniff` header stamping.
    #[default]
    StrictUploadAndResponse,
    /// Stamps `X-Content-Type-Options: nosniff` on responses without inspecting upload or response bodies.
    NosniffHeadersOnly,
    /// Inspects and blocks polyglot/executable uploads and stamps `nosniff`, without response body inspection.
    UploadMagicVerify,
    /// Non-blocking audit mode recording telemetry and optional diagnostics without rejecting uploads or mutating headers.
    AuditOnly,
    /// Transparent disabled pass-through preset performing no inspection and emitting no headers.
    Disabled,
}

/// Content kind identified by O(1) prefix and SIMD/SWAR magic-byte inspection.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DetectedMimeKind {
    /// PNG raster image (`\x89PNG\r\n\x1a\n`).
    Png,
    /// JPEG raster image (`\xFF\xD8\xFF`).
    Jpeg,
    /// GIF raster image (`GIF87a` / `GIF89a`).
    Gif,
    /// WebP raster image (`RIFF....WEBP`).
    Webp,
    /// Portable Document Format (`%PDF-`).
    Pdf,
    /// ZIP archive (`PK\x03\x04`, `PK\x05\x06`, or `PK\x07\x08`).
    Zip,
    /// Gzip compressed stream (`\x1F\x8B`).
    Gzip,
    /// WebAssembly binary module (`\x00asm`).
    Wasm,
    /// ELF executable or shared object (`\x7FELF`).
    Elf,
    /// Mach-O executable or universal binary (`FEEDFACE`, `FEEDFACF`, `CEFAEDFE`, `CFFAEDFE`, `CAFEBABE`).
    MachO,
    /// Windows PE/DOS executable (`MZ` stub or `PE\0\0` header).
    PeExecutable,
    /// Active HTML or script markup (`<!doctype html>`, `<html>`, `<script>`, `<iframe>`, etc.).
    HtmlScript,
    /// SVG XML active image document (`<svg` or `<?xml...<svg`).
    SvgXml,
    /// Printable UTF-8 plain text without binary control bytes.
    PlainText,
    /// Empty or unrecognized binary content.
    #[default]
    Unknown,
}

/// Path matching strategy for a [`MimeSniffPathRule`](crate::MimeSniffPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MimeSniffPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Final evaluation outcome recorded in [`MimeSniffGuardSummary`](crate::MimeSniffGuardSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MimeSniffGuardOutcome {
    /// Request upload passed magic-byte and polyglot checks cleanly.
    Allowed,
    /// Response received `X-Content-Type-Options: nosniff` cleanly.
    NosniffStamped,
    /// Upload was rejected with `415` due to HTML-in-media, SVG-script, or MIME-confusion polyglot payload.
    RejectedPolyglot,
    /// Upload was rejected with `415` due to an executable binary (`ELF`, `Mach-O`, `PE`, or `WASM`).
    RejectedExecutable,
    /// Upload was rejected with `415` because its detected magic format contradicted its declared `Content-Type`.
    RejectedMimeMismatch,
    /// A violation was detected while operating in `monitor_only` mode and allowed through.
    Monitored,
    /// Response body magic bytes contradicted the declared response `Content-Type` (`verify_response_mime`).
    ResponseMimeMismatch,
    /// Evaluation was bypassed due to disabled configuration, path exclusion, or bypass path rule.
    #[default]
    Bypassed,
}

/// Configuration validation and lifecycle errors for `hyperlane-plugin-mime-sniff-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MimeSniffGuardError {
    /// A configured rule or exclusion path lacks a leading `'/'` or contains whitespace/control bytes.
    InvalidPath(String),
    /// A configured rule name is empty or contains ASCII control bytes.
    InvalidRuleName(String),
    /// `max_inspect_bytes` was configured to `0`.
    InvalidMaxInspectBytes,
    /// Two path rules share the same normalized match key.
    DuplicateRule(String),
    /// [`MimeSniffGuardPlugin::init`](crate::MimeSniffGuardPlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Internal classification selecting the matching frozen HTTP/1.1 `415` wire buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejectWireKind {
    /// Polyglot or active-content MIME confusion (`415`).
    Polyglot,
    /// Disguised or blocked executable binary (`415`).
    Executable,
    /// Concrete declared-vs-detected magic format mismatch (`415`).
    Mismatch,
}
