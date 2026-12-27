use super::*;

/// Enforcement policy governing malformed or oversized incoming W3C `baggage` headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BaggageMode {
    /// Drops malformed members, enforces limits by truncating excess entries, and continues the request.
    #[default]
    Sanitize,
    /// Rejects malformed or oversized incoming `baggage` headers with HTTP `400 Bad Request`.
    Enforce,
}

/// Predefined operational presets for rapid W3C Baggage middleware configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaggagePreset {
    /// Standard W3C Baggage defaults (`Sanitize`, 180 members, 8192 bytes, properties preserved).
    Standard,
    /// Strict ingress enforcement (`Enforce`, 64 members, 4096 bytes, malformed/oversized rejected with 400).
    StrictEnforce,
    /// Observability echo mode (`Sanitize`, echoes serialized `baggage` header on responses).
    ObservabilityEcho,
    /// Minimal perimeter mode (`Sanitize`, strips `;prop=val` metadata, 32 members, 2048 bytes).
    MinimalAllowlist,
}

/// Configuration validation, runtime mutation, and header parsing errors for `hyperlane-plugin-baggage`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaggageError {
    /// A baggage member key was empty, exceeded `max_key_len`, or contained non-token bytes.
    InvalidKey,
    /// A baggage member value exceeded `max_value_len`, contained forbidden bytes, or had broken `%HH` encoding.
    InvalidValue,
    /// A baggage property key was empty or contained non-token bytes.
    InvalidPropertyKey,
    /// A baggage property value contained forbidden bytes or broken `%HH` encoding.
    InvalidPropertyValue,
    /// Configured response header name was empty, oversized, or contained non-token bytes.
    InvalidHeaderName,
    /// Configured `max_members`, `max_bytes`, `max_key_len`, or `max_value_len` was zero.
    InvalidLimit,
    /// [`BaggagePlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
    /// Incoming `baggage` header violated W3C Baggage syntax or percent-encoding rules.
    MalformedHeader,
    /// Incoming `baggage` header exceeded configured member or byte limits.
    LimitsExceeded,
}
