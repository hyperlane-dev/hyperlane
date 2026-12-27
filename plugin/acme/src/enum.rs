use super::*;

/// Operating mode controlling whether [`AcmeEngine`] serves/rejects challenges or only records telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcmeMode {
    /// Actively serves registered HTTP-01 challenges and enforces configured error responses.
    #[default]
    Enforce,
    /// Evaluates ACME challenge requests and updates telemetry while passing traffic through untouched.
    Monitor,
}

/// Response `Content-Type` emitted for served RFC 8555 HTTP-01 key authorizations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcmeContentType {
    /// RFC 8555 §8.3 standard `application/octet-stream`.
    #[default]
    OctetStream,
    /// Alternative `text/plain; charset=utf-8` media type.
    TextPlain,
}

/// Evaluation outcome returned by [`AcmeEngine::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcmeDecision {
    /// Request did not match the ACME challenge prefix or was configured to pass through.
    Passthrough,
    /// Valid ACME challenge was matched and staged for `200 OK` transmission.
    Served,
    /// Valid ACME challenge matched while operating in [`AcmeMode::Monitor`].
    Monitored,
    /// Challenge token was syntactically valid but not present in the store (staged `404`).
    NotFound,
    /// Challenge token existed in the store but its TTL had elapsed (staged `404`).
    Expired,
    /// Challenge token failed RFC 8555 Base64URL validation (staged `400`).
    InvalidToken,
    /// Challenge request used an HTTP method other than `GET` or `HEAD` (staged `405`).
    MethodNotAllowed,
    /// Challenge request `Host` failed the configured domain allowlist (staged `403`).
    HostRejected,
}

/// Configuration validation, runtime registration, and plugin lifecycle errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeError {
    /// Configured challenge prefix was empty, root-only, too long, or contained unsafe bytes.
    InvalidPrefix,
    /// Challenge token failed RFC 8555 §8.3 length (`43..=128`) or Base64URL alphabet validation.
    InvalidToken,
    /// Key authorization was empty, exceeded bounds, or contained forbidden characters.
    InvalidKeyAuthorization,
    /// Account JWK thumbprint failed Base64URL validation (`43..=128` chars).
    InvalidThumbprint,
    /// Configured allowed host was empty, malformed, or contained unsafe bytes.
    InvalidHost,
    /// Configured `max_challenges` was zero or the challenge store reached capacity.
    InvalidCapacity,
    /// [`AcmePlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}

/// Internal staged response payload stored in [`Context`] attributes between sync evaluation and async send.
#[derive(Clone)]
pub(crate) enum AcmeStagedResponse {
    /// Serve a pre-baked or stateless `200 OK` HTTP-01 challenge response.
    Challenge {
        /// Key authorization body string (used for H2/H3/H1.0 fallback).
        key_authorization: Arc<str>,
        /// Pre-baked frozen HTTP/1.1 wire buffer (`GET` or `HEAD`).
        wire_h1: Arc<[u8]>,
        /// Whether the request method was `HEAD`.
        is_head: bool,
    },
    /// Emit `400 Bad Request` for a malformed challenge token.
    InvalidToken,
    /// Emit `403 Forbidden` for a disallowed host.
    HostRejected,
    /// Emit `404 Not Found` for an unknown or expired challenge token.
    NotFound,
    /// Emit `405 Method Not Allowed` with `Allow: GET, HEAD`.
    MethodNotAllowed,
}
