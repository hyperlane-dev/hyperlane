use super::*;

/// Result alias returned by `hyperlane-plugin-ssrf-guard` compilation and lifecycle APIs.
pub type SsrfGuardResult<T> = Result<T, SsrfGuardError>;

/// Internal parsed URL tuple `(is_https, host_slice, port)` avoiding multiline tuple signatures.
pub(crate) type ParsedUrlParts<'a> = (bool, &'a str, u16);

/// Internal host-pattern compilation tuple `(exact_hosts, suffix_hosts)`.
pub(crate) type CompiledHostPatterns = (Box<[Box<str>]>, Box<[Box<str>]>);

/// Internal wire-frame pair `(full_wire, head_wire)`.
pub(crate) type FrozenWirePair = (Arc<[u8]>, Arc<[u8]>);

/// Internal policy lookup pair `(policy_idx, matched_override)`.
pub(crate) type PolicyLookupResult = (usize, bool);

/// Internal request target inspection tuple `(first_threat, inspected_count)`.
pub(crate) type RequestInspectResult = (Option<SsrfGuardThreat>, usize);
