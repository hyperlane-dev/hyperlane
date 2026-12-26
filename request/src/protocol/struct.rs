use super::*;

/// Parameters describing one asynchronous HTTP/2 client exchange target without heap allocations.
pub(crate) struct H2ExchangeTarget<'a> {
    /// Borrowed URL components for the current hop.
    pub(crate) url: FastUrlParts<'a>,
    /// Validated HTTP method token.
    pub(crate) method_token: &'a str,
    /// Whether the request method is `HEAD`.
    pub(crate) is_head: bool,
    /// Borrowed pool lookup parameters identifying the multiplexed HTTP/2 connection.
    pub(crate) lookup: PoolLookup<'a>,
}

/// Borrowed URL components parsed directly from a clean ASCII HTTP/HTTPS URL without allocating.
#[derive(Clone, Copy)]
pub(crate) struct FastUrlParts<'a> {
    /// Whether the URL scheme is `https`.
    pub(crate) is_https: bool,
    /// Lowercased ASCII hostname or IPv4 literal.
    pub(crate) host: &'a str,
    /// Effective TCP port.
    pub(crate) port: u16,
    /// Normalized request path (always starting with `/`).
    pub(crate) path: &'a str,
    /// Optional query string without the leading `?`.
    pub(crate) query: &'a str,
}

/// Serialized HTTP/1.1 request bytes stored inline on the stack when small or in a pooled heap buffer.
pub(crate) struct WireRequestBuf {
    /// Backing inline stack array initialized across `0..stack_len` when `heap` is `None`.
    pub(crate) stack: [MaybeUninit<u8>; WIRE_REQUEST_STACK_CAP],
    /// Exact byte length serialized into `stack` (`0` when stored in `heap`).
    pub(crate) stack_len: usize,
    /// Optional pooled heap buffer used only when the request exceeds [`WIRE_REQUEST_STACK_CAP`].
    pub(crate) heap: Option<Vec<u8>>,
}
