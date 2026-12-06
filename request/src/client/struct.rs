use super::*;

/// Shared immutable configuration backing a reusable [`HttpClient`].
#[derive(Debug)]
pub(super) struct HttpClientInner {
    /// Optional base URL prepended to relative request paths.
    pub(super) base_url: Option<String>,
    /// Default headers merged into every request produced by the client.
    pub(super) default_headers: HashMap<String, String>,
    /// Base request configuration (defaults to `keep_alive = true`).
    pub(super) config: RequestConfig,
    /// Optional shared custom TLS root certificate store.
    pub(super) root_cert: Option<Arc<CachedRootStore>>,
}

/// Reusable, cheaply cloneable HTTP client with shared base URL, default headers, TLS roots, and keep-alive pooling.
#[derive(Clone, Debug)]
pub struct HttpClient {
    /// Shared immutable client configuration.
    pub(super) inner: Arc<HttpClientInner>,
}

/// Fluent builder for constructing a reusable [`HttpClient`].
#[derive(Clone, Debug)]
pub struct HttpClientBuilder {
    /// Optional base URL prepended to relative request paths.
    pub(super) base_url: Option<String>,
    /// Default headers merged into every request produced by the client.
    pub(super) default_headers: HashMap<String, String>,
    /// Base request configuration (defaults to `keep_alive = true`).
    pub(super) config: RequestConfig,
    /// Optional custom TLS root certificate store.
    pub(super) root_cert: Option<Arc<CachedRootStore>>,
}
