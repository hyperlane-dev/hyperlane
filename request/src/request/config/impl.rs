use super::*;

/// Default construction for [`RequestConfig`].
impl Default for RequestConfig {
    /// Constructs a default [`RequestConfig`] preserving backwards-compatible single-shot defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default request configuration.
    #[inline(always)]
    fn default() -> Self {
        Self {
            buffer_size: 0,
            timeout: 0,
            max_redirect_times: 0,
            http_version: HttpVersion::Http1_1,
            redirect: false,
            decode: false,
            proxy: None,
            connect_timeout: 0,
            max_retries: 0,
            keep_alive: false,
        }
    }
}

/// Inherent implementation of [`RequestConfig`].
impl RequestConfig {
    /// Borrows the configured proxy without cloning.
    ///
    /// # Returns
    ///
    /// - `Option<&Proxy>` - Borrowed proxy configuration, if set.
    #[inline(always)]
    pub(crate) fn proxy_ref(&self) -> Option<&Proxy> {
        let Self { proxy, .. } = self;
        proxy.as_ref()
    }
}
