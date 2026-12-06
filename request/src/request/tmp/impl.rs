use super::*;

/// Default construction for [`Tmp`].
impl Default for Tmp {
    /// Builds a default temporary store without eagerly cloning bundled TLS roots.
    ///
    /// # Returns
    ///
    /// - `Tmp`: a store with an empty visited-URL set and lazy default TLS roots.
    #[inline(always)]
    fn default() -> Self {
        Self {
            visit_url: HashSet::new(),
            root_cert: None,
        }
    }
}

/// Inherent implementation of [`Tmp`].
impl Tmp {
    /// Borrows the custom cached TLS root certificate store if custom roots were configured.
    ///
    /// # Returns
    ///
    /// - `Option<&CachedRootStore>` - Custom cached trust store, or `None` for default WebPKI roots.
    #[inline(always)]
    pub(crate) fn root_cert_ref(&self) -> Option<&CachedRootStore> {
        let Self { root_cert, .. } = self;
        root_cert.as_deref()
    }

    /// Returns the precomputed TLS trust store fingerprint (`0` for bundled Mozilla roots).
    ///
    /// # Returns
    ///
    /// - `u64` - Cached trust store fingerprint.
    #[inline(always)]
    pub(crate) fn root_cert_fingerprint(&self) -> u64 {
        let Self { root_cert, .. } = self;
        root_cert
            .as_deref()
            .map_or(0, |cached: &CachedRootStore| cached.fingerprint)
    }

    /// Lazily initializes the shared custom TLS root store from bundled Mozilla roots and adds PEM certificates.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw PEM-encoded certificate bytes.
    ///
    /// # Returns
    ///
    /// - `Result<usize, RequestError>` - Number of certificates added, or an error on invalid PEM input.
    pub(crate) fn add_root_cert_pem(&mut self, pem_bytes: &[u8]) -> Result<usize, RequestError> {
        let Self { root_cert, .. } = self;
        add_pem_certs_to_cached_store(root_cert, pem_bytes)
    }
}
