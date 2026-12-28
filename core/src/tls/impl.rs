use super::*;

/// Implements `impl crypto::SecureRandom for RingCryptoProvider`.
impl crypto::SecureRandom for RingCryptoProvider {
    /// Implements the `fill` operation on [`RingCryptoProvider`].
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Mutable reference to a `[u8]` (mutated in place).
    ///
    /// # Returns
    ///
    /// - `Result<(), GetRandomFailed>` - Result of the operation; an `Err` variant on failure.
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        let sys_rng: SystemRandom = SystemRandom::new();
        map_random_result(rand::SecureRandom::fill(&sys_rng, buf))
    }
}

/// Implements [`KeyProvider`] for [`RingCryptoProvider`].
impl KeyProvider for RingCryptoProvider {
    /// Implements the `load_private_key` operation on [`RingCryptoProvider`].
    ///
    /// # Arguments
    ///
    /// - `PrivateKeyDer<'static>` - A `PrivateKeyDer<'static>` parameter.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<dyn SigningKey>, rustls::Error>` - Result of the operation; an `Err` variant on failure.
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        any_supported_type(&key_der)
    }
}
