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
    /// - `Result<Arc<dyn SigningKey>, Error>` - Result of the operation; an `Err` variant on failure.
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        any_supported_type(&key_der)
    }
}

/// Implements the protocol selection the command line drives.
impl Protocol {
    /// Reads the protocol from its command line name.
    ///
    /// # Arguments
    ///
    /// - `&str` - The name the command line carries.
    ///
    /// # Returns
    ///
    /// - `Option<Protocol>` - The protocol, when the name names one.
    pub(crate) fn from_name(name: &str) -> Option<Protocol> {
        match name {
            PROTOCOL_HTTP1 => Some(Protocol::Http1),
            PROTOCOL_HTTP1_TLS => Some(Protocol::Http1Tls),
            PROTOCOL_HTTP2 => Some(Protocol::H2c),
            PROTOCOL_HTTP2_TLS => Some(Protocol::H2Tls),
            PROTOCOL_HTTP3 => Some(Protocol::Http3),
            _ => None,
        }
    }

    /// The scheme a request of the protocol carries.
    ///
    /// # Returns
    ///
    /// - `&'static str` - The scheme.
    pub(crate) fn scheme(&self) -> &'static str {
        match self {
            Protocol::Http1 | Protocol::H2c => SCHEME_CLEARTEXT,
            Protocol::Http1Tls | Protocol::H2Tls | Protocol::Http3 => SCHEME_SECURE,
        }
    }
}

/// Implements the connection mode the command line drives.
impl Mode {
    /// Reads the connection mode from its command line name.
    ///
    /// # Arguments
    ///
    /// - `&str` - The name the command line carries.
    ///
    /// # Returns
    ///
    /// - `Option<Mode>` - The mode, when the name names one.
    pub(crate) fn from_name(name: &str) -> Option<Mode> {
        match name {
            MODE_KEEPALIVE => Some(Mode::KeepAlive),
            MODE_SHORT => Some(Mode::Short),
            _ => None,
        }
    }
}
