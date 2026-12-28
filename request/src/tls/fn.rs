use super::*;

/// Maps a `ring` random-fill result into rustls's [`GetRandomFailed`] error.
///
/// # Arguments
///
/// - `Result<(), Unspecified>` - Outcome of filling bytes from `ring::rand::SystemRandom`.
///
/// # Returns
///
/// - `Result<(), GetRandomFailed>` - `Ok(())` on success, or `Err(GetRandomFailed)` on failure.
pub(crate) fn map_random_result(result: Result<(), Unspecified>) -> Result<(), GetRandomFailed> {
    match result {
        Ok(()) => Ok(()),
        Err(_) => Err(GetRandomFailed),
    }
}

/// Builds a `ring`-backed rustls [`CryptoProvider`] without invoking deprecated process-default helpers.
///
/// # Returns
///
/// - `CryptoProvider` - Ring-backed TLS cryptographic provider.
pub(crate) fn ring_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: RING_SUPPORTED_SIG_ALGS,
        secure_random: &RingCryptoProvider,
        key_provider: &RingCryptoProvider,
    }
}

/// Constructs a rustls [`ClientConfig`] with explicit TLS protocol versions, session resumption, and protocol ALPN.
///
/// # Arguments
///
/// - `RootCertStore` - Trust anchor root certificate store.
/// - `&[&'static SupportedProtocolVersion]` - Allowed TLS protocol versions.
/// - `bool` - Whether to advertise `h2` ALPN ahead of `http/1.1`.
///
/// # Returns
///
/// - `Result<Arc<ClientConfig>, Error>` - Ready shared client TLS configuration, or the TLS error.
pub(crate) fn try_build_client_config(
    roots: RootCertStore,
    versions: &[&'static SupportedProtocolVersion],
    enable_h2: bool,
) -> Result<Arc<ClientConfig>, Error> {
    let mut cfg: ClientConfig =
        ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_protocol_versions(versions)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.resumption = Resumption::in_memory_sessions(TLS_CLIENT_SESSION_CACHE_CAP);
    cfg.alpn_protocols = if enable_h2 {
        vec![ALPN_H2.to_vec(), ALPN_HTTP1_1.to_vec()]
    } else {
        vec![ALPN_HTTP1_1.to_vec()]
    };
    Ok(Arc::new(cfg))
}

/// Constructs a rustls [`ClientConfig`] with session resumption and protocol ALPN.
///
/// # Arguments
///
/// - `RootCertStore` - Trust anchor root certificate store.
/// - `bool` - Whether to advertise `h2` ALPN ahead of `http/1.1`.
///
/// # Returns
///
/// - `Arc<ClientConfig>` - Ready shared client TLS configuration.
fn build_client_config(roots: RootCertStore, enable_h2: bool) -> Arc<ClientConfig> {
    try_build_client_config(roots, DEFAULT_VERSIONS, enable_h2).unwrap()
}

/// Computes a deterministic 64-bit fingerprint for a custom TLS trust anchor store.
///
/// # Arguments
///
/// - `&RootCertStore` - Custom TLS trust anchor store.
///
/// # Returns
///
/// - `u64` - Non-zero FNV-1a digest over all custom trust anchors.
pub(crate) fn compute_root_cert_fingerprint(store: &RootCertStore) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for anchor in &store.roots {
        for &byte in anchor.subject.as_ref() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for &byte in anchor.subject_public_key_info.as_ref() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    (hash ^ (store.roots.len() as u64)) | 1
}

/// Returns a cached default TLS config or caches/constructs one for a custom root certificate store.
///
/// # Arguments
///
/// - `Option<&CachedRootStore>` - Optional custom cached root certificate store (`None` uses bundled Mozilla roots).
/// - `bool` - Whether HTTP/2 ALPN should be advertised.
///
/// # Returns
///
/// - `Arc<ClientConfig>` - Shared rustls client configuration.
pub(crate) fn resolve_tls_client_config(
    roots: Option<&CachedRootStore>,
    enable_h2: bool,
) -> Arc<ClientConfig> {
    let Some(custom) = roots else {
        let cache: &OnceLock<Arc<ClientConfig>> = if enable_h2 {
            &DEFAULT_H2_TLS_CONFIG
        } else {
            &DEFAULT_H1_TLS_CONFIG
        };
        return Arc::clone(cache.get_or_init(|| {
            let default_roots: RootCertStore = RootCertStore {
                roots: TLS_SERVER_ROOTS.to_vec(),
            };
            build_client_config(default_roots, enable_h2)
        }));
    };
    let key: (u64, bool) = (custom.fingerprint, enable_h2);
    let cache_lock: &RwLock<CustomTlsConfigMap> =
        CUSTOM_TLS_CONFIG_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    {
        let cache: RwLockReadGuard<'_, CustomTlsConfigMap> =
            cache_lock.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = cache.get(&key) {
            return Arc::clone(existing);
        }
    }
    let built: Arc<ClientConfig> = build_client_config(custom.store.clone(), enable_h2);
    let mut cache: RwLockWriteGuard<'_, CustomTlsConfigMap> =
        cache_lock.write().unwrap_or_else(PoisonError::into_inner);
    if cache.len() >= CUSTOM_TLS_CONFIG_CACHE_CAP {
        cache.clear();
    }
    cache.insert(key, Arc::clone(&built));
    built
}

/// Parses PEM-encoded X.509 certificates into a shared [`CachedRootStore`] slot and updates its cached fingerprint.
///
/// # Arguments
///
/// - `&mut Option<Arc<CachedRootStore>>` - Shared custom root store slot initialized lazily with Mozilla roots.
/// - `&[u8]` - Raw PEM-encoded certificate bytes.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - Number of certificates added, or an error when none are valid.
pub(crate) fn add_pem_certs_to_cached_store(
    slot: &mut Option<Arc<CachedRootStore>>,
    pem_bytes: &[u8],
) -> Result<usize, RequestError> {
    let arc: &mut Arc<CachedRootStore> = slot.get_or_insert_with(|| {
        let store: RootCertStore = RootCertStore {
            roots: TLS_SERVER_ROOTS.to_vec(),
        };
        let fingerprint: u64 = compute_root_cert_fingerprint(&store);
        Arc::new(CachedRootStore { store, fingerprint })
    });
    let cached: &mut CachedRootStore = Arc::make_mut(arc);
    let added: usize = add_pem_certs_to_store(&mut cached.store, pem_bytes)?;
    cached.fingerprint = compute_root_cert_fingerprint(&cached.store);
    Ok(added)
}

/// Parses one or more PEM-encoded X.509 certificates and inserts them into `roots`.
///
/// # Arguments
///
/// - `&mut RootCertStore` - Target root certificate store.
/// - `&[u8]` - Raw PEM-encoded certificate bytes.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - Number of certificates added, or an error when none are valid.
pub(crate) fn add_pem_certs_to_store(
    roots: &mut RootCertStore,
    pem_bytes: &[u8],
) -> Result<usize, RequestError> {
    let mut added: usize = 0;
    for parsed in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert: CertificateDer<'static> =
            parsed.map_err(|_| RequestError::Request(INVALID_PEM_CERT_ERROR.to_owned()))?;
        roots
            .add(cert)
            .map_err(|_| RequestError::Request(INVALID_PEM_CERT_ERROR.to_owned()))?;
        added += 1;
    }
    if added == 0 {
        return Err(RequestError::Request(INVALID_PEM_CERT_ERROR.to_owned()));
    }
    Ok(added)
}
