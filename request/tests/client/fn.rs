use super::*;

#[test]
fn test_base64_encode_all_remainder_lengths() {
    assert_eq!(crate::utils::base64_encode(b""), "");
    assert_eq!(crate::utils::base64_encode(b"f"), "Zg==");
    assert_eq!(crate::utils::base64_encode(b"fo"), "Zm8=");
    assert_eq!(crate::utils::base64_encode(b"foo"), "Zm9v");
    assert_eq!(crate::utils::base64_encode(b"foob"), "Zm9vYg==");
    assert_eq!(crate::utils::base64_encode(b"fooba"), "Zm9vYmE=");
    assert_eq!(crate::utils::base64_encode(b"foobar"), "Zm9vYmFy");
}

#[test]
fn test_tls_config_cache_default_h2_hit_cap_and_invalid_der() {
    let default_h1: Arc<ClientConfig> = resolve_tls_client_config(None, false);
    assert_eq!(default_h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
    let default_h2: Arc<ClientConfig> = resolve_tls_client_config(None, true);
    assert_eq!(
        default_h2.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    let custom: CachedRootStore = CachedRootStore {
        store: RootCertStore::empty(),
        fingerprint: 0x1111_2222_3333_4445,
    };
    let first: Arc<ClientConfig> = resolve_tls_client_config(Some(&custom), false);
    let second: Arc<ClientConfig> = resolve_tls_client_config(Some(&custom), false);
    assert!(Arc::ptr_eq(&first, &second));
    for idx in 0..=(CUSTOM_TLS_CONFIG_CACHE_CAP + 2) {
        let entry: CachedRootStore = CachedRootStore {
            store: RootCertStore::empty(),
            fingerprint: 0x9000_0000_0000_0001u64 + (idx as u64),
        };
        let cfg: Arc<ClientConfig> = resolve_tls_client_config(Some(&entry), true);
        assert_eq!(cfg.alpn_protocols.len(), 2);
    }
    let bad_der_pem: &[u8] = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let mut store: RootCertStore = RootCertStore::empty();
    assert!(add_pem_certs_to_store(&mut store, bad_der_pem).is_err());
    let mut slot: Option<Arc<CachedRootStore>> = None;
    assert!(add_pem_certs_to_cached_store(&mut slot, bad_der_pem).is_err());
    assert!(try_build_client_config(RootCertStore::empty(), &[], false).is_err());
    let _: String = format!("{RingCryptoProvider:?}");
    assert!(map_random_result(Err(Unspecified)).is_err());
    let mut rnd_buf: [u8; 8] = [0u8; 8];
    assert!(crypto::SecureRandom::fill(&RingCryptoProvider, &mut rnd_buf).is_ok());
}

#[test]
fn test_http_client_builder_options_methods_and_target_resolution() {
    let default_client: HttpClient = HttpClient::new();
    let req_no_base: HttpRequest = default_client.get("/plain").build();
    assert_eq!(req_no_base.get_url(), "/plain");
    assert!(req_no_base.get_headers().is_empty());
    assert!(req_no_base.get_config().get_keep_alive());
    let default_via_trait: HttpClient = HttpClient::default();
    assert_eq!(
        default_via_trait.get("http://abs.test/x").build().get_url(),
        "http://abs.test/x"
    );
    let client: HttpClient = HttpClient::builder()
        .base_url("http://api.test/v1/")
        .basic_auth("bob", "pw")
        .timeout(1500)
        .connect_timeout(400)
        .retry(2)
        .keep_alive(false)
        .http2_only()
        .http1_1_only()
        .redirect(4)
        .no_redirect()
        .decode(true)
        .proxy(Proxy::http("127.0.0.1", 8080))
        .build();
    let abs_req: HttpRequest = client.get("https://other.test/z").build();
    assert_eq!(abs_req.get_url(), "https://other.test/z");
    assert_eq!(
        abs_req
            .get_headers()
            .get("authorization")
            .map(String::as_str),
        Some("Basic Ym9iOnB3")
    );
    assert_eq!(abs_req.get_config().get_timeout(), 1500);
    assert_eq!(abs_req.get_config().get_connect_timeout(), 400);
    assert_eq!(abs_req.get_config().get_max_retries(), 2);
    assert!(!abs_req.get_config().get_keep_alive());
    assert_eq!(
        *abs_req.get_config().get_http_version(),
        HttpVersion::Http1_1
    );
    assert!(!abs_req.get_config().get_redirect());
    assert_eq!(abs_req.get_config().get_max_redirect_times(), 4);
    assert!(abs_req.get_config().get_decode());
    assert!(abs_req.get_config().get_proxy().is_some());
    assert_eq!(client.get("").build().get_url(), "http://api.test/v1");
    assert_eq!(
        client.get("/items").build().get_url(),
        "http://api.test/v1/items"
    );
    assert_eq!(
        client.get("?a=1").build().get_url(),
        "http://api.test/v1?a=1"
    );
    assert_eq!(
        client.get("nested/path").build().get_url(),
        "http://api.test/v1/nested/path"
    );
    assert_eq!(client.put("/u").build().get_method(), Method::Put);
    assert_eq!(client.delete("/d").build().get_method(), Method::Delete);
    assert_eq!(client.patch("/p").build().get_method(), Method::Patch);
    assert_eq!(client.head("/h").build().get_method(), Method::Head);
    assert_eq!(client.options("/o").build().get_method(), Method::Options);
    assert!(HttpClient::builder().root_cert_pem(b"bad-pem").is_err());
    let ca_pem: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIDQTCCAimgAwIBAgIUDqWSpNbkuYAWUBub6oiYQTZaUrswDQYJKoZIhvcNAQEL\n\
BQAwNjEaMBgGA1UEAwwRaHlwZXJsYW5lLXRlc3QtY2ExGDAWBgNVBAoMD2h5cGVy\n\
bGFuZS10ZXN0czAgFw0yMDAxMDEwMDAwMDBaGA8yMTI2MDEwMTAwMDAwMFowNjEa\n\
MBgGA1UEAwwRaHlwZXJsYW5lLXRlc3QtY2ExGDAWBgNVBAoMD2h5cGVybGFuZS10\n\
ZXN0czCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJthDZ+SnEHTw7Di\n\
+NHXOATUT4k0om5hOEljIjMm01X0DonRfLByPwj+Th0/9yy9QHlrPS2NZSyNPrUH\n\
Cs7CQ8NEfiHMhJryXQFSsj0UfWF7ifp+YwU2iHUwMV+vXnoYWfHcmIGunz8o8/Zn\n\
9c2Grvxzf86lYgFYCHmoI+E3S3B/2Tu3TpIM/BnIGfeTJLbsgjQlGm24B3PsesxW\n\
wmohxWzHV2huTZjyNXo5A0GB+XREYOGOnNNQDXW9LEQ+oMFZ2Y+K+w8SojqwACxO\n\
HvbXUeO/dZOa9Eb+KMpWZ2UdmIEUHkQDhzLXuS2XReF6e8fN3R2kD4f2f/tti5M7\n\
1vUJBl0CAwEAAaNFMEMwHQYDVR0OBBYEFHEHCNvh/CSv4qwW6N01NriE4ZAwMBIG\n\
A1UdEwEB/wQIMAYBAf8CAQEwDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUA\n\
A4IBAQBJ+L0tH+RLj4eBTqwAqY7Oi2d5DbK05p6ft9o+n7Nz4V4pXvDsMmNBy3D3\n\
tZ3e99/+r0K6OFp+P9cZ+BE2W4SHOIv2JE/XTysyB0R/HBVH5U7zSkjIUM/wn0cg\n\
kNe5/ziFwfneI4O7piRlZ+W2VJHpe3Ja5UC8nwYCqHyg2kCwl388Tpi6qWll1VqB\n\
766Nxy1sfr6bVPgDCwwIeXET2H4L3DIVgzKawtKfVfgu3aJXlVR3cBbIldV+X0og\n\
fg+3Trwbxyg9nMT7ZKCtqW0TMz8b1wWbIhmfLR6zZiKH2a1Zp0AimDoh2wd2S3WO\n\
vPPiLiX9K2KPpoNX1b6Zzi+Ha0A2\n\
-----END CERTIFICATE-----\n";
    let tls_client: HttpClient = HttpClient::builder()
        .http2_only()
        .redirect(2)
        .root_cert_pem(ca_pem)
        .unwrap()
        .build();
    let tls_req: HttpRequest = tls_client.get("https://127.0.0.1/").build();
    assert_eq!(*tls_req.get_config().get_http_version(), HttpVersion::Http2);
    assert!(tls_req.get_config().get_redirect());
    assert_ne!(tls_req.get_tmp().root_cert_fingerprint(), 0);
    let long_user: String = "u".repeat(160);
    let long_pass: String = "p".repeat(160);
    let simd_auth_client: HttpClient = HttpClient::builder()
        .basic_auth("service-account-hyperlane", "s3cr3t_token_0123456789abcdef")
        .build();
    assert!(
        simd_auth_client
            .get("http://127.0.0.1/")
            .build()
            .get_headers()
            .contains_key("authorization")
    );
    let heap_auth_client: HttpClient = HttpClient::builder()
        .basic_auth(long_user.as_str(), long_pass.as_str())
        .build();
    assert!(
        heap_auth_client
            .get("http://127.0.0.1/")
            .build()
            .get_headers()
            .contains_key("authorization")
    );
}
