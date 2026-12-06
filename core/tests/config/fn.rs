use super::*;

#[test]
fn server_config_from_json() {
    let server_config_json: &'static str = r#"
    {
        "address": "0.0.0.0:80",
        "nodelay": true,
        "ttl": 64
    }
    "#;
    let server_config: ServerConfig = ServerConfig::from_json(server_config_json).unwrap();
    let mut new_server_config: ServerConfig = ServerConfig::default();
    new_server_config
        .set_address("0.0.0.0:80")
        .set_nodelay(Some(true))
        .set_ttl(Some(64));
    assert_eq!(server_config, new_server_config);
    assert_eq!(ServerProtocol::Http1.get_version(), HttpVersion::Http1_1);
    assert_eq!(ServerProtocol::Http2.get_version(), HttpVersion::Http2);
    assert_eq!(ServerProtocol::Http3.get_version(), HttpVersion::Http3);
    let tls: TlsConfig = TlsConfig::new("cert.pem".to_owned(), "key.pem".to_owned());
    let tls_debug: String = format!("{tls:?}");
    let tls_debug_alt: String = format!("{tls:#?}");
    assert_debug_write_errors(&tls);
    let tls_display: String = format!("{tls}");
    let tls_alt: String = format!("{tls:#}");
    let tls_width: String = format!("{tls:1}");
    let tls_prec: String = format!("{tls:.1}");
    assert!(!tls_debug.is_empty());
    assert!(!tls_debug_alt.is_empty());
    assert!(!tls_display.is_empty());
    assert!(!tls_alt.is_empty());
    assert!(!tls_width.is_empty());
    assert!(!tls_prec.is_empty());
    let tls_json: String = serde_json::to_string(&tls).unwrap();
    let tls_back: TlsConfig = serde_json::from_str(&tls_json).unwrap();
    assert_eq!(tls, tls_back);
    new_server_config.set_tls(Some(tls));
    let cfg_debug: String = format!("{new_server_config:?}");
    let cfg_debug_alt: String = format!("{new_server_config:#?}");
    assert_debug_write_errors(&new_server_config);
    let cfg_display: String = format!("{new_server_config}");
    let cfg_alt: String = format!("{new_server_config:#}");
    let cfg_width: String = format!("{new_server_config:1}");
    let cfg_prec: String = format!("{new_server_config:.1}");
    assert!(!cfg_debug.is_empty());
    assert!(!cfg_debug_alt.is_empty());
    assert!(!cfg_display.is_empty());
    assert!(!cfg_alt.is_empty());
    assert!(!cfg_width.is_empty());
    assert!(!cfg_prec.is_empty());
    let cfg_json: String = serde_json::to_string(&new_server_config).unwrap();
    let cfg_back: ServerConfig = serde_json::from_str(&cfg_json).unwrap();
    assert_eq!(new_server_config, cfg_back);
}
