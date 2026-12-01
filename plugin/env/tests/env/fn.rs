use super::*;

#[test]
fn test_env_dotenv_interpolation_secret_and_server_config() {
    let raw: &str = "\
# Hyperlane settings\n\
export HYPERLANE_HOST=0.0.0.0\n\
HYPERLANE_PORT=8088\n\
HYPERLANE_ADDRESS=\"${HYPERLANE_HOST}:${HYPERLANE_PORT}\"\n\
HYPERLANE_NODELAY=true\n\
HYPERLANE_TTL=64\n\
HYPERLANE_PROTOCOL=http2\n\
HYPERLANE_TLS_CERT=/etc/ssl/cert.pem\n\
HYPERLANE_TLS_KEY=/etc/ssl/key.pem\n\
HYPERLANE_TIMEOUT=15s\n\
HYPERLANE_API_SECRET='top-secret-value'\n";
    let plugin: EnvPlugin = EnvPlugin::from_dotenv_str(raw)
        .unwrap()
        .with_prefix(DEFAULT_ENV_PREFIX);
    let server_cfg: ServerConfig = plugin.load_server_config().unwrap();
    assert_eq!(server_cfg.get_address(), "0.0.0.0:8088");
    assert_eq!(server_cfg.get_nodelay(), Some(true));
    assert_eq!(server_cfg.get_ttl(), Some(64));
    assert_eq!(server_cfg.get_protocol(), ServerProtocol::Http2);
    assert_eq!(
        server_cfg.try_get_tls().unwrap().get_certificate_path(),
        "/etc/ssl/cert.pem"
    );
    assert_eq!(
        plugin.get_duration("TIMEOUT").unwrap(),
        Some(Duration::from_secs(15))
    );
    let secret: SecretValue = plugin.require_secret("API_SECRET").unwrap();
    assert_eq!(secret.expose(), "top-secret-value");
    assert_eq!(format!("{secret:?}"), REDACTED_MARKER);
    assert_eq!(format!("{secret}"), REDACTED_MARKER);
}
