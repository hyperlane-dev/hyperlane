use super::*;

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let Self { path } = self;
        let _: io::Result<()> = fs::remove_file(path);
    }
}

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
    assert!(!secret.is_empty());
    assert!(SecretValue::new("").is_empty());
    assert_eq!(format!("{secret:?}"), REDACTED_MARKER);
    assert_eq!(format!("{secret}"), REDACTED_MARKER);
    let mut flags: EnvPlugin = EnvPlugin::from_dotenv_str(
        "B1=yes\nB2=ON\nB3=1\nB4=no\nB5=OFF\nB6=0\nD1=250ms\nD2=2m\nD3=1h\nD4=45\nESC=\"line1\\nline2\"\n",
    )
    .unwrap();
    assert_eq!(flags.get_bool("B1").unwrap(), Some(true));
    assert_eq!(flags.get_bool("B2").unwrap(), Some(true));
    assert_eq!(flags.get_bool("B3").unwrap(), Some(true));
    assert_eq!(flags.get_bool("B4").unwrap(), Some(false));
    assert_eq!(flags.get_bool("B5").unwrap(), Some(false));
    assert_eq!(flags.get_bool("B6").unwrap(), Some(false));
    assert_eq!(
        flags.get_duration("D1").unwrap(),
        Some(Duration::from_millis(250))
    );
    assert_eq!(
        flags.get_duration("D2").unwrap(),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        flags.get_duration("D3").unwrap(),
        Some(Duration::from_secs(3600))
    );
    assert_eq!(
        flags.get_duration("D4").unwrap(),
        Some(Duration::from_secs(45))
    );
    assert_eq!(flags.get_str("ESC"), Some("line1\nline2"));
    flags.set("BAD_BOOL", "maybe");
    assert!(flags.get_bool("BAD_BOOL").is_err());
}

#[test]
fn test_env_parser_errors_escaping_interpolation_and_config_branches() {
    assert_eq!(parse_u64_ascii(""), None);
    assert_eq!(parse_u64_ascii("12x"), None);
    assert_eq!(parse_u64_ascii("99999999999999999999999999"), None);
    assert_eq!(parse_u64_ascii("123"), Some(123));
    assert!(!is_valid_key(""));
    assert!(!is_valid_key("1ABC"));
    assert!(is_valid_key("_OK_1"));
    assert!(!is_valid_key("BAD-KEY"));
    assert_eq!(interp_dyn("plain", &|_: &str| None), "plain");
    assert_eq!(interp_dyn("$NO_BRACE", &|_: &str| None), "$NO_BRACE");
    assert_eq!(interp_dyn("a-${UNCLOSED", &|_: &str| None), "a-${UNCLOSED");
    assert_eq!(
        interp_dyn("${MISSING_HL_ENV_KEY_99999}", &|_: &str| None),
        ""
    );
    let path_interp: String = interp_dyn("${PATH}", &|_: &str| None);
    assert!(!path_interp.is_empty());
    assert_eq!(parse_double_quoted("ok\"rest", 1).unwrap(), "ok");
    assert!(parse_double_quoted("unclosed", 1).is_err());
    assert!(parse_double_quoted("trailing\\", 1).is_err());
    assert!(parse_double_quoted("a\\nb", 1).is_err());
    assert_eq!(
        parse_double_quoted("a\\n\\r\\t\\\"\\\\\\q\"", 1).unwrap(),
        "a\n\r\t\"\\\\q"
    );
    let parsed_map: BTreeMap<String, String> = EnvPlugin::parse_dotenv(
        "\n# comment\nexport A=1 # inline\nB='single'\nC=\"${A}\\t2\"\nD=${A}\nE=a#b\n",
    )
    .unwrap();
    assert_eq!(parsed_map.get("A").map(String::as_str), Some("1"));
    assert_eq!(parsed_map.get("B").map(String::as_str), Some("single"));
    assert_eq!(parsed_map.get("C").map(String::as_str), Some("1\t2"));
    assert_eq!(parsed_map.get("D").map(String::as_str), Some("1"));
    assert_eq!(parsed_map.get("E").map(String::as_str), Some("a#b"));
    assert!(EnvPlugin::parse_dotenv("NO_EQUALS").is_err());
    assert!(EnvPlugin::parse_dotenv("1INVALID=1").is_err());
    assert!(EnvPlugin::parse_dotenv("SQ='unclosed").is_err());
    assert!(EnvPlugin::parse_dotenv("DQ=\"unclosed").is_err());
    let mut hm: HashMapXxHash3_64<String, String> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    parse_dotenv_into_map("\n# c\nK=val # comment\n", &mut hm).unwrap();
    assert_eq!(hm.get("K").map(String::as_str), Some("val"));
    assert!(EnvPlugin::from_dotenv_str("NO_EQ").is_err());
    assert!(EnvPlugin::from_dotenv_str("1BAD=x").is_err());
    assert!(EnvPlugin::from_dotenv_str("SQ='unclosed").is_err());
    assert!(EnvPlugin::from_dotenv_str("DQ=\"unclosed").is_err());
    assert!(format!("{}", EnvError::Missing("K".to_owned())).contains(ERR_MISSING));
    assert!(
        format!(
            "{}",
            EnvError::Parse {
                key: "K".to_owned(),
                reason: "r".to_owned(),
            }
        )
        .contains(ERR_PARSE)
    );
    assert!(
        format!(
            "{}",
            EnvError::Syntax {
                line: 2,
                reason: "r".to_owned(),
            }
        )
        .contains(ERR_SYNTAX)
    );
    assert!(format!("{}", EnvError::Io("io".to_owned())).contains(ERR_IO));
    let empty: EnvPlugin = EnvPlugin::new();
    assert_eq!(empty.get_str("A"), None);
    assert!(empty.require_string("A").is_err());
    assert_eq!(empty.get_parse::<u32>("A").unwrap(), None);
    assert_eq!(empty.get_bool("A").unwrap(), None);
    assert_eq!(empty.get_duration("A").unwrap(), None);
    let default_sc: ServerConfig = empty.load_server_config().unwrap();
    assert_eq!(default_sc.get_protocol(), ServerProtocol::default());
    let proc_env: EnvPlugin = EnvPlugin::from_process_env();
    assert!(proc_env.get_str("PATH").is_some());
    let mut long_prefixed: EnvPlugin = EnvPlugin::new().with_prefix("P_");
    let long_key: String = "K".repeat(ENV_KEY_STACK_CAP + 4);
    let full_long_key: String = format!("P_{long_key}");
    long_prefixed.set(full_long_key, "long_val");
    assert_eq!(long_prefixed.get_str(&long_key), Some("long_val"));
    assert!(long_prefixed.require_string("ABSENT").is_err());
    let mut cases: EnvPlugin = EnvPlugin::new();
    cases
        .set("N_BAD", "abc")
        .set("B_1", "x")
        .set("B_2", "xx")
        .set("B_3", "xxx")
        .set("B_4_BAD", "xxxx")
        .set("B_5_OK", "false")
        .set("B_5_BAD", "xxxxx")
        .set("D_EMPTY", "   ")
        .set("D_ONE_S", "s")
        .set("D_BAD", "badms");
    assert!(cases.get_parse::<u32>("N_BAD").is_err());
    assert!(cases.get_bool("B_1").is_err());
    assert!(cases.get_bool("B_2").is_err());
    assert!(cases.get_bool("B_3").is_err());
    assert!(cases.get_bool("B_4_BAD").is_err());
    assert_eq!(cases.get_bool("B_5_OK").unwrap(), Some(false));
    assert!(cases.get_bool("B_5_BAD").is_err());
    assert!(cases.get_duration("D_EMPTY").is_err());
    assert!(cases.get_duration("D_ONE_S").is_err());
    assert!(cases.get_duration("D_BAD").is_err());
    let mut sc_host_port: EnvPlugin = EnvPlugin::new();
    sc_host_port
        .set(KEY_HOST, "127.0.0.1")
        .set(KEY_PORT, "9090")
        .set(KEY_PROTOCOL, "http1")
        .set(KEY_TLS_CERT, "/only-cert.pem");
    let built_hp: ServerConfig = sc_host_port.load_server_config().unwrap();
    assert_eq!(built_hp.get_address(), "127.0.0.1:9090");
    assert_eq!(built_hp.get_protocol(), ServerProtocol::Http1);
    assert!(built_hp.try_get_tls().is_none());
    let mut sc_h3: EnvPlugin = EnvPlugin::new();
    sc_h3.set(KEY_HOST, "127.0.0.1").set(KEY_PROTOCOL, "http3");
    assert_eq!(
        sc_h3.load_server_config().unwrap().get_protocol(),
        ServerProtocol::Http3
    );
    let mut sc_bad_proto: EnvPlugin = EnvPlugin::new();
    sc_bad_proto.set(KEY_PROTOCOL, "http9");
    assert!(sc_bad_proto.load_server_config().is_err());
    let mut sc_bad_nodelay: EnvPlugin = EnvPlugin::new();
    sc_bad_nodelay.set(KEY_NODELAY, "invalid");
    assert!(sc_bad_nodelay.load_server_config().is_err());
    let mut sc_bad_ttl: EnvPlugin = EnvPlugin::new();
    sc_bad_ttl.set(KEY_TTL, "invalid");
    assert!(sc_bad_ttl.load_server_config().is_err());
    let mut file_loader: EnvPlugin = EnvPlugin::new();
    assert!(
        file_loader
            .merge_dotenv_file(Path::new("/tmp/definitely_missing_hl_env_file_xyz.env"))
            .is_err()
    );
    let tmp_path: PathBuf = temp_dir().join(format!("hl_env_cov_test_{}.env", process::id()));
    let _guard: TempFileGuard = TempFileGuard {
        path: tmp_path.clone(),
    };
    fs::write(&tmp_path, "FILE_KEY=file_val\n").unwrap();
    file_loader.merge_dotenv_file(&tmp_path).unwrap();
    assert_eq!(file_loader.get_str("FILE_KEY"), Some("file_val"));
    fs::write(&tmp_path, "BROKEN_LINE\n").unwrap();
    assert!(file_loader.merge_dotenv_file(&tmp_path).is_err());
    assert!(EnvPlugin::get().is_none());
    let global_ref: &EnvPlugin = EnvPlugin::init(file_loader);
    assert_eq!(global_ref.get_str("FILE_KEY"), Some("file_val"));
    assert!(EnvPlugin::get().is_some());

    assert!(is_valid_key("A0123456789abcdef"));
    assert!(is_valid_key("A0123456789abcdef01234"));
    assert!(is_valid_key("A0123456789abcdef0123456789abcdef"));
    assert!(!is_valid_key("A0123456789abcdef0123-"));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b'z'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef0123", b'z'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef0123z", b'z'), Some(20));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b'z'),
        None
    );
    assert_eq!(find_two_bytes_simd(b"0123456789abcdef", b'"', b'\\'), None);
    assert_eq!(
        find_two_bytes_simd(b"0123456789abcdef0123", b'"', b'\\'),
        None
    );
    assert_eq!(
        find_two_bytes_simd(b"0123456789abcdef0123\"", b'"', b'\\'),
        Some(20)
    );
    assert_eq!(
        find_two_bytes_simd(b"0123456789abcdef0123456789abcdef", b'"', b'\\'),
        None
    );
    let long_doc: String = format!(
        "LONG_KEY_0123456789ABC=\"{}\"\nUNTERM_LONG=\"0123456789abcdef0123456789\n",
        "v".repeat(40)
    );
    assert!(EnvPlugin::from_dotenv_str(&long_doc).is_err());

    assert_eq!(parse_u64_ascii("18446744073709551615"), Some(u64::MAX));
    assert_eq!(parse_u64_ascii("18446744073709551616"), None);
    assert_eq!(parse_u64_ascii("1234567890123456789a"), None);
    assert_eq!(find_three_bytes_simd(b"ab\"cd", b'"', b'\\', b'$'), Some(2));
    assert_eq!(find_three_bytes_simd(b"ab\\cd", b'"', b'\\', b'$'), Some(2));
    assert_eq!(find_three_bytes_simd(b"ab$cd", b'"', b'\\', b'$'), Some(2));
    assert_eq!(find_three_bytes_simd(b"abcd", b'"', b'\\', b'$'), None);
    assert_eq!(strip_inline_comment("abc#"), "abc#");
    assert_eq!(find_interp_open_simd(b"abc$"), None);
    assert_eq!(find_interp_open_simd(b"a$b"), None);
    let dup_map: BTreeMap<String, String> = EnvPlugin::parse_dotenv("A=1\nA=2\n").unwrap();
    assert_eq!(dup_map.get("A").map(String::as_str), Some("2"));
    let mut non_empty: EnvPlugin = EnvPlugin::from_dotenv_str("A=1\n").unwrap();
    parse_dotenv_into_map("A=2\nB=3\n", &mut non_empty.values).unwrap();
    assert_eq!(non_empty.get_str("A"), Some("2"));
    assert_eq!(non_empty.get_str("B"), Some("3"));
    let mut bool_edge: EnvPlugin = EnvPlugin::new();
    bool_edge
        .set("YEX", "yex")
        .set("OFX", "ofx")
        .set("FALSX", "falsx");
    assert!(bool_edge.get_bool("YEX").is_err());
    assert!(bool_edge.get_bool("OFX").is_err());
    assert!(bool_edge.get_bool("FALSX").is_err());

    assert!(!is_valid_key("A123-"));
    assert!(!is_valid_key("A1-"));
    assert!(EnvPlugin::from_dotenv_str("A=\"\\").is_err());
    parse_dotenv_into_map("# c\n\nA=2\nC=${A}", &mut non_empty.values).unwrap();
    assert_eq!(non_empty.get_str("C"), Some("2"));
    assert!(parse_dotenv_into_map("A=\"\\", &mut non_empty.values).is_err());
    non_empty.set("PORT_NUM", "8080");
    assert_eq!(non_empty.get_parse::<u32>("PORT_NUM").unwrap(), Some(8080));
}
