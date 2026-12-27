use super::*;

struct MockTransport {
    addr: SocketAddr,
}

impl MockTransport {
    fn new() -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        }
    }
}

impl fmt::Debug for MockTransport {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("MockTransport")
    }
}

impl Transport for MockTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.addr)
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.addr)
    }
}

impl AsyncRead for MockTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn make_mock_stream() -> Stream {
    Stream::from_transport(MockTransport::new(), RequestConfig::default(), false)
}

fn make_ctx_with_path(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx
}

fn set_req_hdr(ctx: &mut Context, key: &str, val: &str) {
    let mut deque: VecDeque<String> = VecDeque::new();
    deque.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), deque);
}

fn get_req_hdr(ctx: &Context, key: &str) -> Option<String> {
    ctx.get_request()
        .try_get_header(key)
        .and_then(|vals: VecDeque<String>| vals.front().cloned())
}

fn get_resp_vary(ctx: &Context) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(VARY_HEADER_NAME)
        .and_then(|vals: &VecDeque<String>| vals.front().cloned())
}

#[test]
fn simd_delim_and_upper_scanners_full_coverage() {
    assert_eq!(find_delim_simd(b"", b',', b';'), 0);
    assert_eq!(find_delim_simd(b"gzip", b',', b';'), 4);
    assert_eq!(find_delim_simd(b"gzip,br", b',', b';'), 4);
    assert_eq!(find_delim_simd(b"gzip;q=0.8", b',', b';'), 4);
    assert_eq!(
        find_delim_simd(b"abcdefghijklmnop,qrstuvwxyz", b',', b';'),
        16
    );
    assert_eq!(find_delim_simd(b"0123456789abcdef;tail", b',', b';'), 16);
    assert_eq!(
        find_delim_simd(b"0123456789abcdef0123456789abcdef", b',', b';'),
        32
    );
    assert_eq!(
        find_delim_simd(b"0123456789abcde,rest0123456789ab", b',', b';'),
        15
    );
    assert!(!has_ascii_upper_simd(b""));
    assert!(!has_ascii_upper_simd(b"accept-encoding"));
    assert!(has_ascii_upper_simd(b"Accept-Encoding"));
    assert!(!has_ascii_upper_simd(
        b"0123456789abcdefghijklmnopqrstuvwxyz"
    ));
    assert!(has_ascii_upper_simd(b"0123456789abcdefG0123456789abcdef"));
    assert!(has_ascii_upper_simd(b"0123456789abcdef0123456789abcdeZ"));
    assert!(has_ascii_upper_simd(b"0123456789abcdeA"));
    assert!(!has_ascii_upper_simd(b"0123456789abcdef@[{`~"));
}

#[test]
fn qvalue_parsing_and_validation_helpers_full_coverage() {
    assert_eq!(parse_qvalue_millis(""), None);
    assert_eq!(parse_qvalue_millis("1"), Some(1000));
    assert_eq!(parse_qvalue_millis("1."), Some(1000));
    assert_eq!(parse_qvalue_millis("1.0"), Some(1000));
    assert_eq!(parse_qvalue_millis("1.000"), Some(1000));
    assert_eq!(parse_qvalue_millis("1.0000"), None);
    assert_eq!(parse_qvalue_millis("1.1"), None);
    assert_eq!(parse_qvalue_millis("1x"), None);
    assert_eq!(parse_qvalue_millis("2"), None);
    assert_eq!(parse_qvalue_millis("0"), Some(0));
    assert_eq!(parse_qvalue_millis("0."), Some(0));
    assert_eq!(parse_qvalue_millis("0.0"), Some(0));
    assert_eq!(parse_qvalue_millis("0.5"), Some(500));
    assert_eq!(parse_qvalue_millis("0.75"), Some(750));
    assert_eq!(parse_qvalue_millis("0.123"), Some(123));
    assert_eq!(parse_qvalue_millis("0.1234"), None);
    assert_eq!(parse_qvalue_millis("0x"), None);
    assert_eq!(parse_qvalue_millis("0.a"), None);
    assert_eq!(extract_qvalue_millis("level=1; Q=0.8"), 800);
    assert_eq!(extract_qvalue_millis("level=1; q=bad"), 0);
    assert_eq!(extract_qvalue_millis("level=1; foo=bar"), 1000);
    assert_eq!(extract_qvalue_millis("q=0.4; extra=1"), 400);
    assert!(is_http_token_byte(b'a'));
    assert!(is_http_token_byte(b'-'));
    assert!(is_http_token_byte(b'_'));
    assert!(is_http_token_byte(b'.'));
    assert!(is_http_token_byte(b'!'));
    assert!(is_http_token_byte(b'#'));
    assert!(is_http_token_byte(b'$'));
    assert!(is_http_token_byte(b'%'));
    assert!(is_http_token_byte(b'&'));
    assert!(is_http_token_byte(b'\''));
    assert!(is_http_token_byte(b'*'));
    assert!(is_http_token_byte(b'+'));
    assert!(is_http_token_byte(b'^'));
    assert!(is_http_token_byte(b'`'));
    assert!(is_http_token_byte(b'|'));
    assert!(is_http_token_byte(b'~'));
    assert!(!is_http_token_byte(b' '));
    assert!(normalize_header_token("X-Custom_1").is_ok());
    assert!(normalize_header_token("").is_err());
    assert!(normalize_header_token("bad header").is_err());
    assert!(normalize_language_tag("en-US").is_ok());
    assert!(normalize_language_tag("").is_err());
    assert!(normalize_language_tag("123").is_err());
    assert!(normalize_language_tag("en-").is_err());
    assert!(normalize_language_tag("en_US").is_err());
    let long_lang: String = "a".repeat(LANG_STACK_CAP + 1);
    assert!(normalize_language_tag(&long_lang).is_err());
    assert_eq!(normalize_path_pattern("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_pattern("/api/").unwrap().as_ref(), "/api");
    assert!(normalize_path_pattern("no-slash").is_err());
    assert!(normalize_path_pattern("/a?b=1").is_err());
    assert!(normalize_path_pattern("/a#frag").is_err());
    assert!(normalize_path_pattern("/a b").is_err());
    assert!(normalize_path_pattern("/a\x7fb").is_err());
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    assert!(!matches_segment_prefix("/a", "/api"));
}

#[test]
fn config_compilation_errors_presets_and_debug() {
    let mut cfg_bad_enc: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_enc.set_encoding_priority(vec!["lz4".to_owned()]);
    let err_enc: VaryNormalizeError = VaryNormalizeEngine::compile(cfg_bad_enc).unwrap_err();
    assert!(err_enc.to_string().contains("lz4"));

    let mut cfg_ident_enc: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_ident_enc.set_encoding_priority(vec!["identity".to_owned()]);
    assert!(VaryNormalizeEngine::compile(cfg_ident_enc).is_err());

    let mut cfg_bad_lang: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_lang.add_allowed_language("123-bad");
    let err_lang: VaryNormalizeError = VaryNormalizeEngine::compile(cfg_bad_lang).unwrap_err();
    assert!(err_lang.to_string().contains("123-bad"));

    let mut cfg_bad_fb: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_fb.set_fallback_language(Some("bad_fb".to_owned()));
    assert!(VaryNormalizeEngine::compile(cfg_bad_fb).is_err());

    let mut cfg_bad_dev: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_dev.set_device_class_header(Some("bad header".to_owned()));
    let err_hdr: VaryNormalizeError = VaryNormalizeEngine::compile(cfg_bad_dev).unwrap_err();
    assert!(err_hdr.to_string().contains("bad header"));

    let mut cfg_bad_strip: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_strip.add_strip_vary_token("bad token");
    assert!(VaryNormalizeEngine::compile(cfg_bad_strip).is_err());

    let mut cfg_bad_append: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_append.add_append_vary_token("bad token");
    assert!(VaryNormalizeEngine::compile(cfg_bad_append).is_err());

    let mut cfg_bad_path: VaryNormalizeConfig = VaryNormalizeConfig::default();
    cfg_bad_path.add_path_rule(VaryNormalizePathRule::exact(
        "relative",
        VaryNormalizePathAction::Bypass,
    ));
    let err_path: VaryNormalizeError = VaryNormalizeEngine::compile(cfg_bad_path).unwrap_err();
    assert!(err_path.to_string().contains("relative"));
    assert!(
        VaryNormalizeError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );

    let mut cfg_empty_enc: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_empty_enc.set_encoding_priority(Vec::new());
    cfg_empty_enc.add_allowed_language("EN");
    cfg_empty_enc.add_allowed_language("en");
    cfg_empty_enc.set_fallback_language(Some("EN".to_owned()));
    cfg_empty_enc.add_append_vary_token("User-Agent");
    cfg_empty_enc.add_append_vary_token("Accept-Encoding");
    cfg_empty_enc.add_path_rule(VaryNormalizePathRule::prefix(
        "/api/v1",
        VaryNormalizePathAction::RequestOnly,
    ));
    cfg_empty_enc.add_path_rule(VaryNormalizePathRule::prefix(
        "/api",
        VaryNormalizePathAction::Bypass,
    ));
    cfg_empty_enc.add_path_rule(VaryNormalizePathRule::prefix(
        "/cdn",
        VaryNormalizePathAction::ResponseOnly,
    ));
    cfg_empty_enc.add_path_rule(VaryNormalizePathRule::exact(
        "/health",
        VaryNormalizePathAction::Bypass,
    ));
    let engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_empty_enc).unwrap();
    let dbg_str: String = format!("{engine:?}");
    assert!(dbg_str.contains("VaryNormalizeEngine"));
    assert_eq!(
        engine.resolve_action_for_path("/health/"),
        VaryNormalizePathAction::Bypass
    );
    assert_eq!(
        engine.resolve_action_for_path("/"),
        VaryNormalizePathAction::Normalize
    );
    assert_eq!(
        engine.resolve_action_for_path("/api/v1/items"),
        VaryNormalizePathAction::RequestOnly
    );
    assert_eq!(
        engine.resolve_action_for_path("/api/other"),
        VaryNormalizePathAction::Bypass
    );
    assert_eq!(
        engine.resolve_action_for_path("/cdn/asset.js"),
        VaryNormalizePathAction::ResponseOnly
    );
    assert_eq!(
        engine.resolve_action_for_path("/other"),
        VaryNormalizePathAction::Normalize
    );

    let enc_only: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::EncodingOnly),
    )
    .unwrap();
    assert_eq!(
        enc_only.resolve_action_for_path("/"),
        VaryNormalizePathAction::Normalize
    );
    let strict: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::StrictCacheKey),
    )
    .unwrap();
    let disabled: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled),
    )
    .unwrap();
    let mut ctx_dis: Context = make_ctx_with_path("/");
    assert!(!disabled.normalize_request(&mut ctx_dis));
    assert!(!disabled.normalize_response(&mut ctx_dis));
    let snap_dis: VaryNormalizeMetricsSnapshot = disabled.metrics();
    assert_eq!(snap_dis.get_requests_bypassed(), 1);
    assert_eq!(snap_dis.get_responses_bypassed(), 1);
    let mut ctx_strict: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_strict, ACCEPT_ENCODING_HEADER, "gzip, br;q=0.8");
    assert!(strict.normalize_request(&mut ctx_strict));
    assert_eq!(
        get_req_hdr(&ctx_strict, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("br")
    );
}

#[test]
fn accept_encoding_canonical_best_single_custom_order_and_exclusions() {
    let default_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal),
    )
    .unwrap();
    let cases: [(&str, &str); 16] = [
        ("gzip, deflate, br, zstd", "br, zstd, gzip, deflate"),
        ("deflate, gzip, br", "br, gzip, deflate"),
        ("gzip, br", "br, gzip"),
        ("x-gzip, zstd", "zstd, gzip"),
        ("br, zstd, gzip", "br, zstd, gzip"),
        ("br", "br"),
        ("zstd", "zstd"),
        ("gzip", "gzip"),
        ("deflate", "deflate"),
        ("gzip, deflate", "gzip, deflate"),
        ("br, deflate", "br, deflate"),
        ("br;q=0, gzip;q=0.5, *;q=0", "gzip"),
        ("*;q=0.5, deflate;q=0", "br, zstd, gzip"),
        ("identity, unknown, , ;q=0.5", "identity"),
        ("br;q=0, gzip;q=0", "identity"),
        ("", "identity"),
    ];
    for (raw, expected) in cases {
        let mut ctx: Context = make_ctx_with_path("/");
        set_req_hdr(&mut ctx, ACCEPT_ENCODING_HEADER, raw);
        assert!(default_engine.normalize_request(&mut ctx));
        assert_eq!(
            get_req_hdr(&ctx, ACCEPT_ENCODING_HEADER).as_deref(),
            Some(expected)
        );
        assert_eq!(
            VaryNormalizePlugin::get_normalized_encoding(&ctx).as_deref(),
            Some(expected)
        );
    }

    let mut ctx_multi: Context = make_ctx_with_path("/");
    let mut multi: VecDeque<String> = VecDeque::new();
    multi.push_back("gzip".to_owned());
    multi.push_back("br".to_owned());
    let _: Option<VecDeque<String>> = ctx_multi
        .get_mut_request()
        .get_mut_headers()
        .insert(ACCEPT_ENCODING_HEADER.to_owned(), multi);
    assert!(default_engine.normalize_request(&mut ctx_multi));
    assert_eq!(
        get_req_hdr(&ctx_multi, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("br, gzip")
    );

    let mut ctx_empty_deque: Context = make_ctx_with_path("/");
    let _: Option<VecDeque<String>> = ctx_empty_deque
        .get_mut_request()
        .get_mut_headers()
        .insert(ACCEPT_ENCODING_HEADER.to_owned(), VecDeque::new());
    assert!(default_engine.normalize_request(&mut ctx_empty_deque));
    assert_eq!(
        VaryNormalizePlugin::get_normalized_encoding(&ctx_empty_deque),
        None
    );

    let mut ctx_same: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_same, ACCEPT_ENCODING_HEADER, "br, gzip");
    assert!(default_engine.normalize_request(&mut ctx_same));
    assert_eq!(
        get_req_hdr(&ctx_same, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("br, gzip")
    );

    let mut cfg_custom: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::EncodingOnly);
    cfg_custom.set_accept_encoding_mode(AcceptEncodingMode::CanonicalList);
    cfg_custom.set_encoding_priority(vec!["gzip".to_owned(), "gzip".to_owned(), "br".to_owned()]);
    let custom_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_custom).unwrap();
    let mut ctx_custom: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_custom, ACCEPT_ENCODING_HEADER, "br, gzip, deflate");
    assert!(custom_engine.normalize_request(&mut ctx_custom));
    assert_eq!(
        get_req_hdr(&ctx_custom, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("gzip, br")
    );

    let best_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::EncodingOnly),
    )
    .unwrap();
    let mut ctx_best: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_best, ACCEPT_ENCODING_HEADER, "deflate, gzip");
    assert!(best_engine.normalize_request(&mut ctx_best));
    assert_eq!(
        get_req_hdr(&ctx_best, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("gzip")
    );
    let mut ctx_best_z: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_best_z, ACCEPT_ENCODING_HEADER, "zstd, deflate");
    assert!(best_engine.normalize_request(&mut ctx_best_z));
    assert_eq!(
        get_req_hdr(&ctx_best_z, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("zstd")
    );
    let mut ctx_best_d: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_best_d, ACCEPT_ENCODING_HEADER, "deflate");
    assert!(best_engine.normalize_request(&mut ctx_best_d));
    assert_eq!(
        get_req_hdr(&ctx_best_d, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("deflate")
    );
}

#[test]
fn accept_language_save_data_and_device_class_full_coverage() {
    let mut cfg_primary: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_primary.set_fallback_language(Some("en".to_owned()));
    let primary_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_primary).unwrap();

    let mut ctx1: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx1,
        ACCEPT_LANGUAGE_HEADER,
        "fr-CA;q=0.5, en-US;q=0.9, , bad_tag;q=1.0, de;q=0",
    );
    set_req_hdr(&mut ctx1, SAVE_DATA_HEADER, " ON ");
    set_req_hdr(
        &mut ctx1,
        USER_AGENT_HEADER,
        "Mozilla/5.0 (compatible; Googlebot/2.1)",
    );
    assert!(primary_engine.normalize_request(&mut ctx1));
    assert_eq!(
        get_req_hdr(&ctx1, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("en")
    );
    assert_eq!(
        VaryNormalizePlugin::get_normalized_language(&ctx1).as_deref(),
        Some("en")
    );
    assert_eq!(get_req_hdr(&ctx1, SAVE_DATA_HEADER).as_deref(), Some("on"));
    assert!(VaryNormalizePlugin::is_save_data_on(&ctx1));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx1),
        Some(DeviceClass::Bot)
    );
    assert_eq!(DeviceClass::Bot.as_str(), DEVICE_CLASS_BOT);
    assert_eq!(
        get_req_hdr(&ctx1, DEFAULT_DEVICE_CLASS_HEADER).as_deref(),
        Some("bot")
    );

    let mut ctx_fb: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_fb, ACCEPT_LANGUAGE_HEADER, "123-invalid, ;q=0.5");
    set_req_hdr(&mut ctx_fb, SAVE_DATA_HEADER, "off");
    set_req_hdr(
        &mut ctx_fb,
        USER_AGENT_HEADER,
        "mozilla/5.0 (iphone; cpu iphone os 17_0 like mac os x) mobile/15e148",
    );
    assert!(primary_engine.normalize_request(&mut ctx_fb));
    assert_eq!(
        get_req_hdr(&ctx_fb, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("en")
    );
    assert_eq!(get_req_hdr(&ctx_fb, SAVE_DATA_HEADER), None);
    assert!(!VaryNormalizePlugin::is_save_data_on(&ctx_fb));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_fb),
        Some(DeviceClass::Mobile)
    );
    assert_eq!(DeviceClass::Mobile.as_str(), DEVICE_CLASS_MOBILE);

    let mut ctx_android_mob: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx_android_mob,
        USER_AGENT_HEADER,
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile Safari/537.36",
    );
    assert!(primary_engine.normalize_request(&mut ctx_android_mob));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_android_mob),
        Some(DeviceClass::Mobile)
    );

    let mut ctx_android_tab: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx_android_tab,
        USER_AGENT_HEADER,
        "Mozilla/5.0 (Linux; Android 14; Nexus 10) AppleWebKit/537.36 Safari/537.36",
    );
    assert!(primary_engine.normalize_request(&mut ctx_android_tab));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_android_tab),
        Some(DeviceClass::Tablet)
    );
    assert_eq!(DeviceClass::Tablet.as_str(), DEVICE_CLASS_TABLET);

    let mut ctx_ipad: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx_ipad,
        USER_AGENT_HEADER,
        "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)",
    );
    assert!(primary_engine.normalize_request(&mut ctx_ipad));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_ipad),
        Some(DeviceClass::Tablet)
    );

    let mut ctx_long_ua: Context = make_ctx_with_path("/");
    let long_ua: String = format!("Mozilla/5.0 ({}) Safari/537.36", "A".repeat(256 + 32));
    set_req_hdr(&mut ctx_long_ua, USER_AGENT_HEADER, &long_ua);
    assert!(primary_engine.normalize_request(&mut ctx_long_ua));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_long_ua),
        Some(DeviceClass::Desktop)
    );
    assert_eq!(DeviceClass::Desktop.as_str(), DEVICE_CLASS_DESKTOP);

    let mut ctx_empty_ua: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_empty_ua, USER_AGENT_HEADER, "");
    assert!(primary_engine.normalize_request(&mut ctx_empty_ua));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_empty_ua),
        Some(DeviceClass::Desktop)
    );

    let mut ctx_no_ua: Context = make_ctx_with_path("/");
    assert!(primary_engine.normalize_request(&mut ctx_no_ua));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_no_ua),
        Some(DeviceClass::Desktop)
    );

    let mut cfg_allow: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_allow.set_accept_language_mode(AcceptLanguageMode::Allowlist);
    cfg_allow.add_allowed_language("zh-hans");
    cfg_allow.add_allowed_language("ja");
    cfg_allow.add_allowed_language("en");
    cfg_allow.set_save_data_mode(SaveDataMode::StripAll);
    cfg_allow.set_device_class_header(None);
    let allow_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_allow).unwrap();

    let mut ctx_al1: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx_al1,
        ACCEPT_LANGUAGE_HEADER,
        "fr;q=1.0, zh-Hans;q=0.8, ja;q=0.9",
    );
    set_req_hdr(&mut ctx_al1, SAVE_DATA_HEADER, "on");
    assert!(allow_engine.normalize_request(&mut ctx_al1));
    assert_eq!(
        get_req_hdr(&ctx_al1, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("ja")
    );
    assert_eq!(get_req_hdr(&ctx_al1, SAVE_DATA_HEADER), None);
    assert_eq!(get_req_hdr(&ctx_al1, DEFAULT_DEVICE_CLASS_HEADER), None);

    let mut ctx_al2: Context = make_ctx_with_path("/");
    set_req_hdr(
        &mut ctx_al2,
        ACCEPT_LANGUAGE_HEADER,
        "zh-CN;q=0.7, zh-Hans;q=0.9",
    );
    assert!(allow_engine.normalize_request(&mut ctx_al2));
    assert_eq!(
        get_req_hdr(&ctx_al2, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("zh-hans")
    );

    let mut ctx_al_prim: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_al_prim, ACCEPT_LANGUAGE_HEADER, "en-GB");
    assert!(allow_engine.normalize_request(&mut ctx_al_prim));
    assert_eq!(
        get_req_hdr(&ctx_al_prim, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("en")
    );

    let mut ctx_al_star: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_al_star, ACCEPT_LANGUAGE_HEADER, "*;q=0.5, *;q=0.2");
    assert!(allow_engine.normalize_request(&mut ctx_al_star));
    assert_eq!(
        get_req_hdr(&ctx_al_star, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("zh-hans")
    );

    let mut ctx_al_none: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_al_none, ACCEPT_LANGUAGE_HEADER, "de-DE");
    assert!(allow_engine.normalize_request(&mut ctx_al_none));
    assert_eq!(get_req_hdr(&ctx_al_none, ACCEPT_LANGUAGE_HEADER), None);

    let mut cfg_empty_allow: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_empty_allow.set_accept_language_mode(AcceptLanguageMode::Allowlist);
    let empty_allow_engine: VaryNormalizeEngine =
        VaryNormalizeEngine::compile(cfg_empty_allow).unwrap();
    let mut ctx_star_empty: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_star_empty, ACCEPT_LANGUAGE_HEADER, "*");
    assert!(empty_allow_engine.normalize_request(&mut ctx_star_empty));
    assert_eq!(get_req_hdr(&ctx_star_empty, ACCEPT_LANGUAGE_HEADER), None);

    let mut stack: [u8; LANG_STACK_CAP] = [0u8; LANG_STACK_CAP];
    assert!(lowercase_valid_lang_stack("en-", &mut stack).is_none());
    assert!(lowercase_valid_lang_stack("en_US", &mut stack).is_none());
    let long_tag: String = "a".repeat(LANG_STACK_CAP + 2);
    assert!(lowercase_valid_lang_stack(&long_tag, &mut stack).is_none());
    assert!(normalize_accept_language_value(&empty_allow_engine.inner, "en").is_none());
    let dis_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled),
    )
    .unwrap();
    assert_eq!(
        normalize_accept_language_value(&dis_engine.inner, "en-US"),
        None
    );

    let snap: VaryNormalizeMetricsSnapshot = primary_engine.metrics();
    assert_eq!(snap.get_device_bot(), 1);
    assert_eq!(snap.get_device_mobile(), 2);
    assert_eq!(snap.get_device_tablet(), 2);
    assert_eq!(snap.get_device_desktop(), 3);
    assert_eq!(snap.get_save_data_normalized(), 1);
    assert_eq!(snap.get_save_data_stripped(), 1);
}

#[test]
fn outbound_vary_dedup_sort_static_fast_wildcard_strip_append_and_spill() {
    let mut cfg_title: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_title.set_append_vary_tokens(Vec::new());
    let title_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_title).unwrap();

    let mut cfg_lower: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg_lower.set_vary_case_style(VaryCaseStyle::Lowercase);
    cfg_lower.set_append_vary_tokens(Vec::new());
    let lower_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(cfg_lower).unwrap();

    let fast_cases: [(&str, &str, &str); 7] = [
        ("accept-encoding", "Accept-Encoding", "accept-encoding"),
        ("ACCEPT-LANGUAGE", "Accept-Language", "accept-language"),
        ("origin", "Origin", "origin"),
        (
            "Accept-Language, Accept-Encoding, accept-encoding",
            "Accept-Encoding, Accept-Language",
            "accept-encoding, accept-language",
        ),
        (
            "Origin, Accept-Encoding",
            "Accept-Encoding, Origin",
            "accept-encoding, origin",
        ),
        (
            "Origin, Accept-Language",
            "Accept-Language, Origin",
            "accept-language, origin",
        ),
        (
            "Origin, Accept-Language, Accept-Encoding",
            "Accept-Encoding, Accept-Language, Origin",
            "accept-encoding, accept-language, origin",
        ),
    ];
    for (input, exp_title, exp_lower) in fast_cases {
        let mut ctx_t: Context = make_ctx_with_path("/");
        ctx_t.get_mut_response().set_header("vary", input);
        ctx_t.get_mut_response().set_header("X-Other", "1");
        assert!(title_engine.normalize_response(&mut ctx_t));
        assert_eq!(get_resp_vary(&ctx_t).as_deref(), Some(exp_title));

        let mut ctx_l: Context = make_ctx_with_path("/");
        ctx_l.get_mut_response().set_header(VARY_HEADER_NAME, input);
        assert!(lower_engine.normalize_response(&mut ctx_l));
        assert_eq!(get_resp_vary(&ctx_l).as_deref(), Some(exp_lower));
    }

    let mut ctx_custom_t: Context = make_ctx_with_path("/");
    ctx_custom_t.get_mut_response().set_header(
        VARY_HEADER_NAME,
        "X-Tenant-Id, User-Agent, Cookie, bad token, , X-Region",
    );
    assert!(title_engine.normalize_response(&mut ctx_custom_t));
    assert_eq!(
        get_resp_vary(&ctx_custom_t).as_deref(),
        Some("X-Region, X-Tenant-Id")
    );

    let mut ctx_custom_l: Context = make_ctx_with_path("/");
    let long_upper_token: String = format!("X-{}", "A".repeat(LANG_STACK_CAP + 4));
    let expected_long_lower: String = long_upper_token.to_ascii_lowercase();
    ctx_custom_l
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, format!("{long_upper_token}, X-Alpha"));
    assert!(lower_engine.normalize_response(&mut ctx_custom_l));
    assert_eq!(
        get_resp_vary(&ctx_custom_l).as_deref(),
        Some(format!("{expected_long_lower}, x-alpha").as_str())
    );

    let mut ctx_3_custom: Context = make_ctx_with_path("/");
    ctx_3_custom
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "X-C, X-B, X-A");
    assert!(title_engine.normalize_response(&mut ctx_3_custom));
    assert_eq!(
        get_resp_vary(&ctx_3_custom).as_deref(),
        Some("X-A, X-B, X-C")
    );

    let mut ctx_4_custom: Context = make_ctx_with_path("/");
    ctx_4_custom
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "X-D, X-C, X-B, X-A");
    assert!(title_engine.normalize_response(&mut ctx_4_custom));
    assert_eq!(
        get_resp_vary(&ctx_4_custom).as_deref(),
        Some("X-A, X-B, X-C, X-D")
    );

    let mut ctx_wild: Context = make_ctx_with_path("/");
    ctx_wild
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Encoding, *, Origin");
    assert!(title_engine.normalize_response(&mut ctx_wild));
    assert_eq!(get_resp_vary(&ctx_wild).as_deref(), Some("*"));

    let mut ctx_stripped_empty: Context = make_ctx_with_path("/");
    ctx_stripped_empty
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "User-Agent, Cookie, Authorization");
    assert!(title_engine.normalize_response(&mut ctx_stripped_empty));
    assert_eq!(get_resp_vary(&ctx_stripped_empty), None);

    let mut many_tokens: Vec<String> = Vec::new();
    for idx in 0..30usize {
        many_tokens.push(format!("X-Custom-Token-{idx:02}"));
    }
    many_tokens.push("X-Custom-Token-00".to_owned());
    let joined_many: String = many_tokens.join(", ");
    let mut ctx_spill_t: Context = make_ctx_with_path("/");
    ctx_spill_t
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, joined_many.as_str());
    assert!(title_engine.normalize_response(&mut ctx_spill_t));
    let out_spill_t: String = get_resp_vary(&ctx_spill_t).unwrap();
    assert!(out_spill_t.starts_with("X-Custom-Token-00, X-Custom-Token-01"));
    assert!(out_spill_t.ends_with("X-Custom-Token-29"));

    let mut ctx_spill_l: Context = make_ctx_with_path("/");
    ctx_spill_l
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, joined_many.as_str());
    assert!(lower_engine.normalize_response(&mut ctx_spill_l));
    let out_spill_l: String = get_resp_vary(&ctx_spill_l).unwrap();
    assert!(out_spill_l.starts_with("x-custom-token-00, x-custom-token-01"));

    let cdn_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal),
    )
    .unwrap();
    let mut ctx_dyn: Context = make_ctx_with_path("/");
    assert!(VaryNormalizePlugin::add_response_vary_token(&mut ctx_dyn, "Origin").is_ok());
    assert!(VaryNormalizePlugin::add_response_vary_token(&mut ctx_dyn, "origin").is_ok());
    assert!(VaryNormalizePlugin::add_response_vary_token(&mut ctx_dyn, "User-Agent").is_ok());
    assert!(VaryNormalizePlugin::add_response_vary_token(&mut ctx_dyn, "bad token").is_err());
    assert!(cdn_engine.normalize_response(&mut ctx_dyn));
    assert_eq!(
        get_resp_vary(&ctx_dyn).as_deref(),
        Some("Accept-Encoding, Origin")
    );

    let mut ctx_dyn_wild: Context = make_ctx_with_path("/");
    assert!(VaryNormalizePlugin::add_response_vary_token(&mut ctx_dyn_wild, "*").is_ok());
    assert!(cdn_engine.normalize_response(&mut ctx_dyn_wild));
    assert_eq!(get_resp_vary(&ctx_dyn_wild).as_deref(), Some("*"));

    let mut ctx_sup: Context = make_ctx_with_path("/");
    VaryNormalizePlugin::suppress_response(&mut ctx_sup);
    assert!(!cdn_engine.normalize_response(&mut ctx_sup));

    let snap_t: VaryNormalizeMetricsSnapshot = title_engine.metrics();
    assert!(snap_t.get_vary_normalized() >= 10);
    assert_eq!(snap_t.get_vary_wildcard_collapsed(), 1);
    assert_eq!(snap_t.get_vary_removed_empty(), 1);
    assert!(snap_t.get_vary_tokens_stripped() >= 5);
    assert!(snap_t.get_vary_static_fast_hits() >= 8);
    let snap_cdn: VaryNormalizeMetricsSnapshot = cdn_engine.metrics();
    assert!(snap_cdn.get_vary_tokens_appended() >= 2);
    assert_eq!(snap_cdn.get_responses_bypassed(), 1);
}

#[tokio::test]
async fn path_overrides_hooks_and_global_plugin_lifecycle() {
    let mut stream: Stream = make_mock_stream();
    let mut ctx_uninit: Context = make_ctx_with_path("/");
    assert!(!VaryNormalizePlugin::is_initialized());
    assert!(VaryNormalizePlugin::engine().is_none());
    assert!(VaryNormalizePlugin::metrics().is_none());
    assert_eq!(
        VaryNormalizeRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        VaryNormalizeResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        VaryNormalizeRequestHook::new(&mut stream, &mut ctx_uninit)
            .await
            .handle(&mut stream, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert_eq!(
        VaryNormalizeResponseHook::new(&mut stream, &mut ctx_uninit)
            .await
            .handle(&mut stream, &mut ctx_uninit)
            .await,
        Status::Continue
    );

    let mut cfg: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
    cfg.add_path_rule(VaryNormalizePathRule::exact(
        "/bypass",
        VaryNormalizePathAction::Bypass,
    ));
    cfg.add_path_rule(VaryNormalizePathRule::exact(
        "/req-only",
        VaryNormalizePathAction::RequestOnly,
    ));
    cfg.add_path_rule(VaryNormalizePathRule::exact(
        "/resp-only",
        VaryNormalizePathAction::ResponseOnly,
    ));
    let engine: VaryNormalizeEngine = VaryNormalizePlugin::init(cfg.clone()).unwrap();
    assert!(VaryNormalizePlugin::is_initialized());
    assert!(VaryNormalizePlugin::engine().is_some());
    assert_eq!(
        VaryNormalizePlugin::init(cfg).unwrap_err(),
        VaryNormalizeError::AlreadyInitialized
    );

    let mut ctx_ok: Context = make_ctx_with_path("/catalog");
    set_req_hdr(&mut ctx_ok, ACCEPT_ENCODING_HEADER, "gzip, br");
    ctx_ok
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Origin, User-Agent");
    assert_eq!(
        VaryNormalizeRequestHook::try_handle_sync(&mut stream, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        VaryNormalizeResponseHook::try_handle_sync(&mut stream, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        get_req_hdr(&ctx_ok, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("br, gzip")
    );
    assert_eq!(
        get_resp_vary(&ctx_ok).as_deref(),
        Some("Accept-Encoding, Origin")
    );

    let mut ctx_async: Context = make_ctx_with_path("/catalog");
    set_req_hdr(&mut ctx_async, ACCEPT_ENCODING_HEADER, "deflate, br");
    assert_eq!(
        VaryNormalizeRequestHook::new(&mut stream, &mut ctx_async)
            .await
            .handle(&mut stream, &mut ctx_async)
            .await,
        Status::Continue
    );
    assert_eq!(
        VaryNormalizeResponseHook::new(&mut stream, &mut ctx_async)
            .await
            .handle(&mut stream, &mut ctx_async)
            .await,
        Status::Continue
    );
    assert_eq!(
        get_resp_vary(&ctx_async).as_deref(),
        Some("Accept-Encoding")
    );

    let mut ctx_bypass: Context = make_ctx_with_path("/bypass");
    set_req_hdr(&mut ctx_bypass, ACCEPT_ENCODING_HEADER, "gzip, br");
    assert!(!engine.normalize_request(&mut ctx_bypass));
    assert!(!engine.normalize_response(&mut ctx_bypass));
    assert_eq!(
        get_req_hdr(&ctx_bypass, ACCEPT_ENCODING_HEADER).as_deref(),
        Some("gzip, br")
    );

    let mut ctx_req_only: Context = make_ctx_with_path("/req-only");
    set_req_hdr(&mut ctx_req_only, ACCEPT_ENCODING_HEADER, "gzip, br");
    assert!(engine.normalize_request(&mut ctx_req_only));
    assert!(!engine.normalize_response(&mut ctx_req_only));

    let mut ctx_resp_only: Context = make_ctx_with_path("/resp-only");
    set_req_hdr(&mut ctx_resp_only, ACCEPT_ENCODING_HEADER, "gzip, br");
    assert!(!engine.normalize_request(&mut ctx_resp_only));
    assert!(engine.normalize_response(&mut ctx_resp_only));
    assert_eq!(
        get_resp_vary(&ctx_resp_only).as_deref(),
        Some("Accept-Encoding")
    );

    let snap: VaryNormalizeMetricsSnapshot = VaryNormalizePlugin::metrics().unwrap();
    assert!(snap.get_total_requests() >= 5);
    assert!(snap.get_requests_bypassed() >= 2);
    assert!(snap.get_responses_bypassed() >= 2);

    let start: Instant = Instant::now();
    let mut bench_ctx: Context = make_ctx_with_path("/catalog");
    for _ in 0..10_000usize {
        set_req_hdr(&mut bench_ctx, ACCEPT_ENCODING_HEADER, "gzip, deflate, br");
        set_req_hdr(&mut bench_ctx, ACCEPT_LANGUAGE_HEADER, "en-US,en;q=0.9");
        bench_ctx
            .get_mut_response()
            .set_header(VARY_HEADER_NAME, "Origin, Accept-Encoding, User-Agent");
        let _: bool = engine.normalize_request(&mut bench_ctx);
        let _: bool = engine.normalize_response(&mut bench_ctx);
    }
    assert!(start.elapsed().as_secs() < 10);
}

#[test]
fn edge_branches_and_full_branch_coverage() {
    assert_eq!(extract_qvalue_millis("x=1;"), 1000);
    assert_eq!(extract_qvalue_millis("a;q=0.5"), 500);
    assert_eq!(extract_qvalue_millis("qx=1;q=0.4"), 400);
    assert_eq!(classify_user_agent("a"), DeviceClass::Desktop);

    let mut primary_lang_cfg: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled);
    primary_lang_cfg.set_accept_language_mode(AcceptLanguageMode::PrimaryTag);
    let primary_lang_engine: VaryNormalizeEngine =
        VaryNormalizeEngine::compile(primary_lang_cfg).unwrap();
    let mut ctx_lang_only: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_lang_only, ACCEPT_LANGUAGE_HEADER, "fr-FR,");
    assert!(primary_lang_engine.normalize_request(&mut ctx_lang_only));
    assert_eq!(
        get_req_hdr(&ctx_lang_only, ACCEPT_LANGUAGE_HEADER).as_deref(),
        Some("fr")
    );

    let mut ctx_lang_star: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_lang_star, ACCEPT_LANGUAGE_HEADER, "*");
    assert!(primary_lang_engine.normalize_request(&mut ctx_lang_star));
    assert_eq!(get_req_hdr(&ctx_lang_star, ACCEPT_LANGUAGE_HEADER), None);

    let mut ctx_lang_empty: Context = make_ctx_with_path("/");
    assert!(primary_lang_engine.normalize_request(&mut ctx_lang_empty));
    assert!(
        ctx_lang_empty
            .try_get_attribute::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .is_none()
    );

    let mut save_data_only_cfg: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled);
    save_data_only_cfg.set_save_data_mode(SaveDataMode::NormalizeOrStrip);
    let save_data_only_engine: VaryNormalizeEngine =
        VaryNormalizeEngine::compile(save_data_only_cfg).unwrap();
    let mut ctx_sd_only: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_sd_only, SAVE_DATA_HEADER, "ON");
    assert!(save_data_only_engine.normalize_request(&mut ctx_sd_only));
    assert!(
        ctx_sd_only
            .try_get_attribute::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .unwrap()
            .get_save_data_on()
    );

    let mut ua_only_cfg: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled);
    ua_only_cfg.set_device_class_enabled(true);
    let ua_only_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(ua_only_cfg).unwrap();
    let mut ctx_ua_only: Context = make_ctx_with_path("/");
    set_req_hdr(&mut ctx_ua_only, USER_AGENT_HEADER, "a");
    assert!(ua_only_engine.normalize_request(&mut ctx_ua_only));
    assert_eq!(
        VaryNormalizePlugin::get_device_class(&ctx_ua_only),
        Some(DeviceClass::Desktop)
    );

    let mut vary_cfg: VaryNormalizeConfig =
        VaryNormalizeConfig::from_preset(VaryNormalizePreset::Disabled);
    vary_cfg
        .set_normalize_response_vary(true)
        .set_vary_case_style(VaryCaseStyle::CanonicalTitle);
    let vary_engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(vary_cfg).unwrap();

    let mut ctx_single_custom: Context = make_ctx_with_path("/");
    ctx_single_custom
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "x-custom,");
    ctx_single_custom
        .get_mut_response()
        .set_header("ETag", "v1");
    assert!(vary_engine.normalize_response(&mut ctx_single_custom));
    assert_eq!(
        get_resp_vary(&ctx_single_custom).as_deref(),
        Some("X-Custom")
    );

    let mut ctx_two_ae_custom: Context = make_ctx_with_path("/");
    ctx_two_ae_custom
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Encoding, X-Foo");
    assert!(vary_engine.normalize_response(&mut ctx_two_ae_custom));
    assert_eq!(
        get_resp_vary(&ctx_two_ae_custom).as_deref(),
        Some("Accept-Encoding, X-Foo")
    );

    let mut ctx_two_al_custom: Context = make_ctx_with_path("/");
    ctx_two_al_custom
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Language, X-Foo");
    assert!(vary_engine.normalize_response(&mut ctx_two_al_custom));
    assert_eq!(
        get_resp_vary(&ctx_two_al_custom).as_deref(),
        Some("Accept-Language, X-Foo")
    );

    let mut ctx_three_ae_other: Context = make_ctx_with_path("/");
    ctx_three_ae_other
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Encoding, X-B, X-C");
    assert!(vary_engine.normalize_response(&mut ctx_three_ae_other));
    assert_eq!(
        get_resp_vary(&ctx_three_ae_other).as_deref(),
        Some("Accept-Encoding, X-B, X-C")
    );

    let mut ctx_three_ae_al_other: Context = make_ctx_with_path("/");
    ctx_three_ae_al_other
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Encoding, Accept-Language, X-C");
    assert!(vary_engine.normalize_response(&mut ctx_three_ae_al_other));
    assert_eq!(
        get_resp_vary(&ctx_three_ae_al_other).as_deref(),
        Some("Accept-Encoding, Accept-Language, X-C")
    );

    let mut ctx_bad_tok: Context = make_ctx_with_path("/");
    ctx_bad_tok
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, "Accept-Encoding, bad token");
    VaryNormalizePlugin::add_response_vary_token(&mut ctx_bad_tok, "accept-encoding").unwrap();
    assert!(vary_engine.normalize_response(&mut ctx_bad_tok));
    assert_eq!(
        get_resp_vary(&ctx_bad_tok).as_deref(),
        Some("Accept-Encoding")
    );

    let mut ctx_byte_spill: Context = make_ctx_with_path("/");
    let long_tokens: String = (0..6usize)
        .map(|idx: usize| format!("x-{idx}-{}", "b".repeat(100)))
        .collect::<Vec<String>>()
        .join(", ");
    ctx_byte_spill
        .get_mut_response()
        .set_header(VARY_HEADER_NAME, long_tokens);
    assert!(vary_engine.normalize_response(&mut ctx_byte_spill));
    let spilled_val: String = get_resp_vary(&ctx_byte_spill).unwrap();
    assert!(spilled_val.contains("X-0-"));
    assert!(spilled_val.contains("X-5-"));

    assert_eq!(
        classify_user_agent("Mozilla BingPreview/1.0"),
        DeviceClass::Bot
    );
    assert_eq!(classify_user_agent("BlackBerry9700"), DeviceClass::Mobile);
    assert_eq!(classify_user_agent("MyCrawler/1.0"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("curl/8.4.0"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("SuperSpider/2.0"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("Yahoo! Slurp"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("Mozilla Silk/3.0"), DeviceClass::Tablet);
    assert_eq!(classify_user_agent("Wget/1.21"), DeviceClass::Bot);
    assert_eq!(
        classify_user_agent("Mozilla Windows Phone 10"),
        DeviceClass::Mobile
    );
    assert_eq!(
        classify_user_agent("python-requests/2.31"),
        DeviceClass::Bot
    );
    assert_eq!(classify_user_agent("Mozilla PlayBook"), DeviceClass::Tablet);
    assert_eq!(classify_user_agent("HeadlessChrome/120"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("Chrome-Lighthouse"), DeviceClass::Bot);
    assert_eq!(classify_user_agent("Mozilla iPad"), DeviceClass::Tablet);
    assert_eq!(classify_user_agent("Mozilla iPhone"), DeviceClass::Mobile);
    assert_eq!(classify_user_agent("Mozilla iPod"), DeviceClass::Mobile);
    assert_eq!(
        classify_user_agent("Mozilla IEMobile/11"),
        DeviceClass::Mobile
    );
    assert_eq!(classify_user_agent("Generic Tablet"), DeviceClass::Tablet);
    assert_eq!(classify_user_agent("Amazon Kindle"), DeviceClass::Tablet);
    assert_eq!(classify_user_agent("Generic Mobile"), DeviceClass::Mobile);
    assert_eq!(classify_user_agent("Opera Mini/7"), DeviceClass::Mobile);
    assert_eq!(
        classify_user_agent("Mozilla Android 14"),
        DeviceClass::Tablet
    );
    assert_eq!(
        classify_user_agent("bcswphlitkmoa desktop"),
        DeviceClass::Desktop
    );

    let mut req_h_lg: RequestHeaders = RequestHeaders::default();
    req_h_lg.reserve(32);
    let _: Option<VecDeque<String>> =
        req_h_lg.insert("accept".to_owned(), VecDeque::from(["*/*".to_owned()]));
    assert!(find_request_header_ref(&req_h_lg, "accept").is_some());
    assert!(find_request_header_ref(&req_h_lg, "missing").is_none());
    set_request_header_in_place(&mut req_h_lg, "accept", "*/*");
    set_request_header_in_place(&mut req_h_lg, "accept", "text/html");
    req_h_lg.get_mut("accept").unwrap().clear();
    set_request_header_in_place(&mut req_h_lg, "accept", "application/json");
    set_request_header_in_place(&mut req_h_lg, "x-new", "v");

    let mut ctx_va: Context = make_ctx_with_path("/");
    let same_len_va_key: String = "x".repeat(VARY_NORMALIZE_ATTR_MAP_KEY.len());
    let _: Option<ArcAnySendSync> = ctx_va
        .get_mut_attributes()
        .insert(same_len_va_key, Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_va
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(ctx_va.get_attributes(), VARY_NORMALIZE_ATTR_MAP_KEY).is_none());
    assert!(find_attr_mut(ctx_va.get_mut_attributes(), VARY_NORMALIZE_ATTR_MAP_KEY).is_none());
    let _: Option<ArcAnySendSync> = ctx_va
        .get_mut_attributes()
        .insert(VARY_NORMALIZE_ATTR_MAP_KEY.to_owned(), Arc::new(9u8));
    update_vary_context_in_place(
        &mut ctx_va,
        Some(DeviceClass::Desktop),
        Some("gzip"),
        Some("en"),
        false,
    );
    update_vary_context_in_place(
        &mut ctx_va,
        Some(DeviceClass::Desktop),
        Some("gzip"),
        Some("en"),
        false,
    );
    update_vary_context_in_place(
        &mut ctx_va,
        Some(DeviceClass::Mobile),
        Some("br"),
        Some("fr"),
        true,
    );
    update_vary_context_in_place(&mut ctx_va, None, None, None, false);
    update_vary_context_in_place(
        &mut ctx_va,
        Some(DeviceClass::Bot),
        Some("gzip"),
        Some("de"),
        false,
    );
    let held_v: ArcAnySendSync = Arc::clone(
        ctx_va
            .get_attributes()
            .get(VARY_NORMALIZE_ATTR_MAP_KEY)
            .unwrap(),
    );
    update_vary_context_in_place(
        &mut ctx_va,
        Some(DeviceClass::Tablet),
        Some("br"),
        None,
        true,
    );
    drop(held_v);
    ctx_va.get_mut_attributes().reserve(32);
    assert!(find_attr_ref(ctx_va.get_attributes(), VARY_NORMALIZE_ATTR_MAP_KEY).is_some());
    assert!(find_attr_mut(ctx_va.get_mut_attributes(), VARY_NORMALIZE_ATTR_MAP_KEY).is_some());

    let mut resp_vary: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_vary.get_mut_headers().insert(
        VARY_HEADER_NAME.to_owned(),
        VecDeque::from(["Accept-Encoding".to_owned()]),
    );
    let _: Option<VecDeque<String>> = resp_vary
        .get_mut_headers()
        .insert("VARY".to_owned(), VecDeque::from(["User-Agent".to_owned()]));
    replace_response_vary(&mut resp_vary, Some("Accept-Encoding"));
    resp_vary
        .get_mut_headers()
        .get_mut(VARY_HEADER_NAME)
        .unwrap()
        .clear();
    replace_response_vary(&mut resp_vary, Some("Accept-Language"));
    let mut resp_vary_empty: Response = Response::default();
    replace_response_vary(&mut resp_vary_empty, Some("Accept-Encoding"));
    let _: Option<VecDeque<String>> = resp_vary_empty
        .get_mut_headers()
        .insert("etag".to_owned(), VecDeque::from(["\"1\"".to_owned()]));
    let _: Option<VecDeque<String>> = resp_vary_empty
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    replace_response_vary(&mut resp_vary_empty, None);

    let mut root_path_cfg: VaryNormalizeConfig = VaryNormalizeConfig::default();
    let _: &mut VaryNormalizeConfig = root_path_cfg
        .add_path_rule(VaryNormalizePathRule::exact(
            "/",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::exact(
            "/aa",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::exact(
            "/bb",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::exact(
            "/aabbcc",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::exact(
            "/ccddee",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::prefix(
            "/",
            VaryNormalizePathAction::Normalize,
        ))
        .add_path_rule(VaryNormalizePathRule::prefix(
            "/api",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::prefix(
            "/api/v2/items",
            VaryNormalizePathAction::Bypass,
        ));
    let root_path_eng: VaryNormalizeEngine = VaryNormalizeEngine::compile(root_path_cfg).unwrap();
    assert_eq!(
        root_path_eng.resolve_action_for_path("/"),
        VaryNormalizePathAction::Bypass
    );
    assert_eq!(
        root_path_eng.resolve_action_for_path("/aa"),
        VaryNormalizePathAction::Bypass
    );
    assert_eq!(
        root_path_eng.resolve_action_for_path("/ax"),
        VaryNormalizePathAction::Normalize
    );
    assert_eq!(
        root_path_eng.resolve_action_for_path("/aabbcc"),
        VaryNormalizePathAction::Bypass
    );
    assert_eq!(
        root_path_eng.resolve_action_for_path("/longer-than-any-exact-rule"),
        VaryNormalizePathAction::Normalize
    );
    assert_eq!(
        root_path_eng.resolve_action_for_path("/zzz"),
        VaryNormalizePathAction::Normalize
    );
    let mut prefix_only_cfg: VaryNormalizeConfig = VaryNormalizeConfig::default();
    let _: &mut VaryNormalizeConfig = prefix_only_cfg.add_path_rule(VaryNormalizePathRule::prefix(
        "/api",
        VaryNormalizePathAction::Bypass,
    ));
    let prefix_only_eng: VaryNormalizeEngine =
        VaryNormalizeEngine::compile(prefix_only_cfg).unwrap();
    assert_eq!(
        prefix_only_eng.resolve_action_for_path("/api/x"),
        VaryNormalizePathAction::Bypass
    );
    let mut non_root_pref_cfg: VaryNormalizeConfig = VaryNormalizeConfig::default();
    let _: &mut VaryNormalizeConfig = non_root_pref_cfg
        .add_path_rule(VaryNormalizePathRule::exact(
            "/ab",
            VaryNormalizePathAction::Bypass,
        ))
        .add_path_rule(VaryNormalizePathRule::prefix(
            "/api",
            VaryNormalizePathAction::Bypass,
        ));
    let non_root_pref_eng: VaryNormalizeEngine =
        VaryNormalizeEngine::compile(non_root_pref_cfg).unwrap();
    assert_eq!(
        non_root_pref_eng.resolve_action_for_path("/"),
        VaryNormalizePathAction::Normalize
    );
    assert_eq!(
        non_root_pref_eng.resolve_action_for_path("/zz"),
        VaryNormalizePathAction::Normalize
    );
}
