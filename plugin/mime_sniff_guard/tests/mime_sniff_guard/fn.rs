use super::*;

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

fn set_resp_header(ctx: &mut Context, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(key.to_owned(), dq);
}

fn make_ctx(
    method: Method,
    version: HttpVersion,
    path: &str,
    ct: Option<&str>,
    body: &[u8],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_version(version);
    req.set_path(path.to_owned());
    if let Some(ct_val) = ct {
        set_req_header(req, CONTENT_TYPE, ct_val);
    }
    req.set_body(body.to_vec());
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn detect_all_magic_kinds_and_predicates() {
    let png: [u8; 16] = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
    ];
    let jpeg: [u8; 6] = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    let gif87: &[u8] = b"GIF87a\x01\x00";
    let gif89: &[u8] = b"GIF89a\x01\x00";
    let webp: &[u8] = b"RIFF\x24\x00\x00\x00WEBPVP8 ";
    let pdf: &[u8] = b"%PDF-1.7\n";
    let zip1: [u8; 4] = [b'P', b'K', 0x03, 0x04];
    let zip2: [u8; 4] = [b'P', b'K', 0x05, 0x06];
    let zip3: [u8; 4] = [b'P', b'K', 0x07, 0x08];
    let gzip: [u8; 4] = [0x1F, 0x8B, 0x08, 0x00];
    let wasm: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    let elf: [u8; 8] = [0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
    let macho1: [u8; 4] = [0xFE, 0xED, 0xFA, 0xCE];
    let macho2: [u8; 4] = [0xFE, 0xED, 0xFA, 0xCF];
    let macho3: [u8; 4] = [0xCE, 0xFA, 0xED, 0xFE];
    let macho4: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
    let macho5: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
    let pe_stub: [u8; 6] = [b'M', b'Z', 0x90, 0x00, 0x03, 0x00];
    let mut pe_nt: [u8; 80] = [0u8; 80];
    pe_nt[0] = b'M';
    pe_nt[1] = b'Z';
    pe_nt[60] = 64;
    pe_nt[64] = b'P';
    pe_nt[65] = b'E';
    let pe_non_exec: &[u8] = b"MZ hello plain text";
    let html_bom: &[u8] = b"\xEF\xBB\xBF  \t\r\n<!DOCTYPE html><html><body>hi</body></html>";
    let html_script: &[u8] = b"<SCRIPT>alert(1)</SCRIPT>";
    let svg_direct: &[u8] = b"  <svg xmlns=\"urn:svg\"></svg>";
    let svg_xml: &[u8] = b"<?xml version=\"1.0\"?><!-- pad --><svg onload=\"x\"></svg>";
    let xml_only: &[u8] = b"<?xml version=\"1.0\"?><note>hello</note>";
    let plain_short: &[u8] = b"hello\t\r\n";
    let plain_long: &[u8] = b"0123456789abcdef0123456789abcdef plain utf8 text!";
    let bin_long_mid: [u8; 40] = {
        let mut arr: [u8; 40] = [b'A'; 40];
        arr[2] = 0x01;
        arr
    };
    let bin_long_tail: [u8; 20] = {
        let mut arr: [u8; 20] = [b'A'; 20];
        arr[19] = 0x7F;
        arr
    };
    let invalid_utf8: [u8; 4] = [0xFF, 0xFE, 0xFD, 0xFC];
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&[], 512),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&png, 0),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&png, 512),
        DetectedMimeKind::Png
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&jpeg, 512),
        DetectedMimeKind::Jpeg
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(gif87, 512),
        DetectedMimeKind::Gif
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(gif89, 512),
        DetectedMimeKind::Gif
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(webp, 512),
        DetectedMimeKind::Webp
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(pdf, 512),
        DetectedMimeKind::Pdf
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&zip1, 512),
        DetectedMimeKind::Zip
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&zip2, 512),
        DetectedMimeKind::Zip
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&zip3, 512),
        DetectedMimeKind::Zip
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&gzip, 512),
        DetectedMimeKind::Gzip
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&wasm, 512),
        DetectedMimeKind::Wasm
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&elf, 512),
        DetectedMimeKind::Elf
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&macho1, 512),
        DetectedMimeKind::MachO
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&macho2, 512),
        DetectedMimeKind::MachO
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&macho3, 512),
        DetectedMimeKind::MachO
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&macho4, 512),
        DetectedMimeKind::MachO
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&macho5, 512),
        DetectedMimeKind::MachO
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&pe_stub, 512),
        DetectedMimeKind::PeExecutable
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&pe_nt, 512),
        DetectedMimeKind::PeExecutable
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(pe_non_exec, 512),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(html_bom, 512),
        DetectedMimeKind::HtmlScript
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(html_script, 512),
        DetectedMimeKind::HtmlScript
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(svg_direct, 512),
        DetectedMimeKind::SvgXml
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(svg_xml, 512),
        DetectedMimeKind::SvgXml
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(xml_only, 512),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(plain_short, 512),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(plain_long, 512),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&bin_long_mid, 512),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&bin_long_tail, 512),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&invalid_utf8, 512),
        DetectedMimeKind::Unknown
    );
    let mut bad_pe_overflow: [u8; 64] = [0u8; 64];
    bad_pe_overflow[0] = b'M';
    bad_pe_overflow[1] = b'Z';
    bad_pe_overflow[60] = 0xFF;
    bad_pe_overflow[61] = 0xFF;
    bad_pe_overflow[62] = 0xFF;
    bad_pe_overflow[63] = 0xFF;
    assert_eq!(
        MimeSniffGuardPlugin::detect_bytes(&bad_pe_overflow, 512),
        DetectedMimeKind::Unknown
    );
    assert!(DetectedMimeKind::Elf.is_executable());
    assert!(DetectedMimeKind::MachO.is_executable());
    assert!(DetectedMimeKind::PeExecutable.is_executable());
    assert!(DetectedMimeKind::Wasm.is_executable());
    assert!(!DetectedMimeKind::Png.is_executable());
    assert!(DetectedMimeKind::HtmlScript.is_active_web_content());
    assert!(DetectedMimeKind::SvgXml.is_active_web_content());
    assert!(!DetectedMimeKind::PlainText.is_active_web_content());
    let all_kinds: [DetectedMimeKind; 15] = [
        DetectedMimeKind::Png,
        DetectedMimeKind::Jpeg,
        DetectedMimeKind::Gif,
        DetectedMimeKind::Webp,
        DetectedMimeKind::Pdf,
        DetectedMimeKind::Zip,
        DetectedMimeKind::Gzip,
        DetectedMimeKind::Wasm,
        DetectedMimeKind::Elf,
        DetectedMimeKind::MachO,
        DetectedMimeKind::PeExecutable,
        DetectedMimeKind::HtmlScript,
        DetectedMimeKind::SvgXml,
        DetectedMimeKind::PlainText,
        DetectedMimeKind::Unknown,
    ];
    for kind in all_kinds {
        assert!(!kind.canonical_mime().is_empty());
    }
    let all_outcomes: [MimeSniffGuardOutcome; 8] = [
        MimeSniffGuardOutcome::Allowed,
        MimeSniffGuardOutcome::NosniffStamped,
        MimeSniffGuardOutcome::RejectedPolyglot,
        MimeSniffGuardOutcome::RejectedExecutable,
        MimeSniffGuardOutcome::RejectedMimeMismatch,
        MimeSniffGuardOutcome::Monitored,
        MimeSniffGuardOutcome::ResponseMimeMismatch,
        MimeSniffGuardOutcome::Bypassed,
    ];
    for outcome in all_outcomes {
        let label: &str = action_label_for_outcome(outcome);
        assert!(!label.is_empty());
    }
    assert!(MimeSniffGuardOutcome::RejectedPolyglot.is_rejected());
    assert!(MimeSniffGuardOutcome::RejectedExecutable.is_rejected());
    assert!(MimeSniffGuardOutcome::RejectedMimeMismatch.is_rejected());
    assert!(!MimeSniffGuardOutcome::Allowed.is_rejected());
}

#[test]
fn config_presets_builders_and_validation_errors() {
    let p1: MimeSniffGuardConfig =
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse);
    let p2: MimeSniffGuardConfig =
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::NosniffHeadersOnly);
    let p3: MimeSniffGuardConfig =
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::UploadMagicVerify);
    let p4: MimeSniffGuardConfig =
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::AuditOnly);
    let p5: MimeSniffGuardConfig =
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::Disabled);
    assert_eq!(p1, MimeSniffGuardConfig::default());
    assert!(p2.get_emit_nosniff() && !p2.get_block_polyglot_uploads());
    assert!(p3.get_block_polyglot_uploads() && !p3.get_verify_response_mime());
    assert!(p4.get_monitor_only() && p4.get_emit_diagnostic_headers());
    assert!(!p5.get_enabled());
    let custom: MimeSniffGuardConfig = MimeSniffGuardConfig::default()
        .with_enabled(true)
        .with_emit_nosniff(true)
        .with_overwrite_existing(false)
        .with_skip_if_present(true)
        .with_block_polyglot_uploads(true)
        .with_block_executable_uploads(true)
        .with_verify_response_mime(true)
        .with_max_inspect_bytes(256)
        .with_monitor_only(false)
        .with_emit_diagnostic_headers(true)
        .with_excluded_path("/health")
        .with_excluded_prefix("/static")
        .with_path_rule(
            MimeSniffPathRule::exact("exact-upload", "/upload/strict")
                .with_bypass(false)
                .with_emit_nosniff(true)
                .with_block_polyglot_uploads(true)
                .with_block_executable_uploads(true)
                .with_verify_response_mime(true)
                .with_monitor_only(false),
        )
        .with_path_rule(MimeSniffPathRule::prefix("pfx-raw", "/raw").with_bypass(true));
    let engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(custom).unwrap();
    assert_eq!(engine.detect_bytes(b"%PDF-1.4"), DetectedMimeKind::Pdf);
    let err_zero: MimeSniffGuardError =
        MimeSniffGuardEngine::compile(MimeSniffGuardConfig::default().with_max_inspect_bytes(0))
            .err()
            .unwrap();
    assert_eq!(err_zero, MimeSniffGuardError::InvalidMaxInspectBytes);
    assert!(!err_zero.to_string().is_empty());
    let err_path: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_path("no-leading-slash"),
    )
    .err()
    .unwrap();
    assert!(matches!(err_path, MimeSniffGuardError::InvalidPath(_)));
    assert!(!err_path.to_string().is_empty());
    let err_path_ctl: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_path("/abcdefghijklmnop\x01qrstuv"),
    )
    .err()
    .unwrap();
    assert!(matches!(err_path_ctl, MimeSniffGuardError::InvalidPath(_)));
    let err_path_ctl_tail: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_path("/abcdefghijklmnopqr\x7F"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_path_ctl_tail,
        MimeSniffGuardError::InvalidPath(_)
    ));
    let err_path_space: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_prefix("/bad path with spaces here"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_path_space,
        MimeSniffGuardError::InvalidPath(_)
    ));
    let err_rule_name: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_path_rule(MimeSniffPathRule::exact("", "/ok")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_rule_name,
        MimeSniffGuardError::InvalidRuleName(_)
    ));
    assert!(!err_rule_name.to_string().is_empty());
    let err_dup_exact: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default()
            .with_path_rule(MimeSniffPathRule::exact("r1", "/dup/"))
            .with_path_rule(MimeSniffPathRule::exact("r2", "/dup")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_dup_exact,
        MimeSniffGuardError::DuplicateRule(_)
    ));
    assert!(!err_dup_exact.to_string().is_empty());
    let err_dup_prefix: MimeSniffGuardError = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default()
            .with_path_rule(MimeSniffPathRule::prefix("p1", "/"))
            .with_path_rule(MimeSniffPathRule::prefix("p2", "///")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_dup_prefix,
        MimeSniffGuardError::DuplicateRule(_)
    ));
    assert!(
        !MimeSniffGuardError::AlreadyInitialized
            .to_string()
            .is_empty()
    );
}

#[test]
fn request_upload_blocking_polyglot_executable_mismatch_and_monitor() {
    let engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse),
    )
    .unwrap();
    let png_ok: [u8; 16] = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0, b'D', b'A', b'T', b'A',
    ];
    let mut ctx_ok: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/png; charset=binary"),
        &png_ok,
    );
    assert_eq!(engine.evaluate_request(&mut ctx_ok), Ok(Status::Continue));
    let sum_ok: MimeSniffGuardSummary = MimeSniffGuardPlugin::get_summary(&ctx_ok).unwrap();
    assert_eq!(sum_ok.get_outcome(), MimeSniffGuardOutcome::Allowed);
    assert_eq!(sum_ok.get_detected_kind(), DetectedMimeKind::Png);

    let mut gif_polyglot: Vec<u8> =
        b"GIF89a0123456789abcdefgh<non><script>alert(1)</script>".to_vec();
    let mut ctx_poly: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/gif"),
        &gif_polyglot,
    );
    let wire_poly: Vec<u8> = engine
        .evaluate_request(&mut ctx_poly)
        .err()
        .unwrap()
        .unwrap();
    assert!(wire_poly.starts_with(b"HTTP/1.1 415"));
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_poly)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::RejectedPolyglot
    );

    let mut ctx_head: Context = make_ctx(
        Method::Head,
        HttpVersion::Http1_0,
        "/upload",
        Some("image/gif"),
        &gif_polyglot,
    );
    let wire_head: Vec<u8> = engine
        .evaluate_request(&mut ctx_head)
        .err()
        .unwrap()
        .unwrap();
    assert!(wire_head.starts_with(b"HTTP/1.1 415"));
    assert!(wire_head.ends_with(b"\r\n\r\n"));

    gif_polyglot.truncate(10);
    let mut ctx_html_as_img: Context = make_ctx(
        Method::Post,
        HttpVersion::Http2,
        "/upload",
        Some("image/jpeg"),
        b"<html><script>x</script></html>",
    );
    assert_eq!(engine.evaluate_request(&mut ctx_html_as_img), Err(None));
    assert_eq!(
        ctx_html_as_img.get_response().get_status_code(),
        HttpStatus::UnsupportedMediaType.code()
    );

    let mut ctx_svg_as_png: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/png"),
        b"<svg onload=alert(1)></svg>",
    );
    assert!(engine.evaluate_request(&mut ctx_svg_as_png).is_err());

    let mut ctx_svg_allowed: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/svg+xml"),
        b"<svg xmlns=\"urn:svg\"></svg>",
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_svg_allowed),
        Ok(Status::Continue)
    );

    let mut ctx_html_allowed: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("text/html; charset=utf-8"),
        b"<!doctype html><html></html>",
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_html_allowed),
        Ok(Status::Continue)
    );

    let mut ctx_elf: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/png"),
        &[0x7F, b'E', b'L', b'F', 0x02, 0x01],
    );
    assert!(engine.evaluate_request(&mut ctx_elf).is_err());
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_elf)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::RejectedExecutable
    );

    let mut ctx_elf_h2: Context = make_ctx(
        Method::Post,
        HttpVersion::Http2,
        "/upload",
        Some("application/octet-stream"),
        &[0x7F, b'E', b'L', b'F', 0x02, 0x01],
    );
    assert_eq!(engine.evaluate_request(&mut ctx_elf_h2), Err(None));

    let mut ctx_mismatch: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/upload",
        Some("image/png"),
        b"%PDF-1.7\n1 0 obj",
    );
    assert!(engine.evaluate_request(&mut ctx_mismatch).is_err());
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_mismatch)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::RejectedMimeMismatch
    );

    let mut ctx_mismatch_h2: Context = make_ctx(
        Method::Post,
        HttpVersion::Http2,
        "/upload",
        Some("image/jpg"),
        b"%PDF-1.7\n",
    );
    assert_eq!(engine.evaluate_request(&mut ctx_mismatch_h2), Err(None));

    let extra_mimes: [(&str, &[u8]); 4] = [
        ("image/webp", b"RIFF\x24\x00\x00\x00WEBPVP8 "),
        ("application/pdf", b"%PDF-1.7\n"),
        ("application/x-zip-compressed", &[b'P', b'K', 0x03, 0x04]),
        ("application/x-gzip", &[0x1F, 0x8B, 0x08, 0x00]),
    ];
    for (ct, payload) in extra_mimes {
        let mut c: Context = make_ctx(
            Method::Post,
            HttpVersion::Http1_1,
            "/upload",
            Some(ct),
            payload,
        );
        assert_eq!(engine.evaluate_request(&mut c), Ok(Status::Continue));
    }

    let mut ctx_empty: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/upload", None, &[]);
    assert_eq!(
        engine.evaluate_request(&mut ctx_empty),
        Ok(Status::Continue)
    );

    let snap: MimeSniffGuardMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 10);
    assert!(snap.get_uploads_allowed() >= 5);
    assert!(snap.get_blocked_polyglot() >= 4);
    assert!(snap.get_blocked_executable() >= 2);
    assert!(snap.get_blocked_mime_mismatch() >= 2);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_total_requests(), 0);
}

#[test]
fn response_nosniff_overwrite_skip_verify_and_rules_and_exclusions() {
    let mut cfg: MimeSniffGuardConfig = MimeSniffGuardConfig::default()
        .with_emit_diagnostic_headers(true)
        .with_excluded_path("/excluded")
        .with_excluded_prefix("/ignored")
        .with_path_rule(MimeSniffPathRule::exact("bypass-exact", "/bypass").with_bypass(true))
        .with_path_rule(
            MimeSniffPathRule::prefix("audit-pfx", "/audit")
                .with_monitor_only(true)
                .with_verify_response_mime(true),
        )
        .with_path_rule(
            MimeSniffPathRule::prefix("exec-only", "/exec-only")
                .with_block_polyglot_uploads(false)
                .with_block_executable_uploads(true)
                .with_emit_nosniff(false),
        );
    for idx in 0..10 {
        cfg = cfg.with_path_rule(
            MimeSniffPathRule::exact(format!("many-{idx}"), format!("/many/{idx}"))
                .with_monitor_only(false),
        );
    }
    let engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(cfg).unwrap();

    let mut ctx_ex: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/excluded/", None, &[]);
    assert_eq!(engine.evaluate_request(&mut ctx_ex), Ok(Status::Continue));
    assert!(!engine.apply_response(&mut ctx_ex));

    let mut ctx_pfx_ex: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/ignored/sub", None, &[]);
    assert_eq!(
        engine.evaluate_request(&mut ctx_pfx_ex),
        Ok(Status::Continue)
    );
    assert!(!engine.apply_response(&mut ctx_pfx_ex));

    let mut ctx_bp: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/bypass", None, &[]);
    assert_eq!(engine.evaluate_request(&mut ctx_bp), Ok(Status::Continue));
    assert!(!engine.apply_response(&mut ctx_bp));

    let mut ctx_many: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/many/5", None, &[]);
    assert_eq!(engine.evaluate_request(&mut ctx_many), Ok(Status::Continue));
    assert!(engine.apply_response(&mut ctx_many));
    assert_eq!(
        ctx_many
            .get_response()
            .get_headers()
            .get(HEADER_X_CONTENT_TYPE_OPTIONS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some(VALUE_NOSNIFF)
    );
    assert!(!engine.apply_response(&mut ctx_many));

    let mut ctx_audit: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/audit/item",
        Some("image/png"),
        b"<script>x</script>",
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_audit),
        Ok(Status::Continue)
    );
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_audit)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::Monitored
    );
    ctx_audit
        .get_mut_response()
        .set_body(b"<script>bad</script>");
    set_resp_header(&mut ctx_audit, CONTENT_TYPE, "image/png");
    assert!(!engine.apply_response(&mut ctx_audit));
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_audit)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::Monitored
    );

    let mut ctx_audit_clean: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/audit/clean", None, &[]);
    assert!(!engine.apply_response(&mut ctx_audit_clean));

    let mut ctx_exec_only: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/exec-only/sub",
        Some("image/png"),
        b"<script>allowed-here</script>",
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_exec_only),
        Ok(Status::Continue)
    );
    assert!(!engine.apply_response(&mut ctx_exec_only));

    let mut ctx_resp_mm: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/normal", None, &[]);
    set_resp_header(&mut ctx_resp_mm, CONTENT_TYPE, "image/png");
    ctx_resp_mm.get_mut_response().set_body(b"<html>bad</html>");
    assert!(engine.apply_response(&mut ctx_resp_mm));
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_resp_mm)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::ResponseMimeMismatch
    );
    assert_eq!(
        ctx_resp_mm
            .get_response()
            .get_headers()
            .get(HEADER_X_MIME_SNIFF_ACTION)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("response-mismatch")
    );

    let mut ctx_diag_reject: Context = make_ctx(
        Method::Head,
        HttpVersion::Http1_1,
        "/normal",
        Some("image/png"),
        b"<script>x</script>",
    );
    assert_eq!(engine.evaluate_request(&mut ctx_diag_reject), Err(None));
    assert!(!engine.apply_response(&mut ctx_diag_reject));
    assert_eq!(
        MimeSniffGuardPlugin::get_summary(&ctx_diag_reject)
            .unwrap()
            .get_outcome(),
        MimeSniffGuardOutcome::RejectedPolyglot
    );

    let skip_engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::NosniffHeadersOnly),
    )
    .unwrap();
    let mut ctx_skip: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    set_resp_header(&mut ctx_skip, HEADER_X_CONTENT_TYPE_OPTIONS, "custom");
    assert!(!skip_engine.apply_response(&mut ctx_skip));
    let mut ctx_skip_ci: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    set_resp_header(&mut ctx_skip_ci, "X-Content-Type-Options", "custom");
    assert!(!skip_engine.apply_response(&mut ctx_skip_ci));

    let overwrite_engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse),
    )
    .unwrap();
    let mut ctx_ow_ci: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    set_resp_header(&mut ctx_ow_ci, "X-Content-Type-Options", "old");
    assert!(overwrite_engine.apply_response(&mut ctx_ow_ci));
    let mut ctx_ow_multi: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("a".to_owned());
    dq.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = ctx_ow_multi
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), dq);
    assert!(overwrite_engine.apply_response(&mut ctx_ow_multi));
    let mut ctx_ow_single: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    set_resp_header(&mut ctx_ow_single, HEADER_X_CONTENT_TYPE_OPTIONS, "other");
    assert!(overwrite_engine.apply_response(&mut ctx_ow_single));

    let disabled_engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::Disabled),
    )
    .unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/", None, &[]);
    assert_eq!(
        disabled_engine.evaluate_request(&mut ctx_dis),
        Ok(Status::Continue)
    );
    assert!(!disabled_engine.apply_response(&mut ctx_dis));
}

#[test]
fn large_header_and_attribute_maps_and_slot_reuse() {
    let engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default()
            .with_path_rule(MimeSniffPathRule::exact("root-exact", "/"))
            .with_excluded_path("/ex-a")
            .with_excluded_prefix("/"),
    )
    .unwrap();
    let mut ctx_root_ex: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "///", None, &[]);
    assert_eq!(
        engine.evaluate_request(&mut ctx_root_ex),
        Ok(Status::Continue)
    );

    let engine2: MimeSniffGuardEngine =
        MimeSniffGuardEngine::compile(MimeSniffGuardConfig::default()).unwrap();
    let mut ctx_big: Context = make_ctx(Method::Post, HttpVersion::Http1_1, "/big", None, b"hello");
    for idx in 0..24 {
        set_req_header(ctx_big.get_mut_request(), &format!("x-hdr-{idx}"), "v");
        set_resp_header(&mut ctx_big, &format!("x-rhdr-{idx}"), "v");
        let _: Option<ArcAnySendSync> = ctx_big
            .get_mut_attributes()
            .insert(format!("attr-{idx}"), Arc::new(idx));
    }
    set_req_header(ctx_big.get_mut_request(), "Content-Type", "text/plain");
    set_resp_header(&mut ctx_big, "Content-Type", "text/plain");
    assert_eq!(MimeSniffGuardPlugin::get_summary(&ctx_big), None);
    assert_eq!(engine2.evaluate_request(&mut ctx_big), Ok(Status::Continue));
    assert!(MimeSniffGuardPlugin::get_summary(&ctx_big).is_some());
    assert_eq!(engine2.evaluate_request(&mut ctx_big), Ok(Status::Continue));
    set_req_header(ctx_big.get_mut_request(), CONTENT_TYPE, "text/plain");
    set_resp_header(&mut ctx_big, CONTENT_TYPE, "text/plain");
    ctx_big.get_mut_response().set_body(b"hello world");
    assert!(engine2.apply_response(&mut ctx_big));

    let mut ctx_no_ct_big: Context =
        make_ctx(Method::Post, HttpVersion::Http1_1, "/big2", None, b"hello");
    for idx in 0..24 {
        set_req_header(ctx_no_ct_big.get_mut_request(), &format!("x-h-{idx}"), "v");
        set_resp_header(&mut ctx_no_ct_big, &format!("x-r-{idx}"), "v");
    }
    ctx_no_ct_big.get_mut_response().set_body(b"hello");
    assert_eq!(
        engine2.evaluate_request(&mut ctx_no_ct_big),
        Ok(Status::Continue)
    );
    assert!(engine2.apply_response(&mut ctx_no_ct_big));

    let mut ctx_shared_slot: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/slot", None, &[]);
    assert_eq!(
        engine2.evaluate_request(&mut ctx_shared_slot),
        Ok(Status::Continue)
    );
    let cloned_arc: ArcAnySendSync = Arc::clone(
        ctx_shared_slot
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        engine2.evaluate_request(&mut ctx_shared_slot),
        Ok(Status::Continue)
    );
    drop(cloned_arc);
    assert!(MimeSniffGuardPlugin::get_summary(&ctx_shared_slot).is_some());

    let mut ctx_small_miss: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/small", None, &[]);
    let _: Option<ArcAnySendSync> = ctx_small_miss
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1u8));
    assert_eq!(MimeSniffGuardPlugin::get_summary(&ctx_small_miss), None);

    let mut ctx_no_ct_small: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/small2",
        None,
        b"hello",
    );
    set_req_header(ctx_no_ct_small.get_mut_request(), "host", "example.com");
    set_resp_header(&mut ctx_no_ct_small, "server", "hyperlane");
    ctx_no_ct_small.get_mut_response().set_body(b"hello");
    assert_eq!(
        engine2.evaluate_request(&mut ctx_no_ct_small),
        Ok(Status::Continue)
    );
    assert!(engine2.apply_response(&mut ctx_no_ct_small));
}

#[test]
fn plugin_singleton_and_server_hooks_end_to_end() {
    let rt: Runtime = Runtime::new().unwrap();
    rt.block_on(async {
        let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_uninit: Context = make_ctx(
            Method::Post,
            HttpVersion::Http1_1,
            "/upload",
            Some("image/png"),
            b"<script>",
        );
        if !MimeSniffGuardPlugin::is_initialized() {
            assert_eq!(
                MimeSniffGuardRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
                Some(Status::Continue)
            );
            let hook_u: MimeSniffGuardRequestHook =
                MimeSniffGuardRequestHook::new(&mut stream, &mut ctx_uninit).await;
            assert_eq!(
                hook_u.handle(&mut stream, &mut ctx_uninit).await,
                Status::Continue
            );
            assert_eq!(
                MimeSniffGuardResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
                Some(Status::Continue)
            );
            assert!(MimeSniffGuardPlugin::engine().is_none());
            assert!(MimeSniffGuardPlugin::metrics().is_none());
            let _: MimeSniffGuardEngine = MimeSniffGuardPlugin::init(
                MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse),
            )
            .unwrap();
        }
        assert!(MimeSniffGuardPlugin::is_initialized());
        assert!(MimeSniffGuardPlugin::engine().is_some());
        assert!(MimeSniffGuardPlugin::metrics().is_some());
        assert_eq!(
            MimeSniffGuardPlugin::init(MimeSniffGuardConfig::default()).err(),
            Some(MimeSniffGuardError::AlreadyInitialized)
        );

        let mut ctx_allow: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/ok", None, &[]);
        assert_eq!(
            MimeSniffGuardRequestHook::try_handle_sync(&mut stream, &mut ctx_allow),
            Some(Status::Continue)
        );
        let resp_hook: MimeSniffGuardResponseHook =
            MimeSniffGuardResponseHook::new(&mut stream, &mut ctx_allow).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx_allow).await,
            Status::Continue
        );

        let mut ctx_h2_block: Context = make_ctx(
            Method::Post,
            HttpVersion::Http2,
            "/upload",
            Some("image/png"),
            b"<script>x</script>",
        );
        assert_eq!(
            MimeSniffGuardRequestHook::try_handle_sync(&mut stream, &mut ctx_h2_block),
            Some(Status::Reject)
        );

        let mut ctx_h1_block: Context = make_ctx(
            Method::Post,
            HttpVersion::Http1_1,
            "/upload",
            Some("image/png"),
            b"<script>x</script>",
        );
        assert_eq!(
            MimeSniffGuardRequestHook::try_handle_sync(&mut stream, &mut ctx_h1_block),
            None
        );
        let hook_block: MimeSniffGuardRequestHook =
            MimeSniffGuardRequestHook::new(&mut stream, &mut ctx_h1_block).await;
        assert_eq!(
            hook_block.handle(&mut stream, &mut ctx_h1_block).await,
            Status::Reject
        );
        let mut wire_read: [u8; 256] = [0u8; 256];
        let n: usize = client.read(&mut wire_read).await.unwrap();
        assert!(wire_read[..n].starts_with(b"HTTP/1.1 415"));

        assert_eq!(
            MimeSniffGuardRequestHook::try_handle_sync(&mut stream, &mut ctx_h1_block),
            None
        );
        let hook_reuse: MimeSniffGuardRequestHook =
            MimeSniffGuardRequestHook::new(&mut stream, &mut ctx_h1_block).await;
        assert_eq!(
            hook_reuse.handle(&mut stream, &mut ctx_h1_block).await,
            Status::Reject
        );

        let mut ctx_direct_new: Context = make_ctx(
            Method::Post,
            HttpVersion::Http1_1,
            "/upload",
            Some("image/png"),
            b"<script>y</script>",
        );
        let hook_direct: MimeSniffGuardRequestHook =
            MimeSniffGuardRequestHook::new(&mut stream, &mut ctx_direct_new).await;
        assert_eq!(
            hook_direct.handle(&mut stream, &mut ctx_direct_new).await,
            Status::Reject
        );

        let mut ctx_direct_ok: Context =
            make_ctx(Method::Get, HttpVersion::Http1_1, "/ok2", None, &[]);
        let hook_ok: MimeSniffGuardRequestHook =
            MimeSniffGuardRequestHook::new(&mut stream, &mut ctx_direct_ok).await;
        assert_eq!(
            hook_ok.handle(&mut stream, &mut ctx_direct_ok).await,
            Status::Continue
        );
    });
}

#[test]
fn full_branch_coverage_for_simd_magic_headers_rules_and_slots() {
    assert_eq!(find_byte_simd(b"abc;def", b';'), Some(3));
    assert_eq!(find_byte_simd(b"0123456789abcdef;tail", b';'), Some(16));
    assert!(has_ctl_bytes(b"0123456789abc\x01ef"));
    assert!(!has_ctl_bytes(b"0123456789abcdef"));
    assert!(has_ctl_bytes(b"0123456789abcdef\x7f"));
    assert!(has_ctl_bytes(b"abc\x7f"));
    assert!(!has_binary_control_bytes_simd(b"0123456789abcdef"));
    assert!(has_binary_control_bytes_simd(b"0123456789abcdef\x01"));
    assert!(has_binary_control_bytes_simd(b"01234567\x019abcdef"));
    assert!(has_binary_control_bytes_simd(b"abc\x7f"));

    assert_eq!(
        normalize_path_pattern(""),
        Err(MimeSniffGuardError::InvalidPath(String::new()))
    );
    assert_eq!(
        normalize_path_pattern("/has space"),
        Err(MimeSniffGuardError::InvalidPath("/has space".to_owned()))
    );
    assert_eq!(
        normalize_path_pattern("/has\x01ctl"),
        Err(MimeSniffGuardError::InvalidPath("/has\x01ctl".to_owned()))
    );
    assert_eq!(normalize_runtime_path("///"), "/");
    assert!(!path_matches_prefix_segment(b"/a", b"/api/v1"));
    assert!(path_matches_prefix_segment(b"/api", b"/api"));
    assert!(!path_matches_prefix_segment(b"/apiv2", b"/api"));
    assert!(!starts_with_ascii_ci(b"<a", b"<script"));
    assert_eq!(strip_bom_and_ws(b"   \t\r\n"), b"");
    assert!(!contains_embedded_polyglot_tag(b"hello<"));

    let mut pe_valid: [u8; 80] = [0u8; 80];
    pe_valid[0] = b'M';
    pe_valid[1] = b'Z';
    pe_valid[60..64].copy_from_slice(&68u32.to_le_bytes());
    pe_valid[68..72].copy_from_slice(MAGIC_PE_NT);
    assert!(is_pe_executable_prefix(&pe_valid));
    let mut pe_bad_off: [u8; 80] = [0u8; 80];
    pe_bad_off[0] = b'M';
    pe_bad_off[1] = b'Z';
    pe_bad_off[60..64].copy_from_slice(&4096u32.to_le_bytes());
    assert!(!is_pe_executable_prefix(&pe_bad_off));
    let mut pe_bad_sig: [u8; 80] = [0u8; 80];
    pe_bad_sig[0] = b'M';
    pe_bad_sig[1] = b'Z';
    pe_bad_sig[60..64].copy_from_slice(&68u32.to_le_bytes());
    pe_bad_sig[68..72].copy_from_slice(b"NOPE");
    assert!(!is_pe_executable_prefix(&pe_bad_sig));
    assert!(!is_pe_executable_prefix(b"MZshort"));

    assert_eq!(
        detect_magic_kind(&[0x89, 0x00], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0xFF, 0x00], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(b"Gnotgif", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"Rshort", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"RXXX1234WEBP", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"RIFF1234AVI ", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"%NOTPDF", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"PK\x00\x00", 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0x1F, 0x00], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0x00, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0x7F, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0xFE, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0xCE, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0xCF, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(
        detect_magic_kind(&[0xCA, 0x01], 64),
        DetectedMimeKind::Unknown
    );
    assert_eq!(detect_magic_kind(b"M", 64), DetectedMimeKind::PlainText);
    assert_eq!(
        detect_magic_kind(b"MZplain", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"<?xml version=\"1.0\"?><root><child/></root>", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"<?xml version=\"1.0\"?><", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"<?xml version=\"1.0\"?>", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(
        detect_magic_kind(b"<custom>hello</custom>", 64),
        DetectedMimeKind::PlainText
    );
    assert_eq!(detect_magic_kind(b"   ", 64), DetectedMimeKind::PlainText);

    assert!(is_declared_svg_or_xml("application/xml"));
    assert!(is_declared_svg_or_xml("text/xml"));
    assert_eq!(
        expected_kind_for_declared_mime("image/jpeg"),
        Some(DetectedMimeKind::Jpeg)
    );
    assert_eq!(
        expected_kind_for_declared_mime("image/jpg"),
        Some(DetectedMimeKind::Jpeg)
    );
    assert_eq!(
        expected_kind_for_declared_mime("image/gif"),
        Some(DetectedMimeKind::Gif)
    );
    assert_eq!(
        expected_kind_for_declared_mime("image/webp"),
        Some(DetectedMimeKind::Webp)
    );
    assert_eq!(
        expected_kind_for_declared_mime("application/pdf"),
        Some(DetectedMimeKind::Pdf)
    );
    assert_eq!(
        expected_kind_for_declared_mime("application/zip"),
        Some(DetectedMimeKind::Zip)
    );
    assert_eq!(
        expected_kind_for_declared_mime("application/x-zip-compressed"),
        Some(DetectedMimeKind::Zip)
    );
    assert_eq!(
        expected_kind_for_declared_mime("application/gzip"),
        Some(DetectedMimeKind::Gzip)
    );
    assert_eq!(
        expected_kind_for_declared_mime("application/x-gzip"),
        Some(DetectedMimeKind::Gzip)
    );
    assert!(is_declared_passive_media("audio/mpeg"));
    assert!(is_declared_passive_media("video/mp4"));
    assert!(is_declared_passive_media("font/woff2"));
    assert!(is_declared_passive_media("application/json"));
    assert!(is_declared_passive_media("text/plain"));
    assert!(is_declared_passive_media("application/octet-stream"));

    let empty_req_h: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_request_content_type(&empty_req_h), None);
    let mut small_req_h: RequestHeaders = RequestHeaders::default();
    small_req_h.insert("x-twelve-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_request_content_type(&small_req_h), None);
    let mut big_req_h: RequestHeaders = RequestHeaders::default();
    for idx in 0..24usize {
        big_req_h.insert(format!("x-bh-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    big_req_h.insert("x-twelve-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_request_content_type(&big_req_h), None);
    big_req_h.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    assert_eq!(find_request_content_type(&big_req_h), Some("text/plain"));
    big_req_h.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["image/png".to_owned()]),
    );
    assert_eq!(find_request_content_type(&big_req_h), Some("image/png"));

    let empty_resp_h: ResponseHeaders = ResponseHeaders::default();
    assert_eq!(find_response_content_type(&empty_resp_h), None);
    let mut small_resp_h: ResponseHeaders = ResponseHeaders::default();
    small_resp_h.insert("x-twelve-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_response_content_type(&small_resp_h), None);
    let mut big_resp_h: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..24usize {
        big_resp_h.insert(format!("x-br-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    big_resp_h.insert("x-twelve-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_response_content_type(&big_resp_h), None);
    big_resp_h.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    assert_eq!(find_response_content_type(&big_resp_h), Some("text/plain"));
    big_resp_h.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["image/png".to_owned()]),
    );
    assert_eq!(find_response_content_type(&big_resp_h), Some("image/png"));

    let mut wr_hdrs: ResponseHeaders = ResponseHeaders::default();
    wr_hdrs.insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), VecDeque::new());
    wr_hdrs.insert("X-Content-Type-Options".to_owned(), VecDeque::new());
    wr_hdrs.insert(
        "X-Twenty-Two-Char-Name".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert!(write_response_header(
        &mut wr_hdrs,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        true
    ));
    let mut wr_ow_false: ResponseHeaders = ResponseHeaders::default();
    wr_ow_false.insert(
        HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(),
        VecDeque::from(["custom".to_owned()]),
    );
    assert!(write_response_header(
        &mut wr_ow_false,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        false
    ));
    let mut wr_ci_false: ResponseHeaders = ResponseHeaders::default();
    wr_ci_false.insert(
        "X-Content-Type-Options".to_owned(),
        VecDeque::from(["custom".to_owned()]),
    );
    assert!(write_response_header(
        &mut wr_ci_false,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        false
    ));

    let mut slot_ctx: Context = Context::default();
    slot_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_summary_fields_reusing_slot(
        &mut slot_ctx,
        MimeSniffGuardOutcome::Allowed,
        DetectedMimeKind::PlainText,
        "",
        false,
        false,
    );
    let wire_a: Arc<[u8]> = Arc::from(b"HTTP/1.1 415\r\n\r\n".as_slice());
    store_pending_415_reusing_slot(&mut slot_ctx, Arc::clone(&wire_a));
    let shared_p: ArcAnySendSync = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_PENDING_415_MAP_KEY)
            .unwrap(),
    );
    store_pending_415_reusing_slot(&mut slot_ctx, Arc::clone(&wire_a));
    drop(shared_p);
    slot_ctx
        .get_mut_attributes()
        .insert(ATTR_PENDING_415_MAP_KEY.to_owned(), Arc::new(1u8));
    store_pending_415_reusing_slot(&mut slot_ctx, wire_a);
    assert!(take_pending_415(&mut slot_ctx).is_some());

    let bad_rule_cfg: MimeSniffGuardConfig = MimeSniffGuardConfig::default()
        .with_path_rule(MimeSniffPathRule::exact("bad\nname", "/ok"));
    assert_eq!(
        MimeSniffGuardEngine::compile(bad_rule_cfg).err(),
        Some(MimeSniffGuardError::InvalidRuleName("bad\nname".to_owned()))
    );

    let mut many_cfg: MimeSniffGuardConfig = MimeSniffGuardConfig::default()
        .with_excluded_path("/ex-match")
        .with_excluded_prefix("/pfx-ex");
    for idx in 0..10usize {
        many_cfg = many_cfg.with_path_rule(
            MimeSniffPathRule::exact(format!("r{idx}"), format!("/rule-{idx}"))
                .with_emit_nosniff(false)
                .with_block_polyglot_uploads(idx % 2 == 0)
                .with_block_executable_uploads(idx % 3 == 0),
        );
    }
    let many_eng: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(many_cfg).unwrap();
    let mut ctx_ex_miss: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/ex-other", None, &[]);
    assert_eq!(
        many_eng.evaluate_request(&mut ctx_ex_miss),
        Ok(Status::Continue)
    );
    let mut ctx_pfx_miss: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/pfx-other", None, &[]);
    assert_eq!(
        many_eng.evaluate_request(&mut ctx_pfx_miss),
        Ok(Status::Continue)
    );
    let mut ctx_r0: Context = make_ctx(
        Method::Post,
        HttpVersion::Http2,
        "/rule-0",
        Some("image/png"),
        b"<script>x</script>",
    );
    assert_eq!(many_eng.evaluate_request(&mut ctx_r0), Err(None));
    let mut ctx_r1: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/rule-1",
        Some("image/png"),
        b"plain text body",
    );
    assert_eq!(many_eng.evaluate_request(&mut ctx_r1), Ok(Status::Continue));
    let mut ctx_r3: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/rule-3",
        Some("image/png"),
        b"<script>x</script>",
    );
    assert_eq!(many_eng.evaluate_request(&mut ctx_r3), Ok(Status::Continue));
    let mut ctx_r5: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/rule-5", None, &[]);
    assert!(!many_eng.apply_response(&mut ctx_r5));
    let mut ctx_r_miss: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/rule-99", None, &[]);
    assert_eq!(
        many_eng.evaluate_request(&mut ctx_r_miss),
        Ok(Status::Continue)
    );

    let small_exact_eng: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default()
            .with_path_rule(
                MimeSniffPathRule::exact("only", "/single-rule")
                    .with_block_executable_uploads(false)
                    .with_block_polyglot_uploads(true),
            )
            .with_path_rule(MimeSniffPathRule::prefix("pfx", "/scope")),
    )
    .unwrap();
    let mut ctx_sm_hit: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/single-rule",
        Some("application/octet-stream"),
        MAGIC_ELF,
    );
    assert_eq!(
        small_exact_eng.evaluate_request(&mut ctx_sm_hit),
        Ok(Status::Continue)
    );
    let mut ctx_sm_miss: Context = make_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/single-other",
        None,
        &[],
    );
    assert_eq!(
        small_exact_eng.evaluate_request(&mut ctx_sm_miss),
        Ok(Status::Continue)
    );

    let only_ex_path_eng: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_path("/only-ex"),
    )
    .unwrap();
    let mut ctx_oep: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/other", None, &[]);
    assert_eq!(
        only_ex_path_eng.evaluate_request(&mut ctx_oep),
        Ok(Status::Continue)
    );
    let only_ex_pfx_eng: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default().with_excluded_prefix("/only-pfx"),
    )
    .unwrap();
    let mut ctx_oepfx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/other", None, &[]);
    assert_eq!(
        only_ex_pfx_eng.evaluate_request(&mut ctx_oepfx),
        Ok(Status::Continue)
    );
    let mut ctx_svg_html: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/normal",
        Some("text/html"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    );
    assert_eq!(
        small_exact_eng.evaluate_request(&mut ctx_svg_html),
        Ok(Status::Continue)
    );
    let mut ctx_unknown_png: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/normal",
        Some("image/png"),
        &[0x01, 0x02, 0xFF, 0xFE],
    );
    assert_eq!(
        small_exact_eng.evaluate_request(&mut ctx_unknown_png),
        Ok(Status::Continue)
    );

    let mon_eng: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::from_preset(MimeSniffGuardPreset::AuditOnly),
    )
    .unwrap();
    let mut ctx_mon: Context = make_ctx(
        Method::Post,
        HttpVersion::Http1_1,
        "/up",
        Some("image/png"),
        b"<script>x</script>",
    );
    assert_eq!(mon_eng.evaluate_request(&mut ctx_mon), Ok(Status::Continue));
    assert!(!mon_eng.apply_response(&mut ctx_mon));
    let mut ctx_mon_resp_only: Context =
        make_ctx(Method::Get, HttpVersion::Http1_1, "/up", None, &[]);
    assert!(!mon_eng.apply_response(&mut ctx_mon_resp_only));
    let root_meta: PrefixFilterMeta =
        build_prefix_filter_meta([b"/".as_slice(), b"/short".as_slice(), b"/longer".as_slice()]);
    assert!(root_meta.2);
    let _eng_root_pfx: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(
        MimeSniffGuardConfig::default()
            .with_excluded_prefix("/")
            .with_excluded_prefix("/aa")
            .with_excluded_prefix("/longer-ex")
            .with_path_rule(MimeSniffPathRule::prefix("root", "/"))
            .with_path_rule(MimeSniffPathRule::prefix("short", "/bb"))
            .with_path_rule(MimeSniffPathRule::prefix("long", "/longer-rule")),
    )
    .unwrap();
    assert_eq!(expected_kind_for_declared_mime("application/xxx"), None);
    assert_eq!(expected_kind_for_declared_mime("application/xxxx"), None);
    assert_eq!(expected_kind_for_declared_mime("application/xxxxxx"), None);
    assert_eq!(
        expected_kind_for_declared_mime("application/xxxxxxxxxxxxxxxx"),
        None
    );
    assert!(!is_declared_passive_media("text"));
    assert!(!is_declared_passive_media("application/xxxx"));
    assert!(!is_declared_passive_media("application/xxx"));
    assert!(!is_declared_passive_media("invalid/type"));
    assert!(!is_declared_passive_media("message/rfc822"));
    let mut big_wr: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        big_wr.insert(format!("x-bh-{i}"), VecDeque::from(["v".to_owned()]));
    }
    big_wr.insert(
        HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(),
        VecDeque::from(["nosniff".to_owned()]),
    );
    assert!(!write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        true
    ));
    assert!(!write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        true,
        false
    ));
    big_wr.insert(
        HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(),
        VecDeque::from(["other".to_owned()]),
    );
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        false
    ));
    big_wr.insert(
        HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    );
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        true,
        true
    ));
    big_wr.remove(HEADER_X_CONTENT_TYPE_OPTIONS);
    big_wr.insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), VecDeque::new());
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        true,
        false
    ));
    big_wr.remove(HEADER_X_CONTENT_TYPE_OPTIONS);
    big_wr.insert(
        "X-Twenty-Two-Char-Name".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    big_wr.insert("X-Content-Type-Options".to_owned(), VecDeque::new());
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        true,
        false
    ));
    big_wr.remove(HEADER_X_CONTENT_TYPE_OPTIONS);
    big_wr.insert(
        "X-Content-Type-Options".to_owned(),
        VecDeque::from(["custom".to_owned()]),
    );
    assert!(!write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        true
    ));
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        false
    ));
    big_wr.remove(HEADER_X_CONTENT_TYPE_OPTIONS);
    big_wr.insert(
        "X-Content-Type-Options".to_owned(),
        VecDeque::from(["custom".to_owned()]),
    );
    assert!(write_response_header(
        &mut big_wr,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        true,
        false
    ));
    let mut small_wr_nonmatch: ResponseHeaders = ResponseHeaders::default();
    small_wr_nonmatch.insert(
        "X-Twenty-Two-Char-Name".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert!(write_response_header(
        &mut small_wr_nonmatch,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        true
    ));
    let mut small_wr_empty_ci: ResponseHeaders = ResponseHeaders::default();
    small_wr_empty_ci.insert("X-Content-Type-Options".to_owned(), VecDeque::new());
    assert!(write_response_header(
        &mut small_wr_empty_ci,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        VALUE_NOSNIFF,
        false,
        true
    ));
    let mut ctx_fin: Context = Context::default();
    assert!(MimeSniffGuardPlugin::get_summary(&ctx_fin).is_none());
    ctx_fin.set_attribute("unrelated", 1u8);
    store_summary_fields_reusing_slot(
        &mut ctx_fin,
        MimeSniffGuardOutcome::Allowed,
        DetectedMimeKind::PlainText,
        "r1",
        false,
        false,
    );
    store_summary_fields_reusing_slot(
        &mut ctx_fin,
        MimeSniffGuardOutcome::Allowed,
        DetectedMimeKind::PlainText,
        "r2",
        false,
        false,
    );
    let mut ctx_fin_wrong: Context = Context::default();
    ctx_fin_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            true,
            DetectedMimeKind::HtmlScript,
            false,
            false,
            true,
            "w1"
        ),
        MimeSniffGuardOutcome::Monitored
    );
    ctx_fin_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            true,
            DetectedMimeKind::HtmlScript,
            false,
            false,
            false,
            "w2"
        ),
        MimeSniffGuardOutcome::ResponseMimeMismatch
    );
    ctx_fin_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            false,
            DetectedMimeKind::PlainText,
            false,
            true,
            false,
            "w3"
        ),
        MimeSniffGuardOutcome::NosniffStamped
    );
    ctx_fin_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            false,
            DetectedMimeKind::PlainText,
            false,
            false,
            true,
            "w4"
        ),
        MimeSniffGuardOutcome::Monitored
    );
    ctx_fin_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            false,
            DetectedMimeKind::PlainText,
            false,
            false,
            false,
            "w5"
        ),
        MimeSniffGuardOutcome::Allowed
    );
    let shared_fin: ArcAnySendSync = Arc::clone(
        ctx_fin_wrong
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_wrong,
            false,
            DetectedMimeKind::PlainText,
            false,
            false,
            false,
            "w6"
        ),
        MimeSniffGuardOutcome::Allowed
    );
    drop(shared_fin);
    let mut ctx_fin_big: Context = Context::default();
    for i in 0..20usize {
        ctx_fin_big.set_attribute(format!("k-{i}"), i);
    }
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_big,
            false,
            DetectedMimeKind::PlainText,
            false,
            true,
            false,
            "b1"
        ),
        MimeSniffGuardOutcome::NosniffStamped
    );
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_big,
            false,
            DetectedMimeKind::PlainText,
            false,
            true,
            false,
            "b2"
        ),
        MimeSniffGuardOutcome::NosniffStamped
    );
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fin_big,
            true,
            DetectedMimeKind::HtmlScript,
            false,
            false,
            false,
            "b3"
        ),
        MimeSniffGuardOutcome::ResponseMimeMismatch
    );
    let mut ctx_fresh_mon_mis: Context = Context::default();
    assert_eq!(
        finalize_response_summary_in_place(
            &mut ctx_fresh_mon_mis,
            true,
            DetectedMimeKind::HtmlScript,
            false,
            false,
            true,
            "m1"
        ),
        MimeSniffGuardOutcome::Monitored
    );
}
