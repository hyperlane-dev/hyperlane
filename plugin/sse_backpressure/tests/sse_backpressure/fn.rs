use super::*;

fn set_req_hdr(req: &mut Request, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

fn add_req_hdr(req: &mut Request, key: &str, val: &str) {
    req.get_mut_headers()
        .entry(key.to_owned())
        .or_default()
        .push_back(val.to_owned());
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_sse_backpressure_presets_validation_and_error_display() {
    let presets: [SseBackpressurePreset; 5] = [
        SseBackpressurePreset::RealtimeFeed,
        SseBackpressurePreset::AiTokenStream,
        SseBackpressurePreset::MultiTenantSse,
        SseBackpressurePreset::HighFanoutEdge,
        SseBackpressurePreset::MonitorAudit,
    ];
    for preset in presets {
        let cfg: SseBackpressureConfig = SseBackpressureConfig::from_preset(preset);
        let engine: SseBackpressureEngine = SseBackpressureEngine::new(cfg).unwrap();
        assert_eq!(engine.active_global_streams(), 0);
        assert!(!engine.heartbeat_frame().is_empty());
        assert!(!engine.retry_directive_frame().is_empty());
        assert!(engine.heartbeat_interval_ms() > 0);
        assert!(engine.retry_directive_ms() > 0);
    }
    let mut bad_global: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_global.set_max_global_streams(0);
    let err_global: SseBackpressureError = SseBackpressureEngine::new(bad_global).err().unwrap();
    assert_eq!(err_global, SseBackpressureError::InvalidGlobalCap);
    assert!(!err_global.to_string().is_empty());
    let mut bad_key: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_key.set_max_streams_per_key(0);
    let err_key: SseBackpressureError = SseBackpressureEngine::new(bad_key).err().unwrap();
    assert_eq!(err_key, SseBackpressureError::InvalidPerKeyCap);
    assert!(!err_key.to_string().is_empty());
    let mut key_gt_global: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = key_gt_global
        .set_max_global_streams(4)
        .set_max_streams_per_key(5);
    assert_eq!(
        SseBackpressureEngine::new(key_gt_global).err().unwrap(),
        SseBackpressureError::InvalidPerKeyCap
    );
    let mut bad_q: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_q.set_queue_capacity(0);
    let err_q: SseBackpressureError = SseBackpressureEngine::new(bad_q).err().unwrap();
    assert_eq!(err_q, SseBackpressureError::InvalidQueueCapacity);
    assert!(!err_q.to_string().is_empty());
    let mut bad_wm1: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_wm1.set_high_watermark_pct(0);
    let err_wm: SseBackpressureError = SseBackpressureEngine::new(bad_wm1).err().unwrap();
    assert_eq!(err_wm, SseBackpressureError::InvalidWatermarks);
    assert!(!err_wm.to_string().is_empty());
    let mut bad_wm2: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_wm2.set_high_watermark_pct(101);
    assert_eq!(
        SseBackpressureEngine::new(bad_wm2).err().unwrap(),
        SseBackpressureError::InvalidWatermarks
    );
    let mut bad_wm3: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_wm3.set_high_watermark_pct(50).set_low_watermark_pct(50);
    assert_eq!(
        SseBackpressureEngine::new(bad_wm3).err().unwrap(),
        SseBackpressureError::InvalidWatermarks
    );
    let mut bad_hdr: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_hdr.set_tenant_header("bad header".to_owned());
    let err_hdr: SseBackpressureError = SseBackpressureEngine::new(bad_hdr).err().unwrap();
    assert!(matches!(
        err_hdr,
        SseBackpressureError::InvalidHeaderName(_)
    ));
    assert!(!err_hdr.to_string().is_empty());
    let mut empty_hdr: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = empty_hdr.set_tenant_header("   ".to_owned());
    assert!(matches!(
        SseBackpressureEngine::new(empty_hdr).err().unwrap(),
        SseBackpressureError::InvalidHeaderName(_)
    ));
    let mut bad_val: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_val.set_reject_content_type("text/plain\r\ninjected".to_owned());
    let err_val: SseBackpressureError = SseBackpressureEngine::new(bad_val).err().unwrap();
    assert!(matches!(
        err_val,
        SseBackpressureError::InvalidHeaderValue(_)
    ));
    assert!(!err_val.to_string().is_empty());
    let mut bad_hb: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_hb.set_heartbeat_comment("bad\ncomment".to_owned());
    assert!(matches!(
        SseBackpressureEngine::new(bad_hb).err().unwrap(),
        SseBackpressureError::InvalidHeaderValue(_)
    ));
    let mut bad_path: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = bad_path.set_include_paths(vec!["no-slash".to_owned()]);
    let err_path: SseBackpressureError = SseBackpressureEngine::new(bad_path).err().unwrap();
    assert!(matches!(err_path, SseBackpressureError::InvalidPathRule(_)));
    assert!(!err_path.to_string().is_empty());
    let mut bad_path_q: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_path_q.set_exclude_paths(vec!["/events?bad=1".to_owned()]);
    assert!(matches!(
        SseBackpressureEngine::new(bad_path_q).err().unwrap(),
        SseBackpressureError::InvalidPathRule(_)
    ));
    let mut bad_cidr: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_cidr.set_trusted_proxy_cidrs(vec!["not-an-ip/24".to_owned()]);
    let err_cidr: SseBackpressureError = SseBackpressureEngine::new(bad_cidr).err().unwrap();
    assert!(matches!(
        err_cidr,
        SseBackpressureError::InvalidProxyCidr(_)
    ));
    assert!(!err_cidr.to_string().is_empty());
    let mut bad_v4_pfx: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_v4_pfx.set_trusted_proxy_cidrs(vec!["10.0.0.1/33".to_owned()]);
    assert!(matches!(
        SseBackpressureEngine::new(bad_v4_pfx).err().unwrap(),
        SseBackpressureError::InvalidProxyCidr(_)
    ));
    let mut bad_v4_nan: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_v4_nan.set_trusted_proxy_cidrs(vec!["10.0.0.1/xx".to_owned()]);
    assert!(matches!(
        SseBackpressureEngine::new(bad_v4_nan).err().unwrap(),
        SseBackpressureError::InvalidProxyCidr(_)
    ));
    let mut bad_v6_pfx: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_v6_pfx.set_trusted_proxy_cidrs(vec!["2001:db8::1/129".to_owned()]);
    assert!(matches!(
        SseBackpressureEngine::new(bad_v6_pfx).err().unwrap(),
        SseBackpressureError::InvalidProxyCidr(_)
    ));
    let mut bad_v6_nan: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig =
        bad_v6_nan.set_trusted_proxy_cidrs(vec!["2001:db8::1/zz".to_owned()]);
    assert!(matches!(
        SseBackpressureEngine::new(bad_v6_nan).err().unwrap(),
        SseBackpressureError::InvalidProxyCidr(_)
    ));
    assert!(
        !SseBackpressureError::AlreadyInitialized
            .to_string()
            .is_empty()
    );
    assert_eq!(BackpressurePolicy::DropOldest.as_str(), "drop-oldest");
    assert_eq!(BackpressurePolicy::DropNewest.as_str(), "drop-newest");
    assert_eq!(
        BackpressurePolicy::CoalesceLatest.as_str(),
        "coalesce-latest"
    );
    assert_eq!(
        BackpressurePolicy::DisconnectSlow.as_str(),
        "disconnect-slow"
    );
}

#[test]
fn test_sse_backpressure_simd_scanners_and_formatting_helpers() {
    let mut dbuf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut dbuf), "0");
    assert_eq!(format_u64_stack(99, &mut dbuf), "99");
    assert_eq!(format_u64_stack(105, &mut dbuf), "105");
    assert_eq!(format_u64_stack(12_345, &mut dbuf), "12345");
    assert_eq!(format_u64_stack(1_000_000_000, &mut dbuf), "1000000000");
    let mut ipbuf: IpStackBuf = [const { MaybeUninit::uninit() }; IP_STACK_BUF_LEN];
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200)), &mut ipbuf),
        b"192.168.1.200"
    );
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 99)), &mut ipbuf),
        b"10.0.2.99"
    );
    assert_eq!(
        format_ip_stack(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x000a)),
            &mut ipbuf
        ),
        b"2001:db8:0:0:0:0:0:a"
    );
    assert_eq!(find_byte_simd(b"abc", b','), None);
    assert_eq!(find_byte_simd(b"a,c", b','), Some(1));
    assert_eq!(find_byte_simd(b"123456789012", b','), None);
    assert_eq!(find_byte_simd(b"123456,89012", b','), Some(6));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcde,", b','), Some(15));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcde,", b','),
        Some(31)
    );
    assert_eq!(find_byte_simd(b"0123456789abcdef012345", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef01234,", b','), Some(21));
    assert!(!has_ctl_bytes_simd(b"abc", false));
    assert!(has_ctl_bytes_simd(b"a\nb", false));
    assert!(has_ctl_bytes_simd(b"a\x7fb", false));
    assert!(!has_ctl_bytes_simd(b"a\tb", true));
    assert!(has_ctl_bytes_simd(b"a\tb", false));
    assert!(!has_ctl_bytes_simd(b"abcdefghijk", false));
    assert!(has_ctl_bytes_simd(b"abcdef\r\nhijk", false));
    assert!(has_ctl_bytes_simd(b"abcdef\x7fhijk", false));
    assert!(!has_ctl_bytes_simd(b"0123456789abcdef", false));
    assert!(has_ctl_bytes_simd(b"0123456789abcde\n", false));
    assert!(!has_ctl_bytes_simd(b"0123456789abcde\t", true));
    assert!(has_ctl_bytes_simd(b"0123456789abcde\t", false));
    assert!(!has_ctl_bytes_simd(
        b"0123456789abcdef0123456789abcdef",
        true
    ));
    assert!(has_ctl_bytes_simd(
        b"0123456789abcdef0123456789abc\x7fef",
        true
    ));
    assert!(!has_ctl_bytes_simd(b"0123456789abcdef01234", false));
    assert!(has_ctl_bytes_simd(b"0123456789abcdef0123\x00", false));
    assert!(!accept_value_has_event_stream(b"text/html"));
    assert!(accept_value_has_event_stream(b"text/event-stream"));
    assert!(accept_value_has_event_stream(
        b"application/json, TEXT/EVENT-STREAM;q=0.9, */*;q=0.1"
    ));
    assert!(!accept_value_has_event_stream(
        b"application/json, text/plain; charset=utf-8"
    ));
    assert_eq!(parse_u64_ascii(""), None);
    assert_eq!(parse_u64_ascii("12a"), None);
    assert_eq!(parse_u64_ascii("999999999999999999999999"), None);
    assert_eq!(parse_u64_ascii("42"), Some(42));
    assert!(!validate_last_event_id("   ", 16));
    assert!(!validate_last_event_id("01234567890123456", 16));
    assert!(!validate_last_event_id("bad\nid", 16));
    assert!(validate_last_event_id("evt-123", 0));
    assert_eq!(
        evaluate_last_event_id_resume("bad\r\nid", 64, Some(100), 10),
        (ResumeDecision::Invalid, None)
    );
    assert_eq!(
        evaluate_last_event_id_resume("95", 64, Some(100), 10),
        (ResumeDecision::Resumed, Some(95))
    );
    assert_eq!(
        evaluate_last_event_id_resume("10", 64, Some(100), 10),
        (ResumeDecision::Clamped, Some(90))
    );
    assert_eq!(
        evaluate_last_event_id_resume("opaque-cursor", 64, Some(100), 10),
        (ResumeDecision::Resumed, None)
    );
}

#[test]
fn test_sse_backpressure_dir16_trusted_proxy_and_path_scoping() {
    let cidrs: Vec<String> = vec![
        "10.0.0.0/8".to_owned(),
        "192.168.1.0/24".to_owned(),
        "192.168.1.128/25".to_owned(),
        "192.168.2.0/25".to_owned(),
        "192.168.2.128/25".to_owned(),
        "192.168.3.10".to_owned(),
        "10.1.2.3/32".to_owned(),
        "2001:db8::/32".to_owned(),
        "2001:db8:1::/48".to_owned(),
        "2001:db9::/32".to_owned(),
        "::1".to_owned(),
    ];
    let compiled: CompiledProxyCidrs = compile_proxy_cidrs(&cidrs).unwrap();
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))
    ));
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200))
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 4, 1))
    ));
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 2, 200))
    ));
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 3, 10))
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 3, 9))
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V4(Ipv4Addr::new(192, 168, 3, 11))
    ));
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V6("2001:db7::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &compiled,
        IpAddr::V6("2001:dba::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(proxy_cidr_contains(
        &compiled,
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    ));
    let zero_cidrs: CompiledProxyCidrs =
        compile_proxy_cidrs(&["0.0.0.0/0".to_owned(), "::/0".to_owned()]).unwrap();
    assert!(proxy_cidr_contains(
        &zero_cidrs,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    ));
    assert!(proxy_cidr_contains(
        &zero_cidrs,
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap())
    ));
    let empty_cidrs: CompiledProxyCidrs = compile_proxy_cidrs(&[]).unwrap();
    assert!(!proxy_cidr_contains(
        &empty_cidrs,
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    ));
    assert_eq!(
        parse_forwarded_node_ip("\"[::1]:443\""),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
    assert_eq!(
        parse_forwarded_node_ip("203.0.113.5:8080"),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    assert_eq!(parse_forwarded_node_ip("_hidden"), None);
    let mut req: Request = Request::default();
    set_req_hdr(&mut req, X_FORWARDED_FOR, "198.51.100.7, 10.0.0.5");
    assert_eq!(
        peel_client_ip(
            req.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert_eq!(
        peel_client_ip(
            req.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
    );
    let mut req_all_trusted: Request = Request::default();
    set_req_hdr(&mut req_all_trusted, X_FORWARDED_FOR, "10.0.0.2, 10.0.0.3");
    assert_eq!(
        peel_client_ip(
            req_all_trusted.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    let mut req_fwd: Request = Request::default();
    set_req_hdr(
        &mut req_fwd,
        FORWARDED,
        "for=198.51.100.9;proto=https, for=10.0.0.2",
    );
    assert_eq!(
        peel_client_ip(
            req_fwd.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    );
    let mut req_fwd_all: Request = Request::default();
    set_req_hdr(&mut req_fwd_all, FORWARDED, "for=10.0.0.9, for=10.0.0.8");
    assert_eq!(
        peel_client_ip(
            req_fwd_all.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)))
    );
    let mut req_large: Request = Request::default();
    for idx in 0..20usize {
        set_req_hdr(&mut req_large, &format!("x-pad-{idx}"), "v");
    }
    set_req_hdr(&mut req_large, FORWARDED, "proto=https");
    assert_eq!(
        peel_client_ip(
            req_large.get_headers(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &compiled
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    let scope_small: CompiledPathScope = CompiledPathScope::compile(&[
        "/".to_owned(),
        "/s".to_owned(),
        "/events".to_owned(),
        "/api/stream/*".to_owned(),
    ])
    .unwrap();
    assert!(scope_small.matches("/"));
    assert!(scope_small.matches("/s"));
    assert!(scope_small.matches("/events"));
    assert!(!scope_small.matches("/other"));
    assert!(scope_small.matches("/api/stream"));
    assert!(scope_small.matches("/api/stream/live"));
    assert!(!scope_small.matches("/api/stream2"));
    assert!(!scope_small.matches("/api/streaX"));
    assert!(!scope_small.matches("/api/str"));
    assert!(!scope_small.matches("/api/x"));
    assert!(!scope_small.matches("/api/xxream"));
    let scope_root_pfx: CompiledPathScope = CompiledPathScope::compile(&["/*".to_owned()]).unwrap();
    assert!(scope_root_pfx.matches("/anything"));
    let many_exact: Vec<String> = (0..20usize).map(|i: usize| format!("/exact-{i}")).collect();
    let scope_large: CompiledPathScope = CompiledPathScope::compile(&many_exact).unwrap();
    assert!(scope_large.matches("/exact-5"));
    assert!(!scope_large.matches("/exact-99"));
}

#[test]
fn test_sse_backpressure_queue_policies_and_watermarks() {
    assert_eq!(
        SseBackpressureQueue::new(0, 80, 50, BackpressurePolicy::DropOldest, 0)
            .err()
            .unwrap(),
        SseBackpressureError::InvalidQueueCapacity
    );
    assert_eq!(
        SseBackpressureQueue::new(4, 0, 0, BackpressurePolicy::DropOldest, 0)
            .err()
            .unwrap(),
        SseBackpressureError::InvalidWatermarks
    );
    assert_eq!(
        SseBackpressureQueue::new(4, 101, 50, BackpressurePolicy::DropOldest, 0)
            .err()
            .unwrap(),
        SseBackpressureError::InvalidWatermarks
    );
    assert_eq!(
        SseBackpressureQueue::new(4, 50, 50, BackpressurePolicy::DropOldest, 0)
            .err()
            .unwrap(),
        SseBackpressureError::InvalidWatermarks
    );
    let mut standalone: SseBackpressureQueue =
        SseBackpressureQueue::new(3, 66, 34, BackpressurePolicy::DropOldest, 2).unwrap();
    assert!(standalone.is_empty());
    assert_eq!(standalone.capacity(), 3);
    assert_eq!(standalone.watermark_state(), WatermarkState::Normal);
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(standalone.watermark_state(), WatermarkState::High);
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"3".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"4".to_vec())),
        EnqueueOutcome::DroppedOldest
    );
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"5".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert!(standalone.is_disconnected());
    assert_eq!(
        standalone.enqueue(SseQueuedEvent::new(b"6".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert_eq!(standalone.total_dropped(), 2);
    assert_eq!(standalone.dequeue().unwrap().get_payload(), b"3");
    assert_eq!(standalone.dequeue().unwrap().get_payload(), b"4");
    assert_eq!(standalone.watermark_state(), WatermarkState::Normal);
    assert_eq!(standalone.dequeue().unwrap().get_payload(), b"5");
    assert!(standalone.dequeue().is_none());
    let mut cfg_oldest: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_oldest
        .set_queue_capacity(2)
        .set_high_watermark_pct(50)
        .set_low_watermark_pct(0)
        .set_backpressure_policy(BackpressurePolicy::DropOldest)
        .set_max_consecutive_drops(2);
    let eng_oldest: SseBackpressureEngine = SseBackpressureEngine::new(cfg_oldest).unwrap();
    let mut q_old: SseBackpressureQueue = eng_oldest.create_queue();
    assert_eq!(
        q_old.enqueue(SseQueuedEvent::new(b"a".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_old.enqueue(SseQueuedEvent::new(b"b".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_old.enqueue(SseQueuedEvent::new(b"c".to_vec())),
        EnqueueOutcome::DroppedOldest
    );
    assert_eq!(
        q_old.enqueue(SseQueuedEvent::new(b"d".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert_eq!(eng_oldest.stats().get_events_dropped_oldest(), 2);
    assert_eq!(eng_oldest.stats().get_slow_consumers_disconnected(), 1);
    assert_eq!(eng_oldest.stats().get_high_watermark_events(), 1);
    let mut cfg_newest: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_newest
        .set_queue_capacity(2)
        .set_backpressure_policy(BackpressurePolicy::DropNewest)
        .set_max_consecutive_drops(2);
    let eng_newest: SseBackpressureEngine = SseBackpressureEngine::new(cfg_newest).unwrap();
    let mut q_new: SseBackpressureQueue = eng_newest.create_queue();
    assert_eq!(
        q_new.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_new.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_new.enqueue(SseQueuedEvent::new(b"3".to_vec())),
        EnqueueOutcome::DroppedNewest
    );
    assert_eq!(
        q_new.enqueue(SseQueuedEvent::new(b"4".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert_eq!(eng_newest.stats().get_events_dropped_newest(), 2);
    let mut cfg_coal: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_coal
        .set_queue_capacity(2)
        .set_backpressure_policy(BackpressurePolicy::CoalesceLatest)
        .set_max_consecutive_drops(3);
    let eng_coal: SseBackpressureEngine = SseBackpressureEngine::new(cfg_coal).unwrap();
    let mut q_coal: SseBackpressureQueue = eng_coal.create_queue();
    assert_eq!(
        q_coal.enqueue(SseQueuedEvent::with_coalesce_key("btc", b"100".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_coal.enqueue(SseQueuedEvent::with_coalesce_key("eth", b"10".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_coal.enqueue(SseQueuedEvent::with_coalesce_key("btc", b"105".to_vec())),
        EnqueueOutcome::CoalescedLatest
    );
    assert_eq!(
        q_coal.enqueue(SseQueuedEvent::with_coalesce_key("sol", b"20".to_vec())),
        EnqueueOutcome::CoalescedLatest
    );
    assert_eq!(
        q_coal.enqueue(SseQueuedEvent::new(b"tail".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert_eq!(q_coal.len(), 2);
    assert_eq!(q_coal.dequeue().unwrap().get_payload(), b"105");
    assert_eq!(q_coal.dequeue().unwrap().get_payload(), b"tail");
    assert_eq!(eng_coal.stats().get_events_coalesced(), 3);
    let mut cfg_disc: SseBackpressureConfig = SseBackpressureConfig::ai_token_stream();
    let _: &mut SseBackpressureConfig = cfg_disc.set_queue_capacity(1);
    let eng_disc: SseBackpressureEngine = SseBackpressureEngine::new(cfg_disc).unwrap();
    let mut q_disc: SseBackpressureQueue = eng_disc.create_queue();
    assert_eq!(
        q_disc.enqueue(SseQueuedEvent::new(b"tok1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_disc.enqueue(SseQueuedEvent::new(b"tok2".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    assert_eq!(eng_disc.stats().get_slow_consumers_disconnected(), 1);
}

#[test]
fn test_sse_backpressure_admission_keys_slots_and_responses() {
    let mut cfg_disabled: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_disabled.set_enabled(false);
    let eng_dis: SseBackpressureEngine = SseBackpressureEngine::new(cfg_disabled).unwrap();
    let mut ctx_dis: Context = Context::default();
    assert_eq!(
        eng_dis.evaluate_request(&mut ctx_dis, None),
        SseAdmissionDecision::BypassDisabled
    );
    eng_dis.apply_response(&mut ctx_dis);
    let mut cfg: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg
        .set_max_global_streams(3)
        .set_max_streams_per_key(2)
        .set_include_paths(vec!["/events/*".to_owned()])
        .set_exclude_paths(vec!["/events/health".to_owned()])
        .set_max_replay_window(10);
    let engine: SseBackpressureEngine = SseBackpressureEngine::new(cfg).unwrap();
    let (res_c, cur_c): (ResumeDecision, Option<u64>) = engine.evaluate_resume("1", Some(100));
    assert_eq!(res_c, ResumeDecision::Clamped);
    assert_eq!(cur_c, Some(90));
    let (res_ok, cur_ok): (ResumeDecision, Option<u64>) = engine.evaluate_resume("98", Some(100));
    assert_eq!(res_ok, ResumeDecision::Resumed);
    assert_eq!(cur_ok, Some(98));
    let (res_bad, _): (ResumeDecision, Option<u64>) = engine.evaluate_resume("x\ny", Some(100));
    assert_eq!(res_bad, ResumeDecision::Invalid);
    let mut ctx_path: Context = Context::default();
    ctx_path.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        engine.evaluate_request(&mut ctx_path, None),
        SseAdmissionDecision::BypassPath
    );
    let mut ctx_excl: Context = Context::default();
    ctx_excl
        .get_mut_request()
        .set_path("/events/health".to_owned());
    assert_eq!(
        engine.evaluate_request(&mut ctx_excl, None),
        SseAdmissionDecision::BypassPath
    );
    let mut ctx_non_sse: Context = Context::default();
    ctx_non_sse
        .get_mut_request()
        .set_path("/events/live".to_owned());
    set_req_hdr(ctx_non_sse.get_mut_request(), ACCEPT, "application/json");
    assert_eq!(
        engine.evaluate_request(&mut ctx_non_sse, None),
        SseAdmissionDecision::BypassNonSse
    );
    let ip1: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    let ip2: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
    let mut c1: Context = Context::default();
    c1.set_attribute("unrelated", "1".to_owned());
    c1.get_mut_request().set_path("/events/live".to_owned());
    set_req_hdr(c1.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c1.get_mut_request(), HEADER_LAST_EVENT_ID, "42");
    assert_eq!(
        engine.evaluate_request(&mut c1, ip1),
        SseAdmissionDecision::Admitted
    );
    let s1: SseBackpressureSummary = SseBackpressurePlugin::summary(&c1).unwrap();
    assert_eq!(s1.get_decision(), SseAdmissionDecision::Admitted);
    assert_eq!(s1.get_resume_decision(), ResumeDecision::Resumed);
    assert_eq!(s1.get_active_key_streams(), 1);
    let p1: SseStreamPermit = SseBackpressurePlugin::permit(&c1).unwrap();
    assert!(!p1.is_released());
    engine.apply_response(&mut c1);
    assert_eq!(
        c1.get_response()
            .get_headers()
            .get(HEADER_X_ACCEL_BUFFERING)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(VALUE_ACCEL_BUFFERING_NO)
    );
    assert_eq!(
        c1.get_response()
            .get_headers()
            .get(CACHE_CONTROL)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(VALUE_SSE_CACHE_CONTROL)
    );
    let mut c2: Context = Context::default();
    c2.get_mut_request().set_path("/events/live".to_owned());
    set_req_hdr(c2.get_mut_request(), ACCEPT, "text/event-stream");
    c2.get_mut_response()
        .set_header("x-unrelated", "keep")
        .set_header(HEADER_X_ACCEL_BUFFERING, "yes");
    let _: Option<VecDeque<String>> = c2
        .get_mut_response()
        .get_mut_headers()
        .insert(CACHE_CONTROL.to_owned(), VecDeque::new());
    assert_eq!(
        engine.evaluate_request(&mut c2, ip1),
        SseAdmissionDecision::Admitted
    );
    engine.apply_response(&mut c2);
    assert_eq!(
        c2.get_response()
            .get_headers()
            .get(HEADER_X_ACCEL_BUFFERING)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(VALUE_ACCEL_BUFFERING_NO)
    );
    assert_eq!(
        c2.get_response()
            .get_headers()
            .get(CACHE_CONTROL)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(VALUE_SSE_CACHE_CONTROL)
    );
    let mut c3: Context = Context::default();
    c3.get_mut_request().set_path("/events/live".to_owned());
    set_req_hdr(c3.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut c3, ip1),
        SseAdmissionDecision::RejectedPerKeyCap
    );
    let mut c4: Context = Context::default();
    c4.get_mut_request().set_path("/events/live".to_owned());
    set_req_hdr(c4.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut c4, ip2),
        SseAdmissionDecision::Admitted
    );
    let mut c5: Context = Context::default();
    c5.get_mut_request().set_path("/events/live".to_owned());
    set_req_hdr(c5.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut c5, ip2),
        SseAdmissionDecision::RejectedGlobalCap
    );
    let mut c_bad_lei: Context = Context::default();
    c_bad_lei
        .get_mut_request()
        .set_path("/events/live".to_owned());
    set_req_hdr(c_bad_lei.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(
        c_bad_lei.get_mut_request(),
        HEADER_LAST_EVENT_ID,
        "bad\r\nval",
    );
    assert_eq!(
        engine.evaluate_request(&mut c_bad_lei, ip2),
        SseAdmissionDecision::RejectedInvalidResume
    );
    p1.release();
    p1.release();
    assert!(p1.is_released());
    c1.clear_attribute();
    c2.clear_attribute();
    c4.clear_attribute();
    assert_eq!(engine.active_global_streams(), 0);
    let snap: SseBackpressureStatsSnapshot = engine.stats();
    assert_eq!(snap.get_admitted_streams(), 3);
    assert_eq!(snap.get_rejected_per_key(), 1);
    assert_eq!(snap.get_rejected_global(), 1);
    assert_eq!(snap.get_rejected_invalid_resume(), 1);
    assert_eq!(snap.get_responses_stamped(), 2);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
    let mut hold_ctx: Context = Context::default();
    hold_ctx
        .get_mut_request()
        .set_path("/events/live".to_owned());
    set_req_hdr(hold_ctx.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut hold_ctx, ip1),
        SseAdmissionDecision::Admitted
    );
    let mut keep_ctx: Context = Context::default();
    keep_ctx.set_attribute("other", "v".to_owned());
    keep_ctx
        .get_mut_request()
        .set_path("/events/live".to_owned());
    set_req_hdr(keep_ctx.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut keep_ctx, ip1),
        SseAdmissionDecision::Admitted
    );
    let held_keep_permit: Option<SseStreamPermit> = SseBackpressurePlugin::permit(&keep_ctx);
    assert!(held_keep_permit.is_some());
    assert_eq!(
        engine.evaluate_request(&mut keep_ctx, ip1),
        SseAdmissionDecision::RejectedPerKeyCap
    );
    let shared_sum_clone: ArcAnySendSync =
        Arc::clone(keep_ctx.get_attributes().get(ATTR_SUMMARY_MAP_KEY).unwrap());
    let shared_st_clone: ArcAnySendSync =
        Arc::clone(keep_ctx.get_attributes().get(ATTR_STATE_MAP_KEY).unwrap());
    assert_eq!(
        engine.evaluate_request(&mut keep_ctx, ip1),
        SseAdmissionDecision::RejectedPerKeyCap
    );
    let _: Option<SseBackpressureReqState> = take_req_state_in_place(&mut keep_ctx);
    drop(shared_sum_clone);
    drop(shared_st_clone);
    drop(held_keep_permit);
    hold_ctx.clear_attribute();
    keep_ctx.clear_attribute();
    let mut large_ctx: Context = Context::default();
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
        set_req_hdr(large_ctx.get_mut_request(), &format!("x-h-{idx}"), "v");
        large_ctx
            .get_mut_response()
            .set_header(format!("x-rh-{idx}"), "v");
    }
    large_ctx
        .get_mut_request()
        .set_path("/events/live".to_owned());
    set_req_hdr(large_ctx.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        engine.evaluate_request(&mut large_ctx, ip1),
        SseAdmissionDecision::Admitted
    );
    assert!(SseBackpressurePlugin::summary(&large_ctx).is_some());
    let held_large_p1: Option<SseStreamPermit> = SseBackpressurePlugin::permit(&large_ctx);
    assert!(held_large_p1.is_some());
    let shared_large_sum: ArcAnySendSync = Arc::clone(
        large_ctx
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    let shared_large_st: ArcAnySendSync =
        Arc::clone(large_ctx.get_attributes().get(ATTR_STATE_MAP_KEY).unwrap());
    assert_eq!(
        engine.evaluate_request(&mut large_ctx, ip1),
        SseAdmissionDecision::Admitted
    );
    let held_large_p2: Option<SseStreamPermit> = SseBackpressurePlugin::permit(&large_ctx);
    assert!(held_large_p2.is_some());
    drop(shared_large_sum);
    drop(shared_large_st);
    assert_eq!(
        engine.evaluate_request(&mut large_ctx, ip1),
        SseAdmissionDecision::RejectedPerKeyCap
    );
    engine.apply_response(&mut large_ctx);
    drop(held_large_p1);
    drop(held_large_p2);
    large_ctx.clear_attribute();
    let mut empty_ctx: Context = Context::default();
    assert!(SseBackpressurePlugin::summary(&empty_ctx).is_none());
    engine.apply_response(&mut empty_ctx);
    empty_ctx.set_attribute("other", "1".to_owned());
    assert!(SseBackpressurePlugin::summary(&empty_ctx).is_none());
    engine.apply_response(&mut empty_ctx);
}

#[test]
fn test_sse_backpressure_partition_keys_monitor_and_framing_options() {
    let modes: [SsePartitionKey; 5] = [
        SsePartitionKey::ClientIp,
        SsePartitionKey::TenantHeader,
        SsePartitionKey::TopicPath,
        SsePartitionKey::ClientAndTopic,
        SsePartitionKey::TenantAndTopic,
    ];
    for mode in modes {
        let mut cfg: SseBackpressureConfig = SseBackpressureConfig::default();
        let _: &mut SseBackpressureConfig = cfg
            .set_partition_key(mode)
            .set_require_accept_event_stream(false)
            .set_heartbeat_interval_ms(0)
            .set_retry_directive_ms(0)
            .set_stamp_anti_buffering_headers(false)
            .set_emit_diagnostic_headers(false);
        let eng: SseBackpressureEngine = SseBackpressureEngine::new(cfg).unwrap();
        assert!(eng.heartbeat_frame().is_empty());
        assert!(eng.retry_directive_frame().is_empty());
        let mut ctx: Context = Context::default();
        ctx.get_mut_request().set_path("/feed/alpha".to_owned());
        set_req_hdr(ctx.get_mut_request(), DEFAULT_TENANT_HEADER, "acme");
        assert_eq!(
            eng.evaluate_request(&mut ctx, None),
            SseAdmissionDecision::Admitted
        );
        eng.apply_response(&mut ctx);
        ctx.clear_attribute();
        let mut ctx_no_tenant: Context = Context::default();
        let long_path: String = format!("/{}", "a".repeat(200));
        ctx_no_tenant.get_mut_request().set_path(long_path);
        assert_eq!(
            eng.evaluate_request(
                &mut ctx_no_tenant,
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
            ),
            SseAdmissionDecision::Admitted
        );
        ctx_no_tenant.clear_attribute();
    }
    let mut mon_cfg: SseBackpressureConfig = SseBackpressureConfig::monitor_audit();
    let _: &mut SseBackpressureConfig =
        mon_cfg.set_max_global_streams(1).set_max_streams_per_key(1);
    let mon_eng: SseBackpressureEngine = SseBackpressureEngine::new(mon_cfg).unwrap();
    let mut m1: Context = Context::default();
    m1.get_mut_request().set_path("/sse".to_owned());
    set_req_hdr(m1.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        mon_eng.evaluate_request(&mut m1, None),
        SseAdmissionDecision::Admitted
    );
    let mut m2: Context = Context::default();
    m2.get_mut_request().set_path("/sse".to_owned());
    set_req_hdr(m2.get_mut_request(), ACCEPT, "text/event-stream");
    assert_eq!(
        mon_eng.evaluate_request(&mut m2, None),
        SseAdmissionDecision::MonitorObserved
    );
    let mut m_bad: Context = Context::default();
    m_bad.get_mut_request().set_path("/sse".to_owned());
    set_req_hdr(m_bad.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(m_bad.get_mut_request(), HEADER_LAST_EVENT_ID, "bad\nid");
    assert_eq!(
        mon_eng.evaluate_request(&mut m_bad, None),
        SseAdmissionDecision::MonitorObserved
    );
    assert_eq!(mon_eng.stats().get_monitor_only_observed(), 2);
    m1.clear_attribute();
    let mut non_strict: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = non_strict.set_strict_last_event_id(false);
    let ns_eng: SseBackpressureEngine = SseBackpressureEngine::new(non_strict).unwrap();
    let mut ns_ctx: Context = Context::default();
    ns_ctx.get_mut_request().set_path("/sse".to_owned());
    add_req_hdr(ns_ctx.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(ns_ctx.get_mut_request(), HEADER_LAST_EVENT_ID, "bad\nid");
    assert_eq!(
        ns_eng.evaluate_request(&mut ns_ctx, None),
        SseAdmissionDecision::Admitted
    );
    ns_ctx.clear_attribute();
}

#[tokio::test]
async fn test_sse_backpressure_hooks_frozen_wire_and_h2_fallback() {
    let (mut stream, mut client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = Context::default();
    assert!(!SseBackpressurePlugin::is_initialized());
    assert!(SseBackpressurePlugin::stats().is_none());
    assert_eq!(
        SseBackpressureRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_h0: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_h0.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        SseBackpressureResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_h0: SseBackpressureResponseHook =
        SseBackpressureResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_h0.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let mut cfg: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg
        .set_max_global_streams(2)
        .set_max_streams_per_key(1)
        .set_partition_key(SsePartitionKey::TenantHeader);
    let engine: SseBackpressureEngine = SseBackpressurePlugin::init(cfg.clone()).unwrap();
    assert!(SseBackpressurePlugin::is_initialized());
    assert!(SseBackpressurePlugin::stats().is_some());
    assert_eq!(
        SseBackpressurePlugin::init(cfg).err().unwrap(),
        SseBackpressureError::AlreadyInitialized
    );
    let mut c_ok: Context = Context::default();
    c_ok.get_mut_request().set_path("/events".to_owned());
    set_req_hdr(c_ok.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_ok.get_mut_request(), DEFAULT_TENANT_HEADER, "t1");
    assert_eq!(
        SseBackpressureRequestHook::try_handle_sync(&mut stream, &mut c_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        SseBackpressureResponseHook::try_handle_sync(&mut stream, &mut c_ok),
        Some(Status::Continue)
    );
    let resp_h1: SseBackpressureResponseHook =
        SseBackpressureResponseHook::new(&mut stream, &mut c_ok).await;
    assert_eq!(
        resp_h1.handle(&mut stream, &mut c_ok).await,
        Status::Continue
    );
    let mut ctx_idle_handle: Context = Context::default();
    ctx_idle_handle
        .get_mut_request()
        .set_path("/other".to_owned());
    store_sse_context_slots(
        &mut ctx_idle_handle,
        SseBackpressureSummary::default(),
        SseBackpressureReqState::default(),
    );
    assert_eq!(
        SseBackpressureRequestHook::handle(
            SseBackpressureRequestHook,
            &mut stream,
            &mut ctx_idle_handle,
        )
        .await,
        Status::Continue
    );
    let mut c_429: Context = Context::default();
    c_429.get_mut_request().set_path("/events".to_owned());
    c_429.get_mut_request().set_version(HttpVersion::Http1_1);
    set_req_hdr(c_429.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_429.get_mut_request(), DEFAULT_TENANT_HEADER, "t1");
    assert_eq!(
        SseBackpressureRequestHook::try_handle_sync(&mut stream, &mut c_429),
        None
    );
    let req_h429: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut c_429).await;
    assert_eq!(
        req_h429.handle(&mut stream, &mut c_429).await,
        Status::Reject
    );
    let mut buf: [u8; 512] = [0u8; 512];
    let n: usize = client.read(&mut buf).await.unwrap();
    let txt429: &str = from_utf8(&buf[..n]).unwrap();
    assert!(txt429.starts_with("HTTP/1.1 429 Too Many Requests"));
    assert!(txt429.contains(DEFAULT_PER_KEY_REJECT_BODY));
    let mut c_429_head: Context = Context::default();
    c_429_head.get_mut_request().set_method(Method::Head);
    c_429_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    c_429_head.get_mut_request().set_path("/events".to_owned());
    set_req_hdr(c_429_head.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_429_head.get_mut_request(), DEFAULT_TENANT_HEADER, "t1");
    let req_h429_head: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut c_429_head).await;
    assert_eq!(
        req_h429_head.handle(&mut stream, &mut c_429_head).await,
        Status::Reject
    );
    let n_head: usize = client.read(&mut buf).await.unwrap();
    let txt_head: &str = from_utf8(&buf[..n_head]).unwrap();
    assert!(txt_head.starts_with("HTTP/1.1 429 Too Many Requests"));
    assert!(!txt_head.contains(DEFAULT_PER_KEY_REJECT_BODY));
    let mut c_t2: Context = Context::default();
    c_t2.get_mut_request().set_path("/events".to_owned());
    set_req_hdr(c_t2.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_t2.get_mut_request(), DEFAULT_TENANT_HEADER, "t2");
    let req_ht2: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut c_t2).await;
    assert_eq!(
        req_ht2.handle(&mut stream, &mut c_t2).await,
        Status::Continue
    );
    let mut c_503: Context = Context::default();
    c_503.get_mut_request().set_path("/events".to_owned());
    c_503.get_mut_request().set_version(HttpVersion::Http1_1);
    set_req_hdr(c_503.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_503.get_mut_request(), DEFAULT_TENANT_HEADER, "t3");
    let req_h503: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut c_503).await;
    assert_eq!(
        req_h503.handle(&mut stream, &mut c_503).await,
        Status::Reject
    );
    let n503: usize = client.read(&mut buf).await.unwrap();
    let txt503: &str = from_utf8(&buf[..n503]).unwrap();
    assert!(txt503.starts_with("HTTP/1.1 503 Service Unavailable"));
    let mut c_503_head: Context = Context::default();
    c_503_head.get_mut_request().set_method(Method::Head);
    c_503_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    c_503_head.get_mut_request().set_path("/events".to_owned());
    set_req_hdr(c_503_head.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_503_head.get_mut_request(), DEFAULT_TENANT_HEADER, "t3");
    engine
        .write_rejection(
            &mut stream,
            &mut c_503_head,
            PendingRejectionKind::GlobalCap,
        )
        .await;
    let n503h: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n503h])
            .unwrap()
            .starts_with("HTTP/1.1 503 Service Unavailable")
    );
    let mut c_400: Context = Context::default();
    c_400.get_mut_request().set_path("/events".to_owned());
    c_400.get_mut_request().set_version(HttpVersion::Http1_1);
    set_req_hdr(c_400.get_mut_request(), ACCEPT, "text/event-stream");
    set_req_hdr(c_400.get_mut_request(), HEADER_LAST_EVENT_ID, "bad\nline");
    let req_h400: SseBackpressureRequestHook =
        SseBackpressureRequestHook::new(&mut stream, &mut c_400).await;
    assert_eq!(
        req_h400.handle(&mut stream, &mut c_400).await,
        Status::Reject
    );
    let n400: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n400])
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request")
    );
    let mut c_400_head: Context = Context::default();
    c_400_head.get_mut_request().set_method(Method::Head);
    c_400_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    engine
        .write_rejection(
            &mut stream,
            &mut c_400_head,
            PendingRejectionKind::InvalidResume,
        )
        .await;
    let n400h: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n400h])
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request")
    );
    let mut c_h2_429: Context = Context::default();
    c_h2_429.get_mut_request().set_version(HttpVersion::Http2);
    engine
        .write_rejection(&mut stream, &mut c_h2_429, PendingRejectionKind::PerKeyCap)
        .await;
    assert_eq!(
        c_h2_429.get_response().get_status_code(),
        STATUS_TOO_MANY_REQUESTS
    );
    let mut c_h2_503_head: Context = Context::default();
    c_h2_503_head.get_mut_request().set_method(Method::Head);
    c_h2_503_head
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    engine
        .write_rejection(
            &mut stream,
            &mut c_h2_503_head,
            PendingRejectionKind::GlobalCap,
        )
        .await;
    assert_eq!(
        c_h2_503_head.get_response().get_status_code(),
        STATUS_SERVICE_UNAVAILABLE
    );
    assert!(c_h2_503_head.get_response().get_body().is_empty());
    let mut c_h2_400: Context = Context::default();
    c_h2_400.get_mut_request().set_version(HttpVersion::Http2);
    engine
        .write_rejection(
            &mut stream,
            &mut c_h2_400,
            PendingRejectionKind::InvalidResume,
        )
        .await;
    assert_eq!(
        c_h2_400.get_response().get_status_code(),
        STATUS_BAD_REQUEST
    );
    c_ok.clear_attribute();
    c_t2.clear_attribute();
    assert_eq!(engine.active_global_streams(), 0);
}

#[tokio::test]
async fn test_sse_backpressure_full_branch_closure() {
    assert!(has_ctl_bytes_simd(b"a\tb", false));
    assert!(has_ctl_bytes_simd(b"a\x7fb", true));
    assert!(!accept_value_has_event_stream(b"xext/event-stream"));
    assert!(!accept_value_has_event_stream(b"text/event-streaX"));
    assert_eq!(
        evaluate_last_event_id_resume("42", 64, Some(100), 0),
        (ResumeDecision::Resumed, Some(42))
    );
    assert!(validate_header_value("   ", true).is_err());
    assert!(validate_header_value("bad\r\n", true).is_err());
    assert!(parse_path_rule("").is_err());
    assert!(parse_path_rule("no-slash").is_err());
    assert!(parse_path_rule("/bad space").is_err());
    assert!(parse_path_rule("/bad\x7fdel").is_err());
    assert!(parse_path_rule("/bad?q=1").is_err());
    assert!(parse_path_rule("/bad#frag").is_err());
    assert!(!path_matches_non_root_prefix(b"/a", b"/abc/def"));
    let cidrs_overlap: CompiledProxyCidrs = compile_proxy_cidrs(&[
        "10.0.1.0/24".to_owned(),
        "10.0.0.0/16".to_owned(),
        "10.1.2.0/24".to_owned(),
        "10.1.0.0/24".to_owned(),
    ])
    .unwrap();
    assert!(proxy_cidr_contains(
        &cidrs_overlap,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))
    ));
    assert!(proxy_cidr_contains(
        &cidrs_overlap,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5))
    ));
    let mut req_peel: Request = Request::default();
    set_req_hdr(&mut req_peel, "x-other", "1");
    set_req_hdr(&mut req_peel, X_FORWARDED_FOR, "not-an-ip");
    set_req_hdr(&mut req_peel, FORWARDED, "for=;for=bad;proto=https");
    let trusted_peer: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)));
    assert_eq!(
        peel_client_ip(req_peel.get_headers(), trusted_peer, &cidrs_overlap),
        trusted_peer
    );
    set_req_hdr(&mut req_peel, FORWARDED, "for=10.0.1.2");
    assert_eq!(
        peel_client_ip(req_peel.get_headers(), trusted_peer, &cidrs_overlap),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)))
    );
    let mut req_no_fwd: Request = Request::default();
    set_req_hdr(&mut req_no_fwd, "x-other", "1");
    assert_eq!(
        peel_client_ip(req_no_fwd.get_headers(), trusted_peer, &cidrs_overlap),
        trusted_peer
    );
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        set_req_hdr(&mut large_req, &format!("x-h-{i}"), "v");
    }
    set_req_hdr(&mut large_req, ACCEPT, "text/event-stream");
    set_req_hdr(&mut large_req, HEADER_LAST_EVENT_ID, "9");
    set_req_hdr(&mut large_req, "x-tenant-id", "t1");
    let (acc_v, lei_v, ten_v): (Option<&VecDeque<String>>, Option<&str>, Option<&str>) =
        scan_sse_request_headers(large_req.get_headers(), Some("x-tenant-id"));
    assert!(acc_v.is_some());
    assert_eq!(lei_v, Some("9"));
    assert_eq!(ten_v, Some("t1"));
    let mut ctx_perm: Context = Context::default();
    let mut cfg_p: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_p
        .set_max_global_streams(4)
        .set_max_streams_per_key(4)
        .set_require_accept_event_stream(false);
    let eng_p: SseBackpressureEngine = SseBackpressureEngine::new(cfg_p).unwrap();
    let p1: SseStreamPermit = match SseBackpressureEngineInner::try_admit_stream(
        &eng_p.inner,
        hash_partition_key(b"k1"),
        b"k1",
    ) {
        Ok((p, _, _)) => p,
        Err(_) => panic!("expected permit"),
    };
    let p2: SseStreamPermit = match SseBackpressureEngineInner::try_admit_stream(
        &eng_p.inner,
        hash_partition_key(b"k2"),
        b"k2",
    ) {
        Ok((p, _, _)) => p,
        Err(_) => panic!("expected permit"),
    };
    store_stream_permit_in_place(&mut ctx_perm, p1);
    store_stream_permit_in_place(&mut ctx_perm, p2);
    ctx_perm.clear_attribute();
    eng_p
        .inner
        .active_global_streams
        .fetch_add(2, Ordering::AcqRel);
    eng_p.inner.release_stream_slot(999_999u64, b"missing");
    let h_col: u64 = hash_partition_key(b"col-a");
    let p_col: SseStreamPermit =
        match SseBackpressureEngineInner::try_admit_stream(&eng_p.inner, h_col, b"col-a") {
            Ok((p, _, _)) => p,
            Err(_) => panic!("expected permit"),
        };
    eng_p.inner.release_stream_slot(h_col, b"col-b");
    drop(p_col);
    let sat_counter: AtomicUsize = AtomicUsize::new(1);
    assert_eq!(try_increment_bounded_from(&sat_counter, 1, 0), None);
    let mut resp_up: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_up
        .get_mut_headers()
        .insert("x-slot".to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp_up, "x-slot", "v1");
    upsert_response_header_fast(&mut resp_up, "x-slot", "v1");
    upsert_response_header_fast(&mut resp_up, "x-slot", "v2");
    let mut resp_large: Response = Response::default();
    for i in 0..20usize {
        resp_large.set_header(format!("x-r-{i}"), "1");
    }
    upsert_response_header_fast(&mut resp_large, "x-slot", "v1");
    let mut r_empty_none: Response = Response::default();
    stamp_sse_response_headers(
        &mut r_empty_none,
        false,
        false,
        BackpressurePolicy::DropOldest,
        "",
        "",
        1,
    );
    assert!(r_empty_none.get_headers().is_empty());
    let mut r_empty_diag_no_hb: Response = Response::default();
    stamp_sse_response_headers(
        &mut r_empty_diag_no_hb,
        false,
        true,
        BackpressurePolicy::DropOldest,
        "",
        "",
        1,
    );
    assert!(r_empty_diag_no_hb.has_header(HEADER_SSE_BACKPRESSURE_POLICY));
    let mut r_nonempty_none: Response = Response::default();
    r_nonempty_none.set_header("x-pre", "1");
    stamp_sse_response_headers(
        &mut r_nonempty_none,
        false,
        false,
        BackpressurePolicy::DropOldest,
        "",
        "",
        1,
    );
    let mut r_nonempty_diag_no_hb: Response = Response::default();
    r_nonempty_diag_no_hb.set_header("x-pre", "1");
    stamp_sse_response_headers(
        &mut r_nonempty_diag_no_hb,
        false,
        true,
        BackpressurePolicy::DropOldest,
        "",
        "",
        1,
    );
    let mut q_dn: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::DropNewest, 1).unwrap();
    assert_eq!(
        q_dn.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_dn.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    let mut q_dn_zero: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::DropNewest, 0).unwrap();
    assert_eq!(
        q_dn_zero.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_dn_zero.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::DroppedNewest
    );
    let mut q_co: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::CoalesceLatest, 1).unwrap();
    assert_eq!(
        q_co.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_co.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    let mut q_co_zero: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::CoalesceLatest, 0).unwrap();
    assert_eq!(
        q_co_zero.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_co_zero.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::CoalescedLatest
    );
    let mut q_do_zero: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::DropOldest, 0).unwrap();
    assert_eq!(
        q_do_zero.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_do_zero.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::DroppedOldest
    );
    let mut q_disc_standalone: SseBackpressureQueue =
        SseBackpressureQueue::new(1, 100, 0, BackpressurePolicy::DisconnectSlow, 0).unwrap();
    assert_eq!(
        q_disc_standalone.enqueue(SseQueuedEvent::new(b"1".to_vec())),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        q_disc_standalone.enqueue(SseQueuedEvent::new(b"2".to_vec())),
        EnqueueOutcome::DisconnectSlow
    );
    let scope_multi: CompiledPathScope = CompiledPathScope::compile(&[
        "/".to_owned(),
        "/events/alpha".to_owned(),
        "/events/live/*".to_owned(),
        "/ev1/*".to_owned(),
        "/ev2/*".to_owned(),
    ])
    .unwrap();
    assert!(scope_multi.matches("/"));
    assert!(!scope_multi.matches("/x"));
    assert!(scope_multi.matches("/events/alpha"));
    assert!(!scope_multi.matches("/events/bravo"));
    assert!(scope_multi.matches("/events/live/1"));
    assert!(scope_multi.matches("/ev1/1"));
    assert!(scope_multi.matches("/ev2/1"));
    assert!(!scope_multi.matches("/zzz"));
    let mut cfg_diag_only: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_diag_only
        .set_require_accept_event_stream(false)
        .set_stamp_anti_buffering_headers(false)
        .set_emit_diagnostic_headers(true);
    let eng_diag_only: SseBackpressureEngine = SseBackpressureEngine::new(cfg_diag_only).unwrap();
    let mut ctx_diag_only: Context = Context::default();
    ctx_diag_only
        .get_mut_request()
        .set_path("/events".to_owned());
    assert_eq!(
        eng_diag_only.evaluate_request(&mut ctx_diag_only, None),
        SseAdmissionDecision::Admitted
    );
    eng_diag_only.apply_response(&mut ctx_diag_only);
    assert!(
        ctx_diag_only
            .get_response()
            .has_header(HEADER_SSE_BACKPRESSURE_POLICY)
    );
    ctx_diag_only.clear_attribute();
    let mut ctx_shared_take: Context = Context::default();
    store_sse_context_slots(
        &mut ctx_shared_take,
        SseBackpressureSummary::default(),
        SseBackpressureReqState {
            stamp_response: true,
            active_key_streams: 1,
            pending_reject: PendingRejectionKind::None,
        },
    );
    let held_st: ArcAnySendSync = Arc::clone(
        ctx_shared_take
            .get_attributes()
            .get(ATTR_STATE_MAP_KEY)
            .unwrap(),
    );
    assert!(take_req_state_in_place(&mut ctx_shared_take).is_some());
    drop(held_st);
    let mut cfg_no_hdrs: SseBackpressureConfig = SseBackpressureConfig::default();
    let _: &mut SseBackpressureConfig = cfg_no_hdrs
        .set_require_accept_event_stream(false)
        .set_stamp_anti_buffering_headers(false)
        .set_emit_diagnostic_headers(false);
    let eng_no_hdrs: SseBackpressureEngine = SseBackpressureEngine::new(cfg_no_hdrs).unwrap();
    let mut ctx_no_hdrs: Context = Context::default();
    ctx_no_hdrs.get_mut_request().set_path("/events".to_owned());
    assert_eq!(
        eng_no_hdrs.evaluate_request(&mut ctx_no_hdrs, None),
        SseAdmissionDecision::Admitted
    );
    eng_no_hdrs.apply_response(&mut ctx_no_hdrs);
    assert!(ctx_no_hdrs.get_response().get_headers().is_empty());
}
