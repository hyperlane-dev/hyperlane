use super::*;

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_rate_limit_gcra_burst_and_multithreaded_exactness() {
    let limiter: Arc<ShardedRateLimiter> = Arc::new(ShardedRateLimiter::new(
        RateLimitPolicy::new(10, 10_000)
            .with_burst(20)
            .with_algorithm(RateLimitAlgorithm::Gcra),
    ));
    let allowed_count: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let mut threads: Vec<JoinHandle<()>> = Vec::with_capacity(8);
    for _ in 0..8usize {
        let lim: Arc<ShardedRateLimiter> = Arc::clone(&limiter);
        let counter: Arc<AtomicUsize> = Arc::clone(&allowed_count);
        threads.push(spawn(move || {
            for _ in 0..200usize {
                if lim.check("hot-client").get_allowed() {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for handle in threads {
        handle.join().unwrap();
    }
    assert_eq!(allowed_count.load(Ordering::Relaxed), 20usize);
    let denied: RateLimitDecision = limiter.check("hot-client");
    assert!(!denied.get_allowed());
    assert_eq!(denied.get_remaining(), 0u64);
    assert!(denied.get_retry_after_secs() >= 1u64);
}

#[tokio::test]
async fn test_rate_limit_fixed_window_reset_and_max_keys_eviction() {
    let limiter: ShardedRateLimiter = ShardedRateLimiter::new(
        RateLimitPolicy::new(2, 40)
            .with_algorithm(RateLimitAlgorithm::FixedWindow)
            .with_max_keys(2),
    );
    assert!(limiter.check("k1").get_allowed());
    assert!(limiter.check("k1").get_allowed());
    assert!(!limiter.check("k1").get_allowed());
    assert!(limiter.check("k2").get_allowed());
    assert!(!limiter.check("k3").get_allowed());
    assert_eq!(limiter.tracked_keys(), 2usize);
    sleep(Duration::from_millis(55)).await;
    assert!(limiter.check("k1").get_allowed());
    assert!(limiter.check("k3").get_allowed());
    let evicted: usize = limiter.purge_expired();
    assert_eq!(evicted, 0usize);
}

#[tokio::test]
async fn test_rate_limit_purge_never_evicts_active_fixed_window_or_gcra_debt() {
    let fw: ShardedRateLimiter = ShardedRateLimiter::new(
        RateLimitPolicy::new(1, 100)
            .with_algorithm(RateLimitAlgorithm::FixedWindow)
            .with_max_keys(16),
    );
    sleep(Duration::from_millis(92)).await;
    assert!(fw.check("client-fw").get_allowed());
    sleep(Duration::from_millis(12)).await;
    assert!(fw.check("client-fw").get_allowed());
    assert!(!fw.check("client-fw").get_allowed());
    sleep(Duration::from_millis(82)).await;
    assert_eq!(fw.purge_expired(), 0usize);
    assert!(!fw.check("client-fw").get_allowed());
    let gcra: ShardedRateLimiter = ShardedRateLimiter::new(
        RateLimitPolicy::new(2, 100)
            .with_burst(2)
            .with_algorithm(RateLimitAlgorithm::Gcra)
            .with_max_keys(16),
    );
    assert!(gcra.check("client-gcra").get_allowed());
    sleep(Duration::from_millis(5)).await;
    assert!(gcra.check("client-gcra").get_allowed());
    assert!(!gcra.check("client-gcra").get_allowed());
    assert_eq!(gcra.purge_expired(), 0usize);
    assert!(!gcra.check("client-gcra").get_allowed());
}

#[test]
fn test_rate_limit_helpers_fast_div_bucket_overflow_and_shard_edge_cases() {
    let mut hasher: FxHasher = FxHasher::default();
    for len in 0..=15usize {
        let data: Vec<u8> = (0..len).map(|i: usize| (i as u8).wrapping_add(1)).collect();
        hasher.write(&data);
    }
    hasher.write_u8(b'z');
    assert_ne!(hasher.finish(), 0u64);
    let div_pow2: FastDiv64 = FastDiv64::new(8);
    assert_eq!(div_pow2.div_rem(27), (3u64, 3u64));
    let div_huge: FastDiv64 = FastDiv64::new((1u64 << 63) + 1);
    assert_eq!(div_huge.div(10), 0u64);
    assert_eq!(div_huge.div(u64::MAX), 1u64);
    assert_eq!(div_huge.div_rem(u64::MAX).0, 1u64);
    let div_gen: FastDiv64 = FastDiv64::new(7);
    assert_eq!(div_gen.div_rem(50), (7u64, 1u64));
    assert_eq!(ceil_nanos_to_secs(0), 0u64);
    assert_eq!(ceil_nanos_to_secs(1), 1u64);
    assert_eq!(ceil_nanos_to_secs(1_000_000_001), 2u64);
    let mut ubuf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] = [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
    assert_eq!(format_u64_stack(0, &mut ubuf), "0");
    assert_eq!(format_u64_stack(99, &mut ubuf), "99");
    assert_eq!(format_u64_stack(105, &mut ubuf), "105");
    assert_eq!(format_u64_stack(1234, &mut ubuf), "1234");
    assert_eq!(
        format_u64_stack(u64::MAX, &mut ubuf),
        "18446744073709551615"
    );
    let mut ip_buf: [u8; IP_STACK_BUF_LEN] = [0u8; IP_STACK_BUF_LEN];
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(1, 23, 192, 255)), &mut ip_buf),
        "1.23.192.255"
    );
    assert_eq!(
        format_ip_stack(IpAddr::V6(Ipv6Addr::LOCALHOST), &mut ip_buf),
        "::1"
    );
    let mut small_buf: [u8; 2] = [0u8; 2];
    let mut writer: StackFmtWriter<'_> = StackFmtWriter {
        buf: &mut small_buf,
        len: 0,
    };
    assert!(writer.write_str("ab").is_ok());
    assert!(writer.write_str("c").is_err());
    let mut req: Request = Request::default();
    let long_hdr_lower: String = format!("x-{}", "a".repeat(70));
    let long_hdr_upper: String = format!("X-{}", "A".repeat(70));
    req.get_mut_headers()
        .insert("x-api-key".to_owned(), VecDeque::from(["k1".to_owned()]));
    req.get_mut_headers()
        .insert(long_hdr_lower, VecDeque::from(["k2".to_owned()]));
    assert_eq!(get_request_header_back_ref(&req, "x-api-key"), Some("k1"));
    assert_eq!(get_request_header_back_ref(&req, "X-Api-Key"), Some("k1"));
    assert_eq!(
        get_request_header_back_ref(&req, &long_hdr_upper),
        Some("k2")
    );
    let collision_limiter: ShardedRateLimiter =
        ShardedRateLimiter::new(RateLimitPolicy::new(100, 1_000).with_max_keys(256));
    let target_shard: usize = rate_limit_shard_index("k0");
    let mut second_key: String = String::new();
    for i in 1..2000usize {
        let cand: String = format!("k{i}");
        if rate_limit_shard_index(&cand) == target_shard {
            second_key = cand;
            break;
        }
    }
    assert!(!second_key.is_empty());
    assert!(collision_limiter.check("k0").get_allowed());
    assert!(collision_limiter.check(&second_key).get_allowed());
    assert!(collision_limiter.check("k0").get_allowed());
    assert!(collision_limiter.check(&second_key).get_allowed());
    assert_eq!(get_request_header_back_ref(&req, "missing"), None);
    let default_policy: RateLimitPolicy = RateLimitPolicy::default()
        .with_include_headers(false)
        .with_exempt_paths(["/health"]);
    assert!(!default_policy.get_include_headers());
    assert_eq!(
        default_policy.get_exempt_paths(),
        &vec!["/health".to_owned()]
    );
    let static_store: StaticDecisionStore = StaticDecisionStore {
        decision: RateLimitDecision {
            allowed: true,
            limit: 99,
            remaining: 50,
            reset_after_secs: 10,
            retry_after_secs: 0,
        },
    };
    assert_eq!(static_store.purge_expired(), 0usize);
    let mut resp: Response = Response::default();
    let pol_hdr: RateLimitPolicy = RateLimitPolicy::default().with_include_headers(true);
    let pol_nohdr: RateLimitPolicy = RateLimitPolicy::default().with_include_headers(false);
    let allow_match: RateLimitDecision = RateLimitDecision {
        allowed: true,
        limit: 10,
        remaining: 9,
        reset_after_secs: 1,
        retry_after_secs: 0,
    };
    let allow_diff: RateLimitDecision = RateLimitDecision {
        allowed: true,
        limit: 25,
        remaining: 24,
        reset_after_secs: 1,
        retry_after_secs: 0,
    };
    let deny_match: RateLimitDecision = RateLimitDecision {
        allowed: false,
        limit: 10,
        remaining: 0,
        reset_after_secs: 5,
        retry_after_secs: 5,
    };
    let deny_diff: RateLimitDecision = RateLimitDecision {
        allowed: false,
        limit: 25,
        remaining: 0,
        reset_after_secs: 5,
        retry_after_secs: 5,
    };
    apply_rate_limit_response(&pol_hdr, 10, "10", &allow_match, &mut resp);
    apply_rate_limit_response(&pol_hdr, 10, "10", &allow_diff, &mut resp);
    apply_rate_limit_response(&pol_nohdr, 10, "10", &allow_match, &mut resp);
    apply_rate_limit_response(&pol_hdr, 10, "10", &deny_match, &mut resp);
    apply_rate_limit_response(&pol_hdr, 10, "10", &deny_diff, &mut resp);
    apply_rate_limit_response(&pol_nohdr, 10, "10", &deny_match, &mut resp);
    assert_eq!(resp.get_status_code(), HttpStatus::TooManyRequests.code());
    let mut rej_ctx: Context = Context::default();
    assert!(take_rate_limit_staged(&mut rej_ctx).is_none());
    rej_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(take_rate_limit_staged(&mut rej_ctx).is_none());
    stash_rate_limit_rejected(&mut rej_ctx);
    assert_eq!(take_rate_limit_staged(&mut rej_ctx), Some(None));
    assert!(take_rate_limit_staged(&mut rej_ctx).is_none());
    stash_rate_limit_decision(&mut rej_ctx, deny_match);
    assert_eq!(take_rate_limit_staged(&mut rej_ctx), Some(Some(deny_match)));
    let shared_slot: ArcAnySendSync = Arc::clone(
        rej_ctx
            .get_attributes()
            .get(ATTR_RATE_LIMIT_REJECTED_MAP_KEY)
            .unwrap(),
    );
    assert!(take_rate_limit_staged(&mut rej_ctx).is_none());
    stash_rate_limit_rejected(&mut rej_ctx);
    drop(shared_slot);
    assert_eq!(take_rate_limit_staged(&mut rej_ctx), Some(None));
    rej_ctx
        .get_mut_attributes()
        .insert(ATTR_RATE_LIMIT_REJECTED_MAP_KEY.to_owned(), Arc::new(9u8));
    assert!(take_rate_limit_staged(&mut rej_ctx).is_none());
    stash_rate_limit_decision(&mut rej_ctx, deny_match);
    assert_eq!(take_rate_limit_staged(&mut rej_ctx), Some(Some(deny_match)));
    let mut wire_buf: [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); WIRE_429_STACK_BUF_LEN];
    let wire_hdr: &[u8] = format_rate_limit_429_wire(true, 10, "10", &deny_match, &mut wire_buf);
    assert!(
        from_utf8(wire_hdr)
            .unwrap()
            .contains("429 Too Many Requests")
    );
    let deny_big: RateLimitDecision = RateLimitDecision {
        allowed: false,
        limit: 1200,
        remaining: 150,
        reset_after_secs: 250,
        retry_after_secs: 180,
    };
    let wire_diff: &[u8] = format_rate_limit_429_wire(true, 10, "10", &deny_big, &mut wire_buf);
    assert!(
        from_utf8(wire_diff)
            .unwrap()
            .contains("ratelimit-limit: 1200")
    );
    let wire_nohdr: &[u8] = format_rate_limit_429_wire(false, 10, "10", &deny_match, &mut wire_buf);
    assert!(!from_utf8(wire_nohdr).unwrap().contains("ratelimit-limit:"));
    let prefix_hdr: Box<[u8]> = build_prebuilt_429_prefix(true, "10");
    let prefix_nohdr: Box<[u8]> = build_prebuilt_429_prefix(false, "10");
    let wire_pref_hdr: &[u8] = format_rate_limit_429_wire_prefixed(
        true,
        &prefix_hdr,
        10,
        "10",
        &deny_match,
        &mut wire_buf,
    );
    assert!(
        from_utf8(wire_pref_hdr)
            .unwrap()
            .contains("ratelimit-limit: 10")
    );
    let wire_pref_diff: &[u8] =
        format_rate_limit_429_wire_prefixed(true, &prefix_hdr, 10, "10", &deny_diff, &mut wire_buf);
    assert!(
        from_utf8(wire_pref_diff)
            .unwrap()
            .contains("ratelimit-limit: 25")
    );
    let wire_pref_nohdr: &[u8] = format_rate_limit_429_wire_prefixed(
        false,
        &prefix_nohdr,
        10,
        "10",
        &deny_match,
        &mut wire_buf,
    );
    assert!(
        !from_utf8(wire_pref_nohdr)
            .unwrap()
            .contains("ratelimit-limit:")
    );
    let packed_bucket: Arc<BucketEntry> = Arc::new(BucketEntry::new(0));
    let mut fw_threads: Vec<JoinHandle<()>> = Vec::with_capacity(6);
    for _ in 0..6usize {
        let entry: Arc<BucketEntry> = Arc::clone(&packed_bucket);
        fw_threads.push(spawn(move || {
            let div: FastDiv64 = FastDiv64::new(1_000_000_000);
            for _ in 0..10_000usize {
                let _: RateLimitDecision =
                    entry.check_fixed_window(10, 1_000_000_000, div, 1_000_000, 1000);
            }
        }));
    }
    for h in fw_threads {
        h.join().unwrap();
    }
    let gcra_bucket: Arc<BucketEntry> = Arc::new(BucketEntry::new(0));
    let mut gcra_threads: Vec<JoinHandle<()>> = Vec::with_capacity(6);
    for _ in 0..6usize {
        let entry: Arc<BucketEntry> = Arc::clone(&gcra_bucket);
        gcra_threads.push(spawn(move || {
            let div: FastDiv64 = FastDiv64::new(1);
            for _ in 0..10_000usize {
                let _: RateLimitDecision = entry.check_gcra(10, 1, div, 1_000_000, 1_000_000, 1000);
            }
        }));
    }
    for h in gcra_threads {
        h.join().unwrap();
    }
    let unpacked_bucket: BucketEntry = BucketEntry::new(0);
    let huge_now: u64 = (u32::MAX as u64) + 10;
    let div1: FastDiv64 = FastDiv64::new(1);
    assert!(
        unpacked_bucket
            .check_fixed_window(huge_now, 1, div1, 2, 0)
            .get_allowed()
    );
    assert!(
        unpacked_bucket
            .check_fixed_window(huge_now, 1, div1, 2, 0)
            .get_allowed()
    );
    assert!(
        !unpacked_bucket
            .check_fixed_window(huge_now, 1, div1, 2, 0)
            .get_allowed()
    );
    assert!(
        unpacked_bucket
            .check_fixed_window(10, 1, div1, (u32::MAX as u64) + 5, 0)
            .get_allowed()
    );
    let race_bucket: Arc<BucketEntry> = Arc::new(BucketEntry::new(0));
    let mut race_threads: Vec<JoinHandle<()>> = Vec::with_capacity(6);
    for _ in 0..6usize {
        let entry: Arc<BucketEntry> = Arc::clone(&race_bucket);
        race_threads.push(spawn(move || {
            let div: FastDiv64 = FastDiv64::new(1);
            for step in 0..5_000u64 {
                let _: RateLimitDecision =
                    entry.check_fixed_window((u32::MAX as u64) + 100 + step, 1, div, 100, 10);
            }
            for _ in 0..10_000u64 {
                let _: RateLimitDecision =
                    entry.check_fixed_window((u32::MAX as u64) + 99_999, 1, div, 1_000_000, 10);
            }
        }));
    }
    for h in race_threads {
        h.join().unwrap();
    }
    let big_fw: ShardedRateLimiter = ShardedRateLimiter::new(
        RateLimitPolicy::new((u32::MAX as u64) + 10, 100)
            .with_algorithm(RateLimitAlgorithm::FixedWindow),
    );
    let live_entry: BucketEntry = BucketEntry::new(0);
    live_entry.primary.store(5, Ordering::Relaxed);
    assert!(big_fw.is_entry_live(&live_entry, 1_000_000, 100, 5));
    assert!(!big_fw.is_entry_live(&live_entry, 1_000_000, 100, 6));
    let gcra_lim: ShardedRateLimiter = ShardedRateLimiter::new(RateLimitPolicy::new(2, 100));
    let gcra_entry: BucketEntry = BucketEntry::new(0);
    gcra_entry.primary.store(500, Ordering::Relaxed);
    assert!(gcra_lim.is_entry_live(&gcra_entry, 100, 100, 0));
    assert!(!gcra_lim.is_entry_live(&gcra_entry, 600, 100, 0));
    let local_evict_lim: ShardedRateLimiter = ShardedRateLimiter::new(
        RateLimitPolicy::new(2, 10)
            .with_algorithm(RateLimitAlgorithm::FixedWindow)
            .with_max_keys(1),
    );
    let huge_win: u64 = (u32::MAX as u64) + 5;
    live_entry.primary.store(huge_win, Ordering::Relaxed);
    assert!(local_evict_lim.is_entry_live(&live_entry, 1_000_000, 100, huge_win));
    let first_key: &str = "same-shard-a";
    let shard_idx: usize = rate_limit_shard_index(first_key);
    let mut second_key: String = String::new();
    for i in 0..1000usize {
        let cand: String = format!("same-shard-{i}");
        if rate_limit_shard_index(&cand) == shard_idx {
            second_key = cand;
            break;
        }
    }
    assert!(local_evict_lim.check(first_key).get_allowed());
    assert!(
        local_evict_lim
            .check_or_insert_slow(first_key, shard_idx, 10)
            .is_some()
    );
    assert!(
        local_evict_lim
            .check_or_insert_slow(&second_key, shard_idx, 50_000_000_000)
            .is_some()
    );
    let poisoned_lim: ShardedRateLimiter = ShardedRateLimiter::new(RateLimitPolicy::new(5, 1_000));
    let p_idx: usize = rate_limit_shard_index("poison-key");
    let p_clone: ShardedRateLimiter = poisoned_lim.clone();
    assert!(
        spawn(move || {
            if let Ok(_guard) = p_clone.inner.shards[p_idx].map.write() {
                panic!("poison shard");
            }
        })
        .join()
        .is_err()
    );
    assert!(!poisoned_lim.check_direct("poison-key").get_allowed());
    assert_eq!(poisoned_lim.purge_expired(), 0usize);
    assert_eq!(
        poisoned_lim.purge_shard_write(&poisoned_lim.inner.shards[p_idx], 10, 0, 1),
        0usize
    );
}

#[tokio::test]
async fn test_rate_limit_extractors_plugin_slots_and_hook_lifecycle() {
    let (mut tcp_stream, _tcp_client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut no_peer_stream: Stream =
        Stream::from_transport(NoPeerTransport, RequestConfig::default(), false);
    let mut ip_buf: [u8; IP_STACK_BUF_LEN] = [0u8; IP_STACK_BUF_LEN];
    let mut ctx: Context = Context::default();
    assert_eq!(
        resolve_client_ip_ref(&tcp_stream, &ctx, false, &mut ip_buf),
        "127.0.0.1"
    );
    assert_eq!(
        resolve_client_ip_ref(&no_peer_stream, &ctx, false, &mut ip_buf),
        FALLBACK_CLIENT_KEY
    );
    assert_eq!(resolve_client_ip(&tcp_stream, &ctx, false), "127.0.0.1");
    assert_eq!(
        resolve_client_ip(&no_peer_stream, &ctx, false),
        FALLBACK_CLIENT_KEY
    );
    assert_eq!(
        resolve_client_ip_ref(&no_peer_stream, &ctx, true, &mut ip_buf),
        FALLBACK_CLIENT_KEY
    );
    assert_eq!(
        resolve_client_ip(&no_peer_stream, &ctx, true),
        FALLBACK_CLIENT_KEY
    );
    ctx.get_mut_request().get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from([" 203.0.113.5, 10.0.0.1 ".to_owned()]),
    );
    assert_eq!(
        resolve_client_ip_ref(&no_peer_stream, &ctx, true, &mut ip_buf),
        "203.0.113.5"
    );
    assert_eq!(
        resolve_client_ip(&no_peer_stream, &ctx, true),
        "203.0.113.5"
    );
    ctx.get_mut_request().get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from([" , 10.0.0.1 ".to_owned()]),
    );
    ctx.get_mut_request().get_mut_headers().insert(
        X_REAL_IP.to_owned(),
        VecDeque::from([" 198.51.100.9 ".to_owned()]),
    );
    assert_eq!(
        resolve_client_ip_ref(&no_peer_stream, &ctx, true, &mut ip_buf),
        "198.51.100.9"
    );
    assert_eq!(
        resolve_client_ip(&no_peer_stream, &ctx, true),
        "198.51.100.9"
    );
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(X_REAL_IP.to_owned(), VecDeque::from(["   ".to_owned()]));
    assert_eq!(
        resolve_client_ip_ref(&no_peer_stream, &ctx, true, &mut ip_buf),
        FALLBACK_CLIENT_KEY
    );
    assert_eq!(
        resolve_client_ip(&no_peer_stream, &ctx, true),
        FALLBACK_CLIENT_KEY
    );
    let ip_ext: ClientIpKeyExtractor = ClientIpKeyExtractor::new(false);
    assert_eq!(ip_ext.extract(&tcp_stream, &ctx), "127.0.0.1");
    let hdr_ext_fb: HeaderKeyExtractor = HeaderKeyExtractor::new("X-Tenant", true);
    let hdr_ext_nofb: HeaderKeyExtractor = HeaderKeyExtractor::new("X-Tenant", false);
    assert_eq!(hdr_ext_fb.extract(&tcp_stream, &ctx), "127.0.0.1");
    assert_eq!(hdr_ext_nofb.extract(&tcp_stream, &ctx), FALLBACK_CLIENT_KEY);
    ctx.get_mut_request()
        .get_mut_headers()
        .insert("x-tenant".to_owned(), VecDeque::from(["   ".to_owned()]));
    assert_eq!(hdr_ext_nofb.extract(&tcp_stream, &ctx), FALLBACK_CLIENT_KEY);
    ctx.get_mut_request()
        .get_mut_headers()
        .insert("x-tenant".to_owned(), VecDeque::from([" acme ".to_owned()]));
    assert_eq!(hdr_ext_fb.extract(&tcp_stream, &ctx), "acme");
    let path_ip_ext: PathAndIpKeyExtractor = PathAndIpKeyExtractor::new(false);
    ctx.get_mut_request().set_path("/orders".to_owned());
    assert_eq!(path_ip_ext.extract(&tcp_stream, &ctx), "/orders|127.0.0.1");
    let slot_gcra: OnceLock<RateLimitPlugin> = OnceLock::new();
    let plugin_gcra: &RateLimitPlugin =
        RateLimitPlugin::init_in(&slot_gcra, RateLimitPolicy::new(2, 60_000).with_burst(2));
    assert!(!plugin_gcra.is_path_exempt(&ctx));
    assert_eq!(plugin_gcra.get_policy().get_burst(), 2u64);
    assert!(plugin_gcra.get_store().check("direct-k").get_allowed());
    assert_eq!(
        plugin_gcra.get_key_extractor().extract(&tcp_stream, &ctx),
        "127.0.0.1"
    );
    assert!(plugin_gcra.evaluate_key("eval-k", &mut ctx).get_allowed());
    assert!(
        plugin_gcra
            .evaluate_request_sync(&no_peer_stream, &mut ctx)
            .is_none()
    );
    let slot_fw: OnceLock<RateLimitPlugin> = OnceLock::new();
    let plugin_fw: &RateLimitPlugin = RateLimitPlugin::init_in(
        &slot_fw,
        RateLimitPolicy::new(2, 60_000).with_algorithm(RateLimitAlgorithm::FixedWindow),
    );
    assert!(
        plugin_fw
            .evaluate_request_sync(&tcp_stream, &mut ctx)
            .is_none()
    );
    let custom_store: Arc<dyn RateLimitStore> = Arc::new(StaticDecisionStore {
        decision: RateLimitDecision {
            allowed: true,
            limit: 5,
            remaining: 4,
            reset_after_secs: 1,
            retry_after_secs: 0,
        },
    });
    let custom_ext: Arc<dyn KeyExtractor> = Arc::new(ConstantKeyExtractor);
    let slot_custom_g: OnceLock<RateLimitPlugin> = OnceLock::new();
    let plugin_cg: &RateLimitPlugin = RateLimitPlugin::init_custom_in(
        &slot_custom_g,
        RateLimitPolicy::new(5, 60_000).with_burst(5),
        Arc::clone(&custom_store),
        Arc::clone(&custom_ext),
    );
    assert!(plugin_cg.evaluate_key("ck", &mut ctx).get_allowed());
    assert!(
        plugin_cg
            .evaluate_request_sync(&tcp_stream, &mut ctx)
            .is_none()
    );
    let slot_custom_fw: OnceLock<RateLimitPlugin> = OnceLock::new();
    let plugin_cfw: &RateLimitPlugin = RateLimitPlugin::init_custom_in(
        &slot_custom_fw,
        RateLimitPolicy::new(5, 60_000).with_algorithm(RateLimitAlgorithm::FixedWindow),
        Arc::clone(&custom_store),
        Arc::clone(&custom_ext),
    );
    assert!(
        plugin_cfw
            .evaluate_request_sync(&tcp_stream, &mut ctx)
            .is_none()
    );
    assert!(RateLimitPlugin::get().is_none());
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        RateLimitHook::try_handle_sync(&mut tcp_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_hook: RateLimitHook = RateLimitHook::new(&mut tcp_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut tcp_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let _: &'static RateLimitPlugin = RateLimitPlugin::init(
        RateLimitPolicy::new(1, 60_000)
            .with_burst(1)
            .with_exempt_paths(["/healthz"]),
    );
    let _: &'static RateLimitPlugin =
        RateLimitPlugin::init_custom(RateLimitPolicy::new(1, 60_000), custom_store, custom_ext);
    let mut exempt_ctx: Context = Context::default();
    exempt_ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        RateLimitHook::try_handle_sync(&mut tcp_stream, &mut exempt_ctx),
        Some(Status::Continue)
    );
    let ex_hook: RateLimitHook = RateLimitHook::new(&mut tcp_stream, &mut exempt_ctx).await;
    assert_eq!(
        ex_hook.handle(&mut tcp_stream, &mut exempt_ctx).await,
        Status::Continue
    );
    let (mut s_lim, mut c_lim): (Stream, TcpStream) = make_loopback_stream().await;
    let mut api_ctx: Context = Context::default();
    api_ctx.get_mut_request().set_path("/api".to_owned());
    assert_eq!(
        RateLimitHook::try_handle_sync(&mut s_lim, &mut api_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RateLimitHook::try_handle_sync(&mut s_lim, &mut api_ctx),
        None
    );
    let rej_hook: RateLimitHook = RateLimitHook::new(&mut s_lim, &mut api_ctx).await;
    assert_eq!(
        rej_hook.handle(&mut s_lim, &mut api_ctx).await,
        Status::Reject
    );
    drop(s_lim);
    let mut out_bytes: Vec<u8> = Vec::new();
    let _: usize = c_lim.read_to_end(&mut out_bytes).await.unwrap();
    assert!(from_utf8(&out_bytes).unwrap().contains("429"));
    let mut direct_ctx: Context = Context::default();
    direct_ctx.get_mut_request().set_path("/api".to_owned());
    let dir_hook_ok: RateLimitHook = RateLimitHook::new(&mut no_peer_stream, &mut direct_ctx).await;
    assert_eq!(
        dir_hook_ok
            .handle(&mut no_peer_stream, &mut direct_ctx)
            .await,
        Status::Continue
    );
    let dir_hook_rej: RateLimitHook =
        RateLimitHook::new(&mut no_peer_stream, &mut direct_ctx).await;
    assert_eq!(
        dir_hook_rej
            .handle(&mut no_peer_stream, &mut direct_ctx)
            .await,
        Status::Reject
    );
    let mut h2_staged_ctx: Context = Context::default();
    h2_staged_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/api".to_owned());
    assert_eq!(
        RateLimitHook::try_handle_sync(&mut no_peer_stream, &mut h2_staged_ctx),
        None
    );
    let h2_staged_hook: RateLimitHook =
        RateLimitHook::new(&mut no_peer_stream, &mut h2_staged_ctx).await;
    assert_eq!(
        h2_staged_hook
            .handle(&mut no_peer_stream, &mut h2_staged_ctx)
            .await,
        Status::Reject
    );
    let mut h2_direct_ctx: Context = Context::default();
    h2_direct_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/api".to_owned());
    let h2_direct_hook: RateLimitHook =
        RateLimitHook::new(&mut no_peer_stream, &mut h2_direct_ctx).await;
    assert_eq!(
        h2_direct_hook
            .handle(&mut no_peer_stream, &mut h2_direct_ctx)
            .await,
        Status::Reject
    );
    let cap_store: ShardedRateLimiter =
        ShardedRateLimiter::new(RateLimitPolicy::new(1, 60_000).with_max_keys(1));
    assert!(cap_store.check("k1").get_allowed());
    cap_store.inner.purging.store(true, Ordering::Relaxed);
    let _: RateLimitDecision = cap_store.check("k2");
    cap_store.inner.purging.store(false, Ordering::Relaxed);
}

#[test]
fn test_rate_limit_indexed_exempt_paths() {
    let slot: OnceLock<RateLimitPlugin> = OnceLock::new();
    let plugin: &RateLimitPlugin = RateLimitPlugin::init_in(
        &slot,
        RateLimitPolicy::new(5, 10_000).with_exempt_paths(["/h1", "/h2", "/h3", "/h4", "/h5"]),
    );
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/h5".to_owned());
    assert!(plugin.is_path_exempt(&ctx));
    ctx.get_mut_request().set_path("/api".to_owned());
    assert!(!plugin.is_path_exempt(&ctx));
}

#[test]
fn test_wave14_branch_coverage() {
    assert_eq!(find_comma_simd(b"0123456789abcdef0123456789abcdef"), None);
    assert_eq!(
        find_comma_simd(b"0123456789abcdef,0123456789abcdef"),
        Some(16)
    );
    assert_eq!(find_comma_simd(b"short-no-comma"), None);
    assert!(!has_ascii_uppercase_simd(
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(has_ascii_uppercase_simd(
        b"0123456789abcdefZ0123456789abcdef"
    ));
    let empty_req: Request = Request::default();
    assert_eq!(get_request_header_back_ref(&empty_req, "x-api-key"), None);
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(get_request_header_back_ref(&large_req, "x-api-key"), None);
    large_req
        .get_mut_headers()
        .insert("x-api-key".to_owned(), VecDeque::from(["k1".to_owned()]));
    assert_eq!(
        get_request_header_back_ref(&large_req, "X-Api-Key"),
        Some("k1")
    );
    assert_eq!(find_forwarded_ip_ref(large_req.get_headers()), None);
    large_req.get_mut_headers().insert(
        X_REAL_IP.to_owned(),
        VecDeque::from(["198.51.100.7".to_owned()]),
    );
    assert_eq!(
        find_forwarded_ip_ref(large_req.get_headers()),
        Some("198.51.100.7")
    );
    large_req.get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["203.0.113.9, 10.0.0.1".to_owned()]),
    );
    assert_eq!(
        find_forwarded_ip_ref(large_req.get_headers()),
        Some("203.0.113.9")
    );
    large_req.get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["203.0.113.10".to_owned()]),
    );
    assert_eq!(
        find_forwarded_ip_ref(large_req.get_headers()),
        Some("203.0.113.10")
    );
    let mut small_req: Request = Request::default();
    small_req
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(find_forwarded_ip_ref(small_req.get_headers()), None);
    let policy: RateLimitPolicy = RateLimitPolicy::new(10, 60_000).with_include_headers(true);
    let dec: RateLimitDecision = RateLimitDecision {
        allowed: true,
        limit: 10,
        remaining: 9,
        reset_after_secs: 60,
        retry_after_secs: 0,
    };
    let mut resp_other: Response = Response::default();
    resp_other
        .set_header("x-a", "1")
        .set_header("x-b", "2")
        .set_header("x-c", "3");
    apply_rate_limit_response(&policy, 10, "10", &dec, &mut resp_other);
    let mut resp_empty_dq: Response = Response::default();
    resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_RATE_LIMIT_LIMIT.to_owned(), VecDeque::new());
    resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_RATE_LIMIT_REMAINING.to_owned(), VecDeque::new());
    resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_RATE_LIMIT_RESET.to_owned(), VecDeque::new());
    apply_rate_limit_response(&policy, 10, "10", &dec, &mut resp_empty_dq);
    let mut resp_large: Response = Response::default();
    for i in 0..20usize {
        resp_large.set_header(format!("x-r-{i}"), "1");
    }
    apply_rate_limit_response(&policy, 10, "10", &dec, &mut resp_large);
    let mut large_ctx: Context = Context::default();
    for i in 0..20usize {
        large_ctx.set_attribute(format!("a-{i}"), i);
    }
    stash_rate_limit_rejected(&mut large_ctx);
    assert!(take_rate_limit_staged(&mut large_ctx).is_some());
    assert!(take_rate_limit_staged(&mut large_ctx).is_none());

    assert_eq!(ceil_nanos_to_secs(0), 0);
    assert_eq!(ceil_nanos_to_secs(1), 1);
    let mut ip_uninit_buf: [MaybeUninit<u8>; IP_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); IP_STACK_BUF_LEN];
    assert_eq!(
        format_ip_stack_uninit(IpAddr::V4(Ipv4Addr::new(192, 16, 1, 0)), &mut ip_uninit_buf),
        "192.16.1.0"
    );
    assert_eq!(
        format_ip_stack_uninit(IpAddr::V6(Ipv6Addr::LOCALHOST), &mut ip_uninit_buf),
        "::1"
    );

    let multi_shard: ShardedRateLimiter =
        ShardedRateLimiter::new(RateLimitPolicy::new(10, 60_000).with_burst(10));
    let mut same_shard_keys: Vec<String> = Vec::new();
    let mut probe_idx: usize = 0;
    while same_shard_keys.len() < 4 {
        let candidate: String = format!("sk-{probe_idx}");
        if rate_limit_shard_index(&candidate) == 0 {
            same_shard_keys.push(candidate);
        }
        probe_idx += 1;
    }
    for key in &same_shard_keys {
        assert!(multi_shard.check_direct(key).get_allowed());
    }
    assert!(multi_shard.check_direct(&same_shard_keys[0]).get_allowed());

    let root_slot: OnceLock<RateLimitPlugin> = OnceLock::new();
    let root_plugin: &RateLimitPlugin = RateLimitPlugin::init_in(
        &root_slot,
        RateLimitPolicy::new(5, 10_000).with_exempt_paths(["/", "/healthz"]),
    );
    let mut root_ctx: Context = Context::default();
    root_ctx.get_mut_request().set_path("/".to_owned());
    assert!(root_plugin.is_path_exempt(&root_ctx));
    let scoped_slot: OnceLock<RateLimitPlugin> = OnceLock::new();
    let scoped_plugin: &RateLimitPlugin = RateLimitPlugin::init_in(
        &scoped_slot,
        RateLimitPolicy::new(5, 10_000).with_exempt_paths(["/healthz"]),
    );
    assert!(!scoped_plugin.is_path_exempt(&root_ctx));
    root_ctx.get_mut_request().set_path("/zzz".to_owned());
    assert!(!scoped_plugin.is_path_exempt(&root_ctx));
    root_ctx.get_mut_request().set_path("/h_other".to_owned());
    assert!(!scoped_plugin.is_path_exempt(&root_ctx));
    assert_ne!(rate_limit_key_hash(""), 123456789u64);
    let _: u64 = rate_limit_key_hash("ab");
    let _: u64 = rate_limit_key_hash("abcd");
    let mut r_hdr: Response = Response::default();
    r_hdr.set_header("x-other-15-char", "1");
    r_hdr.set_header("x-other-19-chars!!!", "2");
    r_hdr.set_header("x-a", "3");
    let d_ok: RateLimitDecision = RateLimitDecision {
        allowed: true,
        limit: 10,
        remaining: 9,
        reset_after_secs: 60,
        retry_after_secs: 0,
    };
    let p_ok: RateLimitPolicy = RateLimitPolicy::new(10, 60_000);
    apply_rate_limit_response(&p_ok, 10, "10", &d_ok, &mut r_hdr);
    let mut tbl: RateLimitShardTable = RateLimitShardTable::new();
    assert!(tbl.is_empty());
    let h0: u64 = rate_limit_key_hash("k0");
    tbl.insert_hashed(h0, "k0".to_owned(), BucketEntry::new(1));
    tbl.insert_hashed(
        rate_limit_key_hash("k9"),
        "k9".to_owned(),
        BucketEntry::new(2),
    );
    assert!(tbl.get_hashed(h0, "k1").is_none());
    assert!(tbl.get_hashed(h0, "k00").is_none());
    assert_eq!(
        tbl.retain_entries(&mut |e: &BucketEntry| e.last_seen_ns.load(Ordering::Relaxed) == 2),
        1
    );
    assert_eq!(tbl.retain_entries(&mut |_: &BucketEntry| false), 1);
    for i in 0..=SHARD_LINEAR_SCAN_LIMIT {
        let k: String = format!("big-k-{i}");
        tbl.insert_hashed(rate_limit_key_hash(&k), k, BucketEntry::new(1));
    }
    assert!(!tbl.is_empty());
    assert_eq!(
        tbl.retain_entries(&mut |_: &BucketEntry| false),
        SHARD_LINEAR_SCAN_LIMIT + 1
    );
    assert!(tbl.is_empty());
}
