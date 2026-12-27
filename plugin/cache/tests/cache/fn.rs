use super::*;

async fn make_test_stream() -> (Stream, TcpStream, TcpListener) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client, listener)
}

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), values);
}

fn find_keys_in_shard(target_shard: usize, count: usize, prefix: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(count);
    let mut idx: usize = 0;
    while out.len() < count {
        let candidate: String = format!("{prefix}-{idx}");
        if cache_shard_index(&candidate) == target_shard {
            out.push(candidate);
        }
        idx += 1;
    }
    out
}

fn poison_shard_rwlock(cache: &ShardedMemoryCache, shard_idx: usize) {
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: RwLockWriteGuard<'_, ShardTable> =
            cache.inner.shards[shard_idx].map.write().unwrap();
        panic!("poison shard");
    }));
}

fn poison_inflight_mutex(cache: &ShardedMemoryCache, shard_idx: usize) {
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, HashMapXxHash3_64<String, Arc<InFlightSlot>>> =
            cache.inner.inflight[shard_idx].lock().unwrap();
        panic!("poison inflight");
    }));
}

fn poison_slot_result(slot: &InFlightSlot) {
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, Option<Option<CachedValue>>> = slot.result.lock().unwrap();
        panic!("poison slot result");
    }));
}

#[tokio::test]
async fn test_cache_singleflight_coalescing_ttl_and_byte_budget() {
    let (mut stream, client, listener): (Stream, TcpStream, TcpListener) = make_test_stream().await;
    assert!(CachePlugin::get().is_none());
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        CacheRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_req_hook: CacheRequestHook =
        CacheRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_req_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        CacheResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_resp_hook: CacheResponseHook =
        CacheResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_resp_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_default_ttl_ms(200)
            .with_max_entries(4)
            .with_max_bytes(512),
    );
    let origin_calls: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let mut tasks: Vec<JoinHandle<Option<CachedValue>>> = Vec::with_capacity(16);
    for _ in 0..16usize {
        let c: ShardedMemoryCache = cache.clone();
        let calls: Arc<AtomicUsize> = Arc::clone(&origin_calls);
        tasks.push(spawn(async move {
            c.get_or_load("hot-item", 500, || async move {
                calls.fetch_add(1, Ordering::Relaxed);
                sleep(Duration::from_millis(25)).await;
                Some(CachedValue::bytes(b"computed-once".to_vec()))
            })
            .await
        }));
    }
    for task in tasks {
        let res: CachedValue = task.await.unwrap().unwrap();
        assert_eq!(res.get_body().as_slice(), b"computed-once");
    }
    assert_eq!(origin_calls.load(Ordering::Relaxed), 1usize);
    assert_eq!(cache.len(), 1usize);
    cache.put_sync(
        "short-lived".to_owned(),
        CachedValue::bytes(b"tmp".to_vec()),
        25,
    );
    assert!(cache.get_sync("short-lived").is_some());
    sleep(Duration::from_millis(40)).await;
    assert!(cache.get_sync("short-lived").is_none());
    assert!(cache.remove("hot-item").await);
    assert!(cache.is_empty());
    let plugin: &CachePlugin = CachePlugin::init(CacheConfig::default());
    let custom_ignored: &CachePlugin =
        CachePlugin::init_with_store(CacheConfig::default(), Arc::new(MockCacheStore::default()));
    assert!(custom_ignored.get_local_store().is_some());
    assert!(CachePlugin::get().is_some());
    let local: &ShardedMemoryCache = plugin.get_local_store().unwrap();
    local.put_sync(
        "/cached".to_owned(),
        CachedValue::bytes(b"hit-body".to_vec()),
        5_000,
    );
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/cached".to_owned());
    assert_eq!(
        CacheRequestHook::try_handle_sync(&mut stream, &mut ctx),
        None
    );
    assert!(take_stashed_cache_hit(&mut ctx).is_some());
    assert!(take_stashed_cache_hit(&mut ctx).is_none());
    assert_eq!(
        CacheRequestHook::try_handle_sync(&mut stream, &mut ctx),
        None
    );
    let hit_hook: CacheRequestHook = CacheRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(hit_hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    let mut miss_ctx: Context = Context::default();
    miss_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/fresh".to_owned());
    assert_eq!(
        CacheRequestHook::try_handle_sync(&mut stream, &mut miss_ctx),
        Some(Status::Continue)
    );
    miss_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"fresh-body".as_slice());
    assert_eq!(
        CacheResponseHook::try_handle_sync(&mut stream, &mut miss_ctx),
        Some(Status::Continue)
    );
    let resp_hook: CacheResponseHook = CacheResponseHook::new(&mut stream, &mut miss_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut miss_ctx).await,
        Status::Continue
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_cache_pure_helpers_and_context_slots() {
    let mut req: Request = Request::default();
    assert_eq!(request_header_back(&req, CACHE_CONTROL), None);
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert(CACHE_CONTROL.to_owned(), VecDeque::new());
    assert_eq!(request_header_back(&req, CACHE_CONTROL), None);
    set_req_header(&mut req, CACHE_CONTROL, "public");
    assert_eq!(request_header_back(&req, CACHE_CONTROL), Some("public"));
    let mut resp: Response = Response::default();
    assert_eq!(response_header_back(&resp, VARY), None);
    let _: Option<VecDeque<String>> = resp
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert_eq!(response_header_back(&resp, VARY), None);
    resp.set_header(VARY, "*");
    assert_eq!(response_header_back(&resp, VARY), Some("*"));
    let mut buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_u64_stack(0, &mut buf), "0");
    assert_eq!(format_u64_stack(7, &mut buf), "7");
    assert_eq!(format_u64_stack(42, &mut buf), "42");
    assert_eq!(format_u64_stack(12345, &mut buf), "12345");
    assert_eq!(format_u64_stack(9876543210, &mut buf), "9876543210");
    let mut single_q_ctx: Context = Context::default();
    single_q_ctx.get_mut_request().set_path("/items".to_owned());
    let mut multi_vals: VecDeque<String> = VecDeque::new();
    multi_vals.push_back("1".to_owned());
    multi_vals.push_back("2".to_owned());
    let _: Option<VecDeque<String>> = single_q_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("id".to_owned(), multi_vals);
    assert_eq!(build_http_cache_key_cow(&single_q_ctx), "/items?id=1&id=2");
    assert!(cache_shard_index("") < CACHE_SHARD_COUNT);
    assert!(cache_shard_index("abc") < CACHE_SHARD_COUNT);
    assert!(cache_shard_index("12345678") < CACHE_SHARD_COUNT);
    assert!(cache_shard_index("12345678901") < CACHE_SHARD_COUNT);
    let info_val: CachedValue = CachedValue::new(101, Vec::new(), Vec::new());
    assert!(build_cached_http11_wire(&info_val).is_none());
    let no_content: CachedValue = CachedValue::new(204, Vec::new(), Vec::new());
    assert!(build_cached_http11_wire(&no_content).is_none());
    let reset_content: CachedValue = CachedValue::new(205, Vec::new(), Vec::new());
    assert!(build_cached_http11_wire(&reset_content).is_none());
    let not_modified: CachedValue = CachedValue::new(304, Vec::new(), Vec::new());
    assert!(build_cached_http11_wire(&not_modified).is_none());
    let encoded_val: CachedValue = CachedValue::new(
        200,
        vec![(CONTENT_ENCODING.to_owned(), "gzip".to_owned())],
        b"gz".to_vec(),
    );
    assert!(build_cached_http11_wire(&encoded_val).is_none());
    let chunked_val: CachedValue = CachedValue::new(
        200,
        vec![(TRANSFER_ENCODING.to_owned(), "chunked".to_owned())],
        b"ok".to_vec(),
    );
    assert!(build_cached_http11_wire(&chunked_val).is_none());
    let normal_val: CachedValue = CachedValue::new(
        200,
        vec![("content-type".to_owned(), "text/plain".to_owned())],
        b"hello".to_vec(),
    );
    let wire: Box<CachedHttp11Wire> = build_cached_http11_wire(&normal_val).unwrap();
    assert!(!wire.without_diag.is_empty());
    assert!(!wire.with_diag_prefix.is_empty());
    assert!(!wire.with_diag_suffix.is_empty());
    assert!(estimate_entry_bytes("k", &normal_val) > 64);
    assert_eq!(strip_prefix_ignore_ascii_case("max", "max-age="), None);
    assert_eq!(
        strip_prefix_ignore_ascii_case("MAX-AGE=10", "max-age="),
        Some("10")
    );
    assert_eq!(strip_prefix_ignore_ascii_case("other=10", "max-age="), None);
    assert_eq!(parse_u64_ascii(""), None);
    assert_eq!(parse_u64_ascii("12a"), None);
    assert_eq!(parse_u64_ascii("99999999999999999999999"), None);
    assert_eq!(parse_u64_ascii("18446744073709551619"), None);
    assert_eq!(parse_u64_ascii("42"), Some(42));
    assert_eq!(parse_cache_control(None), (true, None));
    assert_eq!(parse_cache_control(Some("public, no-store")), (false, None));
    assert_eq!(parse_cache_control(Some("no-cache")), (false, None));
    assert_eq!(
        parse_cache_control(Some("private, max-age=10")),
        (false, None)
    );
    assert_eq!(
        parse_cache_control(Some("public, s-maxage=30, max-age=10")),
        (true, Some(30_000))
    );
    assert_eq!(
        parse_cache_control(Some("s-maxage=bad, max-age=15")),
        (true, Some(15_000))
    );
    assert_eq!(parse_cache_control(Some("max-age=bad")), (true, None));
    assert_eq!(parse_cache_control(Some("max-age=0")), (false, None));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/items".to_owned());
    assert_eq!(build_http_cache_key_cow(&ctx).as_ref(), "/items");
    let mut one_vals: VecDeque<String> = VecDeque::new();
    one_vals.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("z".to_owned(), one_vals);
    assert_eq!(build_http_cache_key_cow(&ctx).as_ref(), "/items?z=1");
    let mut multi_vals: VecDeque<String> = VecDeque::new();
    multi_vals.push_back("a".to_owned());
    multi_vals.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("a".to_owned(), multi_vals);
    assert_eq!(
        build_http_cache_key_cow(&ctx).as_ref(),
        "/items?a=a&a=b&z=1"
    );
    let mut slot_ctx: Context = Context::default();
    assert!(take_stashed_cache_hit(&mut slot_ctx).is_none());
    assert!(take_cache_key(&mut slot_ctx).is_none());
    let _: Option<Arc<dyn Any + Send + Sync>> = slot_ctx
        .get_mut_attributes()
        .insert("unrelated".to_owned(), Arc::new(1u8));
    assert!(take_stashed_cache_hit(&mut slot_ctx).is_none());
    assert!(take_cache_key(&mut slot_ctx).is_none());
    let entry: Arc<CacheEntry> = Arc::new(CacheEntry {
        value: CachedValue::bytes(b"v".to_vec()),
        expires_at_ms: cache_now_ms() + 10_000,
        footprint_bytes: 80,
        wire_cache: OnceLock::new(),
    });
    stash_cache_hit(
        &mut slot_ctx,
        StashedCacheHit {
            entry: Arc::clone(&entry),
            now_ms: cache_now_ms(),
            is_head: false,
        },
    );
    stash_cache_hit(
        &mut slot_ctx,
        StashedCacheHit {
            entry: Arc::clone(&entry),
            now_ms: cache_now_ms(),
            is_head: true,
        },
    );
    let shared_hit: Arc<dyn Any + Send + Sync> = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_HTTP_CACHE_HIT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_stashed_cache_hit(&mut slot_ctx).is_none());
    stash_cache_hit(
        &mut slot_ctx,
        StashedCacheHit {
            entry: Arc::clone(&entry),
            now_ms: cache_now_ms(),
            is_head: false,
        },
    );
    drop(shared_hit);
    let _: Option<Arc<dyn Any + Send + Sync>> = slot_ctx
        .get_mut_attributes()
        .insert(ATTR_HTTP_CACHE_HIT_MAP_KEY.to_owned(), Arc::new(99usize));
    assert!(take_stashed_cache_hit(&mut slot_ctx).is_none());
    stash_cache_hit(
        &mut slot_ctx,
        StashedCacheHit {
            entry,
            now_ms: cache_now_ms(),
            is_head: false,
        },
    );
    assert!(take_stashed_cache_hit(&mut slot_ctx).is_some());
    put_cache_key(&mut slot_ctx, Cow::Borrowed("/k1"));
    put_cache_key(&mut slot_ctx, Cow::Borrowed("/k2"));
    assert_eq!(take_cache_key(&mut slot_ctx), Some("/k2".to_owned()));
    put_cache_key(&mut slot_ctx, Cow::Borrowed("/k3"));
    let shared_key: Arc<dyn Any + Send + Sync> = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_HTTP_CACHE_KEY_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_cache_key(&mut slot_ctx), Some("/k3".to_owned()));
    put_cache_key(&mut slot_ctx, Cow::Borrowed("/k4"));
    drop(shared_key);
    assert_eq!(take_cache_key(&mut slot_ctx), Some("/k4".to_owned()));
    let _: Option<Arc<dyn Any + Send + Sync>> = slot_ctx
        .get_mut_attributes()
        .insert(ATTR_HTTP_CACHE_KEY_MAP_KEY.to_owned(), Arc::new(77usize));
    assert_eq!(take_cache_key(&mut slot_ctx), None);
    let shared_wrong_key: Arc<dyn Any + Send + Sync> = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_HTTP_CACHE_KEY_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_cache_key(&mut slot_ctx), None);
    drop(shared_wrong_key);
    put_cache_key(&mut slot_ctx, Cow::Borrowed("/k5"));
    assert_eq!(take_cache_key(&mut slot_ctx), Some("/k5".to_owned()));
    let mut s: String = "drain-me".to_owned();
    assert_eq!(take_string(&mut s), "drain-me");
    assert!(s.is_empty());
    let custom_store: MockCacheStore = MockCacheStore::default();
    assert_eq!(custom_store.purge_expired(), 0);
    let aged: CachedValue = CachedValue::bytes(b"age".to_vec());
    assert!(aged.age_secs() < 5);
}

#[tokio::test]
async fn test_sharded_memory_cache_eviction_poison_and_singleflight_edges() {
    let default_cache: ShardedMemoryCache = ShardedMemoryCache::default();
    assert_eq!(default_cache.total_bytes(), 0);
    assert!(default_cache.get_entry_sync("absent").is_none());
    assert!(default_cache.get_sync("absent").is_none());
    assert_eq!(default_cache.purge_expired(), 0);
    let cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_default_ttl_ms(5_000)
            .with_max_entries(4)
            .with_max_bytes(400),
    );
    cache.put_sync("zero-ttl".to_owned(), CachedValue::bytes(b"a".to_vec()), 0);
    assert!(cache.is_empty());
    cache.put_sync(
        "too-big".to_owned(),
        CachedValue::bytes(vec![b'x'; 500]),
        5_000,
    );
    assert!(cache.is_empty());
    let shard0_keys: Vec<String> = find_keys_in_shard(0, 6, "s0");
    let shard1_keys: Vec<String> = find_keys_in_shard(1, 2, "s1");
    let shard2_keys: Vec<String> = find_keys_in_shard(2, 1, "s2");
    cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"small".to_vec()),
        5_000,
    );
    assert!(cache.get_entry_sync("missing-key").is_none());
    assert!(cache.get_sync("missing-key").is_none());
    assert!(cache.total_bytes() > 0);
    let hit_entry: (Arc<CacheEntry>, u64) = cache.get_entry_sync(&shard0_keys[0]).unwrap();
    cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"much-larger-body-update".to_vec()),
        5_000,
    );
    drop(hit_entry);
    cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"s".to_vec()),
        5_000,
    );
    cache.put_sync(
        shard0_keys[1].clone(),
        CachedValue::bytes(vec![b'a'; 120]),
        5_000,
    );
    cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(vec![b'b'; 220]),
        5_000,
    );
    assert!(cache.get_sync(&shard0_keys[0]).is_some());
    assert!(!CacheStore::remove(&cache, "not-there").await);
    assert!(CacheStore::get(&cache, &shard0_keys[0]).await.is_some());
    CacheStore::put(
        &cache,
        shard0_keys[2].clone(),
        CachedValue::bytes(b"via-trait".to_vec()),
        5_000,
    )
    .await;
    assert!(CacheStore::get(&cache, &shard0_keys[2]).await.is_some());
    assert!(CacheStore::remove(&cache, &shard0_keys[0]).await);
    assert!(CacheStore::remove(&cache, &shard0_keys[2]).await);
    let evict_cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(3)
            .with_max_bytes(2_000),
    );
    evict_cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"a".to_vec()),
        9_000,
    );
    evict_cache.put_sync(
        shard0_keys[1].clone(),
        CachedValue::bytes(b"b".to_vec()),
        9_000,
    );
    evict_cache.put_sync(
        shard0_keys[2].clone(),
        CachedValue::bytes(b"c".to_vec()),
        9_000,
    );
    let ordered_keys: Vec<String> = {
        let guard: RwLockReadGuard<'_, ShardTable> =
            evict_cache.inner.shards[0].map.read().unwrap();
        guard
            .small
            .iter()
            .map(|(_, k, _): &(u64, String, Arc<CacheEntry>)| k.clone())
            .collect()
    };
    let middle_key: String = ordered_keys[1].clone();
    evict_cache.put_sync(
        middle_key.clone(),
        CachedValue::bytes(b"mid".to_vec()),
        1_000,
    );
    evict_cache.put_sync(
        shard0_keys[3].clone(),
        CachedValue::bytes(b"d".to_vec()),
        5_000,
    );
    assert!(evict_cache.get_sync(&middle_key).is_none());
    assert_eq!(evict_cache.len(), 3);
    evict_cache.put_sync(
        shard1_keys[0].clone(),
        CachedValue::bytes(b"other-shard".to_vec()),
        5_000,
    );
    assert!(evict_cache.get_sync(&shard1_keys[0]).is_none());
    let byte_cap_cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(8)
            .with_max_bytes(220),
    );
    byte_cap_cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(vec![b'z'; 100]),
        5_000,
    );
    byte_cap_cache.put_sync(
        shard1_keys[0].clone(),
        CachedValue::bytes(vec![b'y'; 100]),
        5_000,
    );
    assert!(byte_cap_cache.get_sync(&shard1_keys[0]).is_none());
    let purge_cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(2)
            .with_max_bytes(260),
    );
    purge_cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"exp".to_vec()),
        15,
    );
    purge_cache.put_sync(
        shard0_keys[1].clone(),
        CachedValue::bytes(b"keep-late".to_vec()),
        8_000,
    );
    assert_eq!(purge_cache.purge_expired(), 0);
    sleep(Duration::from_millis(30)).await;
    purge_cache.put_sync(
        shard0_keys[2].clone(),
        CachedValue::bytes(b"after-purge".to_vec()),
        4_000,
    );
    assert!(purge_cache.get_sync(&shard0_keys[0]).is_none());
    assert!(purge_cache.get_sync(&shard0_keys[2]).is_some());
    let byte_purge_cache: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(10)
            .with_max_bytes(240),
    );
    byte_purge_cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(vec![b'e'; 90]),
        15,
    );
    sleep(Duration::from_millis(30)).await;
    byte_purge_cache.put_sync(
        shard0_keys[1].clone(),
        CachedValue::bytes(vec![b'f'; 100]),
        5_000,
    );
    assert!(byte_purge_cache.get_sync(&shard0_keys[1]).is_some());
    let exp_entry_cache: ShardedMemoryCache = ShardedMemoryCache::default();
    exp_entry_cache.put_sync(
        shard0_keys[0].clone(),
        CachedValue::bytes(b"short".to_vec()),
        15,
    );
    sleep(Duration::from_millis(30)).await;
    assert!(exp_entry_cache.get_entry_sync(&shard0_keys[0]).is_none());
    exp_entry_cache.put_sync(
        shard0_keys[1].clone(),
        CachedValue::bytes(b"fresh".to_vec()),
        5_000,
    );
    ShardedMemoryCache::evict_expired_in_shard(
        &exp_entry_cache.inner.shards[0],
        &exp_entry_cache.inner.counters,
        0,
        &shard0_keys[1],
        0,
    );
    ShardedMemoryCache::evict_expired_in_shard(
        &exp_entry_cache.inner.shards[0],
        &exp_entry_cache.inner.counters,
        0,
        "absent-in-shard",
        u64::MAX,
    );
    exp_entry_cache.put_sync(
        shard1_keys[0].clone(),
        CachedValue::bytes(b"short-1".to_vec()),
        3_000,
    );
    exp_entry_cache.put_sync(
        shard2_keys[0].clone(),
        CachedValue::bytes(b"long-2".to_vec()),
        9_000,
    );
    poison_shard_rwlock(&exp_entry_cache, 0);
    ShardedMemoryCache::evict_expired_in_shard(
        &exp_entry_cache.inner.shards[0],
        &exp_entry_cache.inner.counters,
        0,
        &shard0_keys[1],
        u64::MAX,
    );
    assert!(exp_entry_cache.get_entry_sync(&shard0_keys[1]).is_none());
    assert!(exp_entry_cache.get_sync(&shard0_keys[1]).is_none());
    exp_entry_cache.put_sync(
        shard0_keys[2].clone(),
        CachedValue::bytes(b"ignored".to_vec()),
        5_000,
    );
    assert!(!CacheStore::remove(&exp_entry_cache, &shard0_keys[1]).await);
    assert_eq!(exp_entry_cache.purge_expired(), 0);
    let sf_cache: ShardedMemoryCache = ShardedMemoryCache::default();
    sf_cache.put_sync(
        "preloaded".to_owned(),
        CachedValue::bytes(b"fast".to_vec()),
        5_000,
    );
    let fast_hit: Option<CachedValue> = sf_cache
        .get_or_load("preloaded", 5_000, || async { None })
        .await;
    assert_eq!(fast_hit.unwrap().get_body().as_slice(), b"fast");
    let none_load: Option<CachedValue> = sf_cache
        .get_or_load("load-none", 5_000, || async { None })
        .await;
    assert!(none_load.is_none());
    let ready_key: &str = "ready-follower";
    let ready_idx: usize = cache_shard_index(ready_key);
    let ready_slot: Arc<InFlightSlot> = Arc::new(InFlightSlot {
        notify: Notify::new(),
        result: Mutex::new(Some(Some(CachedValue::bytes(b"already-done".to_vec())))),
    });
    let _: Option<Arc<InFlightSlot>> = sf_cache.inner.inflight[ready_idx]
        .lock()
        .unwrap()
        .insert(ready_key.to_owned(), ready_slot);
    let ready_res: Option<CachedValue> = sf_cache
        .get_or_load(ready_key, 5_000, || async { None })
        .await;
    assert_eq!(ready_res.unwrap().get_body().as_slice(), b"already-done");
    let poisoned_slot_key: &str = "poisoned-slot-follower";
    let poisoned_slot_idx: usize = cache_shard_index(poisoned_slot_key);
    let poisoned_slot: Arc<InFlightSlot> = Arc::new(InFlightSlot {
        notify: Notify::new(),
        result: Mutex::new(None),
    });
    poison_slot_result(&poisoned_slot);
    let _: Option<Arc<InFlightSlot>> = sf_cache.inner.inflight[poisoned_slot_idx]
        .lock()
        .unwrap()
        .insert(poisoned_slot_key.to_owned(), poisoned_slot);
    let poisoned_follower_res: Option<CachedValue> = sf_cache
        .get_or_load(poisoned_slot_key, 5_000, || async { None })
        .await;
    assert!(poisoned_follower_res.is_none());
    let leader_poison_key: String = shard0_keys[0].clone();
    let leader_poison_key_inner: String = leader_poison_key.clone();
    let sf_clone: ShardedMemoryCache = sf_cache.clone();
    let leader_res: Option<CachedValue> = sf_cache
        .get_or_load(&leader_poison_key, 5_000, || async move {
            let slot_arc: Arc<InFlightSlot> = {
                let guard: MutexGuard<'_, HashMapXxHash3_64<String, Arc<InFlightSlot>>> =
                    sf_clone.inner.inflight[0].lock().unwrap();
                Arc::clone(guard.get(&leader_poison_key_inner).unwrap())
            };
            poison_slot_result(&slot_arc);
            poison_inflight_mutex(&sf_clone, 0);
            None
        })
        .await;
    assert!(leader_res.is_none());
    let fallback_res: Option<CachedValue> = sf_cache
        .get_or_load(&shard0_keys[1], 5_000, || async {
            Some(CachedValue::bytes(b"direct".to_vec()))
        })
        .await;
    assert_eq!(fallback_res.unwrap().get_body().as_slice(), b"direct");
}

#[tokio::test]
async fn test_cache_plugin_and_hooks_full_matrix() {
    let (mut stream, client, listener): (Stream, TcpStream, TcpListener) = make_test_stream().await;
    let slot_local: OnceLock<CachePlugin> = OnceLock::new();
    let init_local: &CachePlugin = CachePlugin::init_in(&slot_local, CacheConfig::default());
    assert!(init_local.get_local_store().is_some());
    assert_eq!(
        init_local.get_config().get_default_ttl_ms(),
        DEFAULT_CACHE_TTL_MS
    );
    let slot_custom: OnceLock<CachePlugin> = OnceLock::new();
    let custom_store: Arc<MockCacheStore> = Arc::new(MockCacheStore::default());
    let init_custom: &CachePlugin = CachePlugin::init_with_store_in(
        &slot_custom,
        CacheConfig::default(),
        Arc::clone(&custom_store) as Arc<dyn CacheStore>,
    );
    assert!(init_custom.get_local_store().is_none());
    let _store_ref: &Arc<dyn CacheStore> = init_custom.get_store();
    let local_diag_on: CachePlugin = CachePlugin::new_local(CacheConfig::default());
    let mut cfg_no_diag: CacheConfig = CacheConfig::default();
    cfg_no_diag
        .set_emit_diagnostic_headers(false)
        .set_bypass_authenticated(false)
        .set_max_entry_bytes(16);
    let local_diag_off: CachePlugin = CachePlugin::new_local(cfg_no_diag.clone());
    let mut cfg_zero_ttl: CacheConfig = CacheConfig::default();
    cfg_zero_ttl.set_default_ttl_ms(0);
    let local_zero_ttl: CachePlugin = CachePlugin::new_local(cfg_zero_ttl);
    let now_ms: u64 = cache_now_ms();
    let small_entry: CacheEntry = CacheEntry {
        value: CachedValue::new(
            200,
            vec![("content-type".to_owned(), "text/plain".to_owned())],
            b"small".to_vec(),
        ),
        expires_at_ms: now_ms + 5_000,
        footprint_bytes: 90,
        wire_cache: OnceLock::new(),
    };
    let large_entry: CacheEntry = CacheEntry {
        value: CachedValue::bytes(vec![b'L'; 600]),
        expires_at_ms: now_ms + 5_000,
        footprint_bytes: 700,
        wire_cache: OnceLock::new(),
    };
    let no_wire_entry: CacheEntry = CacheEntry {
        value: CachedValue::new(
            204,
            vec![("x-custom".to_owned(), "1".to_owned())],
            Vec::new(),
        ),
        expires_at_ms: now_ms + 5_000,
        footprint_bytes: 80,
        wire_cache: OnceLock::new(),
    };
    let mut ctx_fast_diag: Context = Context::default();
    ctx_fast_diag
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    local_diag_on
        .send_cached_entry(&mut stream, &mut ctx_fast_diag, &small_entry, now_ms, false)
        .await;
    local_diag_off
        .send_cached_entry(&mut stream, &mut ctx_fast_diag, &small_entry, now_ms, false)
        .await;
    local_diag_on
        .send_cached_entry(&mut stream, &mut ctx_fast_diag, &large_entry, now_ms, false)
        .await;
    local_diag_on
        .send_cached_entry(
            &mut stream,
            &mut ctx_fast_diag,
            &no_wire_entry,
            now_ms,
            false,
        )
        .await;
    let mut ctx_head: Context = Context::default();
    ctx_head.get_mut_request().set_version(HttpVersion::Http1_1);
    local_diag_off
        .send_cached_entry(&mut stream, &mut ctx_head, &small_entry, now_ms, true)
        .await;
    let mut ctx_http10: Context = Context::default();
    ctx_http10
        .get_mut_request()
        .set_version(HttpVersion::Http1_0);
    local_diag_on
        .send_cached_entry(&mut stream, &mut ctx_http10, &small_entry, now_ms, false)
        .await;
    let mut ctx_pre_hdr: Context = Context::default();
    ctx_pre_hdr
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_pre_hdr.get_mut_response().set_header("x-pre", "1");
    local_diag_on
        .send_cached_entry(&mut stream, &mut ctx_pre_hdr, &small_entry, now_ms, false)
        .await;
    let local_store: &ShardedMemoryCache = local_diag_on.get_local_store().unwrap();
    local_store.put_sync("/hit".to_owned(), CachedValue::bytes(b"ok".to_vec()), 5_000);
    let mut post_ctx: Context = Context::default();
    post_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/hit".to_owned());
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_on, &mut post_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_on, &mut stream, &mut post_ctx).await,
        Status::Continue
    );
    let mut head_hit_ctx: Context = Context::default();
    head_hit_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Head)
        .set_path("/hit".to_owned());
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_on, &mut stream, &mut head_hit_ctx).await,
        Status::Reject
    );
    let mut head_miss_ctx: Context = Context::default();
    head_miss_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/miss-head".to_owned());
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_on, &mut head_miss_ctx),
        Some(Status::Continue)
    );
    let mut auth_ctx: Context = Context::default();
    auth_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/hit".to_owned());
    set_req_header(auth_ctx.get_mut_request(), AUTHORIZATION, "Bearer tok");
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_on, &mut auth_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_on, &mut stream, &mut auth_ctx).await,
        Status::Continue
    );
    let mut cookie_ctx: Context = Context::default();
    cookie_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/hit".to_owned());
    set_req_header(cookie_ctx.get_mut_request(), COOKIE, "sid=1");
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_on, &mut cookie_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_on, &mut stream, &mut cookie_ctx).await,
        Status::Continue
    );
    let mut nostore_ctx: Context = Context::default();
    nostore_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/hit".to_owned());
    set_req_header(nostore_ctx.get_mut_request(), CACHE_CONTROL, "no-store");
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_off, &mut nostore_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_off, &mut stream, &mut nostore_ctx).await,
        Status::Continue
    );
    let mut auth_allowed_ctx: Context = Context::default();
    auth_allowed_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/miss-auth".to_owned());
    set_req_header(
        auth_allowed_ctx.get_mut_request(),
        AUTHORIZATION,
        "Bearer ok",
    );
    set_req_header(auth_allowed_ctx.get_mut_request(), CACHE_CONTROL, "public");
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&local_diag_off, &mut auth_allowed_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheRequestHook::handle_with(&local_diag_off, &mut stream, &mut auth_allowed_ctx).await,
        Status::Continue
    );
    let custom_diag_on: CachePlugin = CachePlugin::new_with_store(
        CacheConfig::default(),
        Arc::clone(&custom_store) as Arc<dyn CacheStore>,
    );
    let custom_diag_off: CachePlugin = CachePlugin::new_with_store(
        cfg_no_diag,
        Arc::clone(&custom_store) as Arc<dyn CacheStore>,
    );
    let mut custom_miss_ctx: Context = Context::default();
    custom_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/remote".to_owned());
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&custom_diag_on, &mut custom_miss_ctx),
        None
    );
    assert_eq!(
        CacheRequestHook::handle_with(&custom_diag_on, &mut stream, &mut custom_miss_ctx).await,
        Status::Continue
    );
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&custom_diag_on, &mut custom_miss_ctx),
        None
    );
    custom_miss_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header("content-type", "text/plain")
        .set_header(HEADER_X_CACHE, "STALE")
        .set_header(AGE, "9")
        .set_body(b"remote-body".as_slice());
    let _: Option<VecDeque<String>> = custom_miss_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(
        CacheResponseHook::handle_with(&custom_diag_on, &mut custom_miss_ctx).await,
        Status::Continue
    );
    let mut custom_hit_get: Context = Context::default();
    custom_hit_get
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/remote".to_owned());
    assert_eq!(
        CacheRequestHook::handle_with(&custom_diag_on, &mut stream, &mut custom_hit_get).await,
        Status::Reject
    );
    let mut custom_hit_head: Context = Context::default();
    custom_hit_head
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/remote".to_owned());
    assert_eq!(
        CacheRequestHook::handle_with(&custom_diag_off, &mut stream, &mut custom_hit_head).await,
        Status::Reject
    );
    let mut empty_resp_ctx: Context = Context::default();
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut empty_resp_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut empty_resp_ctx).await,
        Status::Continue
    );
    let mut unrelated_resp_ctx: Context = Context::default();
    let _: Option<Arc<dyn Any + Send + Sync>> = unrelated_resp_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1u8));
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut unrelated_resp_ctx),
        Some(Status::Continue)
    );
    let mut status_404_ctx: Context = Context::default();
    put_cache_key(&mut status_404_ctx, Cow::Borrowed("/r404"));
    status_404_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::NotFound.code());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut status_404_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut status_404_ctx, Cow::Borrowed("/r404"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut status_404_ctx).await,
        Status::Continue
    );
    let mut big_body_ctx: Context = Context::default();
    put_cache_key(&mut big_body_ctx, Cow::Borrowed("/rbig"));
    big_body_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(vec![b'b'; 32]);
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_off, &mut big_body_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut big_body_ctx, Cow::Borrowed("/rbig"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_off, &mut big_body_ctx).await,
        Status::Continue
    );
    let mut resp_nostore_ctx: Context = Context::default();
    put_cache_key(&mut resp_nostore_ctx, Cow::Borrowed("/rns"));
    resp_nostore_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(CACHE_CONTROL, "no-store")
        .set_body(b"ok".as_slice());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut resp_nostore_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut resp_nostore_ctx, Cow::Borrowed("/rns"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut resp_nostore_ctx).await,
        Status::Continue
    );
    let mut resp_vary_ctx: Context = Context::default();
    put_cache_key(&mut resp_vary_ctx, Cow::Borrowed("/rvary"));
    resp_vary_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(VARY, " * ")
        .set_body(b"ok".as_slice());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut resp_vary_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut resp_vary_ctx, Cow::Borrowed("/rvary"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut resp_vary_ctx).await,
        Status::Continue
    );
    let mut resp_zero_ttl_ctx: Context = Context::default();
    put_cache_key(&mut resp_zero_ttl_ctx, Cow::Borrowed("/rzttl"));
    resp_zero_ttl_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok".as_slice());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_zero_ttl, &mut resp_zero_ttl_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut resp_zero_ttl_ctx, Cow::Borrowed("/rzttl"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_zero_ttl, &mut resp_zero_ttl_ctx).await,
        Status::Continue
    );
    let mut resp_store_local_ctx: Context = Context::default();
    put_cache_key(&mut resp_store_local_ctx, Cow::Borrowed("/rlocal"));
    resp_store_local_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header("content-type", "text/plain")
        .set_header(HEADER_X_CACHE, "PRESET")
        .set_header(AGE, "1")
        .set_body(b"ok".as_slice());
    let _: Option<VecDeque<String>> = resp_store_local_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_diag_on, &mut resp_store_local_ctx),
        Some(Status::Continue)
    );
    put_cache_key(&mut resp_store_local_ctx, Cow::Borrowed("/rlocal2"));
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut resp_store_local_ctx).await,
        Status::Continue
    );
    let mut fresh_handle_resp_ctx: Context = Context::default();
    put_cache_key(&mut fresh_handle_resp_ctx, Cow::Borrowed("/rlocal3"));
    fresh_handle_resp_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok3".as_slice());
    assert_eq!(
        CacheResponseHook::handle_with(&local_diag_on, &mut fresh_handle_resp_ctx).await,
        Status::Continue
    );
    assert_eq!(
        response_header_back(fresh_handle_resp_ctx.get_response(), HEADER_X_CACHE),
        Some(X_CACHE_MISS)
    );
    assert!(local_store.get_sync("/rlocal").is_some());
    assert!(local_store.get_sync("/rlocal2").is_some());
    assert!(custom_store.remove("/remote").await);
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_cache_single_entry_shard_miss() {
    let cache: ShardedMemoryCache = ShardedMemoryCache::new(CacheConfig::default());
    let base_key: &str = "single-shard-k0";
    let target_shard: usize = cache_shard_index(base_key);
    cache.put_sync(
        base_key.to_owned(),
        CachedValue::new(200, Vec::new(), b"v".to_vec()),
        60_000,
    );
    let mut probe: usize = 1;
    let mut sibling_key: String = format!("single-shard-k{probe}");
    while cache_shard_index(&sibling_key) != target_shard {
        probe += 1;
        sibling_key = format!("single-shard-k{probe}");
    }
    assert!(cache.get_sync(&sibling_key).is_none());
}

#[tokio::test]
async fn test_cache_inflight_leader_cancel_wakes_follower() {
    let cache: Arc<ShardedMemoryCache> = Arc::new(ShardedMemoryCache::new(CacheConfig::default()));
    let entered: Arc<tokio::sync::Notify> = Arc::new(tokio::sync::Notify::new());
    let entered_leader: Arc<tokio::sync::Notify> = Arc::clone(&entered);
    let cache_leader: Arc<ShardedMemoryCache> = Arc::clone(&cache);
    let leader: tokio::task::JoinHandle<Option<CachedValue>> = tokio::spawn(async move {
        cache_leader
            .get_or_load("cancel-key", 60_000, || async move {
                entered_leader.notify_one();
                tokio::time::sleep(Duration::from_secs(30)).await;
                Some(CachedValue::new(200, Vec::new(), b"late".to_vec()))
            })
            .await
    });
    entered.notified().await;
    let cache_follower: Arc<ShardedMemoryCache> = Arc::clone(&cache);
    let follower: tokio::task::JoinHandle<Option<CachedValue>> = tokio::spawn(async move {
        cache_follower
            .get_or_load("cancel-key", 60_000, || async {
                Some(CachedValue::new(200, Vec::new(), b"unused".to_vec()))
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    leader.abort();
    let _: Result<Option<CachedValue>, tokio::task::JoinError> = leader.await;
    let follower_res: Option<CachedValue> = tokio::time::timeout(Duration::from_secs(2), follower)
        .await
        .unwrap()
        .unwrap();
    assert!(follower_res.is_none());
    let fresh: Option<CachedValue> = cache
        .get_or_load("cancel-key", 60_000, || async {
            Some(CachedValue::new(200, Vec::new(), b"ok".to_vec()))
        })
        .await;
    assert_eq!(fresh.unwrap().body.as_slice(), b"ok");
}

#[tokio::test]
async fn test_cache_wave6_head_wire_query_sort_and_long_miss() {
    let mut q_ctx_small: Context = Context::default();
    q_ctx_small.get_mut_request().set_path("/items".to_owned());
    for (k, v) in [
        ("z", VecDeque::from(["9".to_owned(), "8".to_owned()])),
        ("a", VecDeque::from(["1".to_owned()])),
        ("m", VecDeque::from(["5".to_owned()])),
    ] {
        let _: Option<VecDeque<String>> = q_ctx_small
            .get_mut_request()
            .get_mut_querys()
            .insert(k.to_owned(), v);
    }
    assert_eq!(
        build_http_cache_key_cow(&q_ctx_small).as_ref(),
        "/items?a=1&m=5&z=9&z=8"
    );
    let mut q_ctx_big: Context = Context::default();
    q_ctx_big.get_mut_request().set_path("/big".to_owned());
    for idx in (0..10usize).rev() {
        let _: Option<VecDeque<String>> = q_ctx_big.get_mut_request().get_mut_querys().insert(
            format!("k{idx}"),
            VecDeque::from([format!("v{idx}"), format!("w{idx}")]),
        );
    }
    let big_key: String = build_http_cache_key_cow(&q_ctx_big).into_owned();
    assert!(big_key.starts_with("/big?k0=v0&k0=w0&k1=v1&k1=w1"));
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut cfg_no_diag: CacheConfig = CacheConfig::default();
    cfg_no_diag.set_emit_diagnostic_headers(false);
    let plugin_no_diag: CachePlugin = CachePlugin::new_local(cfg_no_diag);
    plugin_no_diag.get_local_store().unwrap().put_sync(
        "/h".to_owned(),
        CachedValue::new(200, Vec::new(), b"hello".to_vec()),
        60_000,
    );
    let mut head_no_diag_ctx: Context = Context::default();
    head_no_diag_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/h".to_owned());
    assert_eq!(
        CacheRequestHook::handle_with(&plugin_no_diag, &mut stream, &mut head_no_diag_ctx).await,
        Status::Reject
    );
    let mut head_h2_ctx: Context = Context::default();
    head_h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head)
        .set_path("/h".to_owned());
    assert_eq!(
        CacheRequestHook::handle_with(&plugin_no_diag, &mut stream, &mut head_h2_ctx).await,
        Status::Reject
    );
    let long_path: String = format!("/{}", "a".repeat(300));
    let mut long_miss_sync: Context = Context::default();
    long_miss_sync
        .get_mut_request()
        .set_method(Method::Get)
        .set_path(long_path.clone());
    assert_eq!(
        CacheRequestHook::try_handle_sync_with(&plugin_no_diag, &mut long_miss_sync),
        Some(Status::Continue)
    );
    let mut long_miss_async: Context = Context::default();
    long_miss_async
        .get_mut_request()
        .set_method(Method::Get)
        .set_path(long_path);
    assert_eq!(
        CacheRequestHook::handle_with(&plugin_no_diag, &mut stream, &mut long_miss_async).await,
        Status::Continue
    );
}

#[tokio::test]
async fn test_cache_wave7_direct_wire_and_if_none_match_304() {
    assert_eq!(find_comma_simd(b""), None);
    assert_eq!(find_comma_simd(b"a,b"), Some(1));
    assert_eq!(find_comma_simd(b"abc"), None);
    assert_eq!(find_comma_simd(b"0123456789abcdef,tail"), Some(16));
    assert_eq!(find_comma_simd(b"0123456789,abcdef012345"), Some(10));
    assert_eq!(find_comma_simd(b"0123456789abcdef0123456789abcdef"), None);
    assert!(etag_matches_if_none_match("*", "\"abc\""));
    assert!(etag_matches_if_none_match("\"abc\"", "\"abc\""));
    assert!(etag_matches_if_none_match("W/\"abc\"", "\"abc\""));
    assert!(etag_matches_if_none_match(
        "\"x\", W/\"abc\", \"y\"",
        "W/\"abc\""
    ));
    assert!(!etag_matches_if_none_match("\"x\", \"y\"", "\"abc\""));
    assert!(!is_valid_cache_header_name(""));
    assert!(!is_valid_cache_header_name("bad name"));
    assert!(is_valid_cache_header_name("x-ok"));
    assert!(is_valid_cache_header_value("ok\tval"));
    assert!(!is_valid_cache_header_value("bad\r\nval"));
    assert!(!is_valid_cache_header_value("bad\x7fval"));
    assert!(
        build_cached_http11_wire(&CachedValue::new(
            200,
            vec![("bad name".to_owned(), "v".to_owned())],
            Vec::new(),
        ))
        .is_none()
    );
    assert!(
        build_cached_http11_wire(&CachedValue::new(
            200,
            vec![("x-ok".to_owned(), "bad\nval".to_owned())],
            Vec::new(),
        ))
        .is_none()
    );
    assert!(
        build_cached_http11_wire(&CachedValue::new(
            200,
            vec![(
                "content-type".to_owned(),
                "text/event-stream; charset=utf-8".to_owned()
            )],
            Vec::new(),
        ))
        .is_none()
    );
    let custom_wire: Box<CachedHttp11Wire> = build_cached_http11_wire(&CachedValue::new(
        200,
        vec![
            ("connection".to_owned(), "close".to_owned()),
            ("content-length".to_owned(), "999".to_owned()),
            ("x-extra".to_owned(), "v".to_owned()),
            ("etag".to_owned(), "\"e1\"".to_owned()),
        ],
        Vec::new(),
    ))
    .unwrap();
    assert_eq!(custom_wire.etag.as_deref(), Some("\"e1\""));
    assert!(
        custom_wire
            .wire_304_without_diag
            .starts_with(b"HTTP/1.1 304")
    );
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let mut client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let plugin_diag: CachePlugin = CachePlugin::new_local(CacheConfig::default());
    plugin_diag.get_local_store().unwrap().put_sync(
        "/etag".to_owned(),
        CachedValue::new(
            200,
            vec![("etag".to_owned(), "\"e1\"".to_owned())],
            b"payload".to_vec(),
        ),
        60_000,
    );
    let mut ctx_304_diag: Context = Context::default();
    ctx_304_diag
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/etag".to_owned());
    ctx_304_diag.get_mut_request().get_mut_headers().insert(
        "if-none-match".to_owned(),
        VecDeque::from(["\"e1\"".to_owned()]),
    );
    assert_eq!(
        CacheRequestHook::handle_with(&plugin_diag, &mut stream, &mut ctx_304_diag).await,
        Status::Reject
    );
    let mut buf: [u8; 512] = [0u8; 512];
    let n1: usize = client.read(&mut buf).await.unwrap();
    let wire1: &str = from_utf8(&buf[..n1]).unwrap();
    assert!(wire1.starts_with("HTTP/1.1 304 Not Modified\r\n"));
    assert!(wire1.contains("x-cache: HIT\r\n"));
    let mut cfg_no_diag: CacheConfig = CacheConfig::default();
    cfg_no_diag.set_emit_diagnostic_headers(false);
    let plugin_no_diag: CachePlugin = CachePlugin::new_local(cfg_no_diag);
    plugin_no_diag.get_local_store().unwrap().put_sync(
        "/etag".to_owned(),
        CachedValue::new(
            200,
            vec![("etag".to_owned(), "\"e1\"".to_owned())],
            b"payload".to_vec(),
        ),
        60_000,
    );
    assert_eq!(
        CacheRequestHook::handle_with(&plugin_no_diag, &mut stream, &mut ctx_304_diag).await,
        Status::Reject
    );
    let n2: usize = client.read(&mut buf).await.unwrap();
    let wire2: &str = from_utf8(&buf[..n2]).unwrap();
    assert!(wire2.starts_with("HTTP/1.1 304 Not Modified\r\n"));
    assert!(!wire2.contains("x-cache:"));
}

#[test]
fn test_cache_wave15_large_maps_simd_and_shard_edges() {
    let mut small_req: Request = Request::default();
    set_req_header(&mut small_req, "host", "example.com");
    assert_eq!(request_header_back(&small_req, "missing"), None);

    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        set_req_header(&mut big_req, &format!("x-h-{i}"), &format!("v-{i}"));
    }
    assert_eq!(request_header_back(&big_req, "x-h-3"), Some("v-3"));
    assert_eq!(request_header_back(&big_req, "x-missing"), None);
    assert!(!should_bypass_request_cache(&big_req, true));
    set_req_header(&mut big_req, CACHE_CONTROL, "no-store");
    assert!(should_bypass_request_cache(&big_req, false));
    set_req_header(&mut big_req, COOKIE, "s=1");
    assert!(should_bypass_request_cache(&big_req, true));
    set_req_header(&mut big_req, AUTHORIZATION, "Bearer tok");
    assert!(should_bypass_request_cache(&big_req, true));

    let mut big_resp: Response = Response::default();
    for i in 0..24usize {
        big_resp.set_header(format!("x-r-{i}"), format!("v-{i}"));
    }
    assert_eq!(response_header_back(&big_resp, "x-r-2"), Some("v-2"));
    assert_eq!(response_header_back(&big_resp, "x-missing"), None);

    assert!(is_valid_cache_header_value(
        "0123456789abcdef_valid_header_val"
    ));
    assert!(!is_valid_cache_header_value("01234\r56789abcdef_simd_ctl"));
    assert!(!is_valid_cache_header_value("0123456789abcdef\r\nevil"));
    assert!(!is_valid_cache_header_value("0123456789abcdef\x7fevil"));

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(take_cache_key(&mut big_ctx).is_none());
    put_cache_key(&mut big_ctx, Cow::Borrowed("/big"));
    assert_eq!(take_cache_key(&mut big_ctx).as_deref(), Some("/big"));

    let cache: ShardedMemoryCache = ShardedMemoryCache::default();
    let val: CachedValue = CachedValue::bytes(b"ok".to_vec());
    let keys: Vec<String> = find_keys_in_shard(0, 6, "w15");
    for key in &keys {
        cache.put_sync(key.clone(), val.clone(), 60_000);
    }
    assert!(cache.get_sync(&keys[5]).is_some());
    assert!(cache.get_sync("missing-key").is_none());

    let mut big_scan_resp: Response = Response::default();
    for i in 0..24usize {
        big_scan_resp.set_header(format!("x-r-{i}"), format!("v-{i}"));
    }
    big_scan_resp
        .set_header(CACHE_CONTROL, "max-age=12")
        .set_header(VARY, " * ")
        .set_header(HEADER_X_CACHE, "HIT")
        .set_header("via", "1.1 edge")
        .set_header("x-other", "val");
    assert_eq!(
        scan_response_cache_headers(&big_scan_resp),
        (Some("max-age=12"), true, true)
    );
    let mut small_scan_resp: Response = Response::default();
    assert_eq!(response_header_back(&small_scan_resp, CACHE_CONTROL), None);
    small_scan_resp.set_header("via", "1.1");
    assert_eq!(response_header_back(&small_scan_resp, CACHE_CONTROL), None);
    assert_eq!(response_header_back(&small_scan_resp, "via"), Some("1.1"));

    assert_eq!(
        parse_cache_control(Some(
            "immutable, public, , no-transform, must-revalidate, stale-while-revalidate=60, s-maxage=bad, max-age=bad, max-age=15"
        )),
        (true, Some(15_000))
    );
    assert!(etag_matches_if_none_match("\"other\", *", "\"tag\""));

    let local_p: CachePlugin = CachePlugin::new_local(CacheConfig::default());
    let mut ctx_hdr_lens: Context = Context::default();
    put_cache_key(&mut ctx_hdr_lens, Cow::Borrowed("/hdr-lens"));
    ctx_hdr_lens
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header("via", "1.1")
        .set_header("x-other", "ok")
        .set_header(HEADER_X_CACHE, "STALE")
        .set_header(AGE, "5")
        .set_body(b"payload".as_slice());
    assert_eq!(
        CacheResponseHook::try_handle_sync_with(&local_p, &mut ctx_hdr_lens),
        Some(Status::Continue)
    );
}

#[test]
fn test_cache_wave19_shard_promotion_and_slots() {
    let mut table: ShardTable = ShardTable::new();
    assert!(table.is_empty());
    let mut keys: Vec<(u64, String)> = Vec::new();
    for i in 0..12usize {
        let k: String = format!("/shard0/key/{i}");
        let h: u64 = cache_shard_hash(&k).1;
        let entry: Arc<CacheEntry> = Arc::new(CacheEntry {
            value: CachedValue::bytes(vec![b'x'; 8]),
            expires_at_ms: 1_000 + (i as u64) * 100,
            footprint_bytes: 32,
            wire_cache: OnceLock::new(),
        });
        table.insert_new(h, k.clone(), entry);
        keys.push((h, k));
    }
    assert!(!table.is_empty());
    assert!(table.large.is_some());
    assert!(table.get(&keys[0].1, keys[0].0).is_some());
    assert!(table.get_mut(&keys[1].1, keys[1].0).is_some());
    assert!(table.get("/missing", 0).is_none());
    let removed: Option<Arc<CacheEntry>> = table.remove(&keys[11].1, keys[11].0);
    assert!(removed.is_some());
    let evicted_bytes: usize = table.evict_oldest();
    assert_eq!(evicted_bytes, 32);
    let (evicted, freed, next_min): (usize, usize, u64) = table.purge_expired(1_350);
    assert!(evicted >= 2);
    assert!(freed >= 64);
    assert!(next_min >= 1_400);

    let mut resp_small: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_small
        .get_mut_headers()
        .insert("x-empty-hdr".to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp_small, "x-empty-hdr", "v1");
    upsert_response_header_fast(&mut resp_small, "x-empty-hdr", "v1");
    upsert_response_header_fast(&mut resp_small, "x-empty-hdr", "v2");
    assert_eq!(
        resp_small.try_get_header_front("x-empty-hdr"),
        Some("v2".to_owned())
    );
    let mut resp_big: Response = Response::default();
    for i in 0..24usize {
        resp_big.set_header(format!("x-h-{i}"), "1");
    }
    upsert_response_header_fast(&mut resp_big, "x-h-3", "2");
    assert_eq!(resp_big.try_get_header_front("x-h-3"), Some("2".to_owned()));

    let mut ctx_shared: Context = Context::default();
    put_cache_key(&mut ctx_shared, Cow::Borrowed("/shared-key"));
    let cloned_arc: ArcAnySendSync = ctx_shared
        .get_attributes()
        .get(ATTR_HTTP_CACHE_KEY_MAP_KEY)
        .unwrap()
        .clone();
    assert_eq!(
        take_cache_key(&mut ctx_shared).as_deref(),
        Some("/shared-key")
    );
    assert_eq!(
        deactivate_and_borrow_cache_key(&mut ctx_shared),
        Some("/shared-key")
    );
    drop(cloned_arc);
    assert_eq!(
        deactivate_and_borrow_cache_key(&mut ctx_shared),
        Some("/shared-key")
    );
    assert!(deactivate_and_borrow_cache_key(&mut ctx_shared).is_none());
    let cloned_inactive: ArcAnySendSync = ctx_shared
        .get_attributes()
        .get(ATTR_HTTP_CACHE_KEY_MAP_KEY)
        .unwrap()
        .clone();
    assert!(deactivate_and_borrow_cache_key(&mut ctx_shared).is_none());
    assert!(take_cache_key(&mut ctx_shared).is_none());
    drop(cloned_inactive);
    let _: Option<ArcAnySendSync> = ctx_shared
        .get_mut_attributes()
        .insert(ATTR_HTTP_CACHE_KEY_MAP_KEY.to_owned(), Arc::new(99u32));
    assert!(deactivate_and_borrow_cache_key(&mut ctx_shared).is_none());

    let mut small_tbl: ShardTable = ShardTable::new();
    let h1: u64 = cache_shard_hash("k1").1;
    let h2: u64 = cache_shard_hash("k2").1;
    let mk_entry: fn(u64) -> Arc<CacheEntry> = |exp: u64| {
        Arc::new(CacheEntry {
            value: CachedValue::bytes(vec![b'a'; 4]),
            expires_at_ms: exp,
            footprint_bytes: 16,
            wire_cache: OnceLock::new(),
        })
    };
    small_tbl.insert_new(h1, "k1".to_owned(), mk_entry(100));
    small_tbl.insert_new(h2, "k2".to_owned(), mk_entry(200));
    small_tbl
        .small
        .push((h1, "k1_coll".to_owned(), mk_entry(150)));
    assert!(small_tbl.get("k1_other", h1).is_none());
    assert!(small_tbl.get_mut("k1_other", h1).is_none());
    assert!(small_tbl.remove("k1_other", h1).is_none());
    assert!(small_tbl.remove("missing", 0).is_none());
    assert!(small_tbl.remove("k2", h2).is_some());

    let single_c: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(4)
            .with_max_bytes(4_096),
    );
    let shard_one: usize = cache_shard_index("/one");
    let k_same: String = (0..4_096usize)
        .map(|i: usize| format!("/same-shard-{i}"))
        .find(|k: &String| cache_shard_index(k) == shard_one)
        .unwrap();
    single_c.put_sync("/one".to_owned(), CachedValue::bytes(vec![b'a'; 60]), 10);
    single_c.put_sync(k_same.clone(), CachedValue::bytes(vec![b'b'; 60]), 10);
    ShardedMemoryCache::evict_expired_in_shard(
        &single_c.inner.shards[shard_one],
        &single_c.inner.counters,
        shard_one,
        "/one",
        u64::MAX,
    );
    ShardedMemoryCache::evict_expired_in_shard(
        &single_c.inner.shards[shard_one],
        &single_c.inner.counters,
        shard_one,
        &k_same,
        u64::MAX,
    );
    let over_c: ShardedMemoryCache = ShardedMemoryCache::new(
        CacheConfig::default()
            .with_max_entries(4)
            .with_max_bytes(320),
    );
    let k_other: String = (0..128usize)
        .map(|i: usize| format!("/k{i}"))
        .find(|k: &String| cache_shard_index(k) != shard_one)
        .unwrap();
    over_c.put_sync("/one".to_owned(), CachedValue::bytes(vec![b'a'; 80]), 5_000);
    over_c.put_sync(k_other, CachedValue::bytes(vec![b'b'; 80]), 5_000);
    over_c.put_sync(
        "/one".to_owned(),
        CachedValue::bytes(vec![b'c'; 180]),
        5_000,
    );
    assert!(over_c.get_sync("/one").is_none());
    let rt_rem: ShardedMemoryCache = ShardedMemoryCache::default();
    rt_rem.put_sync(
        "/rem-only".to_owned(),
        CachedValue::bytes(b"v".to_vec()),
        5_000,
    );
    let removed_fut: CacheFuture<'_, bool> = rt_rem.remove("/rem-only");
    drop(removed_fut);
    assert!(rt_rem.is_empty());
}

#[test]
fn test_cache_wave27_header_len_guards_and_swar() {
    assert_eq!(find_comma_simd(b"abc,defgh"), Some(3));
    assert_eq!(find_comma_simd(b"abcdefghij"), None);
    let mut resp_lens: Response = Response::default();
    resp_lens
        .set_header("etag", "\"1\"")
        .set_header("authorization", "Bearer tok")
        .set_header("x-other", "ok");
    assert_eq!(
        scan_response_cache_headers(&resp_lens),
        (None, false, false)
    );
    let mut req_lens: Request = Request::default();
    set_req_header(&mut req_lens, "accept", "text/plain");
    set_req_header(&mut req_lens, "x-thirteen-13", "v");
    assert!(!should_bypass_request_cache(&req_lens, true));
    set_req_header(&mut req_lens, COOKIE, "a=1");
    assert!(!should_bypass_request_cache(&req_lens, false));
}
