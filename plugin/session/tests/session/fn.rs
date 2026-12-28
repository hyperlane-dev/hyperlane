use super::*;

#[tokio::test]
async fn test_session_signed_cookie_dirty_tracking_regeneration_and_destroy() {
    let secret: Vec<u8> = b"session-hmac-secret-key".to_vec();
    let cfg: SessionConfig = SessionConfig::default()
        .with_signing_secret(secret.clone())
        .with_ttl_secs(120);
    let store: Arc<InMemorySessionStore> = Arc::new(InMemorySessionStore::new(128));
    let plugin: SessionPlugin =
        SessionPlugin::from_parts(cfg, store.clone(), Some((*store).clone()));
    let mut req1: Context = Context::default();
    let h1: SessionHandle = plugin.load_into_context(&mut req1).await;
    plugin.persist_from_context(&mut req1).await;
    assert_eq!(store.len(), 0usize);
    assert!(
        req1.get_response()
            .try_get_header_back(SET_COOKIE)
            .is_none()
    );
    h1.insert("user", "alice");
    let first_id: String = h1.id();
    plugin.persist_from_context(&mut req1).await;
    assert_eq!(store.len(), 1usize);
    let set_cookie1: String = req1.get_response().try_get_header_back(SET_COOKIE).unwrap();
    let raw_cookie_val: &str = set_cookie1
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1;
    assert_eq!(
        SessionPlugin::verify_session_cookie(raw_cookie_val, &secret).as_deref(),
        Some(first_id.as_str())
    );
    assert!(SessionPlugin::verify_session_cookie(&format!("{raw_cookie_val}0"), &secret).is_none());
    let mut req2: Context = Context::default();
    req2.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={raw_cookie_val}")]),
    );
    let h2: SessionHandle = plugin.load_into_context(&mut req2).await;
    assert_eq!(h2.get("user").as_deref(), Some("alice"));
    assert!(!h2.is_dirty());
    let rotated_id: String = h2.regenerate_id();
    assert_ne!(rotated_id, first_id);
    plugin.persist_from_context(&mut req2).await;
    assert!(store.load(&first_id).await.is_none());
    assert!(store.load(&rotated_id).await.is_some());
    h2.destroy();
    plugin.persist_from_context(&mut req2).await;
    assert_eq!(store.len(), 0usize);
}

struct CustomAsyncStore {
    inner: Mutex<HashMap<String, HashMap<String, String>>>,
}

impl CustomAsyncStore {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }
}

impl SessionStore for CustomAsyncStore {
    fn load<'a>(
        &'a self,
        session_id: &'a str,
    ) -> SessionFuture<'a, Option<HashMap<String, String>>> {
        let found: Option<HashMap<String, String>> = self.inner.lock().ok().and_then(
            |map: MutexGuard<'_, HashMap<String, HashMap<String, String>>>| {
                map.get(session_id).cloned()
            },
        );
        Box::pin(async move { found })
    }

    fn save(
        &self,
        session_id: String,
        values: HashMap<String, String>,
        _: u64,
    ) -> SessionFuture<'_, ()> {
        if let Ok(mut map) = self.inner.lock() {
            let _: Option<HashMap<String, String>> = map.insert(session_id, values);
        }
        Box::pin(async {})
    }

    fn delete<'a>(&'a self, session_id: &'a str) -> SessionFuture<'a, bool> {
        let removed: bool = self
            .inner
            .lock()
            .ok()
            .and_then(
                |mut map: MutexGuard<'_, HashMap<String, HashMap<String, String>>>| {
                    map.remove(session_id)
                },
            )
            .is_some();
        Box::pin(async move { removed })
    }
}

#[test]
fn test_session_crypto_cookie_hash_and_context_helpers() {
    let custom_default_purge: CustomAsyncStore = CustomAsyncStore::new();
    assert_eq!(custom_default_purge.purge_expired(), 0usize);
    let mut fx: SessionFxHasher = SessionFxBuildHasher.build_hasher();
    fx.write(b"0123456789abcde");
    fx.write_u8(b'x');
    fx.write_usize(42usize);
    assert_ne!(fx.finish(), 0u64);
    assert_eq!(fx_hash_bytes(b""), 0u64);
    let mut scalar_state: [u32; 8] = SHA256_INIT;
    let mut abc_block: [u8; 64] = [0u8; 64];
    abc_block[0] = b'a';
    abc_block[1] = b'b';
    abc_block[2] = b'c';
    abc_block[3] = 0x80;
    abc_block[56..64].copy_from_slice(&(24u64).to_be_bytes());
    sha256_compress_scalar(&mut scalar_state, &abc_block);
    assert_eq!(sha256_state_to_bytes(&scalar_state), sha256(b"abc"));
    let digest_60: [u8; 32] = sha256(&[b'a'; 60]);
    assert_ne!(digest_60, [0u8; 32]);
    let digest_70: [u8; 32] = sha256(&[b'b'; 70]);
    assert_ne!(digest_70, [0u8; 32]);
    let long_key: [u8; 131] = [0xaau8; 131];
    let signed: String = SessionPlugin::sign_session_cookie("sid-1", &long_key);
    assert_eq!(
        SessionPlugin::verify_session_cookie(&signed, &long_key).as_deref(),
        Some("sid-1")
    );
    assert!(SessionPlugin::verify_session_cookie(&signed, b"wrong").is_none());
    assert!(SessionPlugin::verify_session_cookie("nodot", &long_key).is_none());
    assert!(
        SessionPlugin::verify_session_cookie(&format!(".{}", "0".repeat(64)), &long_key).is_none()
    );
    assert!(SessionPlugin::verify_session_cookie("id.short", &long_key).is_none());
    let pre: HmacSha256Key = precompute_hmac_sha256_key(&long_key);
    assert_eq!(verify_session_cookie_with_key(&signed, &pre), Some("sid-1"));
    assert_eq!(verify_session_cookie_with_key("nodot", &pre), None);
    assert_eq!(
        verify_session_cookie_with_key(&format!(".{}", "0".repeat(64)), &pre),
        None
    );
    assert_eq!(verify_session_cookie_with_key("id.short", &pre), None);
    let mut tampered: String = signed.clone();
    tampered.pop();
    tampered.push(if signed.ends_with('0') { '1' } else { '0' });
    assert_eq!(verify_session_cookie_with_key(&tampered, &pre), None);
    assert!(!constant_time_eq(b"a", b"ab"));
    assert!(constant_time_eq(b"0123456789", b"0123456789"));
    assert!(!constant_time_eq(b"0123456789", b"0123456780"));
    assert!(!is_valid_cookie_name(""));
    assert!(is_valid_cookie_name("sid"));
    assert!(!is_valid_cookie_name("bad name"));
    assert_eq!(find_cookie_value_trusted("a=1", "a", false), None);
    assert_eq!(find_cookie_value_trusted("", "a", true), None);
    assert_eq!(find_cookie_value_trusted("   ;   ", "sid", true), None);
    assert_eq!(find_cookie_value_trusted("sid=   ", "sid", true), Some(""));
    assert_eq!(
        find_cookie_value_trusted(
            "a=1; sid_extra=2; sid   ; sid=\x01bad; sid=\x7fbad;  sid  =  good_val  ; tail=3",
            "sid",
            true
        ),
        Some("good_val")
    );
    assert_eq!(
        find_cookie_value_trusted("other=1; sid_x=2", "sid", true),
        None
    );
    assert_eq!(
        find_cookie_value_trusted(
            " ; café=1 ; no_eq ; sid=\x01b ; sid=\x7fb ; sid = ok_u8 ",
            "sid",
            true
        ),
        Some("ok_u8")
    );
    assert_eq!(
        find_cookie_value_trusted("café=1; other=2", "sid", true),
        None
    );
    let mut ctx: Context = Context::default();
    assert!(SessionPlugin::current(&ctx).is_none());
    ctx.set_attribute("other", 1u32);
    assert!(find_session_handle_ref(&ctx).is_none());
    let h: SessionHandle =
        SessionHandle::new("id1".to_owned(), Arc::clone(empty_session_values()), false);
    ctx.set_attribute(ATTR_SESSION_HANDLE, h.clone());
    assert!(SessionPlugin::current(&ctx).is_some());
    let mut cap_ctx: Context = Context::default();
    cap_ctx.get_mut_attributes().reserve(32);
    cap_ctx.set_attribute("k", 1u32);
    assert!(find_session_handle_ref(&cap_ctx).is_none());
    cap_ctx.set_attribute(ATTR_SESSION_HANDLE, h.clone());
    assert!(find_session_handle_ref(&cap_ctx).is_some());
    let mut big_ctx: Context = Context::default();
    big_ctx.set_attribute("a", 1u32);
    big_ctx.set_attribute("b", 2u32);
    big_ctx.set_attribute("c", 3u32);
    assert!(find_session_handle_ref(&big_ctx).is_none());
    big_ctx.set_attribute(ATTR_SESSION_HANDLE, h);
    assert!(find_session_handle_ref(&big_ctx).is_some());
}

#[tokio::test]
async fn test_session_handle_store_compiled_and_async_paths() {
    let handle_empty: SessionHandle =
        SessionHandle::new(String::new(), Arc::clone(empty_session_values()), false);
    assert!(handle_empty.snapshot_if_dirty().is_none());
    handle_empty.inner.dirty.store(true, Ordering::Release);
    assert!(handle_empty.snapshot_if_dirty().is_none());
    handle_empty.inner.dirty.store(false, Ordering::Release);
    let minted_id: String = handle_empty.id();
    assert_eq!(minted_id.len(), 32);
    assert_eq!(handle_empty.remove("missing"), None);
    handle_empty.insert("k", "v");
    assert_eq!(handle_empty.remove("k").as_deref(), Some("v"));
    let handle_fresh_ins: SessionHandle =
        SessionHandle::new(String::new(), Arc::clone(empty_session_values()), false);
    handle_fresh_ins.insert("a", "b");
    assert!(!handle_fresh_ins.id().is_empty());
    let _: String = handle_fresh_ins.regenerate_id();
    let handle_existed: SessionHandle =
        SessionHandle::new("old-1".to_owned(), Arc::clone(empty_session_values()), true);
    let _: String = handle_existed.regenerate_id();
    let _: String = handle_existed.regenerate_id();
    assert!(handle_existed.snapshot_if_dirty().is_some());
    let poisoned_handle: SessionHandle =
        SessionHandle::new("p".to_owned(), Arc::clone(empty_session_values()), false);
    let ph_clone: SessionHandle = poisoned_handle.clone();
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, SessionState> = ph_clone.inner.state.lock().unwrap();
        panic!("poison handle");
    })
    .join();
    assert!(poisoned_handle.id().is_empty());
    assert!(poisoned_handle.get("k").is_none());
    poisoned_handle.insert("k", "v");
    assert!(poisoned_handle.remove("k").is_none());
    let _: String = poisoned_handle.regenerate_id();
    poisoned_handle.destroy();
    let default_store: InMemorySessionStore = InMemorySessionStore::default();
    assert!(default_store.is_empty());
    assert!(default_store.load("absent").await.is_none());
    let tiny_store: InMemorySessionStore = InMemorySessionStore::new(1);
    let mut vals: HashMap<String, String> = HashMap::new();
    vals.insert("u".to_owned(), "1".to_owned());
    tiny_store.save("s1".to_owned(), vals.clone(), 60).await;
    assert!(!tiny_store.is_empty());
    tiny_store.save("s1".to_owned(), vals.clone(), 60).await;
    tiny_store.save("s2".to_owned(), vals.clone(), 60).await;
    assert_eq!(tiny_store.len(), 1usize);
    tiny_store.save_sync_shared("s1", Arc::new(vals.clone()), 60);
    tiny_store.save_sync_shared("s2", Arc::new(vals.clone()), 60);
    assert_eq!(tiny_store.len(), 1usize);
    assert!(tiny_store.load("missing").await.is_none());
    let idx_s1: usize = session_shard_index("s1");
    tiny_store.evict_expired_entry(idx_s1, "missing", session_now_secs());
    tiny_store.evict_expired_entry(idx_s1, "s1", 0);
    if let Ok(mut map) = tiny_store.inner.shards[idx_s1].map.write()
        && let Some(entry) = map.get_mut("s1")
    {
        entry.expires_at_secs = 0;
    }
    assert!(tiny_store.load("s1").await.is_none());
    assert!(tiny_store.is_empty());
    tiny_store.save("exp1".to_owned(), vals.clone(), 60).await;
    let idx_e1: usize = session_shard_index("exp1");
    if let Ok(mut map) = tiny_store.inner.shards[idx_e1].map.write()
        && let Some(entry) = map.get_mut("exp1")
    {
        entry.expires_at_secs = 0;
    }
    assert_eq!(tiny_store.purge_expired(), 1usize);
    tiny_store.save("keep1".to_owned(), vals.clone(), 60).await;
    assert_eq!(tiny_store.purge_expired(), 0usize);
    assert!(tiny_store.delete("keep1").await);
    assert!(!tiny_store.delete("keep1").await);
    let poison_store: InMemorySessionStore = InMemorySessionStore::new(4);
    poison_store.save("ok".to_owned(), vals.clone(), 60).await;
    let p_idx: usize = session_shard_index("ps");
    let ps_inner: Arc<InMemorySessionStoreInner> = Arc::clone(&poison_store.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _w: RwLockWriteGuard<'_, SessionFxHashMap<String, StoredSession>> =
            ps_inner.shards[p_idx].map.write().unwrap();
        panic!("poison shard");
    })
    .join();
    assert!(poison_store.load_sync_shared("ps").is_none());
    poison_store.evict_expired_entry(p_idx, "ps", session_now_secs());
    poison_store.save_sync_shared("ps", Arc::new(vals.clone()), 60);
    poison_store.save_sync_owned("ps".to_owned(), Arc::new(vals.clone()), 60);
    assert_eq!(poison_store.purge_expired(), 0usize);
    let mut cfg_opts: SessionConfig = SessionConfig::default()
        .with_cookie_name("custom_sid")
        .with_secure(false)
        .with_ttl_secs(60);
    cfg_opts.set_cookie_domain(Some("example.com".to_owned()));
    cfg_opts.set_http_only(false);
    let mem_opts: Arc<InMemorySessionStore> = Arc::new(InMemorySessionStore::new(16));
    let plugin_unsigned: SessionPlugin = SessionPlugin::from_parts(
        cfg_opts.clone(),
        mem_opts.clone(),
        Some((*mem_opts).clone()),
    );
    assert_eq!(plugin_unsigned.get_config().get_cookie_name(), "custom_sid");
    assert_eq!(plugin_unsigned.get_store().purge_expired(), 0usize);
    assert!(!plugin_unsigned.build_set_cookie("sid1", false).is_empty());
    assert!(!plugin_unsigned.build_set_cookie("sid1", true).is_empty());
    assert!(
        plugin_unsigned
            .build_set_cookie("bad;val", false)
            .is_empty()
    );
    let mut bad_cfg: SessionConfig = SessionConfig::default().with_cookie_name("bad name");
    bad_cfg.set_signing_secret(Some(b"sec".to_vec()));
    let plugin_bad: SessionPlugin =
        SessionPlugin::from_parts(bad_cfg, mem_opts.clone(), Some((*mem_opts).clone()));
    assert!(plugin_bad.build_set_cookie("sid1", false).is_empty());
    let mut bad_ctx: Context = Context::default();
    let bad_h: SessionHandle = plugin_bad.load_into_context(&mut bad_ctx).await;
    bad_h.insert("a", "b");
    plugin_bad.persist_from_context(&mut bad_ctx).await;
    bad_h.destroy();
    plugin_bad.persist_from_context(&mut bad_ctx).await;
    let mut bad_destroy_empty: Context = Context::default();
    let bad_empty_h: SessionHandle = plugin_bad.load_into_context(&mut bad_destroy_empty).await;
    bad_empty_h.destroy();
    plugin_bad
        .persist_from_context(&mut bad_destroy_empty)
        .await;
    let mut long_path_cfg: SessionConfig =
        SessionConfig::default().with_signing_secret(b"sec".to_vec());
    long_path_cfg.set_cookie_path(format!("/{}", "p".repeat(SET_COOKIE_STACK_CAP)));
    let plugin_long_cookie: SessionPlugin = SessionPlugin::from_parts(
        long_path_cfg.clone(),
        mem_opts.clone(),
        Some((*mem_opts).clone()),
    );
    assert!(
        !plugin_long_cookie
            .build_set_cookie("sid1", false)
            .is_empty()
    );
    let mut ctx_long_sync: Context = Context::default();
    let h_long_sync: SessionHandle = plugin_long_cookie
        .load_into_context(&mut ctx_long_sync)
        .await;
    h_long_sync.inner.dirty.store(true, Ordering::Release);
    plugin_long_cookie
        .persist_from_context(&mut ctx_long_sync)
        .await;
    h_long_sync.inner.dirty.store(false, Ordering::Release);
    h_long_sync.inner.state.lock().unwrap().dirty = true;
    h_long_sync.inner.dirty.store(true, Ordering::Release);
    plugin_long_cookie
        .persist_from_context(&mut ctx_long_sync)
        .await;
    assert!(
        ctx_long_sync
            .get_response()
            .try_get_header_back(SET_COOKIE)
            .is_some()
    );
    let mut ctx_no_handle: Context = Context::default();
    plugin_long_cookie
        .persist_from_context(&mut ctx_no_handle)
        .await;
    let mut ctx_poison_sync: Context = Context::default();
    ctx_poison_sync.set_attribute(ATTR_SESSION_HANDLE, poisoned_handle.clone());
    poisoned_handle.inner.dirty.store(true, Ordering::Release);
    plugin_long_cookie
        .persist_from_context(&mut ctx_poison_sync)
        .await;
    let long_sid: String = "s".repeat(SID_STACK_CAP + 8);
    mem_opts.save_sync_owned(long_sid.clone(), Arc::new(vals.clone()), 60);
    let mut ctx_unsig: Context = Context::default();
    ctx_unsig.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("custom_sid={long_sid}")]),
    );
    let h_long_sid: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    assert_eq!(h_long_sid.id(), long_sid);
    drop(h_long_sid);
    let _: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    ctx_unsig.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from(["custom_sid=nonexistent_mem_sid".to_owned()]),
    );
    let h_miss_mem: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    assert!(h_miss_mem.get("u").is_none());
    let mut ctx_bad_sid: Context = Context::default();
    let bad_sid_handle: SessionHandle = SessionHandle::new(
        "bad;sid".to_owned(),
        Arc::clone(empty_session_values()),
        false,
    );
    bad_sid_handle.insert("k", "v");
    ctx_bad_sid.set_attribute(ATTR_SESSION_HANDLE, bad_sid_handle);
    plugin_unsigned.persist_from_context(&mut ctx_bad_sid).await;
    ctx_unsig.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from(["custom_sid=".to_owned()]),
    );
    let h_empty_val: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    assert!(h_empty_val.get("u").is_none());
    let keep_inner: SessionHandle = h_empty_val.clone();
    let _: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    drop(keep_inner);
    let pinned_outer: ArcAnySendSync = Arc::clone(
        ctx_unsig
            .get_attributes()
            .get(ATTR_SESSION_HANDLE_MAP_KEY)
            .unwrap(),
    );
    let _: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    drop(pinned_outer);
    let _: Option<ArcAnySendSync> = ctx_unsig
        .get_mut_attributes()
        .insert(ATTR_SESSION_HANDLE_MAP_KEY.to_owned(), Arc::new(99u32));
    let _: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_unsig).await;
    let mut ctx_other_attr: Context = Context::default();
    ctx_other_attr.set_attribute("other", 1u32);
    let _: SessionHandle = plugin_unsigned.load_into_context(&mut ctx_other_attr).await;
    let mut ctx_poison_inner: Context = Context::default();
    let ph2: SessionHandle =
        SessionHandle::new("x".to_owned(), Arc::clone(empty_session_values()), false);
    let ph2_arc: Arc<SessionHandleInner> = Arc::clone(&ph2.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, SessionState> = ph2_arc.state.lock().unwrap();
        panic!("poison inner");
    })
    .join();
    ctx_poison_inner.set_attribute(ATTR_SESSION_HANDLE, ph2);
    let _: SessionHandle = plugin_unsigned
        .load_into_context(&mut ctx_poison_inner)
        .await;
    let custom_store: Arc<CustomAsyncStore> = Arc::new(CustomAsyncStore::new());
    custom_store
        .save("short_sid".to_owned(), vals.clone(), 60)
        .await;
    custom_store.save(long_sid.clone(), vals.clone(), 60).await;
    let plugin_custom: SessionPlugin =
        SessionPlugin::from_parts(cfg_opts.clone(), custom_store.clone(), None);
    assert!(plugin_unsigned.try_load_sync(&mut ctx_other_attr));
    assert!(plugin_unsigned.try_persist_sync(&mut ctx_other_attr));
    plugin_unsigned
        .load_into_context_hook(&mut ctx_other_attr)
        .await;
    let mut ctx_c_anon: Context = Context::default();
    assert!(plugin_custom.try_load_sync(&mut ctx_c_anon));
    assert!(plugin_custom.try_persist_sync(&mut ctx_c_anon));
    plugin_custom.persist_from_context(&mut ctx_c_anon).await;
    let mut ctx_c_short: Context = Context::default();
    ctx_c_short.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from(["custom_sid=short_sid".to_owned()]),
    );
    assert!(!plugin_custom.try_load_sync(&mut ctx_c_short));
    plugin_custom.load_into_context_hook(&mut ctx_c_short).await;
    let mut ctx_c_miss_staged: Context = Context::default();
    ctx_c_miss_staged
        .get_mut_request()
        .get_mut_headers()
        .insert(
            COOKIE.to_owned(),
            VecDeque::from(["custom_sid=not_found".to_owned()]),
        );
    assert!(!plugin_custom.try_load_sync(&mut ctx_c_miss_staged));
    plugin_custom
        .load_into_context_hook(&mut ctx_c_miss_staged)
        .await;
    let mut ctx_c_direct_empty: Context = Context::default();
    plugin_custom
        .load_into_context_hook(&mut ctx_c_direct_empty)
        .await;
    let mut ctx_c_direct_other: Context = Context::default();
    ctx_c_direct_other.set_attribute("unrelated", 1u32);
    ctx_c_direct_other
        .get_mut_request()
        .get_mut_headers()
        .insert(
            COOKIE.to_owned(),
            VecDeque::from(["custom_sid=short_sid".to_owned()]),
        );
    plugin_custom
        .load_into_context_hook(&mut ctx_c_direct_other)
        .await;
    let mut ctx_c_long: Context = Context::default();
    ctx_c_long.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("custom_sid={long_sid}")]),
    );
    let h_c_long: SessionHandle = plugin_custom.load_into_context(&mut ctx_c_long).await;
    assert_eq!(h_c_long.id(), long_sid);
    let mut ctx_c_miss: Context = Context::default();
    ctx_c_miss.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from(["custom_sid=nope".to_owned()]),
    );
    let h_c_miss: SessionHandle = plugin_custom.load_into_context(&mut ctx_c_miss).await;
    h_c_miss.inner.state.lock().unwrap().dirty = true;
    h_c_miss.inner.dirty.store(true, Ordering::Release);
    assert!(!plugin_custom.try_persist_sync(&mut ctx_c_miss));
    plugin_custom.persist_from_context(&mut ctx_c_miss).await;
    let _: String = h_c_long.regenerate_id();
    plugin_custom.persist_from_context(&mut ctx_c_long).await;
    h_c_long.destroy();
    plugin_custom.persist_from_context(&mut ctx_c_long).await;
    let mut ctx_c_destroy_empty: Context = Context::default();
    let h_c_de: SessionHandle = plugin_custom
        .load_into_context(&mut ctx_c_destroy_empty)
        .await;
    h_c_de.destroy();
    plugin_custom
        .persist_from_context(&mut ctx_c_destroy_empty)
        .await;
    let plugin_custom_bad: SessionPlugin = SessionPlugin::from_parts(
        SessionConfig::default().with_cookie_name("bad name"),
        custom_store.clone(),
        None,
    );
    let mut ctx_cb: Context = Context::default();
    let h_cb: SessionHandle = plugin_custom_bad.load_into_context(&mut ctx_cb).await;
    h_cb.destroy();
    plugin_custom_bad.persist_from_context(&mut ctx_cb).await;
    let plugin_custom_long: SessionPlugin =
        SessionPlugin::from_parts(long_path_cfg, custom_store, None);
    let mut ctx_cl: Context = Context::default();
    let h_cl: SessionHandle = plugin_custom_long.load_into_context(&mut ctx_cl).await;
    h_cl.insert("x", "y");
    plugin_custom_long.persist_from_context(&mut ctx_cl).await;
    assert!(
        ctx_cl
            .get_response()
            .try_get_header_back(SET_COOKIE)
            .is_some()
    );
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[tokio::test]
async fn test_session_hooks_uninitialized_and_initialized() {
    let (mut stream, client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(SessionPlugin::get().is_none());
    assert_eq!(
        SessionRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_uninit: SessionRequestHook = SessionRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        SessionResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_uninit: SessionResponseHook = SessionResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let store: Arc<dyn SessionStore> = Arc::new(CustomAsyncStore::new());
    let _: &SessionPlugin = SessionPlugin::init_with_store(SessionConfig::default(), store);
    let _: &SessionPlugin = SessionPlugin::init(SessionConfig::default());
    assert!(SessionPlugin::get().is_some());
    let mut anon_ctx: Context = Context::default();
    assert_eq!(
        SessionRequestHook::try_handle_sync(&mut stream, &mut anon_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        SessionResponseHook::try_handle_sync(&mut stream, &mut anon_ctx),
        Some(Status::Continue)
    );
    let mut cookie_ctx: Context = Context::default();
    cookie_ctx.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}=abc123")]),
    );
    assert_eq!(
        SessionRequestHook::try_handle_sync(&mut stream, &mut cookie_ctx),
        None
    );
    let req_hook: SessionRequestHook = SessionRequestHook::new(&mut stream, &mut cookie_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut cookie_ctx).await,
        Status::Continue
    );
    SessionPlugin::current(&cookie_ctx)
        .unwrap()
        .insert("role", "admin");
    assert_eq!(
        SessionResponseHook::try_handle_sync(&mut stream, &mut cookie_ctx),
        None
    );
    let resp_hook: SessionResponseHook =
        SessionResponseHook::new(&mut stream, &mut cookie_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut cookie_ctx).await,
        Status::Continue
    );
    assert!(constant_time_eq(b"0123456789abcdef", b"0123456789abcdef"));
    assert!(constant_time_eq(
        b"0123456789abcdefghij",
        b"0123456789abcdefghij"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdefghij",
        b"0123456789abcdefghiX"
    ));
    drop(stream);
    drop(client);
    let mac_a: [u8; 32] = hmac_sha256(b"cache-key-1", b"msg");
    let mac_b: [u8; 32] = hmac_sha256(b"cache-key-1", b"msg");
    let mac_c: [u8; 32] = hmac_sha256(b"cache-key-2", b"msg");
    assert_eq!(mac_a, mac_b);
    assert_ne!(mac_a, mac_c);
    let full_store: InMemorySessionStore = InMemorySessionStore::new(1);
    let empty_vals: Arc<HashMap<String, String>> = Arc::new(HashMap::new());
    full_store.save_sync_shared("s1", Arc::clone(&empty_vals), 60);
    full_store.inner.purging.store(true, Ordering::Relaxed);
    full_store.save_sync_shared("s2", Arc::clone(&empty_vals), 60);
    full_store.inner.purging.store(false, Ordering::Relaxed);

    assert!(!has_ctl_bytes_simd(b"0123456789abcdef0123"));
    assert!(has_ctl_bytes_simd(b"012345678\x01abcdef0123"));
    assert!(has_ctl_bytes_simd(b"012345678\x7fabcdef0123"));
    assert!(is_valid_set_cookie_value("0123456789abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678;abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678\"abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678,abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678\\abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678\x01abcdef0123"));
    assert!(!is_valid_set_cookie_value("012345678\x7fabcdef0123"));

    let mut hdrs_large: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_cookie_header_back(&hdrs_large), None);
    let mut hdrs_small: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        hdrs_small.insert("host".to_owned(), VecDeque::from(["a".to_owned()]));
    let _: Option<VecDeque<String>> =
        hdrs_small.insert("accept".to_owned(), VecDeque::from(["*/*".to_owned()]));
    assert_eq!(find_cookie_header_back(&hdrs_small), None);
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            hdrs_large.insert(format!("x-h-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(find_cookie_header_back(&hdrs_large), None);
    let _: Option<VecDeque<String>> =
        hdrs_large.insert(COOKIE.to_owned(), VecDeque::from(["sid=xyz".to_owned()]));
    assert_eq!(find_cookie_header_back(&hdrs_large), Some("sid=xyz"));

    let mut attrs_large: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_slot_mut(&mut attrs_large, "missing").is_none());
    for idx in 0..20usize {
        let _: Option<ArcAnySendSync> = attrs_large.insert(format!("k{idx}"), Arc::new(idx));
    }
    assert!(find_attr_slot_mut(&mut attrs_large, "missing").is_none());
    assert!(find_attr_slot_mut(&mut attrs_large, "k5").is_some());

    let custom_plugin: &SessionPlugin = SessionPlugin::get().unwrap();
    let mut reuse_ctx: Context = Context::default();
    let _: Option<VecDeque<String>> = reuse_ctx.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}=reuse-sid")]),
    );
    assert!(!custom_plugin.try_load_sync(&mut reuse_ctx));
    assert!(!custom_plugin.try_load_sync(&mut reuse_ctx));

    let mem_store: Arc<InMemorySessionStore> = Arc::new(InMemorySessionStore::new(16));
    let secret_bytes: Vec<u8> = b"0123456789abcdef0123456789abcdef".to_vec();
    let mem_cfg: SessionConfig = SessionConfig::default().with_signing_secret(secret_bytes.clone());
    let mem_plugin: SessionPlugin =
        SessionPlugin::from_parts(mem_cfg, mem_store.clone(), Some((*mem_store).clone()));

    let short_sid: String = "short_sid_012345".to_owned();
    let mut data_map: HashMap<String, String> = HashMap::new();
    let _: Option<String> = data_map.insert("k".to_owned(), "v".to_owned());
    let data_arc: Arc<HashMap<String, String>> = Arc::new(data_map);
    mem_store.save_sync_shared(&short_sid, Arc::clone(&data_arc), 60);
    let signed_short: String = SessionPlugin::sign_session_cookie(&short_sid, &secret_bytes);
    let mut ctx_short: Context = Context::default();
    let _: Option<VecDeque<String>> = ctx_short.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_short}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_short));
    assert_eq!(
        SessionPlugin::current(&ctx_short)
            .unwrap()
            .get("k")
            .as_deref(),
        Some("v")
    );

    let _: Option<VecDeque<String>> = ctx_short.get_mut_request().get_mut_headers().remove(COOKIE);
    assert!(mem_plugin.try_load_sync(&mut ctx_short));
    let shared_attr: ArcAnySendSync = Arc::clone(
        ctx_short
            .get_attributes()
            .get(ATTR_SESSION_HANDLE_MAP_KEY)
            .unwrap(),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_short));
    drop(shared_attr);
    let cloned_handle: SessionHandle = SessionPlugin::current(&ctx_short).unwrap();
    assert!(mem_plugin.try_load_sync(&mut ctx_short));
    drop(cloned_handle);
    let _: Option<ArcAnySendSync> = ctx_short
        .get_mut_attributes()
        .insert(ATTR_SESSION_HANDLE_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(mem_plugin.try_load_sync(&mut ctx_short));

    let long_sid: String = "L".repeat(SID_STACK_CAP + 8);
    mem_store.save_sync_shared(&long_sid, data_arc, 60);
    let signed_long: String = SessionPlugin::sign_session_cookie(&long_sid, &secret_bytes);
    let mut ctx_long: Context = Context::default();
    let _: Option<VecDeque<String>> = ctx_long.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_long}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_long));
    assert_eq!(SessionPlugin::current(&ctx_long).unwrap().id(), long_sid);

    let missing_signed: String = SessionPlugin::sign_session_cookie("absent_sid", &secret_bytes);
    let mut ctx_absent: Context = Context::default();
    let _: Option<VecDeque<String>> = ctx_absent.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={missing_signed}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_absent));

    let ph_sync: SessionHandle =
        SessionHandle::new("ps".to_owned(), Arc::clone(empty_session_values()), false);
    let ph_sync_arc: Arc<SessionHandleInner> = Arc::clone(&ph_sync.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, SessionState> = ph_sync_arc.state.lock().unwrap();
        panic!("poison sync");
    })
    .join();
    let mut ctx_poison_in_place: Context = Context::default();
    ctx_poison_in_place.set_attribute(ATTR_SESSION_HANDLE, ph_sync);
    assert!(mem_plugin.try_load_sync(&mut ctx_poison_in_place));

    assert_eq!(
        find_cookie_value_trusted("s=1; sax=2; sid=ok", "sid", true),
        Some("ok")
    );
    let no_dot_66: String = "a".repeat(66);
    assert!(SessionPlugin::verify_session_cookie(&no_dot_66, &secret_bytes).is_none());
    let pre_key: HmacSha256Key = precompute_hmac_sha256_key(&secret_bytes);
    assert!(verify_session_cookie_with_key(&no_dot_66, &pre_key).is_none());
    let extra_dot_68: String = format!("a.b.{}", "0".repeat(64));
    assert!(SessionPlugin::verify_session_cookie(&extra_dot_68, &secret_bytes).is_none());
    assert!(verify_session_cookie_with_key(&extra_dot_68, &pre_key).is_none());

    let mut ctx_ka: Context = Context::default();
    let signed_ka1: String = SessionPlugin::sign_session_cookie("short_sid", &secret_bytes);
    let mut data_ka2: HashMap<String, String> = HashMap::new();
    data_ka2.insert("k".to_owned(), "v2".to_owned());
    mem_store.save_sync_shared("other_sid", Arc::new(data_ka2), 60);
    let signed_ka2: String = SessionPlugin::sign_session_cookie("other_sid", &secret_bytes);
    let _: Option<VecDeque<String>> = ctx_ka.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_ka1}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    let _: Option<VecDeque<String>> = ctx_ka.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_ka2}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    assert_eq!(SessionPlugin::current(&ctx_ka).unwrap().id(), "other_sid");
    let _: Option<VecDeque<String>> = ctx_ka.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_long}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    assert_eq!(SessionPlugin::current(&ctx_ka).unwrap().id(), long_sid);
    let keep_shared: SessionHandle = SessionPlugin::current(&ctx_ka).unwrap();
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    drop(keep_shared);
    let shared_slot_ka: ArcAnySendSync = Arc::clone(
        ctx_ka
            .get_attributes()
            .get(ATTR_SESSION_HANDLE_MAP_KEY)
            .unwrap(),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    drop(shared_slot_ka);
    let _: Option<ArcAnySendSync> = ctx_ka
        .get_mut_attributes()
        .insert(ATTR_SESSION_HANDLE_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    let ph_loaded: SessionHandle =
        SessionHandle::new("pl".to_owned(), Arc::clone(empty_session_values()), false);
    let ph_loaded_arc: Arc<SessionHandleInner> = Arc::clone(&ph_loaded.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, SessionState> = ph_loaded_arc.state.lock().unwrap();
        panic!("poison loaded");
    })
    .join();
    ctx_ka.set_attribute(ATTR_SESSION_HANDLE, ph_loaded);
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    let _: Option<VecDeque<String>> = ctx_ka.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_ka2}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
    let _: Option<VecDeque<String>> = ctx_ka.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_SESSION_COOKIE_NAME}={signed_ka1}")]),
    );
    assert!(mem_plugin.try_load_sync(&mut ctx_ka));
}
