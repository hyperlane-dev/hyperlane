use super::*;

fn dyn_hook_status(pending_count: u8, reject: bool) -> CompiledHook {
    CompiledHook::Dynamic(Arc::new(move |_stream: &mut Stream, _ctx: &mut Context| {
        Box::pin(SmallPendingStatus {
            remaining_pending: pending_count,
            reject,
        })
    }))
}

#[test]
fn route_trie_and_compiled_pipeline_full_coverage() {
    let mut trie: RouteTrie = RouteTrie::default();
    let mut params: HashMapXxHash3_64<String, String> = HashMapXxHash3_64::default();
    assert!(trie.try_match_segments(&["a"], &mut params).is_none());
    let h: CompiledHook = dyn_hook_status(0, false);
    let p_static1: RoutePattern = RoutePattern::new("/a/b").unwrap();
    let p_static2: RoutePattern = RoutePattern::new("/a/c").unwrap();
    trie.insert(&p_static1, h.clone());
    trie.insert(&p_static1, h.clone());
    trie.insert(&p_static2, h.clone());
    let p_dyn1: RoutePattern = RoutePattern::new("/{x}/end").unwrap();
    let p_dyn2: RoutePattern = RoutePattern::new("/{x}/other").unwrap();
    trie.insert(&p_dyn1, h.clone());
    trie.insert(&p_dyn2, h.clone());
    let p_rx1: RoutePattern = RoutePattern::new("/{n:[0-9]+}/end").unwrap();
    let p_rx2: RoutePattern = RoutePattern::new("/{n:[0-9]+}/other").unwrap();
    let p_rx_slow: RoutePattern = RoutePattern::new("/{w:(?:foo|bar)}/end").unwrap();
    trie.insert(&p_rx1, h.clone());
    trie.insert(&p_rx2, h.clone());
    trie.insert(&p_rx_slow, h.clone());
    assert!(
        trie.try_match_segments(&["a", "end"], &mut params)
            .is_some()
    );
    assert_eq!(params.get("x").map(String::as_str), Some("a"));
    assert!(
        trie.try_match_segments(&["b", "end"], &mut params)
            .is_some()
    );
    assert_eq!(params.get("x").map(String::as_str), Some("b"));
    params.clear();
    params.insert("wrong".to_owned(), "v".to_owned());
    assert!(
        trie.try_match_segments(&["c", "end"], &mut params)
            .is_some()
    );
    assert_eq!(params.get("x").map(String::as_str), Some("c"));
    assert!(trie.try_match_segments(&["a", "b"], &mut params).is_some());
    assert!(params.is_empty());
    assert!(trie.try_match_segments(&["a", "b"], &mut params).is_some());
    assert!(params.is_empty());
    let mut rx_only: RouteTrie = RouteTrie::default();
    rx_only.insert(&p_rx1, h.clone());
    rx_only.insert(&p_rx_slow, h.clone());
    assert!(
        rx_only
            .try_match_segments(&["foo", "end"], &mut params)
            .is_some()
    );
    assert!(
        rx_only
            .try_match_segments(&["123", "miss"], &mut params)
            .is_none()
    );
    let mut big_static: RouteTrie = RouteTrie::default();
    for i in 0..=SMALL_TRIE_STATIC_LIMIT + 2 {
        let pat: RoutePattern = RoutePattern::new(&format!("/s{i}/hit")).unwrap();
        big_static.insert(&pat, h.clone());
    }
    big_static.insert(&RoutePattern::new("/{d}/alt").unwrap(), h.clone());
    big_static.finalize();
    assert!(
        big_static
            .try_match_segments(&["s0", "hit"], &mut params)
            .is_some()
    );
    assert!(
        big_static
            .try_match_segments(&["s0", "alt"], &mut params)
            .is_some()
    );
    assert!(
        big_static
            .try_match_segments(&["none", "miss"], &mut params)
            .is_none()
    );
    let mut ov_trie: RouteTrie = RouteTrie::default();
    let dyn18: String = (0..18)
        .map(|i: usize| format!("{{d{i}}}"))
        .collect::<Vec<String>>()
        .join("/");
    let ov_dyn_miss: RoutePattern = RoutePattern::new(&format!("/{dyn18}/no")).unwrap();
    let ov_dyn_ok: RoutePattern = RoutePattern::new(&format!("/{dyn18}/yes")).unwrap();
    ov_trie.insert(&ov_dyn_miss, h.clone());
    ov_trie.insert(&ov_dyn_ok, h.clone());
    let segs18: Vec<String> = (0..18).map(|i: usize| format!("v{i}")).collect();
    let mut seg_refs_yes: Vec<&str> = segs18.iter().map(String::as_str).collect();
    seg_refs_yes.push("yes");
    assert!(
        ov_trie
            .try_match_segments(&seg_refs_yes, &mut params)
            .is_some()
    );
    assert_eq!(params.len(), 18);
    let mut seg_refs_bad: Vec<&str> = segs18.iter().map(String::as_str).collect();
    seg_refs_bad.push("bad");
    assert!(
        ov_trie
            .try_match_segments(&seg_refs_bad, &mut params)
            .is_none()
    );
    let mut ov_rx_trie: RouteTrie = RouteTrie::default();
    let rx18: String = (0..18)
        .map(|i: usize| format!("{{r{i}:[a-z0-9]+}}"))
        .collect::<Vec<String>>()
        .join("/");
    ov_rx_trie.insert(
        &RoutePattern::new(&format!("/{rx18}/ok")).unwrap(),
        h.clone(),
    );
    let mut rx_refs_ok: Vec<&str> = segs18.iter().map(String::as_str).collect();
    rx_refs_ok.push("ok");
    assert!(
        ov_rx_trie
            .try_match_segments(&rx_refs_ok, &mut params)
            .is_some()
    );
    let mut rx_refs_no: Vec<&str> = segs18.iter().map(String::as_str).collect();
    rx_refs_no.push("nope");
    assert!(
        ov_rx_trie
            .try_match_segments(&rx_refs_no, &mut params)
            .is_none()
    );
    let mut srv_small: Server = Server::default();
    let long_static_path: String = format!("/{}", "a".repeat(66));
    srv_small.route::<SyncStatusHook>("/");
    srv_small.route::<SyncStatusHook>("/small");
    srv_small.route::<SyncStatusHook>(&long_static_path);
    let pipe_small: CompiledPipeline = CompiledPipeline::from_server(&srv_small);
    params.insert("old".to_owned(), "1".to_owned());
    assert!(pipe_small.resolve_route(&mut params, "/").is_some());
    assert!(params.is_empty());
    assert!(pipe_small.resolve_route(&mut params, "x").is_none());
    params.insert("old".to_owned(), "1".to_owned());
    assert!(pipe_small.resolve_route(&mut params, "/small").is_some());
    assert!(params.is_empty());
    assert!(
        pipe_small
            .resolve_route(&mut params, &long_static_path)
            .is_some()
    );
    params.insert("old".to_owned(), "1".to_owned());
    assert!(pipe_small.resolve_route(&mut params, "/missing").is_none());
    assert!(params.is_empty());
    let mut srv_big: Server = Server::default();
    for i in 0..=SMALL_STATIC_ROUTE_LIMIT + 2 {
        srv_big.route::<SyncStatusHook>(&format!("/static-{i}"));
    }
    srv_big.route::<SyncStatusHook>("/dyn/{id}");
    srv_big.route::<SyncStatusHook>("/dyn2/{other}");
    srv_big.route::<SyncStatusHook>("/pair/{a}/{b}");
    srv_big.route::<SyncStatusHook>("/pair2/{x}/{y}");
    srv_big.route::<SyncStatusHook>("/rx/{n:[0-9]+}");
    srv_big.route::<SyncStatusHook>("/mid/{n:[0-9]+}/end");
    srv_big.route::<SyncStatusHook>("/tail/{rest:.*}");
    srv_big.route::<SyncStatusHook>(&format!("/{dyn18}"));
    let pipe_big: CompiledPipeline = CompiledPipeline::from_server(&srv_big);
    params.insert("old".to_owned(), "1".to_owned());
    assert!(pipe_big.resolve_route(&mut params, "/static-0").is_some());
    assert!(params.is_empty());
    assert!(
        pipe_big
            .resolve_route(&mut params, "/static-none")
            .is_none()
    );
    assert!(pipe_big.resolve_route(&mut params, "/").is_none());
    assert!(pipe_big.resolve_route(&mut params, "/dyn/42").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/dyn/43").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/dyn/43").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/dyn2/99").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/pair/1/2").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/pair/3/4").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/pair/3/4").is_some());
    assert_eq!(params.get("a").map(String::as_str), Some("3"));
    assert_eq!(params.get("b").map(String::as_str), Some("4"));
    assert!(pipe_big.resolve_route(&mut params, "/pair2/5/6").is_some());
    assert_eq!(params.get("x").map(String::as_str), Some("5"));
    assert_eq!(params.get("y").map(String::as_str), Some("6"));
    assert!(pipe_big.resolve_route(&mut params, "/rx/99").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/mid/7/end").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/tail/a/b/c").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/tail//x").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/tail/").is_some());
    assert!(pipe_big.resolve_route(&mut params, "/nope//x").is_none());
    let path18: String = format!("/{}", segs18.join("/"));
    assert!(pipe_big.resolve_route(&mut params, &path18).is_some());
    assert!(
        pipe_big
            .resolve_route(&mut params, "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q")
            .is_none()
    );
    assert!(
        pipe_big
            .resolve_route(&mut params, "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t")
            .is_none()
    );
    params.insert("stale".to_owned(), "v".to_owned());
    assert!(pipe_big.resolve_route(&mut params, "/a/b/c/d/e").is_none());
    assert!(params.is_empty());
    let mut srv_dyn_only: Server = Server::default();
    srv_dyn_only.route::<SyncStatusHook>("/only/{id}");
    let pipe_dyn_only: CompiledPipeline = CompiledPipeline::from_server(&srv_dyn_only);
    assert!(
        pipe_dyn_only
            .resolve_route(&mut params, "/miss/here")
            .is_none()
    );
    let mut ctx_ka: Context = Context::default();
    assert!(!CompiledPipeline::response_allows_keep_alive(
        &ctx_ka, false
    ));
    assert!(CompiledPipeline::response_allows_keep_alive(&ctx_ka, true));
    ctx_ka.get_mut_response().get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(vec![KEEP_ALIVE.to_owned(), "other".to_owned()]),
    );
    assert!(CompiledPipeline::response_allows_keep_alive(&ctx_ka, true));
    ctx_ka.get_mut_response().get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(vec!["foo, close".to_owned()]),
    );
    assert!(!CompiledPipeline::response_allows_keep_alive(&ctx_ka, true));
    ctx_ka.get_mut_response().get_mut_headers().clear();
    ctx_ka
        .get_mut_response()
        .get_mut_headers()
        .insert("x-short".to_owned(), VecDeque::from(vec!["v".to_owned()]));
    ctx_ka.get_mut_response().get_mut_headers().insert(
        "x-len-ten0".to_owned(),
        VecDeque::from(vec!["v".to_owned()]),
    );
    ctx_ka.get_mut_response().get_mut_headers().insert(
        "Connection".to_owned(),
        VecDeque::from(vec!["keep-alive".to_owned()]),
    );
    assert!(CompiledPipeline::response_allows_keep_alive(&ctx_ka, true));
    ctx_ka.get_mut_response().get_mut_headers().insert(
        "Connection".to_owned(),
        VecDeque::from(vec!["foo, Close".to_owned()]),
    );
    assert!(!CompiledPipeline::response_allows_keep_alive(&ctx_ka, true));
    let mut ctx_many: Context = Context::default();
    for i in 0..9usize {
        ctx_many
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(vec!["v".to_owned()]));
    }
    assert!(CompiledPipeline::response_allows_keep_alive(
        &ctx_many, true
    ));
    ctx_many.get_mut_response().get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(vec![KEEP_ALIVE.to_owned(), "foo, bar".to_owned()]),
    );
    assert!(CompiledPipeline::response_allows_keep_alive(
        &ctx_many, true
    ));
    ctx_many.get_mut_response().get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(vec!["foo, close".to_owned()]),
    );
    assert!(!CompiledPipeline::response_allows_keep_alive(
        &ctx_many, true
    ));
}

#[tokio::test]
async fn inline_request_future_states_and_drops_full_coverage() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (_srv, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(client, RequestConfig::default(), false);
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let mut srv: Server = Server::default();
    srv.request_middleware::<YieldOnceInlineHook>();
    srv.route::<BigYieldHook>("/big");
    srv.response_middleware::<SyncStatusHook>();
    let mut pipe: CompiledPipeline = CompiledPipeline::from_server(&srv);
    pipe.request_middleware.push(dyn_hook_status(2, false));
    pipe.request_middleware.push(dyn_hook_status(0, false));
    pipe.response_middleware.push(dyn_hook_status(0, true));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/big".to_owned());
    ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    {
        let mut pinned: Pin<&mut InlineRequestFuture<'_>> =
            pin!(pipe.run_request(&mut stream, &mut ctx, None));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Ready(_)));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Ready(false)));
    }
    let mut pipe_drop_inline: CompiledPipeline = CompiledPipeline::from_server(&srv);
    pipe_drop_inline.request_middleware.truncate(1);
    {
        let mut pinned: Pin<&mut InlineRequestFuture<'_>> =
            pin!(pipe_drop_inline.run_request(&mut stream, &mut ctx, Some("/big".to_owned())));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
    }
    let mut pipe_drop_boxed: CompiledPipeline = CompiledPipeline::from_server(&Server::default());
    pipe_drop_boxed
        .request_middleware
        .push(dyn_hook_status(1, false));
    {
        let mut pinned: Pin<&mut InlineRequestFuture<'_>> =
            pin!(pipe_drop_boxed.run_request(&mut stream, &mut ctx, None));
        assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
    }
    let mut pipe_dyn_rej: CompiledPipeline = CompiledPipeline::from_server(&Server::default());
    pipe_dyn_rej
        .request_middleware
        .push(dyn_hook_status(0, true));
    let _: bool = pipe_dyn_rej.run_request(&mut stream, &mut ctx, None).await;
    let mut pipe_box_rej: CompiledPipeline = CompiledPipeline::from_server(&Server::default());
    pipe_box_rej
        .request_middleware
        .push(dyn_hook_status(1, true));
    let _: bool = pipe_box_rej.run_request(&mut stream, &mut ctx, None).await;
    let mut pipe_resp_rej: CompiledPipeline = CompiledPipeline::from_server(&Server::default());
    pipe_resp_rej
        .response_middleware
        .push(dyn_hook_status(0, true));
    let _: bool = pipe_resp_rej.run_request(&mut stream, &mut ctx, None).await;
    let mut srv_inl_rej: Server = Server::default();
    srv_inl_rej.request_middleware::<YieldOnceInlineHook>();
    let pipe_inl_rej: CompiledPipeline = CompiledPipeline::from_server(&srv_inl_rej);
    let mut ctx_rej: Context = Context::default();
    ctx_rej.get_mut_request().set_version(HttpVersion::Http1_0);
    let _: bool = pipe_inl_rej
        .run_request(&mut stream, &mut ctx_rej, None)
        .await;
    let mut srv_inline_sync_rej: Server = Server::default();
    srv_inline_sync_rej.route::<BigYieldHook>("/r");
    srv_inline_sync_rej.route::<YieldOnceRejectHook>("/yr");
    srv_inline_sync_rej.route::<SyncRejectHook>("/sr");
    srv_inline_sync_rej.route::<SyncStatusHook>("/longer");
    let pipe_r: CompiledPipeline = CompiledPipeline::from_server(&srv_inline_sync_rej);
    for path in ["/r", "/yr", "/sr", "/zz"] {
        let mut ctx_r: Context = Context::default();
        ctx_r.get_mut_request().set_path(path.to_owned());
        let _: bool = pipe_r.run_request(&mut stream, &mut ctx_r, None).await;
    }
}
