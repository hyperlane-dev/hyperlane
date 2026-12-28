use super::*;

#[test]
fn test_sse_event_encode_sanitizes_crlf_and_splits_multiline_data() {
    let event: SseEvent = SseEvent::new("line1\r\nline2\rline3")
        .with_id("42\r\ndata: injected")
        .with_event("update\nretry: 1")
        .with_retry(2500);
    let encoded: String = String::from_utf8(event.encode()).unwrap();
    assert!(encoded.contains("id: 42data: injected\n"));
    assert!(encoded.contains("event: updateretry: 1\n"));
    assert!(encoded.contains("retry: 2500\n"));
    assert!(encoded.contains("data: line1\ndata: line2\ndata: line3\n\n"));
    let comment: SseEvent = SseEvent::comment_only("ping\r\nevent: fake");
    let comment_wire: String = String::from_utf8(comment.encode()).unwrap();
    assert_eq!(comment_wire, ": pingevent: fake\n\n");
}

#[tokio::test]
async fn test_sse_hub_pubsub_replay_topic_limit_and_cleanup() {
    let mut cfg: SseConfig = SseConfig::default();
    cfg.set_max_topics(2).set_replay_capacity(4);
    let hub: SseHub = SseHub::new(cfg);
    let seq1: u64 = hub.publish("orders", SseEvent::new("first")).unwrap();
    let seq2: u64 = hub.publish("orders", SseEvent::new("second")).unwrap();
    assert_eq!(seq2, seq1 + 1);
    let mut resumed: SseSubscription = hub.subscribe("orders", Some(&seq1.to_string())).unwrap();
    let replayed: SseEvent = resumed.recv().await.unwrap();
    assert_eq!(replayed.get_data(), "second");
    assert_eq!(hub.subscriber_count("orders"), 1usize);
    let _: u64 = hub.publish("orders", SseEvent::new("live")).unwrap();
    let live: SseEvent = resumed.recv().await.unwrap();
    assert_eq!(live.get_data(), "live");
    let ephem: SseSubscription = hub.subscribe("ephemeral", None).unwrap();
    assert_eq!(hub.topic_count(), 2usize);
    assert_eq!(
        hub.publish("overflow", SseEvent::new("blocked")),
        Err(SseError::TopicLimitReached)
    );
    drop(ephem);
    assert_eq!(hub.topic_count(), 1usize);
    let mut ctx: Context = Context::default();
    SseStream::prepare(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(CONTENT_TYPE)
            .as_deref(),
        Some(SSE_CONTENT_TYPE)
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(CACHE_CONTROL)
            .as_deref(),
        Some(SSE_CACHE_CONTROL)
    );
}

#[tokio::test]
async fn test_sse_sparse_ring_reclaims_handles_lag_and_topic_removal() {
    let mut cfg: SseConfig = SseConfig::default();
    cfg.set_channel_capacity(2)
        .set_replay_capacity(0)
        .set_max_topics(16);
    let hub: SseHub = SseHub::new(cfg);
    let mut fast: SseSubscription = hub.subscribe("sparse", None).unwrap();
    let mut slow: SseSubscription = hub.subscribe("sparse", None).unwrap();
    assert_eq!(fast.state.ring.lock().unwrap().entries.capacity(), 0usize);
    let _: u64 = hub.publish("sparse", SseEvent::new("one")).unwrap();
    let _: u64 = hub.publish("sparse", SseEvent::new("two")).unwrap();
    let _: u64 = hub.publish("sparse", SseEvent::new("three")).unwrap();
    assert_eq!(slow.recv().await, Err(SseError::Lagged(1)));
    assert_eq!(slow.recv().await.unwrap().get_data(), "two");
    assert_eq!(fast.recv().await, Err(SseError::Lagged(1)));
    assert_eq!(fast.recv().await.unwrap().get_data(), "two");
    assert_eq!(fast.recv().await.unwrap().get_data(), "three");
    drop(slow);
    assert_eq!(fast.state.ring.lock().unwrap().entries.capacity(), 0usize);
    let close_task: JoinHandle<Result<SseEvent, SseError>> =
        spawn(async move { fast.recv().await });
    tokio::task::yield_now().await;
    assert!(hub.remove_topic("sparse"));
    let close_result: Result<SseEvent, SseError> = timeout(Duration::from_secs(1), close_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(close_result, Err(SseError::ChannelClosed));
}

#[tokio::test]
async fn test_sse_shared_heartbeat_wheel_and_sparse_burst_coalescing() {
    let mut cfg: SseConfig = SseConfig::default();
    cfg.set_max_topics(128)
        .set_heartbeat_ms(30)
        .set_retry_ms(1_500)
        .set_replay_capacity(0);
    let hub: SseHub = SseHub::new(cfg.clone());
    let cfg_arc: Arc<SseConfig> = Arc::new(cfg);
    let mut idle_clients: Vec<DuplexStream> = Vec::with_capacity(16);
    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(17);
    for idx in 0..16usize {
        let (server_io, client_io): (DuplexStream, DuplexStream) = duplex(1024);
        let topic_name: String = format!("idle:{idx}");
        let sub: SseSubscription = hub.subscribe(topic_name.as_str(), None).unwrap();
        let cfg_clone: Arc<SseConfig> = Arc::clone(&cfg_arc);
        handles.push(spawn(async move {
            let mut stream: Stream = Stream::from_transport(
                TestSseTransport(server_io),
                RequestConfig::low_security(),
                false,
            );
            let mut ctx: Context = Context::default();
            let _: Result<(), SseError> =
                SseStream::serve_subscription(&mut stream, &mut ctx, sub, &cfg_clone).await;
        }));
        idle_clients.push(client_io);
    }
    let (active_server, mut active_client): (DuplexStream, DuplexStream) = duplex(2048);
    let active_sub: SseSubscription = hub.subscribe("active:0", None).unwrap();
    let cfg_active: Arc<SseConfig> = Arc::clone(&cfg_arc);
    handles.push(spawn(async move {
        let mut stream: Stream = Stream::from_transport(
            TestSseTransport(active_server),
            RequestConfig::low_security(),
            false,
        );
        let mut ctx: Context = Context::default();
        let _: Result<(), SseError> =
            SseStream::serve_subscription(&mut stream, &mut ctx, active_sub, &cfg_active).await;
    }));
    let _: Option<u64> = hub
        .publish_many(
            "active:0",
            vec![SseEvent::new("alpha"), SseEvent::new("beta")],
        )
        .unwrap();
    let mut wire: String = String::new();
    let mut buf: [u8; 512] = [0u8; 512];
    while !wire.contains("data: beta\n\n") || !wire.contains(": keep-alive\n\n") {
        let n: usize = timeout(Duration::from_secs(2), active_client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        wire.push_str(from_utf8(&buf[..n]).unwrap());
    }
    assert!(wire.contains("retry: 1500\n\n"));
    assert!(wire.contains("data: alpha\n\n"));
    assert!(wire.contains("data: beta\n\n"));
    let mut idle_wire: String = String::new();
    while !idle_wire.contains(": keep-alive\n\n") {
        let n: usize = timeout(Duration::from_secs(2), idle_clients[0].read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        idle_wire.push_str(from_utf8(&buf[..n]).unwrap());
    }
    drop(active_client);
    drop(idle_clients);
    for idx in 0..16usize {
        let _: bool = hub.remove_topic(&format!("idle:{idx}"));
    }
    let _: bool = hub.remove_topic("active:0");
    for handle in handles {
        let _: Result<(), JoinError> = timeout(Duration::from_secs(2), handle).await.unwrap();
    }
    assert_eq!(hub.topic_count(), 0usize);
}

#[test]
fn test_sse_helpers_formatting_encoding_and_pool() {
    let mut fx: FxHasher = FxHasher::default();
    fx.write(b"0123456789abcde");
    fx.write_u8(b'z');
    assert_ne!(fx.finish(), 0u64);
    assert_eq!(format!("{}", SseError::TopicLimitReached), ERR_TOPIC_LIMIT);
    assert_eq!(format!("{}", SseError::ChannelClosed), ERR_CHANNEL_CLOSED);
    assert!(format!("{}", SseError::Lagged(3)).contains('3'));
    assert_eq!(
        format!("{}", SseError::Transport("broken".to_owned())),
        "broken"
    );
    let built_cfg: SseConfig = SseConfig::default()
        .with_heartbeat_ms(100)
        .with_retry_ms(200)
        .with_replay_capacity(4)
        .with_channel_capacity(8)
        .with_max_topics(16);
    assert_eq!(built_cfg.get_heartbeat_ms(), 100);
    assert_eq!(built_cfg.get_retry_ms(), 200);
    assert_eq!(built_cfg.get_replay_capacity(), 4);
    assert_eq!(built_cfg.get_channel_capacity(), 8);
    assert_eq!(built_cfg.get_max_topics(), 16);
    assert!(has_forbidden_sse_byte(b"01234567\n"));
    assert!(has_forbidden_sse_byte(b"01234567\r"));
    assert!(has_forbidden_sse_byte(b"01234567\0"));
    assert!(has_forbidden_sse_byte(b"012\x004567"));
    assert!(has_forbidden_sse_byte(b"0123456789abcdef\n"));
    assert!(has_forbidden_sse_byte(b"01234567\n89abcdef"));
    assert!(!has_forbidden_sse_byte(b"clean_0123456789abcdef_tail"));
    assert_eq!(find_line_break(b"01234567\n"), Some(8));
    assert_eq!(find_line_break(b"01234567\r"), Some(8));
    assert_eq!(find_line_break(b"0123\r5678"), Some(4));
    assert_eq!(find_line_break(b"0123456789abcdef\n"), Some(16));
    assert_eq!(find_line_break(b"01234567\n89abcdef"), Some(8));
    assert_eq!(find_line_break(b"0123456789abcdef_clean"), None);
    let mut out: Vec<u8> = Vec::new();
    write_sanitized_sse_bytes("clean", &mut out);
    assert_eq!(out, b"clean");
    out.clear();
    write_sanitized_sse_bytes("a\rb\nc\0d", &mut out);
    assert_eq!(out, b"abcd");
    let mut small_buf: [MaybeUninit<u8>; 4] = [MaybeUninit::uninit(); 4];
    assert_eq!(write_sanitized_sse_slice("abcdef", &mut small_buf, 0), None);
    assert_eq!(
        write_sanitized_sse_slice("a\rb\nc\0d", &mut small_buf, 0),
        Some(4)
    );
    assert_eq!(
        write_sanitized_sse_slice("a\rb\nc\0de", &mut small_buf, 0),
        None
    );
    let mut digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
    assert_eq!(format_u64_digits(105, &mut digits), b"105");
    assert_eq!(format_u64_digits(1234, &mut digits), b"1234");
    assert_eq!(write_u64_decimal_slice(12345, &mut small_buf, 0), None);
    assert_eq!(write_u64_decimal_slice(42, &mut small_buf, 0), Some(2));
    assert_eq!(format_u64_string(0), "0");
    assert_eq!(format_u64_string(105), "105");
    return_sse_coalesce_buf(Vec::new());
    return_sse_coalesce_buf(Vec::with_capacity(SSE_COALESCE_MAX_RETAIN + 1));
    for _ in 0..=SSE_MAX_POOLED_COALESCE_BUFS {
        return_sse_coalesce_buf(Vec::with_capacity(64));
    }
    let reused: SseScratchBuf = take_sse_coalesce_buf();
    assert!(reused.buf.capacity() >= 64);
    drop(reused);
    let mut ctx_no_retry: Context = Context::default();
    let head0: Vec<u8> = build_initial_sse_head(&mut ctx_no_retry, 0);
    assert!(!head0.is_empty());
    let cr_end_ev: SseEvent = SseEvent::new("a\rb\r\nc\r").with_id("1");
    let cr_wire: Vec<u8> = cr_end_ev.encode();
    assert!(!cr_wire.is_empty());
    let short_dirty_ev: SseEvent = SseEvent::new("ok")
        .with_id("a\rb\nc\0d")
        .with_event("long-clean-event");
    assert_eq!(
        short_dirty_ev.encode(),
        b"id: abcd\nevent: long-clean-event\ndata: ok\n\n"
    );
    let long_dirty_ev: SseEvent = SseEvent::new("ok").with_event("long\rdirty\nevent\0val");
    assert_eq!(
        long_dirty_ev.encode(),
        b"event: longdirtyeventval\ndata: ok\n\n"
    );
    let mut stack: [MaybeUninit<u8>; SSE_EVENT_STACK_CAP] =
        [MaybeUninit::uninit(); SSE_EVENT_STACK_CAP];
    let full_ev: SseEvent = SseEvent {
        id: Some("1".to_owned()),
        event: Some("msg".to_owned()),
        data: "a\r\nb\rc\nd\r".to_owned(),
        retry: Some(1500),
        comment: Some("hi".to_owned()),
    };
    assert!(full_ev.encode_into_stack(&mut stack).is_some());
    let comment_only_ok: SseEvent = SseEvent::comment_only("ping");
    assert!(comment_only_ok.encode_into_stack(&mut stack).is_some());
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 2))
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 3))
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 5))
            .with_id("x")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 7))
            .with_id("1")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 8))
            .with_id("12")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 8))
            .with_event("e")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 10))
            .with_event("1")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 11))
            .with_event("12")
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 8))
            .with_retry(1)
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 10))
            .with_retry(1)
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::comment_only("a".repeat(SSE_EVENT_STACK_CAP - 11))
            .with_retry(12)
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::new("x".repeat(SSE_EVENT_STACK_CAP))
            .encode_into_stack(&mut stack)
            .is_none()
    );
    assert!(
        SseEvent::new(format!("{}\nmore", "x".repeat(SSE_EVENT_STACK_CAP)))
            .encode_into_stack(&mut stack)
            .is_none()
    );
    let big_shared: SharedSseEvent =
        SharedSseEvent::new(SseEvent::new("z".repeat(SSE_EVENT_STACK_CAP + 32)));
    assert!(big_shared.encoded_bytes().len() > SSE_EVENT_STACK_CAP);
}

#[test]
fn test_sse_ring_hub_publish_and_poison_edges() {
    let mut ring: SseTopicRing = SseTopicRing::new(128);
    assert!(!ring.push(Arc::new(SharedSseEvent::new(SseEvent::new("no-sub")))));
    let mut cur1: u64 = ring.subscribe();
    let cur2: u64 = ring.subscribe();
    for i in 0..70usize {
        assert!(ring.push(Arc::new(SharedSseEvent::new(SseEvent::new(format!("{i}"))))));
    }
    ring.unsubscribe(cur2);
    for _ in 0..70usize {
        assert!(ring.try_pop(&mut cur1).unwrap().is_ok());
    }
    assert!(ring.entries.capacity() <= SSE_RING_MAX_RETAIN_CAP);
    ring.close();
    assert!(!ring.push(Arc::new(SharedSseEvent::new(SseEvent::new("closed")))));
    assert!(matches!(
        ring.try_pop(&mut cur1),
        Some(Err(SseError::ChannelClosed))
    ));
    let mut empty_ring: SseTopicRing = SseTopicRing::new(4);
    empty_ring.close();
    let mut empty_sub_ring: SseTopicRing = SseTopicRing::new(4);
    let c0: u64 = empty_sub_ring.subscribe();
    empty_sub_ring.unsubscribe(c0);
    let default_hub: SseHub = SseHub::default();
    assert_eq!(
        default_hub.get_config().get_max_topics(),
        DEFAULT_SSE_MAX_TOPICS
    );
    assert_eq!(default_hub.subscriber_count("nope"), 0usize);
    assert!(!default_hub.remove_topic("nope"));
    let _: u64 = default_hub
        .publish("t1", SseEvent::new("d").with_id("fixed"))
        .unwrap();
    assert_eq!(default_hub.topic_names(), vec!["t1".to_owned()]);
    let (k1, s1): (Arc<str>, Arc<TopicState>) =
        default_hub.get_or_create_topic_write("t1").unwrap();
    assert_eq!(k1.as_ref(), "t1");
    assert!(Arc::strong_count(&s1) >= 2);
    let no_replay_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_replay_capacity(0)
            .with_channel_capacity(2),
    );
    assert_eq!(
        no_replay_hub
            .publish("nr", SseEvent::new("dropped"))
            .unwrap(),
        1u64
    );
    assert_eq!(
        no_replay_hub
            .publish_many("nr", Vec::<SseEvent>::new())
            .unwrap(),
        None
    );
    assert!(
        no_replay_hub
            .publish_many("nr", vec![SseEvent::new("a")])
            .unwrap()
            .is_some()
    );
    let zero_hint_iter: ZeroHintSingleEvent = ZeroHintSingleEvent {
        item: Some(SseEvent::new("zh")),
    };
    assert!(
        no_replay_hub
            .publish_many("nr", zero_hint_iter)
            .unwrap()
            .is_some()
    );
    let inexact_iter: Vec<SseEvent> = vec![SseEvent::new("f1"), SseEvent::new("f2")];
    assert!(
        no_replay_hub
            .publish_many("nr", inexact_iter.into_iter().filter(|_: &SseEvent| true))
            .unwrap()
            .is_some()
    );
    let nr_sub: SseSubscription = no_replay_hub.subscribe("nr", None).unwrap();
    assert_eq!(nr_sub.topic(), "nr");
    nr_sub.state.ring.lock().unwrap().close();
    assert!(
        no_replay_hub
            .publish("nr", SseEvent::new("after-close"))
            .is_ok()
    );
    assert!(
        no_replay_hub
            .publish_many("nr", vec![SseEvent::new("after-close-many")])
            .is_ok()
    );
    drop(nr_sub);
    let small_replay_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(1));
    let _: u64 = small_replay_hub.publish("sr", SseEvent::new("r1")).unwrap();
    let _: u64 = small_replay_hub.publish("sr", SseEvent::new("r2")).unwrap();
    let _: Option<u64> = small_replay_hub
        .publish_many("sr", vec![SseEvent::new("r3"), SseEvent::new("r4")])
        .unwrap();
    let sr_sub_empty_replay: SseSubscription =
        small_replay_hub.subscribe("sr", Some("9999")).unwrap();
    assert!(sr_sub_empty_replay.replayed.is_none());
    let _: u64 = small_replay_hub.publish("sr", SseEvent::new("r5")).unwrap();
    let _: Option<u64> = small_replay_hub
        .publish_many(
            "sr",
            vec![
                SseEvent::new("r6").with_id("custom-id"),
                SseEvent::new("r7"),
            ],
        )
        .unwrap();
    sr_sub_empty_replay.state.ring.lock().unwrap().close();
    let _: u64 = small_replay_hub.publish("sr", SseEvent::new("r8")).unwrap();
    drop(sr_sub_empty_replay);
    let multi_replay_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(4));
    let _: u64 = multi_replay_hub.publish("mr", SseEvent::new("m1")).unwrap();
    let _: u64 = multi_replay_hub.publish("mr", SseEvent::new("m2")).unwrap();
    let _: u64 = multi_replay_hub.publish("mr", SseEvent::new("m3")).unwrap();
    let mut mr_sub: SseSubscription = multi_replay_hub.subscribe("mr", Some("0")).unwrap();
    assert!(mr_sub.try_recv_shared().unwrap().is_ok());
    let mut drain_buf: Vec<u8> = Vec::new();
    assert!(!mr_sub.drain_queued_into(&mut drain_buf, 1));
    drain_buf.clear();
    assert!(!mr_sub.drain_queued_into(&mut drain_buf, 1024));
    assert!(mr_sub.try_recv_shared().is_none());
    let _: u64 = multi_replay_hub
        .publish("mr", SseEvent::new("live1"))
        .unwrap();
    let mut live_buf: Vec<u8> = Vec::new();
    assert!(!mr_sub.drain_queued_into(&mut live_buf, 1));
    assert!(!mr_sub.drain_queued_into(&mut live_buf, 1024));
    let _: bool = multi_replay_hub.remove_topic("mr");
    assert!(mr_sub.drain_queued_into(&mut live_buf, 1024));
    assert!(matches!(
        mr_sub.try_recv_shared(),
        Some(Err(SseError::ChannelClosed))
    ));
    drop(mr_sub);
    let evict_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(2));
    let ev_sub: SseSubscription = evict_hub.subscribe("ev", None).unwrap();
    let ev_state: Arc<TopicState> = Arc::clone(&ev_sub.state);
    evict_topic_if_idle(&evict_hub.inner, "ev", &ev_state);
    let fake_state: Arc<TopicState> = Arc::new(TopicState {
        subscribers: AtomicUsize::new(0),
        next_seq: AtomicU64::new(0),
        closed: AtomicBool::new(false),
        notify: Notify::new(),
        ring: Mutex::new(SseTopicRing::new(2)),
    });
    evict_topic_if_idle(&evict_hub.inner, "ev", &fake_state);
    evict_topic_if_idle(&evict_hub.inner, "missing", &fake_state);
    let _: u64 = evict_hub.publish("ev", SseEvent::new("stay")).unwrap();
    ev_state.subscribers.store(0, Ordering::Release);
    evict_topic_if_idle(&evict_hub.inner, "ev", &ev_state);
    ev_state.subscribers.store(1, Ordering::Release);
    drop(ev_sub);
    let poison_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(2));
    let p_sub: SseSubscription = poison_hub.subscribe("pt", None).unwrap();
    let p_state: Arc<TopicState> = Arc::clone(&p_sub.state);
    let p_state_clone: Arc<TopicState> = Arc::clone(&p_state);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _r: MutexGuard<'_, SseTopicRing> = p_state_clone.ring.lock().unwrap();
        panic!("poison ring");
    })
    .join();
    assert!(poison_hub.publish("pt", SseEvent::new("x")).is_ok());
    assert!(poison_hub.subscribe("pt", Some("0")).is_err());
    let mut p_sub_mut: SseSubscription = p_sub;
    p_sub_mut.state.closed.store(true, Ordering::Release);
    assert!(matches!(
        p_sub_mut.try_recv_shared(),
        Some(Err(SseError::ChannelClosed))
    ));
    let mut p_drain: Vec<u8> = Vec::new();
    assert!(p_sub_mut.drain_queued_into(&mut p_drain, 1024));
    assert!(poison_hub.remove_topic("pt"));
    drop(p_sub_mut);
    let p_no_sub_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(2));
    let _: u64 = p_no_sub_hub.publish("pns", SseEvent::new("a")).unwrap();
    let (_, pns_state): (Arc<str>, Arc<TopicState>) =
        p_no_sub_hub.get_or_create_topic_write("pns").unwrap();
    let pns_clone: Arc<TopicState> = Arc::clone(&pns_state);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _rp: MutexGuard<'_, SseTopicRing> = pns_clone.ring.lock().unwrap();
        panic!("poison ring no sub");
    })
    .join();
    assert!(p_no_sub_hub.publish("pns", SseEvent::new("b")).is_ok());
    assert!(p_no_sub_hub.subscribe("pns", Some("0")).is_err());
    let shard_poison_hub: SseHub = SseHub::new(SseConfig::default());
    let shard_idx: usize = sse_shard_index("sp");
    let sp_inner: Arc<SseHubInner> = Arc::clone(&shard_poison_hub.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _w: RwLockWriteGuard<'_, SseShardBucket> =
            sp_inner.shards[shard_idx].map.write().unwrap();
        panic!("poison shard");
    })
    .join();
    assert_eq!(
        shard_poison_hub.publish("sp", SseEvent::new("x")),
        Err(SseError::ChannelClosed)
    );
    assert_eq!(
        shard_poison_hub.publish_many("sp", vec![SseEvent::new("y")]),
        Err(SseError::ChannelClosed)
    );
    assert!(shard_poison_hub.subscribe("sp", None).is_err());
    assert!(shard_poison_hub.topic_names().is_empty());
    evict_topic_if_idle(&shard_poison_hub.inner, "sp", &fake_state);
}

#[tokio::test]
async fn test_sse_stream_actions_heartbeats_errors_and_plugin() {
    let hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(2)
            .with_replay_capacity(0),
    );
    let mut sub_none: SseSubscription = hub.subscribe("act", None).unwrap();
    let _: u64 = hub.publish("act", SseEvent::new("1")).unwrap();
    let _: u64 = hub.publish("act", SseEvent::new("2")).unwrap();
    let _: u64 = hub.publish("act", SseEvent::new("3")).unwrap();
    let mut no_hb: Option<Receiver<u64>> = None;
    let a1: SseLoopAction = next_sse_action(&mut sub_none, &mut no_hb).await;
    assert!(matches!(a1, SseLoopAction::Event(_)));
    let _: u64 = hub.publish("act", SseEvent::new("4")).unwrap();
    let _: u64 = hub.publish("act", SseEvent::new("5")).unwrap();
    let _: u64 = hub.publish("act", SseEvent::new("6")).unwrap();
    let (tx_drop, rx_drop): (Sender<u64>, Receiver<u64>) = watch::channel(0u64);
    let mut some_hb: Option<Receiver<u64>> = Some(rx_drop);
    let a2: SseLoopAction = next_sse_action(&mut sub_none, &mut some_hb).await;
    assert!(matches!(a2, SseLoopAction::Event(_)));
    let mut drained_sub: SseSubscription = sub_none;
    let _: SseLoopAction = next_sse_action(&mut drained_sub, &mut no_hb).await;
    let _: bool = hub.remove_topic("act");
    let a_closed_none: SseLoopAction = next_sse_action(&mut drained_sub, &mut no_hb).await;
    assert!(matches!(a_closed_none, SseLoopAction::Closed));
    drop(tx_drop);
    let hub_hb_drop: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(0));
    let mut sub_hb_drop: SseSubscription = hub_hb_drop.subscribe("hbd", None).unwrap();
    let (tx2, rx2): (Sender<u64>, Receiver<u64>) = watch::channel(0u64);
    drop(tx2);
    let mut some_hb_dropped: Option<Receiver<u64>> = Some(rx2);
    let closer_hub: SseHub = hub_hb_drop.clone();
    let close_hdl: JoinHandle<()> = spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _: bool = closer_hub.remove_topic("hbd");
    });
    let a_hb_closed: SseLoopAction = next_sse_action(&mut sub_hb_drop, &mut some_hb_dropped).await;
    assert!(matches!(a_hb_closed, SseLoopAction::Closed));
    close_hdl.await.unwrap();
    let p_ring_hub: SseHub = SseHub::new(SseConfig::default().with_replay_capacity(0));
    let mut p_ring_sub: SseSubscription = p_ring_hub.subscribe("pr", None).unwrap();
    let pr_state: Arc<TopicState> = Arc::clone(&p_ring_sub.state);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, SseTopicRing> = pr_state.ring.lock().unwrap();
        panic!("poison recv");
    })
    .join();
    assert_eq!(p_ring_sub.recv().await, Err(SseError::ChannelClosed));
    drop(p_ring_sub);
    let (srv, mut cli): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let mut stream: Stream =
        Stream::from_transport(TestSseTransport(srv), RequestConfig::low_security(), false);
    SseStream::send_event(&mut stream, &SseEvent::new("small"))
        .await
        .unwrap();
    SseStream::send_event(
        &mut stream,
        &SseEvent::new("L".repeat(SSE_EVENT_STACK_CAP + 32)),
    )
    .await
    .unwrap();
    let mut scratch: Vec<u8> = Vec::new();
    SseStream::send_event_buffered(&mut stream, &SseEvent::new("buf"), &mut scratch)
        .await
        .unwrap();
    SseStream::send_comment(&mut stream, "short").await.unwrap();
    SseStream::send_comment(&mut stream, &"c".repeat(SSE_COMMENT_STACK_CAP + 16))
        .await
        .unwrap();
    let mut read_buf: [u8; 4096] = [0u8; 4096];
    let n: usize = cli.read(&mut read_buf).await.unwrap();
    assert!(n > 0);
    drop(cli);
    assert!(
        SseStream::send_event(&mut stream, &SseEvent::new("err"))
            .await
            .is_err()
    );
    assert!(
        SseStream::send_event(
            &mut stream,
            &SseEvent::new("E".repeat(SSE_EVENT_STACK_CAP + 32))
        )
        .await
        .is_err()
    );
    assert!(
        SseStream::send_event_buffered(&mut stream, &SseEvent::new("err"), &mut scratch)
            .await
            .is_err()
    );
    assert!(SseStream::send_comment(&mut stream, "err").await.is_err());
    assert!(
        SseStream::send_comment(&mut stream, &"c".repeat(SSE_COMMENT_STACK_CAP + 16))
            .await
            .is_err()
    );
    let serve_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(2)
            .with_replay_capacity(0),
    );
    let sub_head_err: SseSubscription = serve_hub.subscribe("headerr", None).unwrap();
    let mut ctx_err: Context = Context::default();
    assert!(
        SseStream::serve_subscription(
            &mut stream,
            &mut ctx_err,
            sub_head_err,
            &SseConfig::default().with_heartbeat_ms(0)
        )
        .await
        .is_err()
    );
    let (srv_nohb, mut cli_nohb): (DuplexStream, DuplexStream) = duplex(128 * 1024);
    let mut stream_nohb: Stream = Stream::from_transport(
        TestSseTransport(srv_nohb),
        RequestConfig::low_security(),
        false,
    );
    let sub_nohb: SseSubscription = serve_hub.subscribe("nohb", None).unwrap();
    let _: u64 = serve_hub
        .publish(
            "nohb",
            SseEvent::new("B".repeat(SSE_COALESCE_MAX_BYTES + 16)),
        )
        .unwrap();
    let _: u64 = serve_hub.publish("nohb", SseEvent::new("e1")).unwrap();
    let _: u64 = serve_hub.publish("nohb", SseEvent::new("e2")).unwrap();
    let _: u64 = serve_hub.publish("nohb", SseEvent::new("e3")).unwrap();
    let _: bool = serve_hub.remove_topic("nohb");
    let drain_reader: JoinHandle<Vec<u8>> = spawn(async move {
        let mut all: Vec<u8> = Vec::new();
        let _: io::Result<usize> = cli_nohb.read_to_end(&mut all).await;
        all
    });
    let mut ctx_nohb: Context = Context::default();
    SseStream::serve_subscription(
        &mut stream_nohb,
        &mut ctx_nohb,
        sub_nohb,
        &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
    )
    .await
    .unwrap();
    drop(stream_nohb);
    let bytes_nohb: Vec<u8> = drain_reader.await.unwrap();
    assert!(!bytes_nohb.is_empty());
    let (srv_lag_close, mut cli_lag_close): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let mut stream_lc: Stream = Stream::from_transport(
        TestSseTransport(srv_lag_close),
        RequestConfig::low_security(),
        false,
    );
    let sub_lc: SseSubscription = serve_hub.subscribe("lc", None).unwrap();
    let _: u64 = serve_hub.publish("lc", SseEvent::new("first")).unwrap();
    let _: u64 = serve_hub.publish("lc", SseEvent::new("second")).unwrap();
    let _: u64 = serve_hub.publish("lc", SseEvent::new("third")).unwrap();
    let _: bool = serve_hub.remove_topic("lc");
    let drain_lc: JoinHandle<()> = spawn(async move {
        let mut tmp: Vec<u8> = Vec::new();
        let _: io::Result<usize> = cli_lag_close.read_to_end(&mut tmp).await;
    });
    let mut ctx_lc: Context = Context::default();
    SseStream::serve_subscription(
        &mut stream_lc,
        &mut ctx_lc,
        sub_lc,
        &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
    )
    .await
    .unwrap();
    drop(stream_lc);
    drain_lc.await.unwrap();
    let (srv_close_after, mut cli_close_after): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let mut stream_ca: Stream = Stream::from_transport(
        TestSseTransport(srv_close_after),
        RequestConfig::low_security(),
        false,
    );
    let sub_ca: SseSubscription = serve_hub.subscribe("ca", None).unwrap();
    let _: u64 = serve_hub.publish("ca", SseEvent::new("only1")).unwrap();
    let _: bool = serve_hub.remove_topic("ca");
    let drain_ca: JoinHandle<()> = spawn(async move {
        let mut tmp: Vec<u8> = Vec::new();
        let _: io::Result<usize> = cli_close_after.read_to_end(&mut tmp).await;
    });
    let mut ctx_ca: Context = Context::default();
    SseStream::serve_subscription(
        &mut stream_ca,
        &mut ctx_ca,
        sub_ca,
        &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
    )
    .await
    .unwrap();
    drop(stream_ca);
    drain_ca.await.unwrap();
    let (srv_burst_err, mut cli_burst_err): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream_be: Stream = Stream::from_transport(
        TestSseTransport(srv_burst_err),
        RequestConfig::low_security(),
        false,
    );
    let sub_be: SseSubscription = serve_hub.subscribe("be", None).unwrap();
    let be_task: JoinHandle<Result<(), SseError>> = spawn(async move {
        let mut ctx_be: Context = Context::default();
        SseStream::serve_subscription(
            &mut stream_be,
            &mut ctx_be,
            sub_be,
            &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
        )
        .await
    });
    let mut be_head: [u8; 256] = [0u8; 256];
    let _: usize = cli_burst_err.read(&mut be_head).await.unwrap();
    drop(cli_burst_err);
    let _: Option<u64> = serve_hub
        .publish_many("be", vec![SseEvent::new("b1"), SseEvent::new("b2")])
        .unwrap();
    assert!(
        timeout(Duration::from_secs(2), be_task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let (srv_single_err, mut cli_single_err): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream_se: Stream = Stream::from_transport(
        TestSseTransport(srv_single_err),
        RequestConfig::low_security(),
        false,
    );
    let sub_se: SseSubscription = serve_hub.subscribe("se", None).unwrap();
    let se_task: JoinHandle<Result<(), SseError>> = spawn(async move {
        let mut ctx_se: Context = Context::default();
        SseStream::serve_subscription(
            &mut stream_se,
            &mut ctx_se,
            sub_se,
            &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
        )
        .await
    });
    let mut se_head: [u8; 256] = [0u8; 256];
    let _: usize = cli_single_err.read(&mut se_head).await.unwrap();
    drop(cli_single_err);
    let _: u64 = serve_hub.publish("se", SseEvent::new("s1")).unwrap();
    assert!(
        timeout(Duration::from_secs(2), se_task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let (srv_hb_err, mut cli_hb_err): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream_hbe: Stream = Stream::from_transport(
        TestSseTransport(srv_hb_err),
        RequestConfig::low_security(),
        false,
    );
    let sub_hbe: SseSubscription = serve_hub.subscribe("hbe", None).unwrap();
    let hb_task: JoinHandle<Result<(), SseError>> = spawn(async move {
        let mut ctx_hbe: Context = Context::default();
        SseStream::serve_subscription(
            &mut stream_hbe,
            &mut ctx_hbe,
            sub_hbe,
            &SseConfig::default().with_heartbeat_ms(10).with_retry_ms(0),
        )
        .await
    });
    let mut head_buf: [u8; 256] = [0u8; 256];
    let _: usize = cli_hb_err.read(&mut head_buf).await.unwrap();
    drop(cli_hb_err);
    assert!(
        timeout(Duration::from_secs(2), hb_task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let wheel_hub: SseHub = SseHub::new(SseConfig::default());
    let rx_multi: Receiver<u64> = wheel_hub
        .inner
        .subscribe_heartbeat(SSE_HEARTBEAT_MULTI_BUCKET_MIN_MS);
    drop(rx_multi);
    let key: (Id, u64) = (Handle::current().id(), 5);
    let wheel_a: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(1));
    let wheel_b: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(1));
    let rx_hold: Receiver<u64> = wheel_a.subscribe_staggered();
    assert!(!try_reap_idle_wheel(
        &Arc::downgrade(&wheel_hub.inner),
        &key,
        &wheel_a
    ));
    drop(rx_hold);
    wheel_hub
        .inner
        .heartbeats
        .lock()
        .unwrap()
        .insert(key, Arc::clone(&wheel_b));
    assert!(try_reap_idle_wheel(
        &Arc::downgrade(&wheel_hub.inner),
        &key,
        &wheel_a
    ));
    assert!(try_reap_idle_wheel(
        &Arc::downgrade(&wheel_hub.inner),
        &key,
        &wheel_b
    ));
    let dead_wheel: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(1));
    dead_wheel.alive.store(false, Ordering::Release);
    wheel_hub
        .inner
        .heartbeats
        .lock()
        .unwrap()
        .insert((Handle::current().id(), 7), Arc::clone(&dead_wheel));
    let rx_reborn: Receiver<u64> = wheel_hub.inner.subscribe_heartbeat(7);
    drop(rx_reborn);
    let weak_dead: Weak<SseHubInner> = Weak::new();
    assert!(try_reap_idle_wheel(&weak_dead, &key, &dead_wheel));
    let fast_reap_wheel: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(1));
    drive_sse_heartbeat_wheel(
        Weak::new(),
        key,
        Arc::clone(&fast_reap_wheel),
        Duration::from_millis(1),
    )
    .await;
    assert!(!fast_reap_wheel.alive.load(Ordering::Acquire));
    let poison_hb_hub: SseHub = SseHub::new(SseConfig::default());
    let phb_inner: Arc<SseHubInner> = Arc::clone(&poison_hb_hub.inner);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _m: MutexGuard<'_, SseHeartbeatMap> = phb_inner.heartbeats.lock().unwrap();
        panic!("poison hb");
    })
    .join();
    assert!(!try_reap_idle_wheel(
        &Arc::downgrade(&poison_hb_hub.inner),
        &key,
        &fast_reap_wheel
    ));
    let stuck_wheel: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(1));
    let stuck_wheel_clone: Arc<SseHeartbeatWheel> = Arc::clone(&stuck_wheel);
    let stuck_hub_weak: Weak<SseHubInner> = Arc::downgrade(&poison_hb_hub.inner);
    let stuck_hdl: JoinHandle<()> = spawn(async move {
        drive_sse_heartbeat_wheel(
            stuck_hub_weak,
            key,
            stuck_wheel_clone,
            Duration::from_millis(1),
        )
        .await;
    });
    while stuck_wheel.phase.load(Ordering::Acquire) == 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    stuck_hdl.abort();
    let _rx_poison: Receiver<u64> = poison_hb_hub.inner.subscribe_heartbeat(10);
    let trailing_cr_bytes: Vec<u8> = SseEvent::new("line1\r").encode();
    assert!(trailing_cr_bytes.starts_with(b"data: line1\n"));
    let plain_lf_bytes: Vec<u8> = SseEvent::new("line1\nline2").encode();
    assert_eq!(plain_lf_bytes, b"data: line1\ndata: line2\n\n");
    let mut exact_stack: [MaybeUninit<u8>; SSE_EVENT_STACK_CAP] =
        [MaybeUninit::uninit(); SSE_EVENT_STACK_CAP];
    assert!(
        SseEvent::new("x")
            .with_id("a".repeat(SSE_EVENT_STACK_CAP - 4))
            .encode_into_stack(&mut exact_stack)
            .is_none()
    );
    assert!(
        SseEvent::new("x")
            .with_event("a".repeat(SSE_EVENT_STACK_CAP - 7))
            .encode_into_stack(&mut exact_stack)
            .is_none()
    );
    assert!(
        SseEvent::new("x")
            .with_id("a".repeat(SSE_EVENT_STACK_CAP - 13))
            .with_retry(5)
            .encode_into_stack(&mut exact_stack)
            .is_none()
    );
    let mut two_sub_ring: SseTopicRing = SseTopicRing::new(4);
    let mut c_a: u64 = two_sub_ring.subscribe();
    let c_b: u64 = two_sub_ring.subscribe();
    assert!(two_sub_ring.push(Arc::new(SharedSseEvent::new(SseEvent::new("e1")))));
    assert!(two_sub_ring.push(Arc::new(SharedSseEvent::new(SseEvent::new("e2")))));
    assert!(matches!(two_sub_ring.try_pop(&mut c_a), Some(Ok(_))));
    assert!(matches!(two_sub_ring.try_pop(&mut c_a), Some(Ok(_))));
    assert!(two_sub_ring.try_pop(&mut c_a).is_none());
    two_sub_ring.close();
    assert!(matches!(
        two_sub_ring.try_pop(&mut c_a),
        Some(Err(SseError::ChannelClosed))
    ));
    two_sub_ring.unsubscribe(c_a);
    two_sub_ring.unsubscribe(c_b);
    let pm_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(4)
            .with_replay_capacity(1),
    );
    let _pm_sub: SseSubscription = pm_hub.subscribe("pm-with-sub", None).unwrap();
    let _: Option<u64> = pm_hub
        .publish_many("pm-with-sub", vec![SseEvent::new("1"), SseEvent::new("2")])
        .unwrap();
    let _: Option<u64> = pm_hub
        .publish_many("pm-no-sub", vec![SseEvent::new("a"), SseEvent::new("b")])
        .unwrap();
    let (_, pm_p_state): (Arc<str>, Arc<TopicState>) =
        pm_hub.get_or_create_topic_write("pm-poison").unwrap();
    let pm_p_clone: Arc<TopicState> = Arc::clone(&pm_p_state);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _rp: MutexGuard<'_, SseTopicRing> = pm_p_clone.ring.lock().unwrap();
        panic!("poison pm ring");
    })
    .join();
    let _: Option<u64> = pm_hub
        .publish_many("pm-poison", vec![SseEvent::new("z")])
        .unwrap();
    let drain_lag_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(2)
            .with_replay_capacity(0),
    );
    let mut drain_lag_sub: SseSubscription = drain_lag_hub.subscribe("dl", None).unwrap();
    let _: u64 = drain_lag_hub.publish("dl", SseEvent::new("1")).unwrap();
    let _: u64 = drain_lag_hub.publish("dl", SseEvent::new("2")).unwrap();
    let _: u64 = drain_lag_hub.publish("dl", SseEvent::new("3")).unwrap();
    let mut dl_out: Vec<u8> = Vec::new();
    assert!(!drain_lag_sub.drain_queued_into(&mut dl_out, 1024));
    assert!(!dl_out.is_empty());
    let huge_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(4)
            .with_replay_capacity(0),
    );
    let huge_sub: SseSubscription = huge_hub.subscribe("huge", None).unwrap();
    let (srv_huge, mut cli_huge): (DuplexStream, DuplexStream) = duplex(128 * 1024);
    let mut stream_huge: Stream = Stream::from_transport(
        TestSseTransport(srv_huge),
        RequestConfig::low_security(),
        false,
    );
    let huge_task: JoinHandle<Result<(), SseError>> = spawn(async move {
        let mut ctx_huge: Context = Context::default();
        SseStream::serve_subscription(
            &mut stream_huge,
            &mut ctx_huge,
            huge_sub,
            &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
        )
        .await
    });
    let mut huge_buf: [u8; 4096] = [0u8; 4096];
    let _: usize = cli_huge.read(&mut huge_buf).await.unwrap();
    let _: u64 = huge_hub
        .publish("huge", SseEvent::new("x".repeat(SSE_COALESCE_MAX_BYTES)))
        .unwrap();
    let _: bool = huge_hub.remove_topic("huge");
    let mut read_huge: usize = 0;
    while read_huge < SSE_COALESCE_MAX_BYTES {
        let n_h: usize = cli_huge.read(&mut huge_buf).await.unwrap();
        if n_h == 0 {
            break;
        }
        read_huge += n_h;
    }
    assert!(
        timeout(Duration::from_secs(2), huge_task)
            .await
            .unwrap()
            .unwrap()
            .is_ok()
    );
    let coal_lag_hub: SseHub = SseHub::new(
        SseConfig::default()
            .with_channel_capacity(1)
            .with_replay_capacity(1),
    );
    let _: u64 = coal_lag_hub.publish("cl", SseEvent::new("e1")).unwrap();
    let cl_sub: SseSubscription = coal_lag_hub.subscribe("cl", Some("0")).unwrap();
    let _: u64 = coal_lag_hub.publish("cl", SseEvent::new("e2")).unwrap();
    let _: u64 = coal_lag_hub.publish("cl", SseEvent::new("e3")).unwrap();
    let _: bool = coal_lag_hub.remove_topic("cl");
    let (srv_cl, mut cli_cl): (DuplexStream, DuplexStream) = duplex(8192);
    let mut stream_cl: Stream = Stream::from_transport(
        TestSseTransport(srv_cl),
        RequestConfig::low_security(),
        false,
    );
    let cl_task: JoinHandle<Result<(), SseError>> = spawn(async move {
        let mut ctx_cl: Context = Context::default();
        SseStream::serve_subscription(
            &mut stream_cl,
            &mut ctx_cl,
            cl_sub,
            &SseConfig::default().with_heartbeat_ms(0).with_retry_ms(0),
        )
        .await
    });
    let mut cl_all: Vec<u8> = Vec::new();
    let _: usize = cli_cl.read_to_end(&mut cl_all).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), cl_task)
            .await
            .unwrap()
            .unwrap()
            .is_ok()
    );
    assert!(SsePlugin::get().is_none());
    let plugin: &SsePlugin = SsePlugin::init(SseConfig::default());
    assert!(SsePlugin::get().is_some());
    assert_eq!(plugin.get_config().get_retry_ms(), DEFAULT_SSE_RETRY_MS);
    assert_eq!(plugin.get_hub().topic_count(), 0usize);
}

#[test]
fn sse_short_forbidden_and_multiline_growth_coverage() {
    assert!(has_forbidden_sse_byte(b"a\nb"));
    assert!(has_forbidden_sse_byte(b"a\rb"));
    assert!(has_forbidden_sse_byte(b"a\0b"));
    assert!(!has_forbidden_sse_byte(b"abc"));
    assert!(has_forbidden_sse_byte(b"01234567\n9ab"));
    assert!(!has_forbidden_sse_byte(b"0123456789ab"));
    let multi: String = (0..40)
        .map(|i: usize| format!("line-{i}"))
        .collect::<Vec<String>>()
        .join("\n");
    let ev: SseEvent = SseEvent::new(multi);
    let mut out: Vec<u8> = Vec::new();
    ev.encode_into(&mut out);
    assert!(out.starts_with(b"data: line-0\n"));
    assert!(out.ends_with(b"data: line-39\n\n"));
}

#[test]
fn sse_wave14_swar_and_last_event_id_branch_coverage() {
    assert_eq!(find_line_break(b"0123456789\n"), Some(10));
    assert_eq!(find_line_break(b"0123456789\r"), Some(10));
    assert_eq!(find_line_break(b"0123456789ab"), None);
    assert_eq!(find_line_break(b"012\n456789ab"), Some(3));
    assert_eq!(
        find_line_break(b"0123456789abcdef0123\n456789abcdef0123456"),
        Some(20)
    );
    assert_eq!(
        find_line_break(b"01234\n6789abcdef0123456789abcdef01234567"),
        Some(5)
    );
    assert_eq!(
        find_line_break(b"0123456789abcdef0123456789abcdef012345\n7"),
        Some(38)
    );
    assert_eq!(
        find_line_break(b"0123456789abcdef0123456789abcdef01234567"),
        None
    );
    assert_eq!(
        find_line_break(b"0123456789abcdef0123456789ab\ncde"),
        Some(28)
    );
    assert_eq!(find_line_break(b"0123456789abcdef0123456789abcdef"), None);
    assert_eq!(
        find_line_break(b"0123456789abcdef0123456789abcdef012\n456789abcdef01"),
        Some(35)
    );
    assert_eq!(
        find_line_break(b"0123456789abcdef0123456789abcdef0123456789abcdef01"),
        None
    );
    let mut big_digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
    assert_eq!(
        format_u64_digits(5_000_000_000, &mut big_digits),
        b"5000000000"
    );
    assert_eq!(parse_last_event_id(Some("   ")), None);
    assert_eq!(parse_last_event_id(Some("12a4")), None);
    assert_eq!(
        parse_last_event_id(Some("18446744073709551615")),
        Some(u64::MAX)
    );
    assert_eq!(parse_last_event_id(Some("18446744073709551616")), None);
    assert_eq!(parse_last_event_id(Some("1844674407370955161x")), None);
    assert_eq!(parse_last_event_id(Some("999999999999999999999")), None);
    let mut ring: SseTopicRing = SseTopicRing::new(SSE_RING_MAX_RETAIN_CAP + 32);
    let mut cursor: u64 = ring.subscribe();
    let cursor_two: u64 = ring.subscribe();
    let shared_ev: Arc<SharedSseEvent> = Arc::new(SharedSseEvent {
        event: SseEvent::new("p"),
        encoded: OnceLock::new(),
    });
    for _ in 0..(SSE_RING_MAX_RETAIN_CAP + 16) {
        let _: bool = ring.push(Arc::clone(&shared_ev));
    }
    while let Some(Ok(_)) = ring.try_pop(&mut cursor) {}
    ring.unsubscribe(cursor_two);
    assert!(ring.entries.capacity() <= SSE_RING_MAX_RETAIN_CAP);
    let mut bucket: SseShardBucket = SseShardBucket::default();
    let dummy_state: Arc<TopicState> = Arc::new(TopicState {
        subscribers: AtomicUsize::new(0),
        next_seq: AtomicU64::new(0),
        closed: AtomicBool::new(false),
        notify: Notify::new(),
        ring: Mutex::new(SseTopicRing::new(4)),
    });
    let t0: Arc<str> = Arc::from("topic-0");
    bucket.insert(42, Arc::clone(&t0), Arc::clone(&dummy_state));
    assert!(bucket.get(42, "topic-0").is_some());
    assert!(bucket.get(42, "topic-collision").is_none());
    assert!(bucket.get(99, "topic-0").is_none());
    assert!(bucket.get_key_value(42, "topic-0").is_some());
    assert!(bucket.get_key_value(42, "topic-collision").is_none());
    assert!(bucket.get_key_value(99, "topic-0").is_none());
    assert!(bucket.remove(42, "topic-collision").is_none());
    for i in 1..=(SSE_SMALL_SHARD_LIMIT + 2) {
        let name: Arc<str> = Arc::from(format!("topic-{i}"));
        bucket.insert(100 + (i as u64), name, Arc::clone(&dummy_state));
    }
    assert!(bucket.get(101, "topic-1").is_some());
    assert!(bucket.get_key_value(101, "topic-1").is_some());
    let mut collected: Vec<String> = Vec::new();
    bucket.collect_keys(&mut collected);
    assert!(collected.len() > SSE_SMALL_SHARD_LIMIT);
    assert!(bucket.remove(101, "topic-1").is_some());
    let extra_ev: SseEvent = SseEvent::new("hi").with_retry(250);
    let mut extra_buf: Vec<u8> = Vec::new();
    extra_ev.encode_into(&mut extra_buf);
    assert!(extra_buf.starts_with(b"retry: 250\n"));
    let huge_comment: SseEvent = SseEvent::comment_only("c".repeat(SSE_EVENT_STACK_CAP + 32));
    let mut stack_buf: [MaybeUninit<u8>; SSE_EVENT_STACK_CAP] =
        [MaybeUninit::uninit(); SSE_EVENT_STACK_CAP];
    assert!(huge_comment.encode_into_stack(&mut stack_buf).is_none());
}
