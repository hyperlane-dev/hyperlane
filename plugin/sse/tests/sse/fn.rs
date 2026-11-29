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
        let sub: SseSubscription = hub.subscribe(format!("idle:{idx}"), None).unwrap();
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
