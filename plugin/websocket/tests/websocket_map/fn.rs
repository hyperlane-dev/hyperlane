use super::*;

#[test]
fn a_new_web_socket_exposes_an_empty_broadcast_map() {
    let created: WebSocket = WebSocket::new();
    let defaulted: WebSocket = WebSocket::default();
    let created_missing: Option<usize> = created.get_broadcast_map().receiver_count("absent");
    let defaulted_missing: Option<usize> = defaulted.get_broadcast_map().receiver_count("absent");
    assert_eq!(created_missing, None);
    assert_eq!(defaulted_missing, None);
}

#[test]
fn receiver_count_is_zero_before_anything_subscribes() {
    let web_socket: WebSocket = WebSocket::new();
    let group: usize =
        web_socket.receiver_count(BroadcastType::<String>::PointToGroup(String::from("room")));
    let pair: usize = web_socket.receiver_count(BroadcastType::<String>::PointToPoint(
        String::from("a"),
        String::from("b"),
    ));
    let unknown: usize = web_socket.receiver_count(BroadcastType::<String>::Unknown);
    assert_eq!(group, 0);
    assert_eq!(pair, 0);
    assert_eq!(unknown, 0);
}

#[test]
fn receiver_count_tracks_every_subscriber_of_the_generated_key() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let _first: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let _second: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let count: usize = web_socket.receiver_count(broadcast_type);
    assert_eq!(count, 2);
}

#[test]
fn both_point_to_point_orders_reach_the_same_channel() {
    let web_socket: WebSocket = WebSocket::new();
    let forward: BroadcastType<String> =
        BroadcastType::PointToPoint(String::from("alice"), String::from("bob"));
    let reverse: BroadcastType<String> =
        BroadcastType::PointToPoint(String::from("bob"), String::from("alice"));
    let key: String = BroadcastType::get_key(forward.clone());
    let _receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let forward_count: usize = web_socket.receiver_count(forward);
    let reverse_count: usize = web_socket.receiver_count(reverse);
    assert_eq!(key, String::from("ptp--alice-bob"));
    assert_eq!(forward_count, 1);
    assert_eq!(reverse_count, 1);
}

#[test]
fn receiver_count_before_connected_reports_one_more_than_the_live_count() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let before_any: usize = web_socket.receiver_count_before_connected(broadcast_type.clone());
    let _first: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let after_one: usize = web_socket.receiver_count_before_connected(broadcast_type.clone());
    let _second: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let _third: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let after_three: usize = web_socket.receiver_count_before_connected(broadcast_type.clone());
    let untouched: usize = web_socket
        .receiver_count_before_connected(BroadcastType::<String>::PointToGroup(String::new()));
    assert_eq!(before_any, 1);
    assert_eq!(after_one, 2);
    assert_eq!(after_three, 4);
    assert_eq!(untouched, 1);
}

#[test]
fn receiver_count_after_closed_never_drops_below_zero() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let with_no_subscriber: usize = web_socket.receiver_count_after_closed(broadcast_type.clone());
    let _first: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let with_one_subscriber: usize = web_socket.receiver_count_after_closed(broadcast_type.clone());
    let _second: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let with_two_subscribers: usize = web_socket.receiver_count_after_closed(broadcast_type);
    let untouched: usize = web_socket
        .receiver_count_after_closed(BroadcastType::<String>::PointToGroup(String::new()));
    assert_eq!(with_no_subscriber, 0);
    assert_eq!(with_one_subscriber, 0);
    assert_eq!(with_two_subscribers, 1);
    assert_eq!(untouched, 0);
}

#[test]
fn try_send_reports_no_channel_for_an_unused_broadcast_type() {
    let web_socket: WebSocket = WebSocket::new();
    let result: Result<Option<usize>, SendError<Vec<u8>>> = web_socket.try_send(
        BroadcastType::<String>::PointToGroup(String::from("room")),
        "payload",
    );
    let count: Option<usize> = result.unwrap();
    assert_eq!(count, None);
}

#[tokio::test]
async fn try_send_delivers_the_payload_to_every_subscriber() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let mut first: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let mut second: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let result: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type, String::from("hello"));
    let count: Option<usize> = result.unwrap();
    assert_eq!(count, Some(2));
    let first_message: Result<Vec<u8>, RecvError> = first.recv().await;
    let second_message: Result<Vec<u8>, RecvError> = second.recv().await;
    assert_eq!(first_message.unwrap(), String::from("hello").into_bytes());
    assert_eq!(second_message.unwrap(), String::from("hello").into_bytes());
}

#[tokio::test]
async fn try_send_accepts_every_byte_vector_payload_shape() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let mut receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let from_str: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type.clone(), "one");
    let from_string: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type.clone(), String::from("two"));
    let from_bytes: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type, String::from("three").into_bytes());
    assert_eq!(from_str.unwrap(), Some(1));
    assert_eq!(from_string.unwrap(), Some(1));
    assert_eq!(from_bytes.unwrap(), Some(1));
    let first: Result<Vec<u8>, RecvError> = receiver.recv().await;
    let second: Result<Vec<u8>, RecvError> = receiver.recv().await;
    let third: Result<Vec<u8>, RecvError> = receiver.recv().await;
    assert_eq!(first.unwrap(), String::from("one").into_bytes());
    assert_eq!(second.unwrap(), String::from("two").into_bytes());
    assert_eq!(third.unwrap(), String::from("three").into_bytes());
}

#[test]
fn try_send_fails_and_hands_the_payload_back_when_no_subscriber_is_left() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    drop(receiver);
    let result: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type, String::from("hello"));
    let error: SendError<Vec<u8>> = result.unwrap_err();
    let message: String = error.to_string();
    assert_eq!(message, String::from("channel closed"));
    let recovered: Vec<u8> = error.0;
    assert_eq!(recovered, String::from("hello").into_bytes());
}

#[test]
fn send_returns_the_number_of_receivers() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let _receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let count: Option<usize> = web_socket.send(broadcast_type, "hello");
    assert_eq!(count, Some(1));
}

#[test]
fn send_returns_none_for_a_channel_that_was_never_created() {
    let web_socket: WebSocket = WebSocket::new();
    let count: Option<usize> = web_socket.send(
        BroadcastType::<String>::PointToGroup(String::from("room")),
        "hello",
    );
    assert_eq!(count, None);
}

#[test]
#[should_panic(expected = "SendError")]
fn send_panics_when_the_channel_has_no_subscriber() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    drop(receiver);
    let count: Option<usize> = web_socket.send(broadcast_type, "hello");
    assert_eq!(count, None);
}

#[test]
fn unsubscribing_a_key_removes_the_whole_channel() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let _receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let removed: Option<Broadcast<Vec<u8>>> = web_socket.get_broadcast_map().unsubscribe(&key);
    assert!(removed.is_some());
    let count: usize = web_socket.receiver_count(broadcast_type.clone());
    assert_eq!(count, 0);
    let result: Result<Option<usize>, SendError<Vec<u8>>> =
        web_socket.try_send(broadcast_type, "hello");
    let sent: Option<usize> = result.unwrap();
    assert_eq!(sent, None);
    let removed_again: Option<Broadcast<Vec<u8>>> =
        web_socket.get_broadcast_map().unsubscribe(&key);
    assert!(removed_again.is_none());
}

#[test]
fn a_cloned_web_socket_keeps_counting_the_subscribers_of_the_original() {
    let web_socket: WebSocket = WebSocket::new();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let _receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let clone: WebSocket = web_socket.clone();
    let count: usize = clone.receiver_count(broadcast_type);
    assert_eq!(count, 1);
}

#[test]
fn a_cloned_web_socket_does_not_share_later_map_insertions() {
    let web_socket: WebSocket = WebSocket::new();
    let clone: WebSocket = web_socket.clone();
    let broadcast_type: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let key: String = BroadcastType::get_key(broadcast_type.clone());
    let _receiver: BroadcastReceiver<Vec<u8>> = clone
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let clone_count: usize = clone.receiver_count(broadcast_type.clone());
    let original_count: usize = web_socket.receiver_count(broadcast_type);
    assert_eq!(clone_count, 1);
    assert_eq!(original_count, 0);
}

#[test]
fn debug_renders_the_inner_broadcast_map_without_panicking() {
    let web_socket: WebSocket = WebSocket::new();
    let empty: String = format!("{:?}", web_socket);
    assert!(!empty.is_empty());
    let key: String =
        BroadcastType::<String>::get_key(BroadcastType::PointToGroup(String::from("room")));
    let _receiver: BroadcastReceiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let populated: String = format!("{:?}", web_socket);
    assert!(populated.contains("ptg--room"));
    assert_ne!(empty, populated);
}

#[tokio::test]
async fn sparse_websocket_run_delivers_broadcasts_echoes_and_cleans_up_empty_rooms() {
    let ws: Arc<WebSocket> = Arc::new(WebSocket::new());
    let (server_io, mut client_io): (DuplexStream, DuplexStream) = duplex(4096);
    let ws_task: Arc<WebSocket> = Arc::clone(&ws);
    let room: BroadcastType<String> = BroadcastType::PointToGroup(String::from("sparse-room"));
    let task: JoinHandle<()> = spawn(async move {
        let mut stream: Stream = Stream::from_transport(
            TestWsTransport(server_io),
            RequestConfig::low_security(),
            false,
        );
        let mut ctx: Context = Context::default();
        let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
            .set_broadcast_type(BroadcastType::PointToGroup(String::from("sparse-room")))
            .set_connected_hook::<TestWsContinueHook>()
            .set_request_hook::<TestWsEchoHook>()
            .set_sended_hook::<TestWsContinueHook>()
            .set_closed_hook::<TestWsContinueHook>();
        ws_task.run(cfg).await;
    });
    while ws.receiver_count(room.clone()) == 0 {
        yield_now().await;
    }
    assert_eq!(ws.receiver_count(room.clone()), 1usize);
    assert_eq!(
        ws.get_broadcast_map().receiver_count("ptg--sparse-room"),
        None
    );
    assert_eq!(ws.try_send(room.clone(), "push-one").unwrap(), Some(1));
    assert_eq!(ws.try_send(room.clone(), "push-two").unwrap(), Some(1));
    let expected_first: Vec<u8> = WebSocketFrame::create_frame_list("push-one").concat();
    let expected_second: Vec<u8> = WebSocketFrame::create_frame_list("push-two").concat();
    let expected_len: usize = expected_first.len() + expected_second.len();
    let mut received: Vec<u8> = Vec::new();
    let mut buf: [u8; 256] = [0u8; 256];
    while received.len() < expected_len {
        let n: usize = timeout(Duration::from_secs(2), client_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
    }
    assert_eq!(received, [expected_first, expected_second].concat());
    let echo_frame: Vec<u8> = WebSocketFrame::create_frame_list("ping-echo").concat();
    client_io.write_all(&echo_frame).await.unwrap();
    let mut echoed: Vec<u8> = Vec::new();
    while echoed.len() < echo_frame.len() {
        let n: usize = timeout(Duration::from_secs(2), client_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        echoed.extend_from_slice(&buf[..n]);
    }
    assert_eq!(echoed, echo_frame);
    drop(client_io);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ws.receiver_count(room), 0usize);
}

#[tokio::test]
async fn sparse_websocket_run_interoperates_with_preexisting_legacy_broadcast_channel() {
    let ws: Arc<WebSocket> = Arc::new(WebSocket::new());
    let room: BroadcastType<String> = BroadcastType::PointToGroup(String::from("hybrid"));
    let key: String = BroadcastType::get_key(room.clone());
    let mut external_rx: BroadcastReceiver<Vec<u8>> =
        ws.get_broadcast_map().subscribe_or_insert(&key, 16);
    let (server_io, mut client_io): (DuplexStream, DuplexStream) = duplex(4096);
    let ws_task: Arc<WebSocket> = Arc::clone(&ws);
    let task: JoinHandle<()> = spawn(async move {
        let mut stream: Stream = Stream::from_transport(
            TestWsTransport(server_io),
            RequestConfig::low_security(),
            false,
        );
        let mut ctx: Context = Context::default();
        let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
            .set_broadcast_type(BroadcastType::PointToGroup(String::from("hybrid")))
            .set_connected_hook::<TestWsContinueHook>()
            .set_request_hook::<TestWsEchoHook>()
            .set_sended_hook::<TestWsContinueHook>()
            .set_closed_hook::<TestWsContinueHook>();
        ws_task.run(cfg).await;
    });
    while ws.receiver_count(room.clone()) < 2 {
        yield_now().await;
    }
    assert_eq!(ws.receiver_count(room.clone()), 2usize);
    assert_eq!(ws.try_send(room.clone(), "via-api").unwrap(), Some(2));
    let expected_api: Vec<u8> = WebSocketFrame::create_frame_list("via-api").concat();
    let mut got_api: Vec<u8> = Vec::new();
    let mut buf: [u8; 128] = [0u8; 128];
    while got_api.len() < expected_api.len() {
        let n: usize = timeout(Duration::from_secs(2), client_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        got_api.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got_api, expected_api);
    assert_eq!(
        timeout(Duration::from_secs(1), external_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        b"via-api"
    );
    let _: Option<usize> = ws
        .get_broadcast_map()
        .try_send(&key, b"via-legacy".to_vec())
        .unwrap();
    let expected: Vec<u8> = WebSocketFrame::create_frame_list("via-legacy").concat();
    let mut got: Vec<u8> = Vec::new();
    while got.len() < expected.len() {
        let n: usize = timeout(Duration::from_secs(2), client_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, expected);
    assert_eq!(
        timeout(Duration::from_secs(1), external_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        b"via-legacy"
    );
    drop(client_io);
    drop(external_rx);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_websocket_config_hasher_ring_and_sparse_hub_internals() {
    let (server_io, _client_io): (DuplexStream, DuplexStream) = duplex(64);
    let mut stream: Stream = Stream::from_transport(
        TestWsTransport(server_io),
        RequestConfig::low_security(),
        false,
    );
    let mut ctx1: Context = Context::default();
    let mut ctx2: Context = Context::default();
    let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx1)
        .set_capacity(32)
        .set_context(&mut ctx2);
    assert_eq!(cfg.get_capacity(), 32);
    let (taken_stream, _taken_ctx): (&mut Stream, &mut Context) = cfg.take_parts();
    taken_stream.set_closed(true);
    let mut hasher: WsKeyHasher = WsKeyHasher::default();
    let sample: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    for len in 0..=sample.len() {
        hasher.write(&sample[..len]);
    }
    hasher.write_u8(0xAA);
    assert_ne!(hasher.finish(), 0);
    let mut ring: WsRoomRing = WsRoomRing::new(2);
    let f_a: Arc<[u8]> = build_ws_server_frames(b"a");
    let f_b: Arc<[u8]> = build_ws_server_frames(b"b");
    let f_c: Arc<[u8]> = build_ws_server_frames(b"c");
    assert_eq!(ring.push(Arc::clone(&f_a)), 0);
    let mut c1: u64 = ring.subscribe();
    let mut c2: u64 = ring.subscribe();
    assert_eq!(ring.push(Arc::clone(&f_a)), 2);
    assert_eq!(ring.push(Arc::clone(&f_b)), 2);
    assert_eq!(ring.push(Arc::clone(&f_c)), 2);
    assert!(matches!(ring.try_pop(&mut c1), Some(WsRoomRecv::Lagged)));
    assert!(matches!(ring.try_pop(&mut c1), Some(WsRoomRecv::Frame(_))));
    assert!(matches!(ring.try_pop(&mut c1), Some(WsRoomRecv::Frame(_))));
    assert!(ring.try_pop(&mut c1).is_none());
    assert!(matches!(ring.try_pop(&mut c2), Some(WsRoomRecv::Lagged)));
    assert!(matches!(ring.try_pop(&mut c2), Some(WsRoomRecv::Frame(_))));
    ring.unsubscribe(c2);
    ring.closed = true;
    assert_eq!(ring.push(Arc::clone(&f_a)), 0);
    assert!(matches!(ring.try_pop(&mut c1), Some(WsRoomRecv::Closed)));
    ring.unsubscribe(c1);
    assert_eq!(ring.entries.capacity(), 0);
    let mut empty_ring: WsRoomRing = WsRoomRing::new(4);
    let c_empty: u64 = empty_ring.subscribe();
    empty_ring.unsubscribe(c_empty);
    let mut big_ring: WsRoomRing = WsRoomRing::new(128);
    let mut c_big: u64 = big_ring.subscribe();
    for _ in 0..70 {
        let _: usize = big_ring.push(Arc::clone(&f_a));
    }
    for _ in 0..70 {
        assert!(matches!(
            big_ring.try_pop(&mut c_big),
            Some(WsRoomRecv::Frame(_))
        ));
    }
    assert!(big_ring.entries.capacity() <= WS_RING_MAX_RETAIN_CAP);
    let hub: Arc<SparseWsHubInner> = Arc::new(SparseWsHubInner::new());
    {
        let mut map: WsShardMap = HashMap::default();
        let (k1, r1): (Arc<str>, Arc<WsRoom>) =
            SparseWsHubInner::subscribe_or_insert_in_map(&mut map, "dup", 4);
        let (k2, r2): (Arc<str>, Arc<WsRoom>) =
            SparseWsHubInner::subscribe_or_insert_in_map(&mut map, "dup", 4);
        assert_eq!(k1, k2);
        assert!(Arc::ptr_eq(&r1, &r2));
    }
    let mut sub1: SparseWsSubscription = hub.subscribe("room-1", 2);
    let sub2: SparseWsSubscription = hub.subscribe("room-1", 2);
    hub.evict_room_if_idle("room-1", &sub1.room);
    assert_eq!(hub.receiver_count("room-1"), 2);
    assert_eq!(hub.room_count(), 1);
    let cloned_ws_base: WebSocket = WebSocket::new();
    let _sub_for_clone: SparseWsSubscription = cloned_ws_base.sparse_hub.subscribe("snap", 4);
    let cloned_ws: WebSocket = cloned_ws_base.clone();
    assert_eq!(cloned_ws.sparse_hub.room_count(), 1);
    assert!(format!("{:?}", cloned_ws).contains("sparse_rooms"));
    let _: Option<usize> = cloned_ws.sparse_hub.try_send_payload("snap", b"hi");
    drop(sub2);
    assert_eq!(hub.receiver_count("room-1"), 1);
    assert!(hub.try_send_payload("missing", b"x").is_none());
    let zero_room_key: &str = "zero-subs";
    let zero_idx: usize = ws_shard_index(zero_room_key);
    {
        let mut wmap: RwLockWriteGuard<'_, WsShardMap> = hub.shards[zero_idx].map.write().unwrap();
        let _: (Arc<str>, Arc<WsRoom>) =
            SparseWsHubInner::subscribe_or_insert_in_map(&mut wmap, zero_room_key, 2);
    }
    assert!(hub.try_send_payload(zero_room_key, b"x").is_none());
    {
        let mut ring_guard: MutexGuard<'_, WsRoomRing> = sub1.room.ring.lock().unwrap();
        ring_guard.closed = true;
    }
    assert!(hub.try_send_payload("room-1", b"x").is_none());
    assert!(matches!(sub1.recv().await, WsRoomRecv::Closed));
    {
        let mut ring_guard: MutexGuard<'_, WsRoomRing> = sub1.room.ring.lock().unwrap();
        ring_guard.closed = false;
    }
    assert!(sub1.try_recv().is_none());
    let mut sub_drain: SparseWsSubscription = hub.subscribe("drain-room", 2);
    assert_eq!(hub.try_send_payload("drain-room", b"m1"), Some(1));
    assert_eq!(hub.try_send_payload("drain-room", b"m2"), Some(1));
    assert_eq!(hub.try_send_payload("drain-room", b"m3"), Some(1));
    let mut out_full: Vec<u8> = vec![0u8; 8];
    assert!(!sub_drain.drain_queued_into(&mut out_full, 4));
    let mut out_drain: Vec<u8> = Vec::new();
    assert!(!sub_drain.drain_queued_into(&mut out_drain, 1024));
    assert!(!out_drain.is_empty());
    sub_drain.room.closed.store(true, Ordering::Release);
    {
        let mut r: MutexGuard<'_, WsRoomRing> = sub_drain.room.ring.lock().unwrap();
        r.closed = true;
    }
    assert!(matches!(sub_drain.try_recv(), Some(WsRoomRecv::Closed)));
    assert!(sub_drain.drain_queued_into(&mut out_drain, 1024));
    let sub_evict_removed: SparseWsSubscription = hub.subscribe("evict-removed", 2);
    {
        let idx: usize = ws_shard_index("evict-removed");
        let mut wmap: RwLockWriteGuard<'_, WsShardMap> = hub.shards[idx].map.write().unwrap();
        let _: Option<Arc<WsRoom>> = wmap.remove("evict-removed");
    }
    drop(sub_evict_removed);
    let sub_evict_replaced: SparseWsSubscription = hub.subscribe("evict-replaced", 2);
    {
        let idx: usize = ws_shard_index("evict-replaced");
        let mut wmap: RwLockWriteGuard<'_, WsShardMap> = hub.shards[idx].map.write().unwrap();
        let other_room: Arc<WsRoom> = Arc::new(WsRoom {
            subscribers: AtomicUsize::new(1),
            next_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            ring: Mutex::new(WsRoomRing::new(2)),
        });
        let _: Option<Arc<WsRoom>> = wmap.insert(Arc::from("evict-replaced"), other_room);
    }
    drop(sub_evict_replaced);
    let sub_evict_busy: SparseWsSubscription = hub.subscribe("evict-busy", 2);
    sub_evict_busy.room.subscribers.store(1, Ordering::Release);
    {
        let mut ring_guard: MutexGuard<'_, WsRoomRing> = sub_evict_busy.room.ring.lock().unwrap();
        ring_guard.subscribers = 1;
    }
    let busy_room_ref: Arc<WsRoom> = Arc::clone(&sub_evict_busy.room);
    let sub_busy_clone: SparseWsSubscription = SparseWsSubscription {
        key: Arc::clone(&sub_evict_busy.key),
        room: Arc::clone(&busy_room_ref),
        hub: Arc::clone(&hub),
        cursor: 0,
    };
    busy_room_ref.subscribers.store(1, Ordering::Release);
    drop(sub_evict_busy);
    busy_room_ref.subscribers.store(1, Ordering::Release);
    drop(sub_busy_clone);
    let poison_hub: Arc<SparseWsHubInner> = Arc::new(SparseWsHubInner::new());
    let mut sub_p_ring: SparseWsSubscription = poison_hub.subscribe("p-ring", 2);
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _g: MutexGuard<'_, WsRoomRing> = sub_p_ring.room.ring.lock().unwrap();
        panic!("poison ring");
    }));
    assert!(matches!(sub_p_ring.recv().await, WsRoomRecv::Closed));
    sub_p_ring.room.closed.store(true, Ordering::Release);
    assert!(matches!(sub_p_ring.try_recv(), Some(WsRoomRecv::Closed)));
    let mut tmp_out: Vec<u8> = Vec::new();
    assert!(sub_p_ring.drain_queued_into(&mut tmp_out, 16));
    drop(sub_p_ring);
    let p_shard_idx: usize = ws_shard_index("p-shard");
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _g: RwLockWriteGuard<'_, WsShardMap> =
            poison_hub.shards[p_shard_idx].map.write().unwrap();
        panic!("poison shard");
    }));
    let sub_p_shard: SparseWsSubscription = poison_hub.subscribe("p-shard", 2);
    assert_eq!(poison_hub.room_count(), 0);
    drop(sub_p_shard);
    drop(sub1);
    drop(sub_drain);
}

#[test]
fn test_websocket_broadcast_map_accessors_and_send_merge() {
    let mut ws: WebSocket = WebSocket::new();
    let _: &mut BroadcastMap<Vec<u8>> = ws.get_mut_broadcast_map();
    let _: &mut WebSocket = ws.set_broadcast_map(BroadcastMap::default());
    let room: BroadcastType<String> = BroadcastType::PointToGroup(String::from("merge-room"));
    let key: String = BroadcastType::get_key(room.clone());
    assert_eq!(ws.try_send(room.clone(), "nobody").unwrap(), None);
    let _sparse_sub: SparseWsSubscription = ws.sparse_hub.subscribe(&key, 4);
    let dead_rx: BroadcastReceiver<Vec<u8>> = ws.get_broadcast_map().subscribe_or_insert(&key, 4);
    drop(dead_rx);
    assert_eq!(ws.try_send(room.clone(), "sparse-only").unwrap(), Some(1));
    assert_eq!(
        WebSocket::merge_legacy_send_result(Some(2), Ok(None)).unwrap(),
        Some(2)
    );
    assert_eq!(
        WebSocket::merge_legacy_send_result(None, Ok(None)).unwrap(),
        None
    );
    assert_eq!(
        WebSocket::merge_legacy_send_result(Some(1), Err(SendError(Vec::new()))).unwrap(),
        Some(1)
    );
    assert!(WebSocket::merge_legacy_send_result(None, Err(SendError(Vec::new()))).is_err());
}

#[tokio::test]
async fn test_send_sparse_and_legacy_ws_frame_edge_cases() {
    let hub: Arc<SparseWsHubInner> = Arc::new(SparseWsHubInner::new());
    let mut sub: SparseWsSubscription = hub.subscribe("edge-sparse", 2);
    let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(128 * 1024);
    let mut stream: Stream =
        Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
    let huge: Arc<[u8]> = Arc::from(vec![b'x'; WS_COALESCE_MAX_BYTES]);
    assert!(send_sparse_ws_frame(&mut stream, &mut sub, huge).await);
    let mut drain_buf: [u8; 4096] = [0u8; 4096];
    let mut read_total: usize = 0;
    while read_total < WS_COALESCE_MAX_BYTES {
        read_total += c_io.read(&mut drain_buf).await.unwrap();
    }
    assert_eq!(hub.try_send_payload("edge-sparse", b"1"), Some(1));
    assert_eq!(hub.try_send_payload("edge-sparse", b"2"), Some(1));
    assert_eq!(hub.try_send_payload("edge-sparse", b"3"), Some(1));
    sub.room.closed.store(true, Ordering::Release);
    {
        let mut r: MutexGuard<'_, WsRoomRing> = sub.room.ring.lock().unwrap();
        r.closed = true;
    }
    let first: Arc<[u8]> = build_ws_server_frames(b"0");
    assert!(!send_sparse_ws_frame(&mut stream, &mut sub, first).await);
    let _: usize = c_io.read(&mut drain_buf).await.unwrap();
    let mut sub_closed_only: SparseWsSubscription = hub.subscribe("edge-closed", 2);
    sub_closed_only.room.closed.store(true, Ordering::Release);
    {
        let mut r: MutexGuard<'_, WsRoomRing> = sub_closed_only.room.ring.lock().unwrap();
        r.closed = true;
    }
    assert!(
        !send_sparse_ws_frame(
            &mut stream,
            &mut sub_closed_only,
            build_ws_server_frames(b"s")
        )
        .await
    );
    let _: usize = c_io.read(&mut drain_buf).await.unwrap();
    drop(c_io);
    let mut sub_err: SparseWsSubscription = hub.subscribe("edge-err", 4);
    assert!(!send_sparse_ws_frame(&mut stream, &mut sub_err, build_ws_server_frames(b"e1")).await);
    assert_eq!(hub.try_send_payload("edge-err", b"b2"), Some(1));
    assert!(!send_sparse_ws_frame(&mut stream, &mut sub_err, build_ws_server_frames(b"b1")).await);
    let (ls_io, mut lc_io): (DuplexStream, DuplexStream) = duplex(128 * 1024);
    let mut lstream: Stream =
        Stream::from_transport(TestWsTransport(ls_io), RequestConfig::low_security(), false);
    let bm: BroadcastMap<Vec<u8>> = BroadcastMap::default();
    let mut lrx: BroadcastReceiver<Vec<u8>> = bm.subscribe_or_insert("leg", 2);
    let big_raw: Vec<u8> = vec![b'y'; WS_COALESCE_MAX_BYTES];
    assert!(send_legacy_ws_frames(&mut lstream, &mut lrx, big_raw).await);
    let mut lread: usize = 0;
    while lread < WS_COALESCE_MAX_BYTES {
        lread += lc_io.read(&mut drain_buf).await.unwrap();
    }
    let _: Option<usize> = bm.try_send("leg", b"a".to_vec()).unwrap();
    let _: Option<usize> = bm.try_send("leg", b"b".to_vec()).unwrap();
    let _: Option<usize> = bm.try_send("leg", b"c".to_vec()).unwrap();
    let _: Option<Broadcast<Vec<u8>>> = bm.unsubscribe("leg");
    assert!(!send_legacy_ws_frames(&mut lstream, &mut lrx, b"first".to_vec()).await);
    let _: usize = lc_io.read(&mut drain_buf).await.unwrap();
    drop(lc_io);
    let mut lrx2: BroadcastReceiver<Vec<u8>> = bm.subscribe_or_insert("leg2", 2);
    assert!(!send_legacy_ws_frames(&mut lstream, &mut lrx2, b"x".to_vec()).await);
}

#[tokio::test]
async fn test_websocket_run_sparse_and_legacy_lifecycle_branches() {
    let ws: Arc<WebSocket> = Arc::new(WebSocket::new());
    {
        let (s_io, _c_io): (DuplexStream, DuplexStream) = duplex(256);
        let mut stream: Stream =
            Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
        let mut ctx: Context = Context::default();
        let cfg: WebSocketConfig<'_, String> =
            WebSocketConfig::new(&mut stream, &mut ctx).set_broadcast_type(BroadcastType::Unknown);
        ws.run(cfg).await;
    }
    {
        let (s_io, _c_io): (DuplexStream, DuplexStream) = duplex(256);
        let mut stream: Stream =
            Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
        let mut ctx: Context = Context::default();
        let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
            .set_broadcast_type(BroadcastType::PointToGroup("sp-reject-conn".to_owned()))
            .set_connected_hook::<TestWsRejectHook>()
            .set_closed_hook::<TestWsGoodbyeHook>();
        ws.run(cfg).await;
    }
    {
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("sp-req-rej".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsRejectHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("hi").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("sp-send-rej".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsRejectHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("hi").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws);
        let room_name: String = "sp-break-err".to_owned();
        let full_key: String =
            BroadcastType::get_key(BroadcastType::PointToGroup(room_name.clone()));
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            ctx.set_attribute("ws", Arc::clone(&ws_t));
            ctx.set_attribute("key", full_key);
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup(room_name))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsBreakSparseSendHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("boom").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let (s_io, c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws);
        let room: BroadcastType<String> = BroadcastType::PointToGroup("sp-goodbye".to_owned());
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("sp-goodbye".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsGoodbyeHook>();
            ws_t.run(cfg).await;
        });
        while ws.receiver_count(room.clone()) == 0 {
            yield_now().await;
        }
        drop(c_io);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
    {
        let ws_lag: Arc<WebSocket> = Arc::new(WebSocket::new());
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_lag);
        let room: BroadcastType<String> = BroadcastType::PointToGroup("sp-lag-close".to_owned());
        let key: String = BroadcastType::get_key(room.clone());
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_capacity(1)
                .set_broadcast_type(BroadcastType::PointToGroup("sp-lag-close".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        while ws_lag.receiver_count(room.clone()) == 0 {
            yield_now().await;
        }
        let _: Option<usize> = ws_lag.try_send(room.clone(), "m1").unwrap();
        let _: Option<usize> = ws_lag.try_send(room.clone(), "m2").unwrap();
        let _: Option<usize> = ws_lag.try_send(room.clone(), "m3").unwrap();
        let mut buf: [u8; 256] = [0u8; 256];
        let _: usize = timeout(Duration::from_secs(2), c_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let hub: &Arc<SparseWsHubInner> = ws_lag.sparse_hub.inner.get().unwrap();
        let idx: usize = ws_shard_index(&key);
        {
            let map: RwLockReadGuard<'_, WsShardMap> = hub.shards[idx].map.read().unwrap();
            let r: &Arc<WsRoom> = map.get(key.as_str()).unwrap();
            r.closed.store(true, Ordering::Release);
            r.ring.lock().unwrap().closed = true;
            r.notify.notify_waiters();
        }
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_sf: Arc<WebSocket> = Arc::new(WebSocket::new());
        let (s_io, c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_sf);
        let room: BroadcastType<String> = BroadcastType::PointToGroup("sp-send-fail".to_owned());
        let key: String = BroadcastType::get_key(room.clone());
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("sp-send-fail".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        while ws_sf.receiver_count(room.clone()) == 0 {
            yield_now().await;
        }
        let hub: &Arc<SparseWsHubInner> = ws_sf.sparse_hub.inner.get().unwrap();
        let idx: usize = ws_shard_index(&key);
        {
            let map: RwLockReadGuard<'_, WsShardMap> = hub.shards[idx].map.read().unwrap();
            let r: &Arc<WsRoom> = map.get(key.as_str()).unwrap();
            {
                let mut ring: MutexGuard<'_, WsRoomRing> = r.ring.lock().unwrap();
                let _: usize = ring.push(build_ws_server_frames(b"last"));
                r.next_seq.store(ring.next_seq, Ordering::Release);
                ring.closed = true;
                r.closed.store(true, Ordering::Release);
            }
            r.notify.notify_waiters();
        }
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String = BroadcastType::get_key(BroadcastType::PointToGroup("leg-rej".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 4);
        let (s_io, _c_io): (DuplexStream, DuplexStream) = duplex(256);
        let mut stream: Stream =
            Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
        let mut ctx: Context = Context::default();
        let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
            .set_broadcast_type(BroadcastType::PointToGroup("leg-rej".to_owned()))
            .set_connected_hook::<TestWsRejectHook>()
            .set_closed_hook::<TestWsGoodbyeHook>();
        ws_leg.run(cfg).await;
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String =
            BroadcastType::get_key(BroadcastType::PointToGroup("leg-flow".to_owned()));
        let ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 8);
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-flow".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsGoodbyeHook>();
            ws_t.run(cfg).await;
        });
        while ws_leg.receiver_count(BroadcastType::PointToGroup("leg-flow".to_owned())) < 2 {
            yield_now().await;
        }
        drop(ext);
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("echo-leg").concat();
        c_io.write_all(&frame).await.unwrap();
        let mut buf: [u8; 256] = [0u8; 256];
        let _: usize = timeout(Duration::from_secs(2), c_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ws_leg.get_broadcast_map().receiver_count(&key), None);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String =
            BroadcastType::get_key(BroadcastType::PointToGroup("leg-rrej".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 4);
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-rrej".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsRejectHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("x").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String =
            BroadcastType::get_key(BroadcastType::PointToGroup("leg-srej".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 4);
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-srej".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsRejectHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("x").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String = BroadcastType::get_key(BroadcastType::PointToGroup("leg-err".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 4);
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let key_t: String = key.clone();
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            ctx.set_attribute("ws", Arc::clone(&ws_t));
            ctx.set_attribute("key", key_t);
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-err".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsBreakLegacySendHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        let frame: Vec<u8> = WebSocketFrame::create_frame_list("x").concat();
        c_io.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String = BroadcastType::get_key(BroadcastType::PointToGroup("leg-lag".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 1);
        let (s_io, mut c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-lag".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        while ws_leg.receiver_count(BroadcastType::PointToGroup("leg-lag".to_owned())) < 2 {
            yield_now().await;
        }
        let _: Option<usize> = ws_leg
            .get_broadcast_map()
            .try_send(&key, b"1".to_vec())
            .unwrap();
        let _: Option<usize> = ws_leg
            .get_broadcast_map()
            .try_send(&key, b"2".to_vec())
            .unwrap();
        let _: Option<usize> = ws_leg
            .get_broadcast_map()
            .try_send(&key, b"3".to_vec())
            .unwrap();
        let mut buf: [u8; 256] = [0u8; 256];
        let _: usize = timeout(Duration::from_secs(2), c_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let _: Option<Broadcast<Vec<u8>>> = ws_leg.get_broadcast_map().unsubscribe(&key);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
    {
        let ws_leg: Arc<WebSocket> = Arc::new(WebSocket::new());
        let key: String = BroadcastType::get_key(BroadcastType::PointToGroup("leg-sf".to_owned()));
        let _ext: BroadcastReceiver<Vec<u8>> =
            ws_leg.get_broadcast_map().subscribe_or_insert(&key, 4);
        let (s_io, c_io): (DuplexStream, DuplexStream) = duplex(4096);
        let ws_t: Arc<WebSocket> = Arc::clone(&ws_leg);
        let task: JoinHandle<()> = spawn(async move {
            let mut stream: Stream =
                Stream::from_transport(TestWsTransport(s_io), RequestConfig::low_security(), false);
            let mut ctx: Context = Context::default();
            let cfg: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
                .set_broadcast_type(BroadcastType::PointToGroup("leg-sf".to_owned()))
                .set_connected_hook::<TestWsContinueHook>()
                .set_request_hook::<TestWsEchoHook>()
                .set_sended_hook::<TestWsContinueHook>()
                .set_closed_hook::<TestWsContinueHook>();
            ws_t.run(cfg).await;
        });
        while ws_leg.receiver_count(BroadcastType::PointToGroup("leg-sf".to_owned())) < 2 {
            yield_now().await;
        }
        let _: Option<usize> = ws_leg
            .get_broadcast_map()
            .try_send(&key, b"last".to_vec())
            .unwrap();
        let _: Option<Broadcast<Vec<u8>>> = ws_leg.get_broadcast_map().unsubscribe(&key);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        drop(c_io);
    }
}

#[test]
fn test_websocket_plugin_singleton_lifecycle() {
    assert!(WebSocketPlugin::get().is_none());
    let default_inst: WebSocketPlugin = WebSocketPlugin::default();
    assert_eq!(
        default_inst
            .get_websocket()
            .receiver_count(BroadcastType::<String>::Unknown),
        0
    );
    let p1: &'static WebSocketPlugin = WebSocketPlugin::init(WebSocket::new());
    let p2: &'static WebSocketPlugin = WebSocketPlugin::init_default();
    assert!(WebSocketPlugin::get().is_some());
    assert_eq!(
        p1.get_websocket()
            .receiver_count(BroadcastType::<String>::Unknown),
        0
    );
    assert_eq!(
        p2.get_websocket()
            .receiver_count(BroadcastType::<String>::Unknown),
        0
    );
    let ascii_48: Vec<u8> = vec![b'a'; 48];
    assert!(is_ascii_simd(&ascii_48));
    let ascii_80: Vec<u8> = vec![b'a'; 80];
    assert!(is_ascii_simd(&ascii_80));
    let ascii_96: Vec<u8> = vec![b'a'; 96];
    assert!(is_ascii_simd(&ascii_96));
    let ascii_128: Vec<u8> = vec![b'a'; 128];
    assert!(is_ascii_simd(&ascii_128));
    let big_payload: Vec<u8> = vec![b'z'; MAX_FRAME_SIZE + 16];
    let big_frames: Arc<[u8]> = build_ws_server_frames(&big_payload);
    assert!(big_frames.len() > big_payload.len());
}
