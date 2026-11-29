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
    let _first: Receiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let _second: Receiver<Vec<u8>> = web_socket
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
    let _receiver: Receiver<Vec<u8>> = web_socket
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
    let _first: Receiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let after_one: usize = web_socket.receiver_count_before_connected(broadcast_type.clone());
    let _second: Receiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let _third: Receiver<Vec<u8>> = web_socket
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
    let _first: Receiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let with_one_subscriber: usize = web_socket.receiver_count_after_closed(broadcast_type.clone());
    let _second: Receiver<Vec<u8>> = web_socket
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
    let mut first: Receiver<Vec<u8>> = web_socket
        .get_broadcast_map()
        .subscribe_or_insert(&key, DEFAULT_BROADCAST_SENDER_CAPACITY);
    let mut second: Receiver<Vec<u8>> = web_socket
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
    let mut receiver: Receiver<Vec<u8>> = web_socket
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
    let receiver: Receiver<Vec<u8>> = web_socket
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
    let _receiver: Receiver<Vec<u8>> = web_socket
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
    let receiver: Receiver<Vec<u8>> = web_socket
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
    let _receiver: Receiver<Vec<u8>> = web_socket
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
    let _receiver: Receiver<Vec<u8>> = web_socket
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
    let _receiver: Receiver<Vec<u8>> = clone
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
    let _receiver: Receiver<Vec<u8>> = web_socket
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
    let mut external_rx: Receiver<Vec<u8>> = ws.get_broadcast_map().subscribe_or_insert(&key, 16);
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
