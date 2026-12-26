use super::*;

fn dummy_peers() -> StreamPeers {
    StreamPeers {
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
    }
}

async fn make_h2_duplex_pair(
    initial_window: u32,
) -> (
    SendRequest<Bytes>,
    h2::server::Connection<DuplexStream, H2BodyBuf>,
    JoinHandle<()>,
) {
    let (client_io, server_io): (DuplexStream, DuplexStream) = duplex(512 * 1024);
    let mut cl_builder: client::Builder = client::Builder::new();
    cl_builder
        .initial_window_size(initial_window)
        .initial_connection_window_size(initial_window.max(65_535));
    let cl_task: JoinHandle<(SendRequest<Bytes>, client::Connection<DuplexStream, Bytes>)> =
        spawn(async move { cl_builder.handshake(client_io).await.unwrap() });
    let mut srv_builder: h2::server::Builder = h2::server::Builder::new();
    srv_builder.max_concurrent_streams(256);
    let srv_conn: h2::server::Connection<DuplexStream, H2BodyBuf> =
        srv_builder.handshake(server_io).await.unwrap();
    let (send_req, cl_conn): (SendRequest<Bytes>, client::Connection<DuplexStream, Bytes>) =
        cl_task.await.unwrap();
    let cl_driver: JoinHandle<()> = spawn(async move {
        let _: Result<(), h2::Error> = cl_conn.await;
    });
    (send_req, srv_conn, cl_driver)
}

async fn accept_one_h2(
    send_req: &mut SendRequest<Bytes>,
    srv_conn: &mut h2::server::Connection<DuplexStream, H2BodyBuf>,
    method: http::Method,
    headers: &[(&str, &str)],
    end_stream: bool,
) -> (
    ResponseFuture,
    h2::SendStream<Bytes>,
    http::Request<h2::RecvStream>,
    SendResponse<H2BodyBuf>,
) {
    let mut ready_req: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
    let mut builder: http::request::Builder = http::Request::builder()
        .method(method)
        .uri("https://localhost/test");
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let req: http::Request<()> = builder.body(()).unwrap();
    let (resp_fut, cl_send): (ResponseFuture, h2::SendStream<Bytes>) =
        ready_req.send_request(req, end_stream).unwrap();
    let (srv_req, srv_resp): (http::Request<h2::RecvStream>, SendResponse<H2BodyBuf>) =
        srv_conn.accept().await.unwrap().unwrap();
    (resp_fut, cl_send, srv_req, srv_resp)
}

#[test]
fn h2_body_buf_full_coverage() {
    H2_BODY_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let mut empty: H2BodyBuf = H2BodyBuf::empty();
    assert_eq!(empty.remaining(), 0);
    assert!(empty.chunk().is_empty());
    empty.advance(4);
    assert!(!format!("{empty:?}").is_empty());
    let from_empty: H2BodyBuf = H2BodyBuf::from_slice(&[]);
    assert_eq!(from_empty.remaining(), 0);
    let mut inline: H2BodyBuf = H2BodyBuf::from_slice(b"hello");
    assert_eq!(inline.remaining(), 5);
    assert_eq!(inline.chunk(), b"hello");
    inline.advance(2);
    assert_eq!(inline.chunk(), b"llo");
    inline.advance(10);
    assert_eq!(inline.remaining(), 0);
    let big_slice: Vec<u8> = vec![b'a'; H2_INLINE_BODY_CAP + 32];
    let mut pooled: H2BodyBuf = H2BodyBuf::from_slice(&big_slice);
    assert_eq!(pooled.remaining(), big_slice.len());
    assert_eq!(pooled.chunk().len(), big_slice.len());
    pooled.advance(16);
    assert_eq!(pooled.remaining(), big_slice.len() - 16);
    drop(pooled);
    let reused: H2BodyBuf = H2BodyBuf::from_slice(&big_slice);
    assert_eq!(reused.remaining(), big_slice.len());
    drop(reused);
    let mut extras: Vec<H2BodyBuf> = Vec::new();
    for _ in 0..MAX_POOLED_H2_BODIES + 2 {
        extras.push(H2BodyBuf::Pooled {
            buf: vec![1u8; H2_INLINE_BODY_CAP + 4],
            pos: 0,
        });
    }
    drop(extras);
    let zero_cap: H2BodyBuf = H2BodyBuf::Pooled {
        buf: Vec::new(),
        pos: 0,
    };
    drop(zero_cap);
    let huge: H2BodyBuf = H2BodyBuf::Pooled {
        buf: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
        pos: 0,
    };
    drop(huge);
    let mut slab: BytesMut = BytesMut::new();
    let slab_empty: H2BodyBuf = H2BodyBuf::from_slice_with_slab(&[], &mut slab);
    assert_eq!(slab_empty.remaining(), 0);
    let slab_small: H2BodyBuf = H2BodyBuf::from_slice_with_slab(b"tiny", &mut slab);
    assert_eq!(slab_small.chunk(), b"tiny");
    let medium_slice: Vec<u8> = vec![b'm'; H2_INLINE_BODY_CAP + 32];
    let mut slab_med: H2BodyBuf = H2BodyBuf::from_slice_with_slab(&medium_slice, &mut slab);
    assert_eq!(slab_med.remaining(), medium_slice.len());
    assert_eq!(slab_med.chunk().len(), medium_slice.len());
    slab_med.advance(10);
    assert_eq!(slab_med.remaining(), medium_slice.len() - 10);
    slab_med.advance(medium_slice.len() + 10);
    assert_eq!(slab_med.remaining(), 0);
    let slab_med_2: H2BodyBuf = H2BodyBuf::from_slice_with_slab(&medium_slice, &mut slab);
    assert_eq!(slab_med_2.remaining(), medium_slice.len());
    let oversized_slice: Vec<u8> = vec![b'o'; H2_SLAB_MAX_WRITE + 64];
    let slab_big: H2BodyBuf = H2BodyBuf::from_slice_with_slab(&oversized_slice, &mut slab);
    assert_eq!(slab_big.remaining(), oversized_slice.len());
    drop(slab_big);
    H2_BODY_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[tokio::test]
async fn h2_direct_transport_and_guard_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let peers: StreamPeers = dummy_peers();
    let (mut send_req, mut srv_conn, cl_driver): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(16).await;
    let (resp_fut1, _cs1, _sr1, srv_resp1): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut state1: H2DirectState = H2DirectState {
        send_response: Some(srv_resp1),
        send_stream: None,
        pending_head: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
        pending_body: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
        pending_body_offset: 0,
        head_sent: false,
        suppress_body: false,
        is_head: false,
        announced_len: None,
        body_len: 0,
        finished: false,
        failed: false,
        direct_inflight: false,
        recycled_headers: HeaderMap::with_capacity(H2_RECYCLED_HEADER_CAP + 16),
        wire_slab: BytesMut::new(),
    };
    state1.release();
    assert_eq!(state1.pending_head.capacity(), 0);
    assert_eq!(state1.pending_body.capacity(), 0);
    assert_eq!(state1.recycled_headers.capacity(), 0);
    drop(resp_fut1);
    let (_rf2, _cs2, _sr2, srv_resp2): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    state1.reinit(
        srv_resp2,
        false,
        HeaderMap::with_capacity(H2_RECYCLED_HEADER_CAP + 16),
    );
    let mut tr: H2DirectTransport = H2DirectTransport::new(peers, state1);
    assert!(!format!("{tr:?}").is_empty());
    assert_eq!(tr.peer_addr().unwrap(), peers.remote);
    assert_eq!(tr.local_addr().unwrap(), peers.local);
    assert!(tr.as_any_mut().is_some());
    assert!(tr.supports_direct_response());
    let mut rbuf_arr: [u8; 8] = [0; 8];
    let mut rbuf: ReadBuf<'_> = ReadBuf::new(&mut rbuf_arr);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbuf),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    tr.state.set_head_sent(true);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    tr.state.set_head_sent(false);
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let mut dummy_resp: Response = Response::default();
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut dummy_resp, false),
        Some(Poll::Ready(Err(_)))
    ));
    drop(tr);
    let (resp_fut3, _cs3, _sr3, srv_resp3): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr3: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp3),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let mut resp_te: Response = Response::default();
    resp_te.set_header(TRANSFER_ENCODING, "chunked");
    assert!(
        Pin::new(&mut tr3)
            .poll_write_response(&mut cx, &mut resp_te, false)
            .is_none()
    );
    let big_len: usize = H2_DIRECT_SEND_BODY_LIMIT + 32;
    let mut resp_big: Response = Response::default();
    resp_big.set_body(vec![b'b'; big_len]);
    let p_big: Option<Poll<io::Result<()>>> =
        Pin::new(&mut tr3).poll_write_response(&mut cx, &mut resp_big, false);
    assert!(matches!(p_big, Some(Poll::Pending)));
    assert!(matches!(
        Pin::new(&mut tr3).poll_write_response(&mut cx, &mut resp_big, false),
        Some(Poll::Pending)
    ));
    assert!(matches!(
        Pin::new(&mut tr3).poll_write(&mut cx, b"x"),
        Poll::Pending
    ));
    assert!(matches!(
        Pin::new(&mut tr3).poll_shutdown(&mut cx),
        Poll::Pending
    ));
    let mut drain_client: JoinHandle<Vec<u8>> = spawn(async move {
        let mut r: http::Response<h2::RecvStream> = resp_fut3.await.unwrap();
        let mut out: Vec<u8> = Vec::new();
        while let Some(chunk) = r.body_mut().data().await {
            let b: Bytes = chunk.unwrap();
            let _: Result<(), h2::Error> = r.body_mut().flow_control().release_capacity(b.len());
            out.extend_from_slice(&b);
        }
        out
    });
    let (mut t3, srv_conn, got3): (
        H2DirectTransport,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        Vec<u8>,
    ) = {
        let mut t: H2DirectTransport = tr3;
        let mut c: h2::server::Connection<DuplexStream, H2BodyBuf> = srv_conn;
        let mut done: bool = false;
        let got: Vec<u8> = poll_fn(|poll_cx: &mut task::Context<'_>| -> Poll<Vec<u8>> {
            let _: Poll<Option<H2AcceptItem>> = c.poll_accept(poll_cx);
            if !done
                && matches!(
                    Pin::new(&mut t).poll_write_response(poll_cx, &mut resp_big, false),
                    Some(Poll::Ready(Ok(())))
                )
            {
                done = true;
            }
            match Pin::new(&mut drain_client).poll(poll_cx) {
                Poll::Ready(res) => Poll::Ready(res.unwrap()),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        (t, c, got)
    };
    assert_eq!(got3.len(), big_len);
    assert!(
        Pin::new(&mut t3)
            .poll_write_response(&mut cx, &mut resp_big, false)
            .is_none()
    );
    let mut srv_conn: h2::server::Connection<DuplexStream, H2BodyBuf> = srv_conn;
    let (rf4, _cs4, _sr4, srv_resp4): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr4: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp4),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let mut bad_status_resp: Response = Response::default();
    bad_status_resp.set_status_code(99);
    assert!(matches!(
        Pin::new(&mut tr4).poll_write_response(&mut cx, &mut bad_status_resp, false),
        Some(Poll::Ready(Err(_)))
    ));
    drop(rf4);
    let (rf5, _cs5, _sr5, srv_resp5): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::HEAD, &[], true).await;
    let mut tr5: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp5),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: true,
            is_head: true,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let mut resp_head_ok: Response = Response::default();
    resp_head_ok.set_body(b"ignored-body");
    assert!(matches!(
        Pin::new(&mut tr5).poll_write_response(&mut cx, &mut resp_head_ok, false),
        Some(Poll::Ready(Ok(())))
    ));
    assert!(matches!(
        Pin::new(&mut tr5).poll_write(&mut cx, b"more-ignored"),
        Poll::Ready(Ok(12))
    ));
    tr5.state.pending_body = b"suppressed".to_vec();
    tr5.state.pending_body_offset = 0;
    assert!(matches!(
        Pin::new(&mut tr5).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    drop(rf5);
    let (rf6, _cs6, _sr6, srv_resp6): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr6: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp6),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    tr6.state.pending_head = b"HTTP/1.1 200 OK\r\n".to_vec();
    assert!(
        Pin::new(&mut tr6)
            .poll_write_response(&mut cx, &mut dummy_resp, false)
            .is_none()
    );
    assert!(matches!(
        Pin::new(&mut tr6).poll_write(&mut cx, b"X-A: 1\r\n"),
        Poll::Ready(Ok(8))
    ));
    let mut finish_head: Vec<u8> = b"Content-Length: 40\r\n\r\n".to_vec();
    finish_head.extend_from_slice(&[b'z'; 30]);
    assert!(matches!(
        Pin::new(&mut tr6).poll_write(&mut cx, &finish_head),
        Poll::Ready(Ok(_))
    ));
    assert!(!tr6.state.pending_body.is_empty());
    tr6.state.send_stream = None;
    assert!(matches!(
        Pin::new(&mut tr6).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
    drop(rf6);
    let (rf7, _cs7, _sr7, srv_resp7): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr7: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp7),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let over_head: Vec<u8> = [vec![b'a'; RESPONSE_HEAD_MAX + 8], b"\r\n\r\n".to_vec()].concat();
    assert!(matches!(
        Pin::new(&mut tr7).poll_write(&mut cx, &over_head),
        Poll::Ready(Err(_))
    ));
    drop(rf7);
    let (rf8, _cs8, _sr8, srv_resp8): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr8: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp8),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let too_long_no_end: Vec<u8> = vec![b'a'; RESPONSE_HEAD_MAX + 8];
    assert!(matches!(
        Pin::new(&mut tr8).poll_write(&mut cx, &too_long_no_end),
        Poll::Ready(Err(_))
    ));
    drop(rf8);
    let (rf9, _cs9, _sr9, srv_resp9): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr9: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp9),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr9).poll_write(&mut cx, &vec![b'x'; RESPONSE_HEAD_MAX]),
        Poll::Ready(Ok(RESPONSE_HEAD_MAX))
    ));
    assert!(matches!(
        Pin::new(&mut tr9).poll_write(&mut cx, b"overflow"),
        Poll::Ready(Err(_))
    ));
    drop(rf9);
    let (rf10, _cs10, _sr10, srv_resp10): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr10: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp10),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr10).poll_write(
            &mut cx,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabcde"
        ),
        Poll::Ready(Err(_))
    ));
    drop(rf10);
    let (rf11, _cs11, _sr11, srv_resp11): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr11: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp11),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr11).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr11).poll_write(&mut cx, b"1234567890"),
        Poll::Ready(Err(_))
    ));
    drop(rf11);
    let (rf12, _cs12, _sr12, srv_resp12): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr12: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp12),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr12).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr12).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    drop(rf12);
    let (rf13, _cs13, _sr13, srv_resp13): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr13: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp13),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr13).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    assert!(matches!(
        Pin::new(&mut tr13).poll_write(&mut cx, &[b'm'; 16]),
        Poll::Ready(Ok(16))
    ));
    assert!(matches!(
        Pin::new(&mut tr13).poll_write(&mut cx, b"blocked"),
        Poll::Pending
    ));
    tr13.state.send_stream = None;
    assert!(matches!(
        Pin::new(&mut tr13).poll_write(&mut cx, b"no-stream"),
        Poll::Ready(Err(_))
    ));
    drop(rf13);
    let (rf14, _cs14, _sr14, srv_resp14): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr14: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: None,
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let fast_wire_err: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"5",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"hello",
    ]
    .concat();
    assert!(matches!(
        Pin::new(&mut tr14).poll_write(&mut cx, &fast_wire_err),
        Poll::Ready(Err(_))
    ));
    drop(srv_resp14);
    drop(rf14);
    let (rf15, _cs15, _sr15, srv_resp15): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr15: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp15),
            send_stream: None,
            pending_head: b"BAD HEAD\r\n".to_vec(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr15).poll_write(&mut cx, b"\r\n"),
        Poll::Ready(Err(_))
    ));
    drop(rf15);
    let (rf_unfin, _cs_unfin, _sr_unfin, srv_resp_unfin): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let tr_unfin: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_unfin),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    drop(tr_unfin);
    drop(rf_unfin);
    let (rf_sp1, _cs_sp1, _sr_sp1, srv_sp1): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::HEAD, &[], true).await;
    let mut tr_sp1: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_sp1),
            send_stream: None,
            pending_head: b"HTTP/1.1 200 OK\r\n".to_vec(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: true,
            is_head: true,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_sp1).poll_write(&mut cx, b"Content-Length: 5\r\n\r\nhello"),
        Poll::Ready(Ok(26))
    ));
    assert!(matches!(
        Pin::new(&mut tr_sp1).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    drop(rf_sp1);
    let (rf_sp2, _cs_sp2, _sr_sp2, srv_sp2): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr_sp2: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_sp2),
            send_stream: None,
            pending_head: b"HTTP/1.1 200 OK\r\n".to_vec(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_sp2).poll_write(&mut cx, b"Content-Length: 5\r\n\r\nhello"),
        Poll::Ready(Ok(26))
    ));
    assert!(matches!(
        Pin::new(&mut tr_sp2).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    drop(rf_sp2);
    let (rf_dr, _cs_dr, _sr_dr, srv_dr): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let mut tr_dr: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_dr),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_dr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    tr_dr.state.pending_body = b"abc".to_vec();
    tr_dr.state.pending_body_offset = 0;
    assert!(matches!(
        Pin::new(&mut tr_dr).poll_write(&mut cx, b"def"),
        Poll::Ready(Ok(3))
    ));
    tr_dr.state.send_stream = None;
    assert!(matches!(
        Pin::new(&mut tr_dr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    drop(rf_dr);
    let (mut send_req_z, mut srv_conn_z, cl_driver_z): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(0).await;
    let (rf_z, _cs_z, _sr_z, srv_z): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(
        &mut send_req_z,
        &mut srv_conn_z,
        http::Method::GET,
        &[],
        true,
    )
    .await;
    let mut tr_z: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_z),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_z)
            .poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nbody"),
        Poll::Ready(Ok(38))
    ));
    drop(tr_z);
    drop(rf_z);
    drop(srv_conn_z);
    drop(send_req_z);
    cl_driver_z.await.unwrap();
    H2_STREAM_POOL.with(|pool: &RefCell<Vec<PooledH2Stream>>| pool.borrow_mut().clear());
    let mut cfg_alt: RequestConfig = RequestConfig::default();
    cfg_alt.set_max_body_size(12345);
    let mut guards_to_fill: Vec<H2StreamGuard> = Vec::new();
    for i in 0..MAX_POOLED_CONTEXTS + 2 {
        let (_rf, _cs, _sr, sr): (
            ResponseFuture,
            h2::SendStream<Bytes>,
            http::Request<h2::RecvStream>,
            SendResponse<H2BodyBuf>,
        ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
        let hm: HeaderMap = if i == 0 {
            HeaderMap::with_capacity(H2_RECYCLED_HEADER_CAP + 8)
        } else {
            HeaderMap::new()
        };
        guards_to_fill.push(H2StreamGuard::take(
            sr,
            peers,
            RequestConfig::default(),
            false,
            hm,
        ));
    }
    drop(guards_to_fill);
    let (_rf_m, _cs_m, _sr_m, sr_m): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let g_mismatch: H2StreamGuard =
        H2StreamGuard::take(sr_m, peers, cfg_alt, false, HeaderMap::new());
    g_mismatch.finish().await;
    let (_rf_r, _cs_r, _sr_r, sr_r): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::GET, &[], true).await;
    let peers_alt: StreamPeers = StreamPeers {
        local: peers.local,
        remote: SocketAddr::new(peers.remote.ip(), peers.remote.port().wrapping_add(1)),
    };
    let g_reuse: H2StreamGuard =
        H2StreamGuard::take(sr_r, peers_alt, cfg_alt, false, HeaderMap::new());
    g_reuse.finish().await;
    recycle_h2_slot(Box::new(H2ReusableSlot {
        ctx: Context::default(),
        target: String::new(),
        stream: None,
        recycled_headers: vec![("x-k".to_owned(), VecDeque::from(["v".to_owned()]))],
        read_timer: None,
        last_valid_authority: String::new(),
    }));
    let (_rf_rs, mut cs_rs, _sr_rs, mut srv_resp_rs): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_rs.send_reset(Reason::CANCEL);
    let (_rf_rs2, mut cs_rs2, _sr_rs2, srv_resp_rs2): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_rs2.send_reset(Reason::CANCEL);
    let (_rf_rs3, mut cs_rs3, _sr_rs3, srv_resp_rs3): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_rs3.send_reset(Reason::CANCEL);
    let (_rf_rs4, mut cs_rs4, _sr_rs4, srv_resp_rs4): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    let mut tr_rs4: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs4),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_rs4).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    cs_rs4.send_reset(Reason::CANCEL);
    let (_rf_rs5, mut cs_rs5, _sr_rs5, srv_resp_rs5): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    let mut tr_rs5: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs5),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_rs5).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    cs_rs5.send_reset(Reason::CANCEL);
    let (_rf_rs6, mut cs_rs6, _sr_rs6, srv_resp_rs6): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_rs6.send_reset(Reason::CANCEL);
    let (_rf_rs7, _cs_rs7, mut sr_rs7, mut srv_resp_rs7): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    let _: h2::SendStream<H2BodyBuf> = srv_resp_rs7
        .send_response(http::Response::new(()), true)
        .unwrap();
    let drv_reset: JoinHandle<h2::server::Connection<DuplexStream, H2BodyBuf>> =
        spawn(async move {
            let mut c: h2::server::Connection<DuplexStream, H2BodyBuf> = srv_conn;
            let _: Result<Option<H2AcceptItem>, Elapsed> =
                timeout(Duration::from_millis(30), c.accept()).await;
            c
        });
    let mut srv_conn: h2::server::Connection<DuplexStream, H2BodyBuf> = drv_reset.await.unwrap();
    let mut tr_rs6: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs6),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    assert!(matches!(
        Pin::new(&mut tr_rs6).poll_write_response(&mut cx, &mut dummy_resp, false),
        Some(Poll::Ready(Err(_)))
    ));
    tr_rs5.state.pending_body = b"pending-err".to_vec();
    tr_rs5.state.pending_body_offset = 0;
    assert!(matches!(
        Pin::new(&mut tr_rs5).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let mut exp_body_buf: Vec<u8> = Vec::new();
    assert!(
        collect_h2_body(
            &mut srv_resp_rs7,
            sr_rs7.body_mut(),
            &RequestConfig::default(),
            None,
            true,
            &mut exp_body_buf,
        )
        .await
        .is_err()
    );
    let _: Result<(), h2::Error> = srv_resp_rs.send_informational(continue_response());
    let mut tr_e1: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: true,
            is_head: true,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let _: Poll<io::Result<usize>> =
        Pin::new(&mut tr_e1).poll_write(&mut cx, b"HTTP/1.1 204 No Content\r\n\r\n");
    let mut tr_e2: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs2),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let _: Poll<io::Result<usize>> =
        Pin::new(&mut tr_e2).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut tr_e3: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            send_response: Some(srv_resp_rs3),
            send_stream: None,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            recycled_headers: HeaderMap::new(),
            wire_slab: BytesMut::new(),
        },
    );
    let _: Poll<io::Result<usize>> = Pin::new(&mut tr_e3).poll_write(
        &mut cx,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    );
    let _: Poll<io::Result<()>> = Pin::new(&mut tr_rs4).poll_shutdown(&mut cx);
    let (_rf_b1, _cs_b1, mut sr_b1, mut srv_b1): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], true).await;
    let mut body_buf: Vec<u8> = Vec::new();
    assert!(
        collect_h2_body(
            &mut srv_b1,
            sr_b1.body_mut(),
            &RequestConfig::default(),
            None,
            false,
            &mut body_buf,
        )
        .await
        .is_ok()
    );
    assert!(
        collect_h2_body(
            &mut srv_b1,
            sr_b1.body_mut(),
            &RequestConfig::default(),
            Some(0),
            false,
            &mut body_buf,
        )
        .await
        .is_ok()
    );
    assert!(
        collect_h2_body(
            &mut srv_b1,
            sr_b1.body_mut(),
            &RequestConfig::default(),
            Some(5),
            false,
            &mut body_buf,
        )
        .await
        .is_err()
    );
    let (_rf_b2, mut cs_b2, mut sr_b2, mut srv_b2): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_b2.send_data(Bytes::from_static(b"ab"), true).unwrap();
    let (_rf_b3, mut cs_b3, mut sr_b3, mut srv_b3): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_b3
        .send_data(Bytes::from_static(b"123456"), true)
        .unwrap();
    let (_rf_b4, mut cs_b4, mut sr_b4, mut srv_b4): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    cs_b4.send_data(Bytes::from_static(b""), true).unwrap();
    let (_rf_b5, mut cs_b5, mut sr_b5, mut srv_b5): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(&mut send_req, &mut srv_conn, http::Method::POST, &[], false).await;
    let drv_b: JoinHandle<h2::server::Connection<DuplexStream, H2BodyBuf>> = spawn(async move {
        let mut c: h2::server::Connection<DuplexStream, H2BodyBuf> = srv_conn;
        let _: Result<Option<H2AcceptItem>, Elapsed> =
            timeout(Duration::from_millis(60), c.accept()).await;
        c
    });
    let mut low_to_cfg: RequestConfig = RequestConfig::default();
    low_to_cfg.set_read_timeout_ms(DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS);
    let reset_b5: JoinHandle<()> = spawn(async move {
        sleep(Duration::from_millis(5)).await;
        cs_b5.send_reset(Reason::CANCEL);
    });
    body_buf.clear();
    assert!(
        collect_h2_body(
            &mut srv_b5,
            sr_b5.body_mut(),
            &low_to_cfg,
            None,
            false,
            &mut body_buf,
        )
        .await
        .is_err()
    );
    reset_b5.await.unwrap();
    body_buf.clear();
    assert!(
        collect_h2_body(
            &mut srv_b2,
            sr_b2.body_mut(),
            &low_to_cfg,
            Some(5),
            false,
            &mut body_buf,
        )
        .await
        .is_err()
    );
    body_buf.clear();
    assert!(
        collect_h2_body(
            &mut srv_b3,
            sr_b3.body_mut(),
            &low_to_cfg,
            Some(3),
            false,
            &mut body_buf,
        )
        .await
        .is_err()
    );
    body_buf.clear();
    assert!(
        collect_h2_body(
            &mut srv_b4,
            sr_b4.body_mut(),
            &low_to_cfg,
            Some(0),
            false,
            &mut body_buf,
        )
        .await
        .is_ok()
    );
    let srv_conn: h2::server::Connection<DuplexStream, H2BodyBuf> = drv_b.await.unwrap();
    drop(srv_conn);
    drop(send_req);
    cl_driver.await.unwrap();
}

#[tokio::test]
async fn serve_h2_connection_batch_overflow_shutdown_and_error_full_coverage() {
    let peers: StreamPeers = dummy_peers();
    let mut server: Server = Server::default();
    server.route::<SlowH2Route>("/slow");
    server.route::<FastH2Route>("/fast");
    server.route::<GatedH2Route>("/gated");
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    let env: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http2,
            tls_config: None,
        }),
    };
    let (_sh_tx0, sh_rx0): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    serve_h2_connection::<DuplexStream>(
        env.clone(),
        peers,
        Err("handshake err".to_owned()),
        sh_rx0,
    )
    .await;
    GATE_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
    let (send_req_g, srv_conn_g, cl_driver_g): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(65_535).await;
    let (_sh_tx_g, sh_rx_g): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_task_g: JoinHandle<()> = spawn(serve_h2_connection(
        env.clone(),
        peers,
        Ok(srv_conn_g),
        sh_rx_g,
    ));
    let mut gated_futs: Vec<ResponseFuture> = Vec::with_capacity(85);
    for _ in 0..85 {
        let mut ready_req: SendRequest<Bytes> = send_req_g.clone().ready().await.unwrap();
        let req: http::Request<()> = http::Request::builder()
            .uri("https://localhost/gated")
            .body(())
            .unwrap();
        let (rf, _): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_req.send_request(req, true).unwrap();
        gated_futs.push(rf);
    }
    drop(send_req_g);
    for _ in 0..200 {
        if GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst) >= 85 {
            break;
        }
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst), 85);
    sleep(Duration::from_millis(10)).await;
    GATE_NOTIFY.notify_waiters();
    for rf in gated_futs {
        let mut resp: http::Response<h2::RecvStream> = rf.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        while let Some(chunk) = resp.body_mut().data().await {
            let _: Bytes = chunk.unwrap();
        }
    }
    srv_task_g.await.unwrap();
    cl_driver_g.await.unwrap();
    GATE_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
    let (send_req_eof, srv_conn_eof, cl_driver_eof): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(65_535).await;
    let (_sh_tx_eof, sh_rx_eof): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_task_eof: JoinHandle<()> = spawn(serve_h2_connection(
        env.clone(),
        peers,
        Ok(srv_conn_eof),
        sh_rx_eof,
    ));
    let mut eof_futs: Vec<ResponseFuture> = Vec::with_capacity(18);
    for i in 0..18 {
        let mut ready_req: SendRequest<Bytes> = send_req_eof.clone().ready().await.unwrap();
        let uri: &str = if i < 16 {
            "https://localhost/slow"
        } else {
            "https://localhost/gated"
        };
        let req: http::Request<()> = http::Request::builder().uri(uri).body(()).unwrap();
        let (rf, _): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_req.send_request(req, true).unwrap();
        eof_futs.push(rf);
    }
    for _ in 0..200 {
        if GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst) >= 2 {
            break;
        }
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst), 2);
    drop(send_req_eof);
    drop(eof_futs);
    cl_driver_eof.abort();
    sleep(Duration::from_millis(45)).await;
    GATE_NOTIFY.notify_waiters();
    srv_task_eof.await.unwrap();
    let (send_req, srv_conn, cl_driver): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(65_535).await;
    let (sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_task: JoinHandle<()> =
        spawn(serve_h2_connection(env.clone(), peers, Ok(srv_conn), sh_rx));
    let mut resp_futs: Vec<ResponseFuture> = Vec::with_capacity(90);
    for i in 0..90 {
        let mut ready_req: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let uri: &str = if i < 20 {
            "https://localhost/slow"
        } else {
            "https://localhost/fast"
        };
        let req: http::Request<()> = http::Request::builder().uri(uri).body(()).unwrap();
        let (rf, _): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_req.send_request(req, true).unwrap();
        resp_futs.push(rf);
    }
    drop(send_req);
    let _: Result<(), watch::error::SendError<()>> = sh_tx.send(());
    for rf in resp_futs {
        let mut resp: http::Response<h2::RecvStream> = rf.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        while let Some(chunk) = resp.body_mut().data().await {
            let _: Bytes = chunk.unwrap();
        }
    }
    srv_task.await.unwrap();
    cl_driver.await.unwrap();
    let (mut bad_cl_io, bad_srv_io): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let srv_hs: JoinHandle<h2::server::Connection<DuplexStream, H2BodyBuf>> = spawn(async move {
        h2::server::Builder::new()
            .handshake(bad_srv_io)
            .await
            .unwrap()
    });
    bad_cl_io
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let bad_srv_conn: h2::server::Connection<DuplexStream, H2BodyBuf> = srv_hs.await.unwrap();
    bad_cl_io
        .write_all(b"\x00\x00\x05\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let (_sh_tx2, sh_rx2): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    serve_h2_connection(env, peers, Ok(bad_srv_conn), sh_rx2).await;
    drop(bad_cl_io);
}

#[tokio::test]
async fn h2_fast_body_collection_all_branch_outcomes() {
    let peers: StreamPeers = dummy_peers();
    let mut server: Server = Server::default();
    server.route::<FastH2Route>("/fast");
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    let mut cfg_small_body: RequestConfig = RequestConfig::default();
    cfg_small_body.set_max_body_size(6);
    let env: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: cfg_small_body,
            protocol: ServerProtocol::Http2,
            tls_config: None,
        }),
    };
    let (send_req, srv_conn, cl_driver): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(65_535).await;
    let (_sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_task: JoinHandle<()> =
        spawn(serve_h2_connection(env.clone(), peers, Ok(srv_conn), sh_rx));

    {
        let mut ready_empty: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let req_empty: http::Request<()> = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/fast")
            .header("content-length", "0")
            .body(())
            .unwrap();
        let (rf_empty, mut cs_empty): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_empty.send_request(req_empty, false).unwrap();
        cs_empty.send_data(Bytes::new(), true).unwrap();
        let mut resp_empty: http::Response<h2::RecvStream> = rf_empty.await.unwrap();
        assert_eq!(resp_empty.status(), http::StatusCode::OK);
        while let Some(chunk) = resp_empty.body_mut().data().await {
            let _: Bytes = chunk.unwrap();
        }
    }

    {
        let mut ready_multi: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let req_multi: http::Request<()> = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/fast")
            .header("content-length", "6")
            .body(())
            .unwrap();
        let (rf_multi, mut cs_multi): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_multi.send_request(req_multi, false).unwrap();
        cs_multi
            .send_data(Bytes::from_static(b"abc"), false)
            .unwrap();
        sleep(Duration::from_millis(15)).await;
        cs_multi
            .send_data(Bytes::from_static(b"def"), true)
            .unwrap();
        let mut resp_multi: http::Response<h2::RecvStream> = rf_multi.await.unwrap();
        assert_eq!(resp_multi.status(), http::StatusCode::OK);
        while let Some(chunk) = resp_multi.body_mut().data().await {
            let _: Bytes = chunk.unwrap();
        }
    }

    {
        let mut ready_over: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let req_over: http::Request<()> = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/fast")
            .body(())
            .unwrap();
        let (rf_over, mut cs_over): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_over.send_request(req_over, false).unwrap();
        cs_over
            .send_data(Bytes::from_static(b"123456789"), true)
            .unwrap();
        let mut resp_over: http::Response<h2::RecvStream> = rf_over.await.unwrap();
        assert_eq!(resp_over.status(), http::StatusCode::PAYLOAD_TOO_LARGE);
        while let Some(chunk) = resp_over.body_mut().data().await {
            let _: Bytes = chunk.unwrap();
        }
    }

    {
        let mut ready_reset: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let req_reset: http::Request<()> = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/fast")
            .body(())
            .unwrap();
        let (rf_reset, mut cs_reset): (ResponseFuture, h2::SendStream<Bytes>) =
            ready_reset.send_request(req_reset, false).unwrap();
        cs_reset.send_reset(Reason::CANCEL);
        let _: Result<http::Response<h2::RecvStream>, h2::Error> = rf_reset.await;
    }

    drop(send_req);
    srv_task.await.unwrap();
    cl_driver.await.unwrap();

    let (mut send_req2, mut srv_conn2, cl_driver2): (
        SendRequest<Bytes>,
        h2::server::Connection<DuplexStream, H2BodyBuf>,
        JoinHandle<()>,
    ) = make_h2_duplex_pair(65_535).await;
    let (_rf_end, _cs_end, mut sr_end, _srv_end): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(
        &mut send_req2,
        &mut srv_conn2,
        http::Method::POST,
        &[],
        true,
    )
    .await;
    let mut buf: Vec<u8> = Vec::new();
    assert!(
        try_collect_h2_body_fast(
            sr_end.body_mut(),
            &RequestConfig::default(),
            Some(5),
            false,
            &mut buf,
        )
        .await
        .is_none()
    );

    let (_rf_none, mut cs_none, mut sr_none, _srv_none): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(
        &mut send_req2,
        &mut srv_conn2,
        http::Method::POST,
        &[],
        false,
    )
    .await;
    assert!(
        try_collect_h2_body_fast(
            sr_none.body_mut(),
            &RequestConfig::default(),
            Some(0),
            false,
            &mut buf,
        )
        .await
        .is_none()
    );
    cs_none.send_trailers(HeaderMap::new()).unwrap();

    let (_rf_rst, mut cs_rst, mut sr_rst, _srv_rst): (
        ResponseFuture,
        h2::SendStream<Bytes>,
        http::Request<h2::RecvStream>,
        SendResponse<H2BodyBuf>,
    ) = accept_one_h2(
        &mut send_req2,
        &mut srv_conn2,
        http::Method::POST,
        &[],
        false,
    )
    .await;
    cs_rst.send_reset(Reason::CANCEL);

    let _: Result<Option<H2AcceptItem>, Elapsed> =
        timeout(Duration::from_millis(25), srv_conn2.accept()).await;
    assert!(matches!(
        try_collect_h2_body_fast(
            sr_none.body_mut(),
            &RequestConfig::default(),
            Some(0),
            false,
            &mut buf,
        )
        .await,
        Some(Ok(()))
    ));
    assert!(matches!(
        try_collect_h2_body_fast(
            sr_rst.body_mut(),
            &RequestConfig::default(),
            None,
            false,
            &mut buf,
        )
        .await,
        Some(Err(_))
    ));
    drop(srv_conn2);
    drop(send_req2);
    cl_driver2.await.unwrap();
}
