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

#[tokio::test]
async fn test_rpc_router_single_batch_notification_and_dos_bounds() {
    let mut router: RpcRouter = RpcRouter::new();
    router.register("add", |params: Option<Value>| async move {
        let Some(Value::Array(arr)) = params else {
            return Err(RpcError::invalid_params(None));
        };
        let a: i64 = arr
            .first()
            .and_then(Value::as_i64)
            .ok_or_else(|| RpcError::invalid_params(None))?;
        let b: i64 = arr
            .get(1)
            .and_then(Value::as_i64)
            .ok_or_else(|| RpcError::invalid_params(None))?;
        Ok(json!(a + b))
    });
    assert!(router.has_method("add"));
    assert_eq!(router.method_names(), vec!["add".to_owned()]);
    let cfg: RpcConfig = RpcConfig::default()
        .with_endpoint("/rpc")
        .with_max_body_size(4096)
        .with_max_batch_size(2);
    let single_raw: &[u8] = br#"{"jsonrpc":"2.0","method":"add","params":[3,4],"id":1}"#;
    let single_out: Vec<u8> = router.dispatch_bytes(single_raw, &cfg).await.unwrap();
    let single_resp: RpcResponse = from_slice(&single_out).unwrap();
    assert_eq!(single_resp.get_result(), Some(json!(7)));
    assert_eq!(single_resp.get_id(), &RpcId::Number(1));
    let notif_raw: &[u8] = br#"{"jsonrpc":"2.0","method":"add","params":[1,2]}"#;
    assert!(router.dispatch_bytes(notif_raw, &cfg).await.is_none());
    let batch_raw: &[u8] = br#"[
        {"jsonrpc":"2.0","method":"add","params":[10,5],"id":"a"},
        {"jsonrpc":"2.0","method":"missing","id":"b"}
    ]"#;
    let batch_out: Vec<u8> = router.dispatch_bytes(batch_raw, &cfg).await.unwrap();
    let batch_resps: Vec<RpcResponse> = from_slice(&batch_out).unwrap();
    assert_eq!(batch_resps.len(), 2usize);
    assert_eq!(batch_resps[0].get_result(), Some(json!(15)));
    assert_eq!(
        batch_resps[1].get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_METHOD_NOT_FOUND)
    );
    let huge_batch: &[u8] = br#"[
        {"jsonrpc":"2.0","method":"add","params":[1,1],"id":1},
        {"jsonrpc":"2.0","method":"add","params":[1,1],"id":2},
        {"jsonrpc":"2.0","method":"add","params":[1,1],"id":3}
    ]"#;
    let huge_out: Vec<u8> = router.dispatch_bytes(huge_batch, &cfg).await.unwrap();
    let huge_resp: RpcResponse = from_slice(&huge_out).unwrap();
    assert_eq!(
        huge_resp.get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_INVALID_REQUEST)
    );
    let bad_json_out: Vec<u8> = router.dispatch_bytes(b"{broken", &cfg).await.unwrap();
    let bad_json_resp: RpcResponse = from_slice(&bad_json_out).unwrap();
    assert_eq!(
        bad_json_resp.get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_PARSE_ERROR)
    );
    let empty_batch_out: Vec<u8> = router.dispatch_bytes(b"[]", &cfg).await.unwrap();
    let empty_batch_resp: RpcResponse = from_slice(&empty_batch_out).unwrap();
    assert_eq!(
        empty_batch_resp.get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_INVALID_REQUEST)
    );
    let null_ver_raw: &[u8] = br#"{"jsonrpc":null,"method":"add","id":7}"#;
    let null_ver_out: Vec<u8> = router.dispatch_bytes(null_ver_raw, &cfg).await.unwrap();
    let null_ver_resp: RpcResponse = from_slice(&null_ver_out).unwrap();
    assert_eq!(
        null_ver_resp.get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_INVALID_REQUEST)
    );
    assert_eq!(null_ver_resp.get_id(), &RpcId::Number(7));
    let dup_id_raw: &[u8] = br#"{"jsonrpc":"2.0","method":"add","params":[1,2],"id":null,"id":1}"#;
    let dup_id_out: Vec<u8> = router.dispatch_bytes(dup_id_raw, &cfg).await.unwrap();
    let dup_id_resp: RpcResponse = from_slice(&dup_id_out).unwrap();
    assert_eq!(
        dup_id_resp.get_error().map(|e: RpcError| e.get_code()),
        Some(RPC_INVALID_REQUEST)
    );
    assert_eq!(dup_id_resp.get_id(), &RpcId::Null);
}

#[test]
fn test_rpc_encoding_visitors_pool_and_wake_hub_helpers() {
    let mut hasher: FxHasher = FxHasher::default();
    for len in 0..=15usize {
        let data: Vec<u8> = (0..len).map(|i: usize| (i as u8).wrapping_add(1)).collect();
        hasher.write(&data);
    }
    hasher.write_u8(b':');
    assert_ne!(hasher.finish(), 0u64);
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let p0: usize = format_u64_digits(0, &mut digits);
    assert_eq!(
        unsafe { from_raw_parts(digits.as_ptr().add(p0).cast::<u8>(), 20 - p0) },
        b"0"
    );
    let p42: usize = format_u64_digits(42, &mut digits);
    assert_eq!(
        unsafe { from_raw_parts(digits.as_ptr().add(p42).cast::<u8>(), 20 - p42) },
        b"42"
    );
    let p105: usize = format_u64_digits(105, &mut digits);
    assert_eq!(
        unsafe { from_raw_parts(digits.as_ptr().add(p105).cast::<u8>(), 20 - p105) },
        b"105"
    );
    let p1234: usize = format_u64_digits(1234, &mut digits);
    assert_eq!(
        unsafe { from_raw_parts(digits.as_ptr().add(p1234).cast::<u8>(), 20 - p1234) },
        b"1234"
    );
    let mut buf: Vec<u8> = Vec::new();
    write_i64_decimal(-32700, &mut buf);
    buf.push(b',');
    write_i64_decimal(123, &mut buf);
    assert_eq!(buf, b"-32700,123");
    assert!(!needs_json_escape(b"abcdefghijk"));
    assert!(needs_json_escape(b"abcdef\x01h"));
    assert!(needs_json_escape(b"abcdef\"h"));
    assert!(needs_json_escape(b"abcdef\\h"));
    assert!(needs_json_escape(b"a\n"));
    assert!(needs_json_escape(b"a\""));
    assert!(needs_json_escape(b"a\\"));
    assert!(!needs_json_escape(b"abc"));
    assert!(!needs_json_escape(b"0123456789abcdef0123456789abcdef"));
    assert!(needs_json_escape(b"0123456789abcde\x010123456789abcdef"));
    assert!(needs_json_escape(b"0123456789abcde\"0123456789abcdef"));
    assert!(needs_json_escape(b"0123456789abcde\\0123456789abcdef"));
    assert!(!needs_json_escape(
        b"0123456789abcdef\xc3\xa90123456789abcdef"
    ));
    let mut json_buf: Vec<u8> = Vec::new();
    write_json_str_fast("plain", &mut json_buf);
    write_json_str_fast("esc\"line\n", &mut json_buf);
    write_borrowed_rpc_id(&BorrowedRpcId::Number(-5), &mut json_buf);
    write_borrowed_rpc_id(&BorrowedRpcId::Null, &mut json_buf);
    write_borrowed_rpc_id(&BorrowedRpcId::Text(Cow::Borrowed("id1")), &mut json_buf);
    write_json_value_fast(&Value::Null, &mut json_buf);
    write_json_value_fast(&Value::Bool(true), &mut json_buf);
    write_json_value_fast(&Value::Bool(false), &mut json_buf);
    write_json_value_fast(&json!(-7i64), &mut json_buf);
    write_json_value_fast(&Value::Number(Number::from(u64::MAX)), &mut json_buf);
    write_json_value_fast(&json!(1.5f64), &mut json_buf);
    write_json_value_fast(&json!("str"), &mut json_buf);
    write_json_value_fast(&json!([1, 2]), &mut json_buf);
    write_json_value_fast(&json!({"k": "v"}), &mut json_buf);
    assert!(!json_buf.is_empty());
    let err_no_data: RpcError = RpcError::parse_error();
    assert!(err_no_data.to_string().contains("-32700"));
    assert_eq!(RpcError::invalid_request().get_code(), RPC_INVALID_REQUEST);
    assert_eq!(
        RpcError::method_not_found().get_code(),
        RPC_METHOD_NOT_FOUND
    );
    let err_with_data: RpcError = RpcError::internal_error(Some(json!({"info": 1})));
    assert_eq!(err_with_data.get_code(), RPC_INTERNAL_ERROR);
    let mut err_buf: Vec<u8> = Vec::new();
    write_rpc_error_fast(&err_no_data, &mut err_buf);
    write_rpc_error_fast(&err_with_data, &mut err_buf);
    assert!(
        from_utf8(&err_buf)
            .unwrap()
            .contains("\"data\":{\"info\":1}")
    );
    let resp_ok: RpcResponse = RpcResponse::success(RpcId::Number(1), json!("ok"));
    assert_eq!(resp_ok.get_result(), Some(json!("ok")));
    let resp_err: RpcResponse = RpcResponse::failure(RpcId::Null, RpcError::invalid_request());
    assert!(resp_err.get_error().is_some());
    let mut wire_buf: Vec<u8> = take_wire_buf(16);
    wire_buf.extend_from_slice(b"{}");
    let start: usize = finalize_http11_json_wire_in_place(&mut wire_buf);
    assert!(
        from_utf8(&wire_buf[start..])
            .unwrap()
            .ends_with("\r\n\r\n{}")
    );
    return_wire_buf(wire_buf);
    let reused_small: Vec<u8> = take_wire_buf(8);
    return_wire_buf(reused_small);
    let reused_grow: Vec<u8> = take_wire_buf(4096);
    return_wire_buf(reused_grow);
    return_wire_buf(Vec::with_capacity(RPC_WIRE_POOL_MAX_CAP + 1));
    for _ in 0..=RPC_WIRE_POOL_MAX_BUFS {
        return_wire_buf(Vec::with_capacity(64));
    }
    let mut slot_out: Vec<u8> = Vec::new();
    let pending_only: [Option<BatchDispatchSlot<'_>>; 2] = [
        None,
        Some(BatchDispatchSlot::Pending {
            future: InlineRpcFuture::new(async { Ok(json!(1)) }),
            id: Some(BorrowedRpcId::Number(1)),
        }),
    ];
    assert!(!write_ready_batch_slots_into(&pending_only, &mut slot_out));
    assert!(encode_ready_batch_slots(&pending_only).is_none());
    let ready_two: [Option<BatchDispatchSlot<'_>>; 2] = [
        Some(BatchDispatchSlot::Ready(CompactRpcResponse::success(
            BorrowedRpcId::Number(1),
            json!(1),
        ))),
        Some(BatchDispatchSlot::Ready(CompactRpcResponse::failure(
            BorrowedRpcId::Number(2),
            RpcError::invalid_params(None),
        ))),
    ];
    let encoded_two: Vec<u8> = encode_ready_batch_slots(&ready_two).unwrap();
    assert!(from_utf8(&encoded_two).unwrap().contains(","));
    assert!(!get_static_rpc_error_wire(StaticRpcErrorKind::ParseError).is_empty());
    assert!(!get_static_rpc_error_wire(StaticRpcErrorKind::InvalidRequest).is_empty());
    assert!(!get_static_rpc_error_wire(StaticRpcErrorKind::BatchTooLarge).is_empty());
    assert_eq!(first_non_ws_byte(b""), None);
    assert_eq!(first_non_ws_byte(b" \t\r\n"), None);
    assert_eq!(first_non_ws_byte(b" \t\r\n{"), Some(BYTE_LBRACE));
    assert_eq!(
        format!(
            "{}",
            ExpectingProbe {
                visitor: RpcFieldKeyVisitor
            }
        ),
        EXPECT_FIELD_KEY
    );
    assert_eq!(
        format!(
            "{}",
            ExpectingProbe {
                visitor: LenientStrVisitor
            }
        ),
        EXPECT_LENIENT_STR
    );
    assert_eq!(
        format!(
            "{}",
            ExpectingProbe {
                visitor: LenientIdVisitor
            }
        ),
        EXPECT_RPC_ID
    );
    assert_eq!(
        format!(
            "{}",
            ExpectingProbe {
                visitor: BorrowedBatchItemVisitor
            }
        ),
        EXPECT_BATCH_ITEM
    );
    assert_eq!(
        format!(
            "{}",
            ExpectingProbe {
                visitor: BoundedBatchSeed { max_batch_size: 2 }
            }
        ),
        EXPECT_BATCH_SEQ
    );
    assert!(matches!(
        from_slice::<LenientStr<'_>>(br#""a\nb""#).unwrap(),
        LenientStr::Valid(_)
    ));
    assert!(matches!(
        LenientStrVisitor
            .visit_string::<serde_json::Error>("owned".to_owned())
            .unwrap(),
        LenientStr::Valid(_)
    ));
    for raw_bad_str in [
        b"true".as_slice(),
        b"-1",
        b"1",
        b"1.5",
        b"[1,2]",
        br#"{"k":1}"#,
    ] {
        assert!(matches!(
            from_slice::<LenientStr<'_>>(raw_bad_str).unwrap(),
            LenientStr::Invalid
        ));
    }
    assert!(matches!(
        from_slice::<LenientStr<'_>>(b"null").unwrap(),
        LenientStr::Null
    ));
    assert!(matches!(
        from_slice::<LenientId<'_>>(b"-5").unwrap(),
        LenientId::Valid(Some(BorrowedRpcId::Number(-5)))
    ));
    assert!(matches!(
        from_slice::<LenientId<'_>>(b"18446744073709551615").unwrap(),
        LenientId::Invalid
    ));
    assert!(matches!(
        LenientIdVisitor
            .visit_string::<serde_json::Error>("owned-id".to_owned())
            .unwrap(),
        LenientId::Valid(Some(BorrowedRpcId::Text(_)))
    ));
    for raw_bad_id in [b"true".as_slice(), b"1.5", b"[1]", br#"{"k":1}"#] {
        assert!(matches!(
            from_slice::<LenientId>(raw_bad_id).unwrap(),
            LenientId::Invalid
        ));
    }
    for raw_item in [
        b"true".as_slice(),
        b"-1",
        b"1",
        b"1.5",
        b"\"s\"",
        b"null",
        b"[1,2]",
        br#"{"jsonrpc":"2.0","jsonrpc":"2.0","method":"m","id":1}"#,
        br#"{"jsonrpc":"2.0","method":"a","method":"b","id":1}"#,
        br#"{"jsonrpc":"2.0","method":"a","params":1,"params":2,"id":1}"#,
        br#"{"jsonrpc":123,"method":null,"id":true,"extra":9}"#,
        br#"{"jsonrpc":"2.0","method":123,"id":1}"#,
    ] {
        assert!(matches!(
            from_slice::<BorrowedBatchItem<'_>>(raw_item).unwrap(),
            BorrowedBatchItem::Invalid
        ));
    }
    assert!(parse_bounded_batch(b"{}", 2).is_err());
    assert!(parse_bounded_batch(b"[{}] trailing", 2).is_err());
    assert!(matches!(
        parse_bounded_batch(
            br#"[{"jsonrpc":"2.0","method":"a"},{"jsonrpc":"2.0","method":"b"}]"#,
            2
        )
        .unwrap(),
        BatchParseOutcome::Items(_)
    ));
    let mut none_slot: Option<BatchDispatchSlot> = None;
    complete_batch_slot(&mut none_slot, Ok(json!(1)));
    assert!(none_slot.is_none());
    let mut notif_slot: Option<BatchDispatchSlot> = Some(BatchDispatchSlot::Pending {
        future: InlineRpcFuture::new(async { Ok(json!(1)) }),
        id: None,
    });
    complete_batch_slot(&mut notif_slot, Ok(json!(1)));
    assert!(notif_slot.is_none());
    let mut err_slot: Option<BatchDispatchSlot<'_>> = Some(BatchDispatchSlot::Pending {
        future: InlineRpcFuture::new(async { Err(RpcError::internal_error(None)) }),
        id: Some(BorrowedRpcId::Number(9)),
    });
    complete_batch_slot(&mut err_slot, Err(RpcError::internal_error(None)));
    assert!(err_slot.is_some());
    let hub: Arc<BatchWakeHub> = Arc::new(BatchWakeHub::new(2));
    hub.wake_slot(0);
    let w1: Waker = Waker::from(Arc::new(CountingWake {
        hits: AtomicUsize::new(0),
    }));
    let w2: Waker = Waker::from(Arc::new(CountingWake {
        hits: AtomicUsize::new(0),
    }));
    hub.set_parent_waker(&w1);
    hub.set_parent_waker(&w1);
    hub.set_parent_waker(&w2);
    hub.wake_slot(1);
    let poison_hub: Arc<BatchWakeHub> = Arc::new(BatchWakeHub::new(1));
    let ph_clone: Arc<BatchWakeHub> = Arc::clone(&poison_hub);
    assert!(
        spawn(move || {
            if let Ok(_guard) = ph_clone.parent.lock() {
                panic!("poison parent");
            }
        })
        .join()
        .is_err()
    );
    poison_hub.set_parent_waker(&w1);
    poison_hub.wake_slot(0);
}

#[tokio::test]
async fn test_rpc_poll_batch_slots_dispatch_value_and_http11_paths() {
    let mut none_slots: Pin<Box<[Option<BatchDispatchSlot>]>> =
        Pin::from(vec![None].into_boxed_slice());
    let noop_waker: Waker = Waker::from(Arc::new(CountingWake {
        hits: AtomicUsize::new(0),
    }));
    let mut noop_cx: task::Context<'_> = task::Context::from_waker(&noop_waker);
    let slot0: Pin<&mut Option<BatchDispatchSlot>> =
        unsafe { Pin::new_unchecked(&mut none_slots.as_mut().get_unchecked_mut()[0]) };
    assert!(!poll_pending_slot(slot0, &mut noop_cx));
    poll_batch_slots(none_slots.as_mut(), Vec::new()).await;
    poll_batch_slots(none_slots.as_mut(), vec![0]).await;
    let mut single_ok: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![Some(BatchDispatchSlot::Pending {
            future: InlineRpcFuture::new(async { Ok(json!(1)) }),
            id: Some(BorrowedRpcId::Number(1)),
        })]
        .into_boxed_slice(),
    );
    poll_batch_slots(single_ok.as_mut(), vec![0]).await;
    assert!(matches!(single_ok[0], Some(BatchDispatchSlot::Ready(_))));
    let mut single_err: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![Some(BatchDispatchSlot::Pending {
            future: InlineRpcFuture::new(async { Err(RpcError::invalid_params(None)) }),
            id: Some(BorrowedRpcId::Number(2)),
        })]
        .into_boxed_slice(),
    );
    poll_batch_slots(single_err.as_mut(), vec![0]).await;
    assert!(matches!(single_err[0], Some(BatchDispatchSlot::Ready(_))));
    let mut single_notif: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![Some(BatchDispatchSlot::Pending {
            future: InlineRpcFuture::new(async { Ok(json!(3)) }),
            id: None,
        })]
        .into_boxed_slice(),
    );
    poll_batch_slots(single_notif.as_mut(), vec![0]).await;
    assert!(single_notif[0].is_none());
    let mut imm_two: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(async { Ok(json!(1)) }),
                id: Some(BorrowedRpcId::Number(1)),
            }),
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(async { Ok(json!(2)) }),
                id: Some(BorrowedRpcId::Number(2)),
            }),
        ]
        .into_boxed_slice(),
    );
    poll_batch_slots(imm_two.as_mut(), vec![0, 1]).await;
    assert!(matches!(imm_two[0], Some(BatchDispatchSlot::Ready(_))));
    assert!(matches!(imm_two[1], Some(BatchDispatchSlot::Ready(_))));
    let mut one_left: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(async { Ok(json!(1)) }),
                id: Some(BorrowedRpcId::Number(1)),
            }),
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(YieldStepsFuture {
                    remaining_polls: 1,
                    wake_by_ref_once: false,
                    result: Some(Ok(json!(2))),
                }),
                id: Some(BorrowedRpcId::Number(2)),
            }),
        ]
        .into_boxed_slice(),
    );
    poll_batch_slots(one_left.as_mut(), vec![0, 1]).await;
    assert!(matches!(one_left[1], Some(BatchDispatchSlot::Ready(_))));
    let mut both_yield_once: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(YieldStepsFuture {
                    remaining_polls: 1,
                    wake_by_ref_once: false,
                    result: Some(Ok(json!(10))),
                }),
                id: Some(BorrowedRpcId::Number(10)),
            }),
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(YieldStepsFuture {
                    remaining_polls: 1,
                    wake_by_ref_once: true,
                    result: Some(Ok(json!(11))),
                }),
                id: Some(BorrowedRpcId::Number(11)),
            }),
        ]
        .into_boxed_slice(),
    );
    poll_batch_slots(both_yield_once.as_mut(), vec![0, 1]).await;
    assert!(matches!(
        both_yield_once[0],
        Some(BatchDispatchSlot::Ready(_))
    ));
    assert!(matches!(
        both_yield_once[1],
        Some(BatchDispatchSlot::Ready(_))
    ));
    let mut hub_three: Pin<Box<[Option<BatchDispatchSlot<'_>>]>> = Pin::from(
        vec![
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(SpuriousWakeFuture {
                    step: 0,
                    saved_waker: None,
                    result: Some(Ok(json!("spurious"))),
                }),
                id: Some(BorrowedRpcId::Number(20)),
            }),
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(YieldStepsFuture {
                    remaining_polls: 3,
                    wake_by_ref_once: true,
                    result: Some(Err(RpcError::internal_error(None))),
                }),
                id: Some(BorrowedRpcId::Number(21)),
            }),
            Some(BatchDispatchSlot::Pending {
                future: InlineRpcFuture::new(YieldStepsFuture {
                    remaining_polls: 4,
                    wake_by_ref_once: false,
                    result: Some(Ok(json!("last"))),
                }),
                id: Some(BorrowedRpcId::Number(22)),
            }),
        ]
        .into_boxed_slice(),
    );
    poll_batch_slots(hub_three.as_mut(), vec![0, 1, 2]).await;
    assert!(matches!(hub_three[0], Some(BatchDispatchSlot::Ready(_))));
    assert!(matches!(hub_three[1], Some(BatchDispatchSlot::Ready(_))));
    assert!(matches!(hub_three[2], Some(BatchDispatchSlot::Ready(_))));
    let mut router: RpcRouter = RpcRouter::new();
    router
        .add_interceptor(Arc::new(RejectMethodInterceptor {
            blocked: "secret".to_owned(),
        }))
        .register("ok", |_: Option<Value>| async { Ok(json!("yes")) })
        .register("fail", |_: Option<Value>| async {
            Err(RpcError::invalid_params(Some(json!("bad"))))
        })
        .register("secret", |_: Option<Value>| async { Ok(json!("nope")) });
    assert_eq!(
        router
            .dispatch_value(json!(123))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        RPC_INVALID_REQUEST
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"1.0","method":"ok","id":1}))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        RPC_INVALID_REQUEST
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"","id":1}))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        RPC_INVALID_REQUEST
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"secret","id":1}))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        403i64
    );
    assert!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"secret"}))
            .await
            .is_none()
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"missing","id":1}))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        RPC_METHOD_NOT_FOUND
    );
    assert!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"missing"}))
            .await
            .is_none()
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"ok","id":1}))
            .await
            .unwrap()
            .get_result(),
        Some(json!("yes"))
    );
    assert!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"ok"}))
            .await
            .is_none()
    );
    assert_eq!(
        router
            .dispatch_value(json!({"jsonrpc":"2.0","method":"fail","id":1}))
            .await
            .unwrap()
            .get_error()
            .unwrap()
            .get_code(),
        RPC_INVALID_PARAMS
    );
    let cfg: RpcConfig = RpcConfig::default().with_max_batch_size(3);
    assert!(router.dispatch_bytes(b"   ", &cfg).await.is_some());
    assert!(router.dispatch_bytes(b"123", &cfg).await.is_some());
    assert!(router.dispatch_bytes(b"xyz", &cfg).await.is_some());
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"2.0","id":1}"#, &cfg)
            .await
            .is_some()
    );
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"1.0","method":"ok","id":1}"#, &cfg)
            .await
            .is_some()
    );
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"2.0","method":"","id":1}"#, &cfg)
            .await
            .is_some()
    );
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"2.0","method":"secret","id":1}"#, &cfg)
            .await
            .is_some()
    );
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"2.0","method":"secret"}"#, &cfg)
            .await
            .is_none()
    );
    assert!(
        router
            .dispatch_bytes(br#"{"jsonrpc":"2.0","method":"fail","id":1}"#, &cfg)
            .await
            .is_some()
    );
    assert!(router.dispatch_bytes(b"[bad", &cfg).await.is_some());
    assert!(
        router
            .dispatch_bytes(br#"[{"jsonrpc":"2.0","method":"ok"}]"#, &cfg)
            .await
            .is_none()
    );
    assert!(
        router
            .dispatch_bytes(br#"[123,{"jsonrpc":"2.0","method":"ok","id":1}]"#, &cfg)
            .await
            .is_some()
    );
    let http11_payloads: [&[u8]; 10] = [
        b"   ",
        br#"{"jsonrpc":"2.0","method":"ok","id":1}"#,
        br#"{"jsonrpc":"2.0","method":"ok"}"#,
        b"{bad",
        br#"[{"jsonrpc":"2.0","method":"ok","id":1},{"jsonrpc":"2.0","method":"fail","id":2}]"#,
        br#"[{"jsonrpc":"2.0","method":"ok"}]"#,
        b"[]",
        br#"[{"jsonrpc":"2.0","method":"ok","id":1},{"jsonrpc":"2.0","method":"ok","id":2},{"jsonrpc":"2.0","method":"ok","id":3},{"jsonrpc":"2.0","method":"ok","id":4}]"#,
        b"123",
        b"xyz",
    ];
    for payload in http11_payloads {
        let (mut stream, mut client): (Stream, TcpStream) = make_loopback_stream().await;
        router
            .dispatch_and_send_http11(&mut stream, payload, &cfg)
            .await;
        drop(stream);
        let mut out: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut out).await.unwrap();
        assert!(from_utf8(&out).unwrap().starts_with("HTTP/1.1 "));
    }
}

#[tokio::test]
async fn test_rpc_plugin_and_hook_fast_and_slow_wire_lifecycle() {
    assert!(RpcPlugin::get().is_none());
    let (mut s0, _c0): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx0: Context = Context::default();
    assert_eq!(
        RpcHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let h0: RpcHook = RpcHook::new(&mut s0, &mut ctx0).await;
    assert_eq!(h0.handle(&mut s0, &mut ctx0).await, Status::Continue);
    let mut router: RpcRouter = RpcRouter::new();
    router.register("ping", |_: Option<Value>| async { Ok(json!("pong")) });
    let plugin: &'static RpcPlugin = RpcPlugin::init(
        RpcConfig::default()
            .with_endpoint("/rpc")
            .with_max_body_size(128)
            .with_max_batch_size(4),
        router,
    );
    assert!(RpcPlugin::get().is_some());
    assert_eq!(plugin.get_config().get_endpoint(), "/rpc");
    assert!(plugin.get_router().has_method("ping"));
    let mut other_ctx: Context = Context::default();
    other_ctx.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        RpcHook::try_handle_sync(&mut s0, &mut other_ctx),
        Some(Status::Continue)
    );
    let h_other: RpcHook = RpcHook::new(&mut s0, &mut other_ctx).await;
    assert_eq!(
        h_other.handle(&mut s0, &mut other_ctx).await,
        Status::Continue
    );
    let mut match_ctx: Context = Context::default();
    match_ctx.get_mut_request().set_path("/rpc".to_owned());
    assert_eq!(RpcHook::try_handle_sync(&mut s0, &mut match_ctx), None);
    let (mut s_405f, mut c_405f): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_405f: Context = Context::default();
    ctx_405f
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/rpc".to_owned());
    ctx_405f
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_reason_phrase("");
    let h_405f: RpcHook = RpcHook::new(&mut s_405f, &mut ctx_405f).await;
    assert_eq!(
        h_405f.handle(&mut s_405f, &mut ctx_405f).await,
        Status::Reject
    );
    drop(s_405f);
    let mut b_405f: Vec<u8> = Vec::new();
    let _: usize = c_405f.read_to_end(&mut b_405f).await.unwrap();
    assert!(from_utf8(&b_405f).unwrap().contains("405"));
    let (mut s_405s, mut c_405s): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_405s: Context = Context::default();
    ctx_405s
        .get_mut_request()
        .set_version(HttpVersion::Http1_0)
        .set_method(Method::Get)
        .set_path("/rpc".to_owned());
    ctx_405s
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    let h_405s: RpcHook = RpcHook::new(&mut s_405s, &mut ctx_405s).await;
    assert_eq!(
        h_405s.handle(&mut s_405s, &mut ctx_405s).await,
        Status::Reject
    );
    drop(s_405s);
    let mut b_405s: Vec<u8> = Vec::new();
    let _: usize = c_405s.read_to_end(&mut b_405s).await.unwrap();
    assert!(from_utf8(&b_405s).unwrap().contains("405"));
    let (mut s_413f, mut c_413f): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_413f: Context = Context::default();
    ctx_413f
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/rpc".to_owned())
        .set_body(vec![b'a'; 200]);
    ctx_413f
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_reason_phrase(OK);
    let h_413f: RpcHook = RpcHook::new(&mut s_413f, &mut ctx_413f).await;
    assert_eq!(
        h_413f.handle(&mut s_413f, &mut ctx_413f).await,
        Status::Reject
    );
    drop(s_413f);
    let mut b_413f: Vec<u8> = Vec::new();
    let _: usize = c_413f.read_to_end(&mut b_413f).await.unwrap();
    assert!(from_utf8(&b_413f).unwrap().contains("413"));
    let (mut s_413s, mut c_413s): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_413s: Context = Context::default();
    ctx_413s
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/rpc".to_owned())
        .set_body(vec![b'a'; 200]);
    ctx_413s
        .get_mut_response()
        .set_version(HttpVersion::Http1_0);
    let h_413s: RpcHook = RpcHook::new(&mut s_413s, &mut ctx_413s).await;
    assert_eq!(
        h_413s.handle(&mut s_413s, &mut ctx_413s).await,
        Status::Reject
    );
    drop(s_413s);
    let mut b_413s: Vec<u8> = Vec::new();
    let _: usize = c_413s.read_to_end(&mut b_413s).await.unwrap();
    assert!(from_utf8(&b_413s).unwrap().contains("413"));
    let (mut s_fast, mut c_fast): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_fast: Context = Context::default();
    ctx_fast
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/rpc".to_owned())
        .set_body(br#"{"jsonrpc":"2.0","method":"ping","id":1}"#.to_vec());
    ctx_fast
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    let h_fast: RpcHook = RpcHook::new(&mut s_fast, &mut ctx_fast).await;
    assert_eq!(
        h_fast.handle(&mut s_fast, &mut ctx_fast).await,
        Status::Reject
    );
    drop(s_fast);
    let mut b_fast: Vec<u8> = Vec::new();
    let _: usize = c_fast.read_to_end(&mut b_fast).await.unwrap();
    assert!(from_utf8(&b_fast).unwrap().contains("\"pong\""));
    let slow_cases: [(bool, bool, bool, &[u8], &str); 4] = [
        (
            true,
            false,
            false,
            br#"{"jsonrpc":"2.0","method":"ping","id":2}"#,
            "\"pong\"",
        ),
        (
            false,
            true,
            false,
            br#"{"jsonrpc":"2.0","method":"ping"}"#,
            "204",
        ),
        (
            false,
            false,
            true,
            br#"{"jsonrpc":"2.0","method":"ping","id":3}"#,
            "\"pong\"",
        ),
        (
            false,
            false,
            false,
            br#"{"jsonrpc":"2.0","method":"ping","id":4}"#,
            "\"pong\"",
        ),
    ];
    for (add_resp_hdr, close_conn, custom_reason, body, expect) in slow_cases {
        let (mut s_slow, mut c_slow): (Stream, TcpStream) = make_loopback_stream().await;
        let mut ctx_slow: Context = Context::default();
        ctx_slow
            .get_mut_request()
            .set_version(HttpVersion::Http1_1)
            .set_method(Method::Post)
            .set_path("/rpc".to_owned())
            .set_body(body.to_vec());
        if close_conn {
            ctx_slow
                .get_mut_request()
                .get_mut_headers()
                .insert(CONNECTION.to_owned(), VecDeque::from(["close".to_owned()]));
        } else if !add_resp_hdr && !custom_reason {
            ctx_slow.get_mut_request().set_version(HttpVersion::Http1_0);
        }
        ctx_slow
            .get_mut_response()
            .set_version(HttpVersion::Http1_1);
        if add_resp_hdr {
            ctx_slow.get_mut_response().set_header("x-pre", "1");
        }
        if custom_reason {
            ctx_slow.get_mut_response().set_reason_phrase("Custom");
        }
        let h_slow: RpcHook = RpcHook::new(&mut s_slow, &mut ctx_slow).await;
        assert_eq!(
            h_slow.handle(&mut s_slow, &mut ctx_slow).await,
            Status::Reject
        );
        drop(s_slow);
        let mut b_slow: Vec<u8> = Vec::new();
        let _: usize = c_slow.read_to_end(&mut b_slow).await.unwrap();
        assert!(from_utf8(&b_slow).unwrap().contains(expect));
    }
}

#[tokio::test]
async fn test_rpc_fast_parser_and_inline_future_branches() {
    assert_eq!(skip_json_ws(b" \t\r\n{", 0), 4);
    assert_eq!(skip_json_ws(b"  ", 0), 2);
    let mut s_idx: usize = 0;
    assert_eq!(parse_simple_json_str(b"", &mut s_idx), None);
    assert_eq!(parse_simple_json_str(b"abc", &mut s_idx), None);
    assert_eq!(parse_simple_json_str(b"\"unterminated", &mut s_idx), None);
    assert_eq!(parse_simple_json_str(b"\"\x01\"", &mut s_idx), None);
    assert_eq!(parse_simple_json_str(b"\"a\\nb\"", &mut s_idx), None);
    assert_eq!(parse_simple_json_str(b"\"\x80\"", &mut s_idx), None);
    let mut ok_idx: usize = 0;
    assert_eq!(parse_simple_json_str(b"\"ok\"", &mut ok_idx), Some("ok"));
    assert_eq!(ok_idx, 4);
    let mut long_idx: usize = 0;
    assert_eq!(
        parse_simple_json_str(b"\"0123456789abcdef0123456789abcdef\"", &mut long_idx),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(long_idx, 34);
    let mut chunk_end_idx: usize = 0;
    assert_eq!(
        parse_simple_json_str(b"\"0123456789abcd\"tail", &mut chunk_end_idx),
        Some("0123456789abcd")
    );
    let mut bad_simd_idx: usize = 0;
    assert_eq!(
        parse_simple_json_str(b"\"0123456789abcde\\n\"tail", &mut bad_simd_idx),
        None
    );
    bad_simd_idx = 0;
    assert_eq!(
        parse_simple_json_str(b"\"0123456789abcde\x01\"tail", &mut bad_simd_idx),
        None
    );
    bad_simd_idx = 0;
    assert_eq!(
        parse_simple_json_str(b"\"0123456789abcde\x80\"tail", &mut bad_simd_idx),
        None
    );
    for bad_int in [
        b"" as &[u8],
        b"-",
        b"-a",
        b"abc",
        b"01",
        b"1.5",
        b"1e2",
        b"1E2",
        b"9223372036854775808",
        b"-9223372036854775809",
        b"99999999999999999999999",
    ] {
        let mut idx: usize = 0;
        assert_eq!(parse_simple_json_i64(bad_int, &mut idx), None);
    }
    let mut n0: usize = 0;
    assert_eq!(parse_simple_json_i64(b"0", &mut n0), Some(0));
    let mut n0c: usize = 0;
    assert_eq!(parse_simple_json_i64(b"0,", &mut n0c), Some(0));
    let mut n1: usize = 0;
    assert_eq!(parse_simple_json_i64(b"123", &mut n1), Some(123));
    let mut n2: usize = 0;
    assert_eq!(parse_simple_json_i64(b"-42", &mut n2), Some(-42));
    let mut nmin: usize = 0;
    assert_eq!(
        parse_simple_json_i64(b"-9223372036854775808", &mut nmin),
        Some(i64::MIN)
    );
    let mut p_null: usize = 0;
    assert_eq!(parse_simple_rpc_params(b"null", &mut p_null), Some(None));
    let mut p_empty: usize = 0;
    assert_eq!(
        parse_simple_rpc_params(b"[]", &mut p_empty),
        Some(Some(json!([])))
    );
    let mut p_mix: usize = 0;
    assert_eq!(
        parse_simple_rpc_params(b"[\"s\",1,-2,true,false,null]", &mut p_mix),
        Some(Some(json!(["s", 1, -2, true, false, null])))
    );
    let mut p_empty_obj: usize = 0;
    assert_eq!(
        parse_simple_rpc_params(b"{}", &mut p_empty_obj),
        Some(Some(json!({})))
    );
    let mut p_obj: usize = 0;
    assert_eq!(
        parse_simple_rpc_params(
            b"{\"a\":1,\"b\":\"x\",\"c\":true,\"d\":false,\"e\":null}",
            &mut p_obj
        ),
        Some(Some(
            json!({"a": 1, "b": "x", "c": true, "d": false, "e": null})
        ))
    );
    for bad_params in [
        b"" as &[u8],
        b"123",
        b"{",
        b"{\"a\"",
        b"{\"a\" 1}",
        b"{\"a\":{}}",
        b"{\"a\":1",
        b"{\"a\":1 \"b\":2}",
        b"[",
        b"[1",
        b"[1 2]",
        b"[\"\\n\"]",
        b"[1.5]",
        b"[t]",
        b"[truX]",
        b"[f]",
        b"[falsX]",
        b"[n]",
        b"[nulX]",
        b"[{}]",
    ] {
        let mut idx: usize = 0;
        assert_eq!(parse_simple_rpc_params(bad_params, &mut idx), None);
    }
    for bad_obj in [
        b"" as &[u8],
        b"[]",
        b"{\"k\"",
        b"{\"k\" 1}",
        b"{\"i",
        b"{\"jsonrpc\"",
        b"{\"jsonrpc\" 1}",
        b"{\"jsonrpc\":\"1",
        b"{\"id\"",
        b"{\"id\" 1}",
        b"{\"jsonrpc\":\"2.0\",\"jsonrpc\":\"2.0\"}",
        b"{\"method\":\"a\",\"method\":\"b\"}",
        b"{\"params\":null,\"params\":null}",
        b"{\"id\":1,\"id\":2}",
        b"{\"id\":\"\\n\"}",
        b"{\"id\":true}",
        b"{\"id\":",
        b"{\"id\":nulX}",
        b"{\"extra\":1}",
        b"{\"method\":\"a\"",
        b"{\"method\":\"a\" \"id\":1}",
        b"{\"method\":\"a\"} trailing",
    ] {
        assert!(try_parse_single_rpc_fast(bad_obj).is_none());
    }
    let parsed_str_id: BorrowedRpcRequest<'_> =
        try_parse_single_rpc_fast(br#"{"jsonrpc":"2.0","method":"ok","id":"req-1"}"#).unwrap();
    assert_eq!(
        parsed_str_id.id,
        Some(BorrowedRpcId::Text(Cow::Borrowed("req-1")))
    );
    let parsed_null_id: BorrowedRpcRequest<'_> =
        try_parse_single_rpc_fast(br#"{"jsonrpc":"2.0","method":"ok","id":null}"#).unwrap();
    assert_eq!(parsed_null_id.id, None);
    let big_payload: [u8; 256] = [7u8; 256];
    let heap_big_res: Result<Value, RpcError> =
        InlineRpcFuture::new(async move { Ok(json!(big_payload[0])) }).await;
    assert_eq!(heap_big_res.unwrap(), json!(7));
    let aligned_val: u128 = 99;
    let heap_aligned_res: Result<Value, RpcError> =
        InlineRpcFuture::new(async move { Ok(json!(aligned_val as u64)) }).await;
    assert_eq!(heap_aligned_res.unwrap(), json!(99));

    for bad_batch in [
        b"" as &[u8],
        b"{}",
        b"[",
        b"[]",
        br#"[{"jsonrpc":"2.0","method":"a","id":1}"#,
        br#"[{"jsonrpc":"2.0","method":"a","id":1} x]"#,
        br#"[{"jsonrpc":"2.0","method":"a","id":1}] extra"#,
        br#"[{"jsonrpc":"2.0","method":"a","id":1},{"jsonrpc":"2.0","method":"b","id":2}]"#,
    ] {
        assert!(try_parse_batch_rpc_fast(bad_batch, 1).is_none());
    }

    let mut small_rpc: RpcRouter = RpcRouter::new();
    small_rpc.register("", |_: Option<Value>| async { Ok(json!(0)) });
    small_rpc.register("ping", |_: Option<Value>| async { Ok(json!(1)) });
    small_rpc.register("ping", |_: Option<Value>| async { Ok(json!(2)) });
    small_rpc.register("yield_one", |_: Option<Value>| async {
        tokio::task::yield_now().await;
        Ok(json!("yielded"))
    });
    assert!(small_rpc.has_method(""));
    assert!(small_rpc.has_method("ping"));
    assert!(!small_rpc.has_method("pinz"));
    assert!(!small_rpc.has_method("xing"));
    let rpc_cfg: RpcConfig = RpcConfig::default();
    let y_out: Option<Vec<u8>> = small_rpc
        .dispatch_bytes(
            br#"[{"jsonrpc":"2.0","method":"yield_one","id":1}]"#,
            &rpc_cfg,
        )
        .await;
    assert!(from_utf8(&y_out.unwrap()).unwrap().contains("yielded"));
    let fb_out: Option<Vec<u8>> = small_rpc
        .dispatch_bytes(
            br#"[{"jsonrpc":"2.0","method":"ping","id":"s1","extra":1},{"jsonrpc":"2.0","method":"nope","id":2}]"#,
            &rpc_cfg,
        )
        .await;
    let fb_str: &str = from_utf8(fb_out.as_deref().unwrap()).unwrap();
    assert!(fb_str.contains("\"s1\""));
    assert!(fb_str.contains("-32601"));

    let mut big_rpc: RpcRouter = RpcRouter::new();
    for idx in 0..18usize {
        big_rpc.register(format!("m{idx}"), move |_: Option<Value>| async move {
            Ok(json!(idx))
        });
    }
    assert!(big_rpc.has_method("m17"));
    assert!(!big_rpc.has_method("missing"));
}
