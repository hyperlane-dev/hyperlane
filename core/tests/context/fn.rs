use super::*;

#[test]
fn context_ref_from_address() {
    let ctx: Context = Context::default();
    let ctx_address: usize = (&ctx).into();
    let ctx_ref: &Context = ctx_address.into();
    assert_eq!(&ctx, ctx_ref);
}

#[test]
fn context_mut_from_address() {
    let mut ctx: Context = Context::default();
    let ctx_address: usize = (&mut ctx).into();
    let ctx_mut: &mut Context = ctx_address.into();
    assert_eq!(&mut ctx, ctx_mut);
}

#[test]
fn context_ref_into_address() {
    let ctx: Context = Context::default();
    let ctx_address: usize = (&ctx).into();
    assert!(ctx_address > 0);
}

#[test]
fn context_mut_into_address() {
    let mut ctx: Context = Context::default();
    let ctx_address: usize = (&mut ctx).into();
    assert!(ctx_address > 0);
}

#[test]
fn context_route_params() {
    let mut ctx: Context = Context::default();
    let mut params: HashMapXxHash3_64<String, String> = HashMapXxHash3_64::default();
    params.insert("id".to_string(), "123".to_string());
    ctx.set_route_params(params);
    let id: Option<String> = ctx.try_get_route_param("id");
    assert_eq!(id, Some("123".to_string()));
    let name: Option<String> = ctx.try_get_route_param("name");
    assert_eq!(name, None);
}

#[test]
fn context_request_and_response_string() {
    let mut ctx: Context = Context::default();
    let request: Request = Request::default();
    ctx.set_request(request.clone());
    let fetched_request: &Request = ctx.get_request();
    assert_eq!(request.to_string(), fetched_request.to_string());
    let response: Response = Response::default();
    ctx.set_response(response.clone());
    let fetched_response: &Response = ctx.get_response();
    assert_eq!(response.to_string(), fetched_response.to_string());
}

#[test]
fn context_as_ref() {
    let ctx: Context = Context::default();
    let ctx_ref: &Context = ctx.as_ref();
    assert_eq!(ctx.get_request(), ctx_ref.get_request());
    assert_eq!(ctx.get_response(), ctx_ref.get_response());
}

#[test]
fn context_as_mut() {
    let mut ctx: Context = Context::default();
    let new_ctx: Context = ctx.as_mut().clone();
    assert_eq!(ctx, new_ctx);
}

#[test]
fn get_panic_from_context() {
    let mut ctx: Context = Context::default();
    let set_panic: PanicData = PanicData::new(
        Some("test".to_string()),
        Some("test".to_string()),
        Some("test".to_string()),
    );
    ctx.set_task_panic(set_panic.clone());
    let get_panic: PanicData = ctx.try_get_task_panic_data().unwrap();
    assert_eq!(set_panic, get_panic);
}

#[test]
fn context_attributes() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute("key1", "value1".to_string());
    let value: Option<String> = ctx.try_get_attribute("key1");
    assert_eq!(value, Some("value1".to_string()));
    ctx.remove_attribute("key1");
    let value: Option<String> = ctx.try_get_attribute("key1");
    assert_eq!(value, None);
    ctx.set_attribute("key2", 123);
    ctx.clear_attribute();
    let value: Option<i32> = ctx.try_get_attribute("key2");
    assert_eq!(value, None);
}

#[test]
fn run_set_func() {
    let mut ctx: Context = Context::default();
    const KEY: &str = "string";
    const PARAM: &str = "test";
    let func: &(dyn Fn(&str) -> String + Send + Sync) = &|msg: &str| msg.to_string();
    ctx.set_attribute(KEY, func);
    let get_key: &(dyn Fn(&str) -> String + Send + Sync) = ctx.try_get_attribute(KEY).unwrap();
    assert_eq!(get_key(PARAM), func(PARAM));
    let func: &(dyn Fn(&str) + Send + Sync) = &|msg: &str| {
        assert_eq!(msg, PARAM);
    };
    ctx.set_attribute(KEY, func);
    let hyperlane: &(dyn Fn(&str) + Send + Sync) =
        ctx.get_attribute::<&(dyn Fn(&str) + Send + Sync), &str>(KEY);
    hyperlane(PARAM);
}

#[tokio::test]
async fn context_attributes_edge_keys_head_build_and_errors() {
    let mut ctx: Context = Context::default();
    assert_eq!(ctx.try_get_attribute_ref::<String, &str>("missing"), None);
    assert_eq!(ctx.try_get_attribute::<String, &str>("missing"), None);
    assert_eq!(ctx.get_request_target(), None);
    assert_eq!(
        ctx.try_get_attribute::<String, &str>(REQUEST_TARGET_ATTRIBUTE),
        None
    );
    ctx.set_request_target("/v1/a?x=1");
    ctx.set_request_target("/v1/b?y=2");
    assert_eq!(ctx.get_request_target(), Some("/v1/b?y=2".to_owned()));
    assert_eq!(
        ctx.try_get_attribute::<String, &str>(REQUEST_TARGET_ATTRIBUTE),
        Some("/v1/b?y=2".to_owned())
    );
    assert_eq!(
        ctx.try_get_attribute::<usize, &str>(REQUEST_TARGET_ATTRIBUTE),
        None
    );
    let _taken: Option<String> = ctx.take_original_target();
    let long_key: String = "k".repeat(120);
    let quote_key: &str = "bad\"key";
    let slash_key: &str = "bad\\key";
    let ctrl_key: &str = "bad\x01key";
    for key in [long_key.as_str(), quote_key, slash_key, ctrl_key, "plain"] {
        ctx.set_attribute(key, 1u32);
        assert_eq!(ctx.try_get_attribute_ref::<u32, &str>(key), Some(&1u32));
        assert_eq!(ctx.try_get_attribute::<u32, &str>(key), Some(1u32));
        ctx.set_attribute(key, 2u32);
        assert_eq!(ctx.get_attribute::<u32, &str>(key), 2u32);
        ctx.set_attribute(key, "swapped".to_owned());
        assert_eq!(
            ctx.try_get_attribute_ref::<String, &str>(key),
            Some(&"swapped".to_owned())
        );
        ctx.remove_attribute(key);
        assert_eq!(ctx.try_get_attribute::<String, &str>(key), None);
    }
    ctx.set_attribute("plain_shared", 7u32);
    let cloned_ctx: Context = ctx.clone();
    assert_eq!(
        cloned_ctx.try_get_attribute::<u32, &str>("plain_shared"),
        Some(7u32)
    );
    ctx.set_attribute("plain_shared", 8u32);
    assert_eq!(
        ctx.try_get_attribute::<u32, &str>("plain_shared"),
        Some(8u32)
    );
    ctx.set_attribute(&long_key, 9u32);
    let cloned_long: Context = ctx.clone();
    assert_eq!(
        cloned_long.try_get_attribute::<u32, &str>(&long_key),
        Some(9u32)
    );
    ctx.set_attribute(&long_key, 10u32);
    assert_eq!(ctx.try_get_attribute::<u32, &str>(&long_key), Some(10u32));
    ctx.reset_request_attributes();
    ctx.reset_request_attributes();
    let mut params: HashMapXxHash3_64<String, String> = HashMapXxHash3_64::default();
    params.insert("id".to_owned(), "42".to_owned());
    ctx.set_route_params(params);
    assert_eq!(ctx.get_route_param("id"), "42");
    ctx.clear_route_params();
    ctx.clear_route_params();
    let panic_data: PanicData = PanicData::new(Some("p".to_owned()), None, None);
    ctx.set_task_panic(panic_data.clone());
    assert_eq!(ctx.get_task_panic_data(), panic_data);
    let request_error: RequestError = RequestError::InvalidContentLength(HttpStatus::BadRequest);
    ctx.set_request_error_data(request_error.clone());
    assert_eq!(
        ctx.try_get_request_error_data(),
        Some(request_error.clone())
    );
    assert_eq!(ctx.get_request_error_data(), request_error);
    unsafe {
        let leaked_ref: &'static Context = ctx.leak();
        assert_eq!(leaked_ref.get_request_error_data(), request_error);
    }
    unsafe {
        let leaked_mut: &'static mut Context = ctx.leak_mut();
        assert_eq!(leaked_mut.get_request_error_data(), request_error);
    }
    let mut out: Vec<u8> = Vec::new();
    ctx.get_mut_response().set_body(b"hello");
    let full_bytes: Vec<u8> = ctx.build_response();
    assert!(full_bytes.ends_with(b"hello"));
    ctx.build_response_into(&mut out);
    assert!(out.ends_with(b"hello"));
    ctx.get_mut_request().set_method(Method::Head);
    let head_bytes: Vec<u8> = ctx.build_response();
    assert!(!head_bytes.ends_with(b"hello"));
    out.clear();
    ctx.build_response_into(&mut out);
    assert!(!out.ends_with(b"hello"));
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accept_task: JoinHandle<()> = spawn_blocking(move || {
        if let Ok((mut server_sock, _)) = listener.accept() {
            let mut sink: [u8; 256] = [0u8; 256];
            while let Ok(n) = io::Read::read(&mut server_sock, &mut sink) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let client_sock: TcpStream = TcpStream::connect(addr).await.unwrap();
    let mut stream: Stream = Stream::new(client_sock, RequestConfig::default(), false);
    assert!(ctx.try_send_response(&mut stream).await.is_ok());
    ctx.get_mut_request().set_method(Method::Get);
    assert!(ctx.try_send_response(&mut stream).await.is_ok());
    drop(stream);
    let _: Result<(), JoinError> = accept_task.await;
    let dbg: String = format!("{ctx:?}");
    let dbg_alt: String = format!("{ctx:#?}");
    assert_debug_write_errors(&ctx);
    let disp: String = format!("{ctx}");
    let alt: String = format!("{ctx:#}");
    let wid: String = format!("{ctx:1}");
    let prec: String = format!("{ctx:.1}");
    assert!(!dbg.is_empty());
    assert!(!dbg_alt.is_empty());
    assert!(!disp.is_empty());
    assert!(!alt.is_empty());
    assert!(!wid.is_empty());
    assert!(!prec.is_empty());
    let base: Context = Context::default();
    let mut diff_req: Context = Context::default();
    diff_req.get_mut_request().set_path("/diff".to_owned());
    assert_ne!(base, diff_req);
    let mut diff_res: Context = Context::default();
    diff_res.get_mut_response().set_status_code(404);
    assert_ne!(base, diff_res);
    let mut diff_params: Context = Context::default();
    let mut other_params: HashMapXxHash3_64<String, String> = HashMapXxHash3_64::default();
    other_params.insert("k".to_owned(), "v".to_owned());
    diff_params.set_route_params(other_params);
    assert_ne!(base, diff_params);
    let mut diff_attr: Context = Context::default();
    diff_attr.set_attribute("a", 1u8);
    assert_ne!(base, diff_attr);
}
