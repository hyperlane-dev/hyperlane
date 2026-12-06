use super::*;

#[test]
fn hook_type_eq_hash_order_and_factory() {
    fn factory_a() -> ServerHookHandler {
        Hook::default_handler()
    }
    fn factory_b() -> ServerHookHandler {
        Hook::factory::<DefaultServerHook>()
    }
    let hooks: [HookType; 5] = [
        HookType::TaskPanic(Some(1), factory_a),
        HookType::RequestError(Some(2), factory_a),
        HookType::RequestMiddleware(Some(3), factory_a),
        HookType::Route("/a", factory_a),
        HookType::ResponseMiddleware(Some(4), factory_a),
    ];
    let mut set: HashSet<HookType> = HashSet::new();
    for hook in hooks.iter().cloned() {
        assert_eq!(hook, hook.clone());
        assert!(set.insert(hook));
    }
    assert_ne!(hooks[0], hooks[1]);
    assert_ne!(
        HookType::TaskPanic(Some(1), factory_a),
        HookType::TaskPanic(Some(2), factory_a)
    );
    assert_ne!(
        HookType::TaskPanic(Some(1), factory_a),
        HookType::TaskPanic(Some(1), factory_b)
    );
    assert_ne!(
        HookType::RequestError(Some(1), factory_a),
        HookType::RequestError(Some(2), factory_a)
    );
    assert_ne!(
        HookType::RequestError(Some(1), factory_a),
        HookType::RequestError(Some(1), factory_b)
    );
    assert_ne!(
        HookType::RequestMiddleware(Some(1), factory_a),
        HookType::RequestMiddleware(Some(2), factory_a)
    );
    assert_ne!(
        HookType::RequestMiddleware(Some(1), factory_a),
        HookType::RequestMiddleware(Some(1), factory_b)
    );
    assert_ne!(
        HookType::Route("/a", factory_a),
        HookType::Route("/b", factory_a)
    );
    assert_ne!(
        HookType::Route("/a", factory_a),
        HookType::Route("/a", factory_b)
    );
    assert_ne!(
        HookType::ResponseMiddleware(Some(1), factory_a),
        HookType::ResponseMiddleware(Some(2), factory_a)
    );
    assert_ne!(
        HookType::ResponseMiddleware(Some(1), factory_a),
        HookType::ResponseMiddleware(Some(1), factory_b)
    );
    assert_eq!(hooks[0].try_get_order(), Some(1));
    assert_eq!(hooks[3].try_get_order(), None);
    assert!(hooks[0].try_get_hook().is_some());
    assert!(hooks[3].try_get_hook().is_none());
    HookType::assert_unique_order(vec![
        HookType::TaskPanic(Some(1), factory_a),
        HookType::RequestError(Some(1), factory_a),
        HookType::RequestMiddleware(Some(1), factory_a),
        HookType::Route("/a", factory_a),
        HookType::ResponseMiddleware(Some(1), factory_a),
        HookType::TaskPanic(None, factory_b),
    ]);
}

#[test]
#[should_panic(expected = "Duplicate hook detected")]
fn hook_type_assert_unique_order_panics_on_duplicate() {
    fn factory_a() -> ServerHookHandler {
        Hook::default_handler()
    }
    HookType::assert_unique_order(vec![
        HookType::RequestMiddleware(Some(5), factory_a),
        HookType::RequestMiddleware(Some(5), factory_a),
    ]);
}

#[tokio::test]
async fn server_control_hook_and_default_hook_run() {
    let control: ServerControlHook = ServerControlHook::default();
    control.wait().await;
    control.shutdown().await;
    let mut ctx: Context = Context::default();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_stream: TcpStream = TcpStream::connect(addr).await.unwrap();
    let mut stream: Stream = Stream::new(client_stream, RequestConfig::default(), false);
    let default_handler: ServerHookHandler = Hook::default_handler();
    let default_status: Status = default_handler(&mut stream, &mut ctx).await;
    assert_eq!(default_status, Status::default());
    let factory_handler: ServerHookHandler = Hook::factory::<DefaultServerHook>();
    let factory_status: Status = factory_handler(&mut stream, &mut ctx).await;
    assert_eq!(factory_status, Status::default());
}
