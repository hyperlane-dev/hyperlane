use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_timeout_budget_resolution_and_clamping() {
    let config: TimeoutConfig = TimeoutConfig::default()
        .with_default_timeout_ms(10_000)
        .with_prefix_timeout("/reports", 60_000)
        .with_prefix_timeout("/stream", 0);
    let plugin: TimeoutPlugin = TimeoutPlugin::new(config);
    let mut default_req: Request = Request::default();
    default_req.set_path("/api/users".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&default_req), 10_000);
    let mut clamped_req: Request = Request::default();
    clamped_req.set_path("/api/users".to_owned());
    put_req_header(&mut clamped_req, "x-request-timeout", "2s");
    assert_eq!(plugin.resolve_budget_ms(&clamped_req), 2_000);
    let mut inflated_req: Request = Request::default();
    inflated_req.set_path("/api/users".to_owned());
    put_req_header(&mut inflated_req, "x-request-timeout", "999999");
    assert_eq!(plugin.resolve_budget_ms(&inflated_req), 10_000);
    let mut report_req: Request = Request::default();
    report_req.set_path("/reports/monthly".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&report_req), 60_000);
    let mut stream_req: Request = Request::default();
    stream_req.set_path("/stream/events".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&stream_req), 0);
}

#[tokio::test]
async fn test_timeout_future_helper() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 25),
    );
    let fast: Result<u32, TimeoutError> = timeout_future(&ctx, async { 42u32 }).await;
    assert_eq!(fast, Ok(42));
    let slow: Result<u32, TimeoutError> = timeout_future(&ctx, async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        7u32
    })
    .await;
    assert_eq!(slow, Err(TimeoutError::DeadlineExceeded));
}
