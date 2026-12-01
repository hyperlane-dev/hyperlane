use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_canary_deterministic_bucketing_distribution_and_override() {
    let rule: ExperimentRule = ExperimentRule::new("checkout-v2", "/checkout", "control")
        .with_variant("canary", 2_000)
        .with_variant("control", 8_000);
    let config: CanaryConfig = CanaryConfig::default()
        .with_experiment(rule)
        .with_sticky_cookie("uid");
    let plugin: CanaryPlugin = CanaryPlugin::new(config);
    let mut canary_hits: usize = 0;
    for i in 0..2000usize {
        let mut req: Request = Request::default();
        req.set_path("/checkout/pay".to_owned());
        put_req_header(&mut req, "x-user-id", &format!("user-{i}"));
        let d1: CanaryDecision = plugin.evaluate(&req).unwrap();
        let d2: CanaryDecision = plugin.evaluate(&req).unwrap();
        assert_eq!(d1, d2);
        if d1.is_variant("canary") {
            canary_hits += 1;
        }
    }
    assert!(canary_hits > 300 && canary_hits < 520);
    let mut ov_req: Request = Request::default();
    ov_req.set_path("/checkout/pay".to_owned());
    put_req_header(&mut ov_req, "x-canary-override", "canary");
    let ov: CanaryDecision = plugin.evaluate(&ov_req).unwrap();
    assert!(ov.get_overridden());
    assert!(ov.is_variant("canary"));
    let mut ctx: Context = Context::default();
    ctx.set_attribute(ATTR_CANARY_DECISION, ov);
    plugin.apply_response_headers(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get("x-variant")
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("canary")
    );
}
