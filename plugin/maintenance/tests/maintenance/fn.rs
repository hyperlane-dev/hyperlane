use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_maintenance_live_mode_switching_and_bypasses() {
    let config: MaintenanceConfig = MaintenanceConfig::default()
        .with_initial_mode(MaintenanceMode::Active)
        .with_exempt_paths(["/healthz"])
        .with_exempt_prefixes(["/ops"])
        .with_bypass_tokens("X-Maintenance-Bypass", ["secret-ops-key"]);
    let plugin: MaintenancePlugin = MaintenancePlugin::new(config);
    let mut get_req: Request = Request::default();
    get_req
        .set_method(Method::Get)
        .set_path("/api/orders".to_owned());
    let mut post_req: Request = Request::default();
    post_req
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    assert_eq!(plugin.evaluate(&get_req), MaintenanceDecision::Allow);
    assert_eq!(plugin.evaluate(&post_req), MaintenanceDecision::Allow);
    plugin.set_mode(MaintenanceMode::ReadOnly);
    assert_eq!(plugin.evaluate(&get_req), MaintenanceDecision::Allow);
    assert_eq!(
        plugin.evaluate(&post_req),
        MaintenanceDecision::RejectReadOnly
    );
    let mut bypass_post: Request = Request::default();
    bypass_post
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    put_req_header(&mut bypass_post, "x-maintenance-bypass", "secret-ops-key");
    assert_eq!(plugin.evaluate(&bypass_post), MaintenanceDecision::Bypassed);
    plugin.set_mode(MaintenanceMode::Maintenance);
    assert_eq!(
        plugin.evaluate(&get_req),
        MaintenanceDecision::RejectMaintenance
    );
    let mut health_req: Request = Request::default();
    health_req
        .set_method(Method::Get)
        .set_path("/healthz".to_owned());
    assert_eq!(plugin.evaluate(&health_req), MaintenanceDecision::Bypassed);
    let mut ops_req: Request = Request::default();
    ops_req
        .set_method(Method::Post)
        .set_path("/ops/status".to_owned());
    assert_eq!(plugin.evaluate(&ops_req), MaintenanceDecision::Bypassed);
    let wire: String = String::from_utf8(
        plugin
            .reject_wire(MaintenanceDecision::RejectMaintenance)
            .to_vec(),
    )
    .unwrap();
    assert!(wire.starts_with("HTTP/1.1 503"));
    let lower: String = wire.to_ascii_lowercase();
    assert!(lower.contains("retry-after:120") || lower.contains("retry-after: 120"));
}
