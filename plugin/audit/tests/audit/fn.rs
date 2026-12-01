use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_audit_hash_chain_redaction_and_tamper_detection() {
    let config: AuditConfig = AuditConfig::default()
        .with_mutations_only(true)
        .with_exclude_prefixes(["/healthz"])
        .with_capture_headers(["authorization", "x-client"]);
    let plugin: AuditPlugin = AuditPlugin::new(config);
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/orders".to_owned());
    assert!(!plugin.should_audit(get_ctx.get_request()));
    let mut ctx1: Context = Context::default();
    ctx1.get_mut_request()
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    put_req_header(ctx1.get_mut_request(), "authorization", "Bearer secret-jwt");
    put_req_header(ctx1.get_mut_request(), "x-client", "web-app");
    ctx1.get_mut_response().set_status_code(201);
    set_audit_actor(&mut ctx1, "user:42");
    set_audit_action(&mut ctx1, "order.create");
    let r1: AuditRecord = plugin.record_context(&ctx1);
    let mut ctx2: Context = Context::default();
    ctx2.get_mut_request()
        .set_method(Method::Delete)
        .set_path("/api/orders/9".to_owned());
    ctx2.get_mut_response().set_status_code(204);
    let r2: AuditRecord = plugin.record_context(&ctx2);
    assert_eq!(r1.get_prev_hash(), AUDIT_GENESIS_HASH);
    assert_eq!(r2.get_prev_hash(), r1.get_entry_hash());
    assert_eq!(r1.get_actor(), "user:42");
    assert_eq!(r1.get_action(), "order.create");
    assert!(
        r1.get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "authorization" && v == REDACTED_VALUE)
    );
    let mut snap: Vec<AuditRecord> = plugin.memory_sink().unwrap().snapshot();
    assert!(verify_audit_chain(&snap));
    snap[0].status_code = 500;
    assert!(!verify_audit_chain(&snap));
}
