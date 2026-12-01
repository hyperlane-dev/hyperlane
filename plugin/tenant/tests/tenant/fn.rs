use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_tenant_extraction_registry_and_isolation() {
    let config: TenantConfig = TenantConfig::default()
        .with_base_domain("saas.example.com")
        .with_path_prefix("/t")
        .with_require_known(true)
        .with_exempt_prefixes(["/healthz"])
        .with_tenant(TenantRecord::active("acme", "enterprise"))
        .with_tenant(TenantRecord::suspended("banned"));
    let plugin: TenantPlugin = TenantPlugin::new(config, None);
    let mut header_req: Request = Request::default();
    header_req.set_path("/api/data".to_owned());
    put_req_header(&mut header_req, "x-tenant-id", "acme");
    assert_eq!(
        plugin.resolve(&header_req),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "acme".to_owned(),
            plan: "enterprise".to_owned(),
            source: TenantSource::Header,
        })
    );
    let mut sub_req: Request = Request::default();
    sub_req.set_path("/api/data".to_owned());
    put_req_header(&mut sub_req, HOST, "acme.saas.example.com:8443");
    assert_eq!(
        plugin.resolve(&sub_req),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "acme".to_owned(),
            plan: "enterprise".to_owned(),
            source: TenantSource::Subdomain,
        })
    );
    let mut path_req: Request = Request::default();
    path_req.set_path("/t/banned/profile".to_owned());
    assert_eq!(plugin.resolve(&path_req), TenantResolution::Suspended);
    let mut unknown_req: Request = Request::default();
    unknown_req.set_path("/api/data".to_owned());
    put_req_header(&mut unknown_req, "x-tenant-id", "ghost");
    assert_eq!(plugin.resolve(&unknown_req), TenantResolution::Unknown);
    let mut health_req: Request = Request::default();
    health_req.set_path("/healthz".to_owned());
    assert_eq!(plugin.resolve(&health_req), TenantResolution::Exempt);
}
