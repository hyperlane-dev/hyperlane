use super::*;

struct FixedValidator {
    tag: String,
}

impl EtagValidator for FixedValidator {
    fn current_etag(&self, _: &Request) -> Option<String> {
        let Self { tag } = self;
        Some(tag.clone())
    }
}

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_etag_generation_304_and_if_match_412() {
    let body: &[u8] = b"{\"version\":1,\"items\":[1,2,3]}";
    let expected: String = compute_etag(body, EtagStrength::Strong);
    let validator: Arc<dyn EtagValidator> = Arc::new(FixedValidator {
        tag: expected.clone(),
    });
    let plugin: EtagPlugin = EtagPlugin::new(EtagConfig::default(), Some(validator));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(ctx.get_mut_request(), IF_NONE_MATCH, &expected);
    ctx.get_mut_response().set_status_code(200).set_body(body);
    assert!(plugin.apply_response(&mut ctx));
    assert_eq!(ctx.get_response().get_status_code(), 304);
    assert!(ctx.get_response().get_body().is_empty());
    let mut put_ok: Request = Request::default();
    put_ok.set_method(Method::Put).set_path("/items".to_owned());
    put_req_header(&mut put_ok, IF_MATCH, &expected);
    assert!(plugin.check_if_match(&put_ok));
    let mut put_stale: Request = Request::default();
    put_stale
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(&mut put_stale, IF_MATCH, "\"0000000000000000\"");
    assert!(!plugin.check_if_match(&put_stale));
}
