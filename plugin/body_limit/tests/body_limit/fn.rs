use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_body_limit_global_prefix_and_mime_caps() {
    let config: BodyLimitConfig = BodyLimitConfig::default()
        .with_default_max_bytes(16)
        .with_prefix_limit("/upload", 64)
        .with_prefix_limit("/upload/unlimited", 0)
        .with_mime_limit("application/json", 8);
    let plugin: BodyLimitPlugin = BodyLimitPlugin::new(config);
    let mut small_req: Request = Request::default();
    small_req
        .set_path("/api/items".to_owned())
        .set_body(vec![b'a'; 12]);
    assert_eq!(
        plugin.evaluate(&small_req),
        BodyLimitDecision::Allow { limit_bytes: 16 }
    );
    let mut big_json: Request = Request::default();
    big_json
        .set_path("/api/items".to_owned())
        .set_body(vec![b'x'; 10]);
    put_req_header(
        &mut big_json,
        CONTENT_TYPE,
        "application/json; charset=utf-8",
    );
    assert_eq!(
        plugin.evaluate(&big_json),
        BodyLimitDecision::Reject {
            limit_bytes: 8,
            observed_bytes: 10,
        }
    );
    let mut upload_req: Request = Request::default();
    upload_req
        .set_path("/upload/avatar".to_owned())
        .set_body(vec![b'z'; 50]);
    assert_eq!(
        plugin.evaluate(&upload_req),
        BodyLimitDecision::Allow { limit_bytes: 64 }
    );
    let mut huge_unlimited: Request = Request::default();
    huge_unlimited
        .set_path("/upload/unlimited/video".to_owned())
        .set_body(vec![b'v'; 200]);
    assert_eq!(
        plugin.evaluate(&huge_unlimited),
        BodyLimitDecision::Allow { limit_bytes: 0 }
    );
    let mut spoofed_cl: Request = Request::default();
    spoofed_cl.set_path("/api/items".to_owned());
    put_req_header(&mut spoofed_cl, CONTENT_LENGTH, "1024");
    assert_eq!(
        plugin.evaluate(&spoofed_cl),
        BodyLimitDecision::Reject {
            limit_bytes: 16,
            observed_bytes: 1024,
        }
    );
    let wire: String = String::from_utf8(plugin.get_prebuilt_reject_wire().to_vec()).unwrap();
    assert!(wire.starts_with("HTTP/1.1 413"));
}
