use super::*;

#[test]
fn test_problem_details_normalization_and_builder() {
    let plugin: ProblemDetailsPlugin = ProblemDetailsPlugin::new(
        ProblemDetailsConfig::default().with_type_base_uri("https://api.example.com/errors"),
    );
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body("ok");
    assert!(!plugin.normalize_context(&mut ok_ctx));
    let mut err_ctx: Context = Context::default();
    err_ctx.get_mut_request().set_path("/orders/99".to_owned());
    err_ctx
        .get_mut_response()
        .set_status_code(404)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("order not found");
    assert!(plugin.normalize_context(&mut err_ctx));
    let parsed: ProblemDetails = from_slice(err_ctx.get_response().get_body()).unwrap();
    assert_eq!(parsed.get_status(), 404);
    assert_eq!(parsed.get_title(), "Not Found");
    assert_eq!(
        parsed.get_problem_type(),
        "https://api.example.com/errors/404"
    );
    assert_eq!(parsed.try_get_detail().as_deref(), Some("order not found"));
    assert_eq!(parsed.try_get_instance().as_deref(), Some("/orders/99"));
    let mut s500_ctx: Context = Context::default();
    s500_ctx.get_mut_request().set_path("/pay".to_owned());
    s500_ctx
        .get_mut_response()
        .set_status_code(500)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("postgres password leak");
    assert!(plugin.normalize_context(&mut s500_ctx));
    let parsed500: ProblemDetails = from_slice(s500_ctx.get_response().get_body()).unwrap();
    assert!(parsed500.try_get_detail().is_none());
    let custom: ProblemDetails = ProblemDetails::from_status(HttpStatus::UnprocessableEntity)
        .with_detail("validation failed")
        .with_extension("field", json!("email"));
    let mut custom_ctx: Context = Context::default();
    custom_ctx.get_mut_request().set_path("/signup".to_owned());
    custom.apply(&mut custom_ctx);
    assert_eq!(custom_ctx.get_response().get_status_code(), 422);
}
