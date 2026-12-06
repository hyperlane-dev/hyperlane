use super::*;

impl ServerHook for PathEchoRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let orig: String = ctx
            .try_get_attribute::<String, _>(ATTR_ORIGINAL_PATH)
            .unwrap_or_else(|| "none".to_owned());
        let body: String = format!("path={}|orig={orig}", ctx.get_request().get_path());
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(body.into_bytes());
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

impl ServerHook for QueryProbeRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let qlen: usize = query_suffix_len_from_ctx(ctx, true, false);
        let cloned: String = clone_with_query_from_ctx("/dest", ctx, true, false);
        let mut appended: String = "/dest".to_owned();
        append_query_from_ctx(&mut appended, ctx, true, false);
        let has_q: bool = has_query_to_append(ctx, true, false);
        let mut big_buf: [u8; 128] = [0u8; 128];
        let written: Option<usize> = write_query_bytes_from_ctx(&mut big_buf, 0, ctx, true, false);
        let mut tiny_buf: [u8; 2] = [0u8; 2];
        let overflow: Option<usize> =
            write_query_bytes_from_ctx(&mut tiny_buf, 0, ctx, true, false);
        let body: String = format!(
            "qlen={qlen}|cloned={cloned}|appended={appended}|has={has_q}|ok={}|ovf={}",
            written.is_some(),
            overflow.is_none()
        );
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(body.into_bytes());
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}
