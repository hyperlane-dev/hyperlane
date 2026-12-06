use super::*;

impl GatewayInterceptor for DefaultGatewayInterceptor {}

impl GatewayInterceptor for BlockingGatewayInterceptor {
    fn before_forward(&self, ctx: &mut Context, _target_url: &str) -> bool {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Forbidden.code())
            .set_body(&[] as &[u8]);
        false
    }
}
