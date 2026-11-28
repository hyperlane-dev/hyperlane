use super::*;

/// Prebuilds an HTTP/1.1 wire response for a health JSON body and status code.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`200` or `503`).
/// - `&[u8]` - Serialized JSON response body.
///
/// # Returns
///
/// - `Arc<[u8]>` - Prebuilt wire bytes identical to [`Response::build`].
pub(crate) fn build_health_http11_wire(status_code: usize, json_body: &[u8]) -> Arc<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status_code)
        .set_header(CONTENT_TYPE, APPLICATION_JSON)
        .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .set_body(json_body);
    let wire: ResponseData = resp.build();
    Arc::from(wire)
}
