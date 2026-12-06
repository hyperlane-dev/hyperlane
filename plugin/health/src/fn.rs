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
    let wire: Vec<u8> = resp.build();
    Arc::from(wire)
}

/// Builds a [`CachedHealthSnapshot`] containing pre-serialized JSON and HTTP/1.1 GET/HEAD wire buffers.
///
/// # Arguments
///
/// - `HealthReport` - Evaluated health report.
/// - `u64` - Capture timestamp in milliseconds since [`HealthRegistry::epoch`].
///
/// # Returns
///
/// - `Arc<CachedHealthSnapshot>` - Shared immutable cached snapshot.
pub(crate) fn build_cached_snapshot(
    report: HealthReport,
    captured_ms: u64,
) -> Arc<CachedHealthSnapshot> {
    let status_code: usize = if report.get_status() == HealthStatus::Down {
        HttpStatus::ServiceUnavailable.code()
    } else {
        HttpStatus::Ok.code()
    };
    let json_vec: Vec<u8> = to_vec(&report).unwrap_or_default();
    let http11_wire: Arc<[u8]> = build_health_http11_wire(status_code, &json_vec);
    let http11_head_wire: Arc<[u8]> = build_health_http11_wire(status_code, &[]);
    Arc::new(CachedHealthSnapshot {
        captured_ms,
        report,
        json_bytes: Arc::from(json_vec),
        status_code,
        http11_wire,
        http11_head_wire,
    })
}
