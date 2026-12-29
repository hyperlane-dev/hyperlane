use super::*;

#[test]
fn maps_server_protocols_and_tls_flags() {
    assert_eq!(protocol_of("http1"), Some(ServerProtocol::Http1));
    assert_eq!(protocol_of("http1-tls"), Some(ServerProtocol::Http1));
    assert_eq!(protocol_of("http2"), Some(ServerProtocol::Http2));
    assert_eq!(protocol_of("http2-tls"), Some(ServerProtocol::Http2));
    assert_eq!(protocol_of("http3"), Some(ServerProtocol::Http3));
    assert_eq!(protocol_of("unknown"), None);
    assert!(!protocol_uses_tls("http1"));
    assert!(protocol_uses_tls("http1-tls"));
    assert!(!protocol_uses_tls("http2"));
    assert!(protocol_uses_tls("http2-tls"));
    assert!(protocol_uses_tls("http3"));
    assert!(!protocol_uses_tls("unknown"));
}

#[cfg(feature = "alloc-count")]
#[test]
fn reports_allocation_counters_for_zero_and_nonzero_requests() {
    let zero_line: String = report(0);
    assert!(zero_line.contains("\"requests\":0"));
    assert!(zero_line.contains("\"allocations_per_request\":0.0"));
    assert!(zero_line.contains("\"bytes_per_request\":0.0"));
    let before: u64 = REQUESTS.load(Ordering::Relaxed);
    count_request();
    assert!(REQUESTS.load(Ordering::Relaxed) > before);
    let nonzero_line: String = report(4);
    assert!(nonzero_line.contains("\"requests\":4"));
}
