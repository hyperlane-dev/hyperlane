use super::*;

#[test]
fn server_error() {
    let tcp_bind_error: ServerError = ServerError::TcpBind("address in use".to_string());
    let new_tcp_bind_error: ServerError = ServerError::TcpBind("address in use".to_string());
    assert_eq!(tcp_bind_error, new_tcp_bind_error);
    let unknown_error: ServerError = ServerError::Unknown("something went wrong".to_string());
    let new_unknown_error: ServerError = ServerError::Unknown("something went wrong".to_string());
    assert_eq!(unknown_error, new_unknown_error);
    let request: Request = Request::default();
    let invalid_http_request_error: ServerError = ServerError::InvalidHttpRequest(request.clone());
    let new_invalid_http_request_error: ServerError = ServerError::InvalidHttpRequest(request);
    assert_eq!(invalid_http_request_error, new_invalid_http_request_error);
    let other_error: ServerError = ServerError::Other("other error".to_string());
    let new_other_error: ServerError = ServerError::Other("other error".to_string());
    assert_eq!(other_error, new_other_error);
    let tls_error: ServerError = ServerError::Tls("tls".to_owned());
    let missing_tls: ServerError = ServerError::MissingTlsForHttp3;
    let http_read: ServerError = ServerError::HttpRead("read".to_owned());
    for err in [
        tcp_bind_error,
        tls_error,
        missing_tls,
        unknown_error,
        http_read,
        invalid_http_request_error,
        other_error,
    ] {
        let dbg: String = format!("{err:?}");
        let dbg_alt: String = format!("{err:#?}");
        assert_debug_write_errors(&err);
        let disp: String = format!("{err}");
        let alt: String = format!("{err:#}");
        let wid: String = format!("{err:1}");
        let prec: String = format!("{err:.1}");
        assert!(!dbg.is_empty());
        assert!(!dbg_alt.is_empty());
        assert!(!disp.is_empty());
        assert!(!alt.is_empty());
        assert!(!wid.is_empty());
        assert!(!prec.is_empty());
        let json: String = serde_json::to_string(&err).unwrap();
        let back: ServerError = serde_json::from_str(&json).unwrap();
        assert_eq!(err, back);
    }
}

#[test]
fn route_error() {
    let empty_pattern_error: RouteError = RouteError::EmptyPattern;
    assert_eq!(empty_pattern_error, RouteError::EmptyPattern);
    let duplicate_pattern_error: RouteError = RouteError::DuplicatePattern("/home".to_string());
    let new_duplicate_pattern_error: RouteError = RouteError::DuplicatePattern("/home".to_string());
    assert_eq!(duplicate_pattern_error, new_duplicate_pattern_error);
    let invalid_regex_pattern_error: RouteError = RouteError::InvalidRegexPattern("[".to_string());
    let new_invalid_regex_pattern_error: RouteError =
        RouteError::InvalidRegexPattern("[".to_string());
    assert_eq!(invalid_regex_pattern_error, new_invalid_regex_pattern_error);
    for err in [
        empty_pattern_error,
        duplicate_pattern_error,
        invalid_regex_pattern_error,
    ] {
        let dbg: String = format!("{err:?}");
        let dbg_alt: String = format!("{err:#?}");
        assert_debug_write_errors(&err);
        let disp: String = format!("{err}");
        let alt: String = format!("{err:#}");
        let wid: String = format!("{err:1}");
        let prec: String = format!("{err:.1}");
        assert!(!dbg.is_empty());
        assert!(!dbg_alt.is_empty());
        assert!(!disp.is_empty());
        assert!(!alt.is_empty());
        assert!(!wid.is_empty());
        assert!(!prec.is_empty());
        let json: String = serde_json::to_string(&err).unwrap();
        let back: RouteError = serde_json::from_str(&json).unwrap();
        assert_eq!(err, back);
    }
}
