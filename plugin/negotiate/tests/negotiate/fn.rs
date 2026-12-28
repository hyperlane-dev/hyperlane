use super::*;

fn test_server() -> Server {
    let mut server: Server = Server::default();
    server
        .route::<LargeRoute>(LARGE_PATH)
        .route::<SmallRoute>(SMALL_PATH)
        .route::<CodedRoute>(CODED_PATH)
        .route::<StreamRoute>(STREAM_PATH)
        .route::<NoContentRoute>(NO_CONTENT_PATH)
        .route::<VaryRoute>(VARY_PATH)
        .route::<ValidatedRoute>(VALIDATED_PATH)
        .response_middleware::<CompressMiddleware>()
        .response_middleware::<ConditionalMiddleware>()
        .response_middleware::<SenderMiddleware>();
    server
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let mut attempt: usize = 1;
    loop {
        let listener: TcpListener = TcpListener::bind((LOOPBACK, 0))
            .map_err(|error: io::Error| format!("loopback port must be reservable: {error}"))?;
        let port: u16 = listener
            .local_addr()
            .map_err(|error: io::Error| format!("listener must have an address: {error}"))?
            .port();
        let mut config: ServerConfig = ServerConfig::default();
        config
            .set_address(format!("{LOOPBACK}:{port}"))
            .set_protocol(ServerProtocol::Http1);
        server.server_config(config);
        drop(listener);
        match server.run().await {
            Ok(control) => return Ok((control, port)),
            Err(error)
                if attempt < BIND_ATTEMPTS && matches!(error.as_ref(), ServerError::TcpBind(_)) =>
            {
                attempt += 1;
            }
            Err(error) => return Err(format!("HTTP/1.1 server must start: {error}")),
        }
    }
}

async fn exchange(server: &mut Server, request: &str) -> Result<Vec<u8>, String> {
    let (control, port): (ServerControlHook, u16) = timeout(WIRE_TIMEOUT, start_server(server))
        .await
        .map_err(|_: Elapsed| "server startup must finish".to_owned())??;
    let result: Result<io::Result<Vec<u8>>, Elapsed> = timeout(WIRE_TIMEOUT, async {
        let mut stream: TcpStream = TcpStream::connect((LOOPBACK, port)).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut response: Vec<u8> = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok(response)
    })
    .await;
    timeout(WIRE_TIMEOUT, async {
        control.shutdown().await;
        control.wait().await;
    })
    .await
    .map_err(|_: Elapsed| "server shutdown must finish".to_owned())?;
    result
        .map_err(|_: Elapsed| "exchange must reach EOF".to_owned())?
        .map_err(|error: io::Error| format!("exchange must succeed: {error}"))
}

fn get_request(path: &str, fields: &str) -> String {
    format!("GET {path} {HTTP_ONE}\r\nHost: {LOOPBACK}\r\n{fields}Connection: close\r\n\r\n")
}

fn method_request(method: &str, path: &str, fields: &str) -> String {
    format!("{method} {path} {HTTP_ONE}\r\nHost: {LOOPBACK}\r\n{fields}Connection: close\r\n\r\n")
}

fn response_status(wire: &[u8]) -> Result<usize, String> {
    let (head, _): (&[u8], &[u8]) = split_wire(wire)?;
    let text: &str =
        from_utf8(head).map_err(|error: Utf8Error| format!("head must be text: {error}"))?;
    let line: &str = text.split(HTTP_BR).next().unwrap_or_default();
    let code: &str = line.split(' ').nth(1).unwrap_or_default();
    code.parse::<usize>()
        .map_err(|error: ParseIntError| format!("status must be a number: {error}"))
}

fn split_wire(wire: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let separator: &[u8] = HTTP_DOUBLE_BR.as_bytes();
    let index: usize = wire
        .windows(separator.len())
        .position(|window: &[u8]| window == separator)
        .ok_or_else(|| "response must carry a header block".to_owned())?;
    Ok((&wire[..index], &wire[index + separator.len()..]))
}

fn header_lines(head: &[u8]) -> Result<Vec<(&str, &str)>, String> {
    let text: &str =
        from_utf8(head).map_err(|error: Utf8Error| format!("head must be text: {error}"))?;
    let mut lines: Vec<(&str, &str)> = Vec::new();
    for line in text.split(HTTP_BR).skip(1) {
        if let Some((name, value)) = line.split_once(COLON) {
            lines.push((name.trim(), value.trim()));
        }
    }
    Ok(lines)
}

fn header_value<'a>(lines: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    lines
        .iter()
        .find(|(key, _): &&(&str, &str)| key.eq_ignore_ascii_case(name))
        .map(|(_, value): &(&str, &str)| *value)
}

fn header_count(lines: &[(&str, &str)], name: &str) -> usize {
    lines
        .iter()
        .filter(|(key, _): &&(&str, &str)| key.eq_ignore_ascii_case(name))
        .count()
}

fn assert_coding(wire: &[u8], token: &str) -> Result<Vec<u8>, String> {
    let (head, body): (&[u8], &[u8]) = split_wire(wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    let coding: Option<&str> = header_value(&lines, CONTENT_ENCODING);
    if coding != Some(token) {
        return Err(format!("response must declare {token}, got {coding:?}"));
    }
    let vary: Option<&str> = header_value(&lines, VARY);
    if vary != Some(VARY_ACCEPT_ENCODING) {
        return Err(format!("response must vary on the coding, got {vary:?}"));
    }
    let length: Option<&str> = header_value(&lines, CONTENT_LENGTH);
    if length != Some(body.len().to_string().as_str()) {
        return Err(format!(
            "response must advertise the coded length, got {length:?} for {}",
            body.len()
        ));
    }
    Ok(body.to_vec())
}

fn assert_header(wire: &[u8], name: &str, value: &str) -> Result<(), String> {
    let (head, _): (&[u8], &[u8]) = split_wire(wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    let found: Option<&str> = header_value(&lines, name);
    if found != Some(value) {
        return Err(format!(
            "response must declare {name} {value}, got {found:?}"
        ));
    }
    Ok(())
}

fn assert_plain(wire: &[u8]) -> Result<Vec<u8>, String> {
    let (head, body): (&[u8], &[u8]) = split_wire(wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    if header_value(&lines, CONTENT_ENCODING).is_some() {
        return Err("response must declare no content coding".to_owned());
    }
    if header_value(&lines, VARY).is_some() {
        return Err("response must declare no variance".to_owned());
    }
    Ok(body.to_vec())
}

#[tokio::test]
async fn answers_gzip_when_the_client_accepts_it() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let body: Vec<u8> = assert_coding(&wire, GZIP_TOKEN)?;
    if body.len() < 2 || body[..2] != GZIP_MAGIC {
        return Err(format!("body must be a gzip stream, got {body:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn answers_brotli_when_the_client_accepts_it() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {BROTLI_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_coding(&wire, BROTLI_TOKEN)?;
    Ok(())
}

#[tokio::test]
async fn answers_deflate_when_only_deflate_is_accepted() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {DEFLATE_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_coding(&wire, DEFLATE_TOKEN)?;
    Ok(())
}

#[tokio::test]
async fn answers_the_coding_the_client_prefers() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {PREFER_BROTLI}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_coding(&wire, BROTLI_TOKEN)?;
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {PREFER_GZIP}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_coding(&wire, GZIP_TOKEN)?;
    Ok(())
}

#[tokio::test]
async fn skips_a_body_below_the_threshold() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(SMALL_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let body: Vec<u8> = assert_plain(&wire)?;
    if body != SMALL_BODY.as_bytes() {
        return Err(format!("small body must be sent as it is, got {body:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn skips_a_response_that_already_declares_a_coding() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(CODED_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    assert_header(&wire, CONTENT_ENCODING, BROTLI_TOKEN)?;
    Ok(())
}

#[tokio::test]
async fn skips_an_event_stream() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(STREAM_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let body: Vec<u8> = assert_plain(&wire)?;
    if body != BODY_UNIT.repeat(BODY_REPEATS).as_bytes() {
        return Err("event stream must be sent as it is".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn skips_a_bodyless_status() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(
        NO_CONTENT_PATH,
        &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"),
    );
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_plain(&wire)?;
    Ok(())
}

#[tokio::test]
async fn ignores_an_absent_field() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, "");
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let body: Vec<u8> = assert_plain(&wire)?;
    if body != BODY_UNIT.repeat(BODY_REPEATS).as_bytes() {
        return Err("body must be sent as it is".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn ignores_a_coding_the_crate_does_not_implement() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(
        LARGE_PATH,
        &format!("Accept-Encoding: {UNSUPPORTED_TOKEN}\r\n"),
    );
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_plain(&wire)?;
    Ok(())
}

#[tokio::test]
async fn ignores_a_coding_the_client_refuses() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {REFUSED_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let _: Vec<u8> = assert_plain(&wire)?;
    Ok(())
}

#[tokio::test]
async fn answers_a_head_request_without_a_length() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = format!(
        "HEAD {LARGE_PATH} {HTTP_ONE}\r\nHost: {LOOPBACK}\r\nAccept-Encoding: {GZIP_TOKEN}\r\nConnection: close\r\n\r\n"
    );
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let (head, body): (&[u8], &[u8]) = split_wire(&wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    let coding: Option<&str> = header_value(&lines, CONTENT_ENCODING);
    if coding != Some(GZIP_TOKEN) {
        return Err(format!("head must declare the coding, got {coding:?}"));
    }
    if header_value(&lines, CONTENT_LENGTH).is_some() {
        return Err("head of a coded body must advertise no length".to_owned());
    }
    if !body.is_empty() {
        return Err("head must send no body".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn extends_a_variance_the_response_already_declares() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(VARY_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let (head, _): (&[u8], &[u8]) = split_wire(&wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    if header_count(&lines, VARY) != 2 {
        return Err(format!(
            "response must carry both variances, got {:?}",
            lines
                .iter()
                .filter(|(key, _): &&(&str, &str)| key.eq_ignore_ascii_case(VARY))
                .collect::<Vec<_>>()
        ));
    }
    let values: Vec<&str> = lines
        .iter()
        .filter(|(key, _): &&(&str, &str)| key.eq_ignore_ascii_case(VARY))
        .map(|(_, value): &(&str, &str)| *value)
        .collect();
    if !values.contains(&EXISTING_VARY) || !values.contains(&VARY_ACCEPT_ENCODING) {
        return Err(format!("response must keep both variances, got {values:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn installs_a_configuration_once() -> Result<(), String> {
    assert!(CompressMiddleware::get().is_none());
    let mut cfg_mut: CompressConfig = CompressConfig::new(128);
    let _: &mut CompressConfig = cfg_mut.set_min_length(512);
    assert_eq!(cfg_mut.get_min_length(), 512);
    let cfg_with: CompressConfig = cfg_mut.with_min_length(DEFAULT_MIN_LENGTH);
    assert_eq!(cfg_with.get_min_length(), DEFAULT_MIN_LENGTH);
    let first: Result<(), String> = CompressMiddleware::init(cfg_with);
    if first.is_err() {
        return Err("the first configuration must be accepted".to_owned());
    }
    assert_eq!(
        CompressMiddleware::get().map(CompressConfig::get_min_length),
        Some(DEFAULT_MIN_LENGTH)
    );
    let second: Result<(), String> = CompressMiddleware::init(cfg_with);
    if second.is_ok() {
        return Err("a second configuration must be refused".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn configures_the_body_length_threshold() {
    let default: CompressConfig = CompressConfig::default();
    assert_eq!(default.get_min_length(), DEFAULT_MIN_LENGTH);
    let custom: CompressConfig = CompressConfig::new(4_096);
    assert_eq!(custom.get_min_length(), 4_096);
}

#[tokio::test]
async fn answers_304_when_the_validator_matches() -> Result<(), String> {
    let mut server: Server = test_server();
    let first: String = get_request(LARGE_PATH, "");
    let wire: Vec<u8> = exchange(&mut server, &first).await?;
    let (head, _): (&[u8], &[u8]) = split_wire(&wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    let etag: &str = match header_value(&lines, ETAG) {
        Some(etag) => etag,
        None => return Err("response must declare a validator".to_owned()),
    };
    let second: String = get_request(LARGE_PATH, &format!("If-None-Match: {etag}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &second).await?;
    if response_status(&wire)? != HttpStatus::NotModified.code() {
        return Err("a matching validator must answer 304".to_owned());
    }
    let (head, body): (&[u8], &[u8]) = split_wire(&wire)?;
    if !body.is_empty() {
        return Err("a 304 must carry no body".to_owned());
    }
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    if header_value(&lines, ETAG) != Some(etag) {
        return Err("a 304 must keep the validator".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn answers_200_when_the_validator_does_not_match() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, &format!("If-None-Match: {APP_VALIDATOR}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    if response_status(&wire)? != HttpStatus::Ok.code() {
        return Err("a validator that does not match must answer 200".to_owned());
    }
    let body: Vec<u8> = assert_plain(&wire)?;
    if body != BODY_UNIT.repeat(BODY_REPEATS).as_bytes() {
        return Err("the body must be sent as it is".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn computes_the_same_validator_for_the_same_body() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(LARGE_PATH, "");
    let first: Vec<u8> = exchange(&mut server, &request).await?;
    let second: Vec<u8> = exchange(&mut server, &request).await?;
    let (first_head, _): (&[u8], &[u8]) = split_wire(&first)?;
    let (second_head, _): (&[u8], &[u8]) = split_wire(&second)?;
    let first_lines: Vec<(&str, &str)> = header_lines(first_head)?;
    let second_lines: Vec<(&str, &str)> = header_lines(second_head)?;
    let first_tag: Option<&str> = header_value(&first_lines, ETAG);
    let second_tag: Option<&str> = header_value(&second_lines, ETAG);
    if first_tag.is_none() || first_tag != second_tag {
        return Err(format!(
            "the same body must carry the same validator, got {first_tag:?} and {second_tag:?}"
        ));
    }
    Ok(())
}

#[tokio::test]
async fn keeps_a_validator_the_application_declared() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(VALIDATED_PATH, "");
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    assert_header(&wire, ETAG, APP_VALIDATOR)?;
    let request: String = get_request(
        VALIDATED_PATH,
        &format!("If-None-Match: {APP_VALIDATOR}\r\n"),
    );
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    if response_status(&wire)? != HttpStatus::NotModified.code() {
        return Err("a matching application validator must answer 304".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn ignores_an_unsafe_method() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = method_request(
        "POST",
        LARGE_PATH,
        &format!("If-None-Match: {APP_VALIDATOR}\r\n"),
    );
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    if response_status(&wire)? != HttpStatus::Ok.code() {
        return Err("an unsafe method must reach the handler".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn skips_a_validator_for_a_bodyless_status() -> Result<(), String> {
    let mut server: Server = test_server();
    let request: String = get_request(NO_CONTENT_PATH, "");
    let wire: Vec<u8> = exchange(&mut server, &request).await?;
    let (head, _): (&[u8], &[u8]) = split_wire(&wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    if header_value(&lines, ETAG).is_some() {
        return Err("a bodyless status must carry no validator".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn keeps_the_variance_when_the_validator_matches() -> Result<(), String> {
    let mut server: Server = test_server();
    let first: String = get_request(LARGE_PATH, &format!("Accept-Encoding: {GZIP_TOKEN}\r\n"));
    let wire: Vec<u8> = exchange(&mut server, &first).await?;
    let (head, _): (&[u8], &[u8]) = split_wire(&wire)?;
    let lines: Vec<(&str, &str)> = header_lines(head)?;
    let etag: &str = match header_value(&lines, ETAG) {
        Some(etag) => etag,
        None => return Err("response must declare a validator".to_owned()),
    };
    let second: String = get_request(
        LARGE_PATH,
        &format!("Accept-Encoding: {GZIP_TOKEN}\r\nIf-None-Match: {etag}\r\n"),
    );
    let wire: Vec<u8> = exchange(&mut server, &second).await?;
    if response_status(&wire)? != HttpStatus::NotModified.code() {
        return Err("a matching validator must answer 304".to_owned());
    }
    assert_header(&wire, VARY, VARY_ACCEPT_ENCODING)?;
    Ok(())
}

#[tokio::test]
async fn test_security_conditional_never_turns_error_status_into_304_and_honors_no_transform() {
    let listener: tokio::net::TcpListener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut err_ctx: Context = Context::default();
    err_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from(["*".to_owned()]));
    err_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code())
        .set_body("error-body");
    let cond: ConditionalMiddleware = ConditionalMiddleware::new(&mut stream, &mut err_ctx).await;
    let _: Status = cond.handle(&mut stream, &mut err_ctx).await;
    assert_eq!(
        err_ctx.get_response().get_status_code(),
        HttpStatus::InternalServerError.code()
    );
    let mut nt_ctx: Context = Context::default();
    nt_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            ACCEPT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
    nt_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(CACHE_CONTROL, "public, no-transform")
        .set_body("x".repeat(4096));
    let comp: CompressMiddleware = CompressMiddleware::new(&mut stream, &mut nt_ctx).await;
    let _: Status = comp.handle(&mut stream, &mut nt_ctx).await;
    assert!(!nt_ctx.get_response().has_header(CONTENT_ENCODING));
}

#[test]
fn test_xxhash3_64_oneshot_matches_streaming_across_boundaries() {
    let lengths: [usize; 18] = [
        0, 1, 16, 128, 129, 136, 160, 239, 240, 241, 256, 512, 1023, 1024, 1025, 2048, 4096, 8192,
    ];
    for len in lengths {
        let mut data: Vec<u8> = Vec::with_capacity(len);
        for idx in 0..len {
            data.push(((idx.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8);
        }
        let mut streaming: XxHash3_64 = XxHash3_64::default();
        streaming.write(&data);
        let expected: u64 = streaming.finish();
        let actual: u64 = xxhash3_64_oneshot(&data);
        assert_eq!(actual, expected);
    }
}

#[test]
fn test_matches_if_none_match_fast_matches_request_on_malformed_etags_and_ows() {
    let malformed_etags: [&str; 5] = [
        "",
        "not-quoted",
        "\"unclosed",
        "\"bad\nquote\"",
        "\"a\" \"b\"",
    ];
    let headers: [&str; 4] = ["*", "not-quoted", "\r*\n", "\"a\" \"b\""];
    for etag in malformed_etags {
        for hdr in headers {
            let mut req: Request = Request::default();
            req.get_mut_headers()
                .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([hdr.to_owned()]));
            assert_eq!(
                matches_if_none_match_fast(&req, etag),
                req.matches_if_none_match(etag)
            );
        }
    }
    let mut valid_req: Request = Request::default();
    valid_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["\n\"abc\"".to_owned()]),
    );
    assert_eq!(
        matches_if_none_match_fast(&valid_req, "\"abc\""),
        valid_req.matches_if_none_match("\"abc\"")
    );
}

#[test]
fn test_negotiate_headers_accept_encoding_entity_tag_and_etag_matching() {
    assert!(has_no_body(100));
    assert!(has_no_body(204));
    assert!(has_no_body(205));
    assert!(has_no_body(304));
    assert!(!has_no_body(200));
    let mut empty_resp: Response = Response::default();
    assert_eq!(
        inspect_response_for_compress(&empty_resp),
        COMPRESS_STATE_SET_VARY
    );
    empty_resp.set_header("x-len-16-header!", "1");
    empty_resp.set_header("x-len-13-hdr!", "1");
    empty_resp.set_header("x-len-12-hdr", "1");
    empty_resp.set_header("date", "Mon");
    empty_resp.set_header(CACHE_CONTROL, "public, max-age=60");
    empty_resp.set_header(CONTENT_TYPE, "text/plain; charset=utf-8");
    empty_resp.set_header("x-extra", "val");
    assert_eq!(
        inspect_response_for_compress(&empty_resp),
        COMPRESS_STATE_SET_VARY
    );
    let mut vary_star_resp: Response = Response::default();
    vary_star_resp.set_header(VARY, "*");
    assert_eq!(
        inspect_response_for_compress(&vary_star_resp),
        COMPRESS_STATE_VARY_OK
    );
    let mut vary_dup_resp: Response = Response::default();
    vary_dup_resp.get_mut_headers().insert(
        "vary".to_owned(),
        VecDeque::from(["Accept-Encoding".to_owned()]),
    );
    vary_dup_resp.get_mut_headers().insert(
        "VARY".to_owned(),
        VecDeque::from(["Accept-Encoding".to_owned()]),
    );
    assert_eq!(
        inspect_response_for_compress(&vary_dup_resp),
        COMPRESS_STATE_VARY_OK
    );
    let mut vary_other_resp: Response = Response::default();
    vary_other_resp.set_header(VARY, "Origin");
    assert_eq!(
        inspect_response_for_compress(&vary_other_resp),
        COMPRESS_STATE_ADD_VARY
    );
    assert_eq!(parse_accept_encoding_fast(" \t*\t "), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("a"), None);
    assert_eq!(parse_accept_encoding_fast("xx"), None);
    assert_eq!(parse_accept_encoding_fast("xxxx"), None);
    assert_eq!(parse_accept_encoding_fast("xxxxxxx"), None);
    assert_eq!(parse_accept_encoding_fast("a, xx, br"), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("x-gzip"), Some(Compress::Gzip));
    assert_eq!(parse_accept_encoding_fast("abcdef"), None);
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        parse_accept_encoding_fast("identity, deflate"),
        Some(Compress::Deflate)
    );
    assert_eq!(parse_accept_encoding_fast("abcdefg, xxxx"), None);
    assert_eq!(parse_accept_encoding_values(&VecDeque::new()), None);
    let multi_fast_br: VecDeque<String> = VecDeque::from(["gzip".to_owned(), "br".to_owned()]);
    assert_eq!(
        parse_accept_encoding_values(&multi_fast_br),
        Some(Compress::Br)
    );
    let multi_fast_deflate: VecDeque<String> =
        VecDeque::from(["identity".to_owned(), "deflate".to_owned()]);
    assert_eq!(
        parse_accept_encoding_values(&multi_fast_deflate),
        Some(Compress::Deflate)
    );
    let multi_q_stack: VecDeque<String> =
        VecDeque::from(["gzip;q=0.5".to_owned(), "br;q=0.9".to_owned()]);
    assert_eq!(
        parse_accept_encoding_values(&multi_q_stack),
        Some(Compress::Br)
    );
    let long_seg: String = format!("identity;q=0.1, {}", "zz, ".repeat(80));
    let multi_q_heap: VecDeque<String> = VecDeque::from([long_seg, "gzip;q=0.8".to_owned()]);
    assert_eq!(
        parse_accept_encoding_values(&multi_q_heap),
        Some(Compress::Gzip)
    );
    let strong_a: EntityTag = EntityTag::strong(b"hello");
    let strong_b: EntityTag = EntityTag::strong(b"hello");
    let strong_c: EntityTag = EntityTag::strong(b"world");
    let weak_a: EntityTag = EntityTag::weak(b"hello");
    assert!(!strong_a.is_weak());
    assert!(weak_a.is_weak());
    assert_eq!(strong_a.opaque_tag(), weak_a.opaque_tag());
    assert!(strong_a.weak_eq(&weak_a));
    assert!(strong_a.strong_eq(&strong_b));
    assert!(!strong_a.strong_eq(&strong_c));
    assert!(!strong_a.strong_eq(&weak_a));
    assert!(!weak_a.strong_eq(&strong_a));
    assert_eq!(
        format!("{strong_a:?}"),
        format!("EntityTag({:?})", strong_a.as_str())
    );
    assert_eq!(strong_a, strong_b);
    assert_ne!(strong_a, weak_a);
    let empty_req: Request = Request::default();
    assert!(!matches_if_none_match_fast(&empty_req, "\"abc\""));
    let mut no_inm_req: Request = Request::default();
    no_inm_req
        .get_mut_headers()
        .insert("host".to_owned(), VecDeque::from(["localhost".to_owned()]));
    assert!(!matches_if_none_match_fast(&no_inm_req, "\"abc\""));
    let mut del_etag_req: Request = Request::default();
    del_etag_req
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from(["*".to_owned()]));
    assert!(!matches_if_none_match_fast(&del_etag_req, "\"a\x7fb\""));
    assert!(matches_if_none_match_fast(&del_etag_req, "\"abc\""));
    let mut ows_empty_req: Request = Request::default();
    ows_empty_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from([" \t ".to_owned()]),
    );
    assert!(!matches_if_none_match_fast(&ows_empty_req, "\"abc\""));
    let mut comma_inm_req: Request = Request::default();
    comma_inm_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["\"x\", \"abc\"".to_owned()]),
    );
    assert!(matches_if_none_match_fast(&comma_inm_req, "\"abc\""));
    let mut multi_inm_req: Request = Request::default();
    multi_inm_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["\"x\"".to_owned(), "\"abc\"".to_owned()]),
    );
    assert!(matches_if_none_match_fast(&multi_inm_req, "\"abc\""));
    let mut unclosed_inm_req: Request = Request::default();
    unclosed_inm_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["\"unclosed".to_owned()]),
    );
    assert!(!matches_if_none_match_fast(&unclosed_inm_req, "\"abc\""));
    let mut weak_inm_req: Request = Request::default();
    weak_inm_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["W/\"abc\"".to_owned()]),
    );
    assert!(matches_if_none_match_fast(&weak_inm_req, "\"abc\""));
}

#[tokio::test]
async fn test_negotiate_direct_hook_edge_cases() {
    let listener: tokio::net::TcpListener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut empty_hdr_ctx: Context = Context::default();
    empty_hdr_ctx.get_mut_request().set_method(Method::Get);
    empty_hdr_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("x".repeat(512));
    assert_eq!(
        CompressMiddleware::try_handle_sync(&mut stream, &mut empty_hdr_ctx),
        Some(Status::Continue)
    );
    assert!(!empty_hdr_ctx.get_response().has_header(CONTENT_ENCODING));
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut empty_hdr_ctx),
        Some(Status::Continue)
    );
    assert!(empty_hdr_ctx.get_response().has_header(ETAG));
    let mut vary_ok_ctx: Context = Context::default();
    vary_ok_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            ACCEPT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
    vary_ok_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(VARY, VARY_ACCEPT_ENCODING)
        .set_body("x".repeat(512));
    assert_eq!(
        CompressMiddleware::try_handle_sync(&mut stream, &mut vary_ok_ctx),
        Some(Status::Continue)
    );
    assert!(vary_ok_ctx.get_response().has_header(CONTENT_ENCODING));
    let mut upper_etag_ctx: Context = Context::default();
    upper_etag_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            IF_NONE_MATCH.to_owned(),
            VecDeque::from(["\"upper\"".to_owned()]),
        );
    upper_etag_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header("date", "Mon")
        .set_body("body");
    upper_etag_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("ETag".to_owned(), VecDeque::from(["\"upper\"".to_owned()]));
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut upper_etag_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        upper_etag_ctx.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    assert!(is_valid_strong_etag(b"\"0123456789abcdef0123\""));
    assert!(!is_valid_strong_etag(b"\"0123456789abcde\x1f0123\""));
    assert!(!is_valid_strong_etag(b"\"0123456789abcdef\"bad\""));
    for sample_len in [20usize, 40usize, 80usize, 110usize] {
        let payload: Vec<u8> = vec![b'a'; sample_len];
        let tag_a: EntityTag = EntityTag::strong(&payload);
        let tag_b: EntityTag = EntityTag::strong(&payload);
        assert_eq!(tag_a, tag_b);
    }
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate, br"),
        Some(Compress::Br)
    );
    assert_eq!(
        parse_accept_encoding_fast("br, gzip, deflate"),
        Some(Compress::Br)
    );
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate, br, zstd"),
        Some(Compress::Br)
    );
    assert_eq!(parse_accept_encoding_fast("12345678901234567"), None);
    assert_eq!(parse_accept_encoding_fast("12345678901234567890123"), None);
    assert_eq!(
        parse_accept_encoding_fast("gzip, abcdefg"),
        Some(Compress::Gzip)
    );
    let mut same_len_req: Request = Request::default();
    let same_len_inm: String = "z".repeat(IF_NONE_MATCH.len());
    same_len_req
        .get_mut_headers()
        .insert(same_len_inm, VecDeque::from(["*".to_owned()]));
    assert!(!matches_if_none_match_fast(&same_len_req, "\"abc\""));
    let mut large_inm_req: Request = Request::default();
    for i in 0..20usize {
        large_inm_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    large_inm_req.get_mut_headers().insert(
        IF_NONE_MATCH.to_owned(),
        VecDeque::from(["\"abc\"".to_owned()]),
    );
    assert!(matches_if_none_match_fast(&large_inm_req, "\"abc\""));
    let mut exact_inm_ctx: Context = Context::default();
    exact_inm_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            IF_NONE_MATCH.to_owned(),
            VecDeque::from([EntityTag::strong(b"hello-world").as_str().to_owned()]),
        );
    exact_inm_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("hello-world");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut exact_inm_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        exact_inm_ctx.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    let mut ows_inm_ctx: Context = Context::default();
    let padded_tag: String = format!(" {} ", EntityTag::strong(b"hello-world").as_str());
    ows_inm_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([padded_tag]));
    ows_inm_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("hello-world");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut ows_inm_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ows_inm_ctx.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    let mut wild_inm_ctx: Context = Context::default();
    wild_inm_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from(["*".to_owned()]));
    wild_inm_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("hello-world");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut wild_inm_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        wild_inm_ctx.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    let mut large_resp_exact_ctx: Context = Context::default();
    large_resp_exact_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            IF_NONE_MATCH.to_owned(),
            VecDeque::from(["\"l1\"".to_owned()]),
        );
    for i in 0..20usize {
        large_resp_exact_ctx
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    large_resp_exact_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(ETAG, "\"l1\"")
        .set_body("body");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut large_resp_exact_ctx),
        Some(Status::Continue)
    );
    let mut large_resp_mixed_ctx: Context = Context::default();
    large_resp_mixed_ctx
        .get_mut_request()
        .set_method(Method::Get);
    for i in 0..20usize {
        large_resp_mixed_ctx
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    large_resp_mixed_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("xtag".to_owned(), VecDeque::from(["1".to_owned()]));
    large_resp_mixed_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("ETag".to_owned(), VecDeque::from(["\"l2\"".to_owned()]));
    large_resp_mixed_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("body");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut large_resp_mixed_ctx),
        Some(Status::Continue)
    );
    let mut large_resp_none_ctx: Context = Context::default();
    large_resp_none_ctx
        .get_mut_request()
        .set_method(Method::Get);
    for i in 0..20usize {
        large_resp_none_ctx
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    large_resp_none_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body("body");
    assert_eq!(
        ConditionalMiddleware::try_handle_sync(&mut stream, &mut large_resp_none_ctx),
        Some(Status::Continue)
    );
    assert_eq!(parse_accept_encoding_fast("gzip, br"), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("br, gzip"), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("identity"), None);
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate, br"),
        Some(Compress::Br)
    );
    assert_eq!(
        parse_accept_encoding_fast("br, gzip, deflate"),
        Some(Compress::Br)
    );
    assert_eq!(
        parse_accept_encoding_fast("gzip, deflate, br, zstd"),
        Some(Compress::Br)
    );
    assert_eq!(parse_accept_encoding_fast("foo, bar"), None);
    assert_eq!(parse_accept_encoding_fast("foo, bar, baz"), None);
    assert_eq!(parse_accept_encoding_fast("aaaaaaaaaaaaaaaab"), None);
    assert_eq!(parse_accept_encoding_fast("aaaaaaaaaaaaaaaaaaaaaab"), None);
    assert_eq!(parse_accept_encoding_fast("deflate, *"), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("zstd, br"), Some(Compress::Br));
    assert_eq!(parse_accept_encoding_fast("bx, gzip"), Some(Compress::Gzip));
    let mut resp_extra: Response = Response::default();
    resp_extra.get_mut_headers().insert(
        CACHE_CONTROL.to_owned(),
        VecDeque::from(["public".to_owned()]),
    );
    resp_extra.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from([
            "text/html".to_owned(),
            "application/json; charset=utf-8".to_owned(),
        ]),
    );
    resp_extra.get_mut_headers().insert(
        VARY.to_owned(),
        VecDeque::from(["Accept-Language, Accept-Encoding".to_owned()]),
    );
    assert_eq!(
        inspect_response_for_compress(&resp_extra),
        COMPRESS_STATE_VARY_OK
    );
}
