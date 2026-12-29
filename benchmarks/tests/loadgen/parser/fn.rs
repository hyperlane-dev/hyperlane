use super::*;

fn head(lines: &[&[u8]]) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line);
    }
    bytes
}

#[test]
fn parses_the_content_length_of_a_head() {
    let bytes: Vec<u8> = head(&[b"HTTP/1.1 200 OK\r\n", b"Content-Length: 25\r\n", b"\r\n"]);
    assert_eq!(parse_content_length(&bytes), 25);
}

#[test]
fn parses_the_content_length_in_any_case() {
    let bytes: Vec<u8> = head(&[b"HTTP/1.1 200 OK\r\n", b"content-length: 7\r\n", b"\r\n"]);
    assert_eq!(parse_content_length(&bytes), 7);
}

#[test]
fn reports_no_length_for_a_head_without_one() {
    let bytes: Vec<u8> = head(&[
        b"HTTP/1.1 200 OK\r\n",
        b"Connection: keep-alive\r\n",
        b"\r\n",
    ]);
    assert_eq!(parse_content_length(&bytes), 0);
}

#[test]
fn ignores_a_length_name_inside_another_value() {
    let bytes: Vec<u8> = head(&[
        b"HTTP/1.1 200 OK\r\n",
        b"X-Note: content-length: 99\r\n",
        b"Content-Length: 3\r\n",
        b"\r\n",
    ]);
    assert_eq!(parse_content_length(&bytes), 3);
}

#[test]
fn reports_no_length_for_a_head_with_an_empty_length() {
    let bytes: Vec<u8> = head(&[b"HTTP/1.1 200 OK\r\n", b"Content-Length: \r\n", b"\r\n"]);
    assert_eq!(parse_content_length(&bytes), 0);
}

#[test]
fn finds_a_subsequence_at_its_offset() {
    let haystack: &[u8] = b"abc\r\ndef\r\n";
    assert_eq!(find_subsequence(haystack, b"\r\n"), Some(3));
}

#[test]
fn reports_an_absent_subsequence() {
    let haystack: &[u8] = b"abc";
    assert_eq!(find_subsequence(haystack, b"\r\n"), None);
}

#[test]
fn reports_zero_for_an_empty_sample_set() {
    assert_eq!(percentile(&[], 0.5), 0);
}

#[test]
fn reports_the_only_sample() {
    assert_eq!(percentile(&[42], 0.99), 42);
}

#[test]
fn interpolates_between_two_samples() {
    assert_eq!(percentile(&[0, 100], 0.5), 50);
}

#[test]
fn reads_the_arguments() {
    let args: Vec<String> = vec![
        "--addr".to_owned(),
        "127.0.0.1:9000".to_owned(),
        "--connections".to_owned(),
        "32".to_owned(),
        "--duration".to_owned(),
        "5".to_owned(),
        "--warmup".to_owned(),
        "1".to_owned(),
    ];
    let config: Config = match Config::from_args(&args) {
        Ok(config) => config,
        Err(error) => panic!("{error}"),
    };
    assert_eq!(config.get_address(), "127.0.0.1:9000");
    assert_eq!(config.get_connections(), 32);
    assert_eq!(config.get_duration_secs(), 5);
    assert_eq!(config.get_warmup_secs(), 1);
}

#[test]
fn refuses_an_argument_without_a_value() {
    let args: Vec<String> = vec!["--addr".to_owned()];
    assert!(Config::from_args(&args).is_err());
}

#[test]
fn refuses_an_unknown_argument() {
    let args: Vec<String> = vec!["--nonsense".to_owned()];
    assert!(Config::from_args(&args).is_err());
}

#[test]
fn refuses_an_argument_with_a_bad_number() {
    let args: Vec<String> = vec!["--connections".to_owned(), "many".to_owned()];
    assert!(Config::from_args(&args).is_err());
}

#[tokio::test]
async fn excludes_warmup_requests_from_throughput() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: String = listener.local_addr().unwrap().to_string();
    let server: JoinHandle<usize> = spawn(async move {
        let (mut stream, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut buffer: [u8; REQUEST_ROOT.len()] = [0; REQUEST_ROOT.len()];
        let mut served: usize = 0;
        while stream.read_exact(&mut buffer).await.is_ok() {
            assert_eq!(&buffer, REQUEST_ROOT.as_bytes());
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nhello hyperlane benchmark",
                )
                .await
                .unwrap();
            served += 1;
        }
        served
    });
    let cases: Vec<Case> = build_cases().into_iter().take(1).collect();
    let start: Instant = Instant::now();
    let warmup_until: Instant = start + Duration::from_millis(150);
    let deadline: Instant = warmup_until + Duration::from_millis(150);
    let mut ticks: VecDeque<Instant> = VecDeque::from([
        start,
        start + Duration::from_millis(1),
        warmup_until - Duration::from_micros(1),
        warmup_until,
        warmup_until,
        warmup_until + Duration::from_micros(123),
        deadline - Duration::from_micros(456),
        deadline,
        deadline,
    ]);
    let stats: ConnStats = run_connection_with_clock(
        address,
        cases,
        Arc::new(Barrier::new(1)),
        (warmup_until, deadline),
        Protocol::Http1,
        None,
        || ticks.pop_front().unwrap(),
    )
    .await;
    assert_eq!(server.await.unwrap(), 4);
    assert!(ticks.is_empty());
    assert_eq!(stats.errors, 0);
    assert!(stats.completed > 0);
    assert_eq!(stats.completed as usize, stats.latencies_us.len());
    assert_eq!(stats.completed, 2);
    assert_eq!(stats.latencies_us, [123, 456]);
}

#[test]
fn covers_all_config_flags_and_error_cases() {
    let args: Vec<String> = vec![
        "--addr".to_owned(),
        "127.0.0.1:9100".to_owned(),
        "--protocol".to_owned(),
        "h3".to_owned(),
        "--mode".to_owned(),
        "short".to_owned(),
        "--ca".to_owned(),
        "/tmp/ca.pem".to_owned(),
        "--rate".to_owned(),
        "50".to_owned(),
        "--connections".to_owned(),
        "4".to_owned(),
        "--duration".to_owned(),
        "2".to_owned(),
        "--warmup".to_owned(),
        "1".to_owned(),
    ];
    let config: Config = Config::from_args(&args).unwrap();
    assert_eq!(config.get_address(), "127.0.0.1:9100");
    assert_eq!(config.get_protocol(), Protocol::Http3);
    assert_eq!(config.get_mode(), Mode::Short);
    assert_eq!(config.get_ca_path(), Some(&"/tmp/ca.pem".to_owned()));
    assert_eq!(config.get_rate_per_sec(), 50);
    assert_eq!(config.get_connections(), 4);
    assert_eq!(config.get_duration_secs(), 2);
    assert_eq!(config.get_warmup_secs(), 1);
    let missing_flags: [&str; 8] = [
        "--addr",
        "--protocol",
        "--mode",
        "--ca",
        "--rate",
        "--connections",
        "--duration",
        "--warmup",
    ];
    for flag in missing_flags {
        assert!(Config::from_args(&[flag.to_owned()]).is_err());
    }
    let bad_pairs: [(&str, &str); 6] = [
        ("--protocol", "ftp"),
        ("--mode", "pipeline"),
        ("--rate", "abc"),
        ("--rate", "0"),
        ("--duration", "abc"),
        ("--warmup", "abc"),
    ];
    for (flag, value) in bad_pairs {
        assert!(Config::from_args(&[flag.to_owned(), value.to_owned()]).is_err());
    }
}

#[test]
fn covers_outcome_percentile_subsequence_and_header_edge_cases() {
    let mut zero_cfg: Config = Config::default();
    zero_cfg.set_duration_secs(0);
    let empty_outcome: Outcome = Outcome::default();
    let empty_json: String = empty_outcome.to_json(&zero_cfg);
    assert!(empty_json.contains("\"rps\":0.0"));
    assert!(empty_json.contains("\"mean_us\":0.0"));
    assert!(empty_json.contains("\"max_us\":0"));
    let populated: Outcome = Outcome {
        completed: 10,
        errors: 2,
        latencies_us: vec![10, 20, 30],
    };
    let ok_cfg: Config = Config::default();
    let populated_json: String = populated.to_json(&ok_cfg);
    assert!(populated_json.contains("\"requests\":10"));
    assert!(populated_json.contains("\"errors\":2"));
    assert!(populated_json.contains("\"max_us\":30"));
    assert_eq!(percentile(&[10, 20], 2.0), 0);
    assert_eq!(percentile(&[10, 20], 1.1), 20);
    assert_eq!(find_subsequence(b"abc", b""), None);
    assert_eq!(parse_content_length(b"HTTP/1.1 200 OK"), 0);
    assert_eq!(
        parse_content_length(b"HTTP/1.1 200 OK\r\nContent-Length-Extra: 5\r\n\r\n"),
        0
    );
    assert_eq!(parse_content_length(b"Content-Length:\t 42"), 42);
}
