use super::*;

struct RecordingSink {
    records: Arc<Mutex<Vec<(LevelFilter, String)>>>,
    flushes: Arc<AtomicUsize>,
}

impl LogSink for RecordingSink {
    fn write_record(&self, level: LevelFilter, line: &str) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push((level, line.to_owned()));
        }
    }

    fn flush(&self) {
        self.flushes.fetch_add(1, Ordering::Relaxed);
    }
}

struct DefaultFlushSink {
    records: Arc<Mutex<Vec<(LevelFilter, String)>>>,
}

impl LogSink for DefaultFlushSink {
    fn write_record(&self, level: LevelFilter, line: &str) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push((level, line.to_owned()));
        }
    }
}

struct DummyExternalLogger;

impl Log for DummyExternalLogger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        false
    }

    fn log(&self, _: &Record<'_>) {}

    fn flush(&self) {}
}

static DUMMY_EXTERNAL_LOGGER: DummyExternalLogger = DummyExternalLogger;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

fn unique_temp_log_path(tag: &str) -> PathBuf {
    env::temp_dir().join(format!("hyperlane_logger_{tag}_{}.log", process::id()))
}

fn make_record<'a>(level: Level, target: &'a str, args: Arguments<'a>) -> Record<'a> {
    Record::builder()
        .level(level)
        .target(target)
        .args(args)
        .build()
}

#[tokio::test]
async fn installs_the_configuration_it_was_given() {
    if env::var("HL_LOGGER_SUBPROC").is_ok() {
        return;
    }
    let before: Option<&'static LoggerConfig> = LoggerPlugin::get();
    assert!(before.is_none());
    let info_meta: Metadata<'_> = Metadata::builder().level(Level::Info).target("t").build();
    assert!(LoggerPlugin.enabled(&info_meta));
    LoggerPlugin.flush();
    let short_rec: Record<'_> = make_record(Level::Info, "t", format_args!("pre-init short"));
    LoggerPlugin.log(&short_rec);
    let big_msg: String = "x".repeat(5000);
    LoggerPlugin.log(&make_record(Level::Info, "t", format_args!("{big_msg}")));
    LOG_LINE_BUF.with(|cell: &RefCell<String>| {
        let _borrowed: RefMut<'_, String> = cell.borrow_mut();
        LoggerPlugin.log(&short_rec);
    });
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook: RequestLogger = RequestLogger::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook: ResponseLogger = ResponseLogger::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let bad_path_cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_file("/nonexistent_hyperlane_logger_dir_99999/test.log")
        .with_console(false);
    let open_err: Result<(), String> = LoggerPlugin::init(bad_path_cfg);
    assert!(open_err.is_err());
    let no_sink_cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info).with_console(false);
    LoggerPlugin::log_http_access(&no_sink_cfg, &Method::Get, "/none", 200, 1);
    let direct_records: Arc<Mutex<Vec<(LevelFilter, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let direct_flushes: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let direct_sink: Arc<dyn LogSink> = Arc::new(RecordingSink {
        records: Arc::clone(&direct_records),
        flushes: Arc::clone(&direct_flushes),
    });
    let sink_only_cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_console(false)
        .with_sink(direct_sink);
    LoggerPlugin::log_http_access(&sink_only_cfg, &Method::Get, "/short", 200, 2);
    let long_path: String = format!("/{}", "p".repeat(5000));
    LoggerPlugin::log_http_access(&sink_only_cfg, &Method::Post, &long_path, 201, 3);
    LOG_LINE_BUF.with(|cell: &RefCell<String>| {
        let _borrowed: RefMut<'_, String> = cell.borrow_mut();
        LoggerPlugin::log_http_access(&sink_only_cfg, &Method::Get, "/reentrant", 204, 4);
    });
    assert_eq!(direct_records.lock().unwrap().len(), 3usize);
    let config: LoggerConfig = LoggerConfig::new(LevelFilter::Debug).with_console(false);
    assert!(LoggerPlugin::init(config).is_ok());
    let stored: Option<&'static LoggerConfig> = LoggerPlugin::get();
    let level: LevelFilter = match stored {
        Some(config) => config.get_level(),
        None => LevelFilter::Off,
    };
    assert_eq!(level, LevelFilter::Debug);
    assert_eq!(LoggerPlugin::dropped_count(), 0u64);
    let dup_err: Result<(), String> = LoggerPlugin::init(LoggerConfig::default());
    assert_eq!(dup_err, Err(ERROR_CONFIG_ALREADY_SET.to_owned()));
    let debug_meta: Metadata<'_> = Metadata::builder().level(Level::Debug).target("t").build();
    let trace_meta: Metadata<'_> = Metadata::builder().level(Level::Trace).target("t").build();
    assert!(LoggerPlugin.enabled(&debug_meta));
    assert!(!LoggerPlugin.enabled(&trace_meta));
    let trace_rec: Record<'_> = make_record(Level::Trace, "t", format_args!("filtered"));
    LoggerPlugin.log(&trace_rec);
    LoggerPlugin.log(&short_rec);
    LoggerPlugin.flush();
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    LoggerPlugin::log_info("info msg");
    LoggerPlugin::log_error("error msg");
    LoggerPlugin::log_warn("warn msg");
    LoggerPlugin::log_debug("debug msg");
    LoggerPlugin::log_trace("trace msg");
    let exe: PathBuf = env::current_exe().unwrap();
    let cases: [(&str, &str); 7] = [
        ("sink_only", "test_logger_subproc_sink_only"),
        (
            "file_sink_bp",
            "test_logger_subproc_file_and_sink_backpressure",
        ),
        ("file_only", "test_logger_subproc_file_only"),
        ("console_only", "test_logger_subproc_console_only"),
        ("level_warn", "test_logger_subproc_level_warn"),
        ("writer_set", "test_logger_subproc_writer_already_set"),
        ("ext_logger", "test_logger_subproc_external_logger"),
    ];
    for (mode, filter) in cases {
        let status: ExitStatus = Command::new(&exe)
            .arg(filter)
            .env("HL_LOGGER_SUBPROC", mode)
            .status()
            .unwrap();
        assert!(status.success(), "subproc {mode} failed");
    }
}

#[tokio::test]
async fn test_logger_subproc_sink_only() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("sink_only") {
        return;
    }
    let records: Arc<Mutex<Vec<(LevelFilter, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: Arc<dyn LogSink> = Arc::new(DefaultFlushSink {
        records: Arc::clone(&records),
    });
    let cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_console(false)
        .with_format(LogFormat::Json)
        .with_sink(sink);
    assert!(LoggerPlugin::init(cfg).is_ok());
    let rec: Record<'_> = make_record(Level::Info, "app", format_args!("hello"));
    LoggerPlugin.log(&rec);
    let big: String = "y".repeat(5000);
    LoggerPlugin.log(&make_record(Level::Info, "app", format_args!("{big}")));
    LOG_LINE_BUF.with(|cell: &RefCell<String>| {
        let _borrowed: RefMut<'_, String> = cell.borrow_mut();
        LoggerPlugin.log(&rec);
    });
    LoggerPlugin.flush();
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/sink".to_owned());
    let req_hook: RequestLogger = RequestLogger::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: ResponseLogger = ResponseLogger::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let mut no_start_ctx: Context = Context::default();
    no_start_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/no-start".to_owned());
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut no_start_ctx),
        Some(Status::Continue)
    );
    let active_cfg: &LoggerConfig = CONFIG.get().unwrap();
    LoggerPlugin::log_http_access(active_cfg, &Method::Get, "/a\"b", 200, 1);
    let huge_path: String = format!("/{}", "z".repeat(5000));
    LoggerPlugin::log_http_access(active_cfg, &Method::Get, &huge_path, 200, 1);
    LOG_LINE_BUF.with(|cell: &RefCell<String>| {
        let _borrowed: RefMut<'_, String> = cell.borrow_mut();
        LoggerPlugin::log_http_access(active_cfg, &Method::Get, "/a\"b", 200, 1);
    });
    let plain_cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_console(false)
        .with_format(LogFormat::Plain)
        .with_sink(Arc::clone(active_cfg.sink.as_ref().unwrap()));
    LoggerPlugin::log_http_access(&plain_cfg, &Method::Get, "/plain-fast", 200, 12);
    set_max_level(LevelFilter::Warn);
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert!(records.lock().unwrap().len() >= 5usize);
}

#[tokio::test]
async fn test_logger_subproc_file_and_sink_backpressure() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("file_sink_bp") {
        return;
    }
    let path: PathBuf = unique_temp_log_path("file_sink_bp");
    let path_str: String = path.to_string_lossy().into_owned();
    let records: Arc<Mutex<Vec<(LevelFilter, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let flushes: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let sink: Arc<dyn LogSink> = Arc::new(RecordingSink {
        records: Arc::clone(&records),
        flushes: Arc::clone(&flushes),
    });
    let cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_console(false)
        .with_file(path_str)
        .with_channel_capacity(1)
        .with_sink(sink);
    assert!(LoggerPlugin::init(cfg).is_ok());
    let payload: String = "a".repeat(2048);
    for _ in 0..50_000usize {
        LoggerPlugin.log(&make_record(Level::Info, "bp", format_args!("{payload}")));
        if LoggerPlugin::dropped_count() > 0 {
            break;
        }
    }
    let after_log_drops: u64 = LoggerPlugin::dropped_count();
    assert!(after_log_drops > 0u64);
    let stored_cfg: &'static LoggerConfig = LoggerPlugin::get().unwrap();
    let big_path: String = format!("/{}", "b".repeat(2048));
    for _ in 0..50_000usize {
        LoggerPlugin::log_http_access(stored_cfg, &Method::Get, &big_path, 200, 1);
        if LoggerPlugin::dropped_count() > after_log_drops {
            break;
        }
    }
    assert!(LoggerPlugin::dropped_count() > after_log_drops);
    let no_sink_writer_cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info).with_console(false);
    LoggerPlugin::log_http_access(&no_sink_writer_cfg, &Method::Get, "/short-nosink", 200, 1);
    LoggerPlugin::log_http_access(&no_sink_writer_cfg, &Method::Get, &big_path, 200, 1);
    LoggerPlugin.flush();
    assert!(flushes.load(Ordering::Relaxed) >= 1usize);
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/ok".to_owned());
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    LoggerPlugin.flush();
    let _: io::Result<()> = remove_file(&path);
}

#[tokio::test]
async fn test_logger_subproc_file_only() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("file_only") {
        return;
    }
    let path: PathBuf = unique_temp_log_path("file_only");
    let path_str: String = path.to_string_lossy().into_owned();
    let cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info)
        .with_console(false)
        .with_file(path_str)
        .with_channel_capacity(64);
    assert!(LoggerPlugin::init(cfg).is_ok());
    let rec: Record<'_> = make_record(Level::Info, "file", format_args!("written-to-file"));
    LoggerPlugin.log(&rec);
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/file-hit".to_owned());
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    LoggerPlugin.flush();
    let contents: String = read_to_string(&path).unwrap();
    assert!(contents.contains("written-to-file"));
    assert!(contents.contains("/file-hit"));
    let _: io::Result<()> = remove_file(&path);
}

#[tokio::test]
async fn test_logger_subproc_console_only() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("console_only") {
        return;
    }
    let cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Info).with_console(true);
    assert!(LoggerPlugin::init(cfg).is_ok());
    let rec: Record<'_> = make_record(Level::Info, "console", format_args!("console-line"));
    LoggerPlugin.log(&rec);
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/console".to_owned());
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    LoggerPlugin.flush();
}

#[tokio::test]
async fn test_logger_subproc_level_warn() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("level_warn") {
        return;
    }
    let cfg: LoggerConfig = LoggerConfig::new(LevelFilter::Warn).with_console(false);
    assert!(LoggerPlugin::init(cfg).is_ok());
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert_eq!(
        RequestLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseLogger::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
}

#[test]
fn test_logger_subproc_writer_already_set() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("writer_set") {
        return;
    }
    let _: Result<(), Option<SyncSender<WriterCommand>>> = WRITER_TX.set(None);
    let err: Result<(), String> = LoggerPlugin::init(LoggerConfig::default());
    assert_eq!(err, Err(ERROR_FILE_ALREADY_SET.to_owned()));
}

#[test]
fn test_logger_subproc_external_logger() {
    if env::var("HL_LOGGER_SUBPROC").as_deref() != Ok("ext_logger") {
        return;
    }
    assert!(set_logger(&DUMMY_EXTERNAL_LOGGER).is_ok());
    let err: Result<(), String> =
        LoggerPlugin::init(LoggerConfig::new(LevelFilter::Info).with_console(false));
    assert_eq!(err, Err(ERROR_LOGGER_ALREADY_INSTALLED.to_owned()));
}

#[test]
fn writes_the_info_level_by_default() {
    let config: LoggerConfig = LoggerConfig::default();
    assert_eq!(config.get_level(), LevelFilter::Info);
    assert!(config.get_file().is_none());
    assert!(config.get_console());
    assert_eq!(config.get_format(), LogFormat::Plain);
    assert_eq!(
        config.get_channel_capacity(),
        DEFAULT_LOGGER_CHANNEL_CAPACITY
    );
}

#[test]
fn is_a_unit_type() {
    let plugin: LoggerPlugin = LoggerPlugin;
    let copied: LoggerPlugin = plugin;
    assert_eq!(format!("{copied:?}"), format!("{plugin:?}"));
}

#[test]
fn test_security_log_sanitization_strips_crlf_and_ansi_escapes() {
    let forged: &str = "user=alice\r\nERROR injected\x1b[31mred\x00end";
    let safe: String = LoggerPlugin::sanitize_log_text(forged);
    assert!(!safe.contains('\r'));
    assert!(!safe.contains('\n'));
    assert!(!safe.contains('\x1b'));
    assert!(!safe.contains('\0'));
    assert!(safe.contains("\\r\\n"));
    assert!(safe.contains("\\x1b"));
}

#[test]
fn test_json_format_escapes_quotes_and_control_bytes() {
    let mut escaped: String = String::new();
    push_sanitized_json("say \"hi\"\\\r\n\t\x1b", &mut escaped);
    assert_eq!(escaped, "say \\\"hi\\\"\\\\\\r\\n\\t\\x1b");
}

#[test]
fn test_logger_config_builders_setters_and_debug() {
    let sink: Arc<dyn LogSink> = Arc::new(DefaultFlushSink {
        records: Arc::new(Mutex::new(Vec::new())),
    });
    let mut cfg: LoggerConfig = LoggerConfig::default()
        .with_level(LevelFilter::Trace)
        .with_file("/tmp/demo.log")
        .with_console(false)
        .with_format(LogFormat::Json)
        .with_channel_capacity(0)
        .with_sink(Arc::clone(&sink));
    assert_eq!(cfg.get_level(), LevelFilter::Trace);
    assert_eq!(cfg.get_file(), Some("/tmp/demo.log"));
    assert!(!cfg.get_console());
    assert_eq!(cfg.get_format(), LogFormat::Json);
    assert_eq!(cfg.get_channel_capacity(), 1usize);
    let dbg_with_sink: String = format!("{cfg:?}");
    assert!(dbg_with_sink.contains("has_sink: true"));
    cfg.set_level(LevelFilter::Error)
        .set_file(None)
        .set_console(true)
        .set_format(LogFormat::Plain)
        .set_channel_capacity(64)
        .set_sink(None);
    assert_eq!(cfg.get_level(), LevelFilter::Error);
    assert_eq!(cfg.get_file(), None);
    assert!(cfg.get_console());
    assert_eq!(cfg.get_format(), LogFormat::Plain);
    assert_eq!(cfg.get_channel_capacity(), 64usize);
    let dbg_no_sink: String = format!("{cfg:?}");
    assert!(dbg_no_sink.contains("has_sink: false"));
}

#[test]
fn test_push_u128_ascii_and_level_prefixes() {
    let mut out: String = String::new();
    push_u128_ascii(0, &mut out);
    out.push(',');
    push_u128_ascii(123_456_789, &mut out);
    assert_eq!(out, "0,123456789");
    assert_eq!(json_level_prefix(Level::Error), JSON_PREFIX_ERROR);
    assert_eq!(json_level_prefix(Level::Warn), JSON_PREFIX_WARN);
    assert_eq!(json_level_prefix(Level::Info), JSON_PREFIX_INFO);
    assert_eq!(json_level_prefix(Level::Debug), JSON_PREFIX_DEBUG);
    assert_eq!(json_level_prefix(Level::Trace), JSON_PREFIX_TRACE);
    assert_eq!(plain_level_prefix(Level::Error), PLAIN_PREFIX_ERROR);
    assert_eq!(plain_level_prefix(Level::Warn), PLAIN_PREFIX_WARN);
    assert_eq!(plain_level_prefix(Level::Info), PLAIN_PREFIX_INFO);
    assert_eq!(plain_level_prefix(Level::Debug), PLAIN_PREFIX_DEBUG);
    assert_eq!(plain_level_prefix(Level::Trace), PLAIN_PREFIX_TRACE);
}

#[test]
fn test_push_method_formatted_and_format_http_access_into() {
    let standard: [Method; 9] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
    ];
    let mut out: String = String::new();
    for method in standard {
        out.clear();
        push_method_formatted(&method, LogFormat::Plain, &mut out);
        assert!(!out.is_empty());
    }
    out.clear();
    push_method_formatted(&Method::Unknown(String::new()), LogFormat::Plain, &mut out);
    assert_eq!(out, METHOD_UNKNOWN);
    out.clear();
    push_method_formatted(
        &Method::Unknown("X\nY".to_owned()),
        LogFormat::Plain,
        &mut out,
    );
    assert_eq!(out, "X\\nY");
    out.clear();
    push_method_formatted(
        &Method::Unknown("X\"Y".to_owned()),
        LogFormat::Json,
        &mut out,
    );
    assert_eq!(out, "X\\\"Y");
    let mut plain_empty: String = String::new();
    format_http_access_into(
        LogFormat::Plain,
        &Method::Get,
        "",
        200,
        5,
        "mod",
        &mut plain_empty,
    );
    assert_eq!(plain_empty, "INFO GET - 200 5ms");
    let mut json_path: String = String::new();
    format_http_access_into(
        LogFormat::Json,
        &Method::Post,
        "/a\"b",
        201,
        0,
        "mod",
        &mut json_path,
    );
    assert_eq!(
        json_path,
        "{\"level\":\"INFO\",\"target\":\"mod\",\"message\":\"POST /a\\\"b 201 0ms\"}"
    );
}

#[test]
fn test_find_first_unsafe_and_sanitizers_all_swar_and_utf8_paths() {
    assert_eq!(find_first_plain_unsafe(b"abcdefghijkl"), None);
    assert_eq!(find_first_plain_unsafe(b"abcd\tefg"), None);
    assert_eq!(find_first_plain_unsafe("café1234".as_bytes()), None);
    assert_eq!(find_first_plain_unsafe(b"abcde\nfg"), Some(5usize));
    assert_eq!(find_first_plain_unsafe(b"abcde\x7ffg"), Some(5usize));
    assert_eq!(find_first_plain_unsafe(b"a\tb"), None);
    assert_eq!(find_first_plain_unsafe(b"a\nb"), Some(1usize));
    assert_eq!(find_first_plain_unsafe(b"a\x7fb"), Some(1usize));
    assert_eq!(find_first_json_unsafe(b"abcdefghijkl"), None);
    assert_eq!(find_first_json_unsafe("café1234".as_bytes()), None);
    assert_eq!(find_first_json_unsafe(b"abcde\tfg"), Some(5usize));
    assert_eq!(find_first_json_unsafe(b"abcde\"fg"), Some(5usize));
    assert_eq!(find_first_json_unsafe(b"abcde\\fg"), Some(5usize));
    assert_eq!(find_first_json_unsafe(b"abcde\x7ffg"), Some(5usize));
    assert_eq!(find_first_json_unsafe(b"abc"), None);
    assert_eq!(find_first_json_unsafe(b"a\nb"), Some(1usize));
    assert_eq!(find_first_json_unsafe(b"a\"b"), Some(1usize));
    assert_eq!(find_first_json_unsafe(b"a\\b"), Some(1usize));
    assert_eq!(find_first_json_unsafe(b"a\x7fb"), Some(1usize));
    assert_eq!(LoggerPlugin::sanitize_log_text("clean text"), "clean text");
    let plain_end_unsafe: String =
        LoggerPlugin::sanitize_log_text("\r\n\x1b\t\x7f\u{0085}ab\u{0085}é\n");
    assert_eq!(plain_end_unsafe, "\\r\\n\\x1b\t  ab é\\n");
    let plain_end_safe: String = LoggerPlugin::sanitize_log_text("a\nb");
    assert_eq!(plain_end_safe, "a\\nb");
    let mut json_clean: String = String::new();
    push_sanitized_json("clean json", &mut json_clean);
    assert_eq!(json_clean, "clean json");
    let mut json_end_unsafe: String = String::new();
    push_sanitized_json(
        "\"\\\r\n\t\x1b\x00\x7f\u{0085}ab\u{0085}é\"",
        &mut json_end_unsafe,
    );
    assert_eq!(json_end_unsafe, "\\\"\\\\\\r\\n\\t\\x1b   ab é\\\"");
    let mut json_end_safe: String = String::new();
    push_sanitized_json("a\"b", &mut json_end_safe);
    assert_eq!(json_end_safe, "a\\\"b");
}

#[test]
fn test_format_log_record_into_plain_and_json_literal_and_formatted() {
    let mut out: String = String::new();
    let rec_lit: Record<'_> = make_record(Level::Info, "tgt", format_args!("lit\nval"));
    format_log_record_into(&rec_lit, LogFormat::Plain, &mut out);
    assert_eq!(out, "INFO lit\\nval");
    out.clear();
    let num: usize = 42;
    format_log_record_into(
        &make_record(Level::Warn, "tgt", format_args!("num={num}\n")),
        LogFormat::Plain,
        &mut out,
    );
    assert_eq!(out, "WARN num=42\\n");
    out.clear();
    let rec_json_lit: Record<'_> = make_record(Level::Error, "t\"g", format_args!("a\"b"));
    format_log_record_into(&rec_json_lit, LogFormat::Json, &mut out);
    assert_eq!(
        out,
        "{\"level\":\"ERROR\",\"target\":\"t\\\"g\",\"message\":\"a\\\"b\"}"
    );
    out.clear();
    format_log_record_into(
        &make_record(Level::Debug, "tgt", format_args!("n=\"{num}\"")),
        LogFormat::Json,
        &mut out,
    );
    assert_eq!(
        out,
        "{\"level\":\"DEBUG\",\"target\":\"tgt\",\"message\":\"n=\\\"42\\\"\"}"
    );
}

#[test]
fn test_put_started_at_insert_reuse_shared_and_wrong_type() {
    let mut ctx: Context = Context::default();
    let t1: Instant = Instant::now();
    LoggerPlugin::put_started_at(&mut ctx, t1);
    let t2: Instant = Instant::now();
    LoggerPlugin::put_started_at(&mut ctx, t2);
    let shared: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTRIBUTE_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    let t3: Instant = Instant::now();
    LoggerPlugin::put_started_at(&mut ctx, t3);
    drop(shared);
    ctx.get_mut_attributes()
        .insert(ATTRIBUTE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(123usize));
    let t4: Instant = Instant::now();
    LoggerPlugin::put_started_at(&mut ctx, t4);
    let stored: Option<&Instant> = ctx
        .get_attributes()
        .get(ATTRIBUTE_STARTED_AT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>());
    assert!(stored.is_some());
}

#[test]
fn test_background_writer_helpers_and_batch_drain() {
    let path: PathBuf = unique_temp_log_path("bg_helpers");
    let file: File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let mut file_w: Option<BufWriter<File>> = Some(BufWriter::new(file));
    let mut out_w: Option<BufWriter<Stdout>> = Some(BufWriter::new(stdout()));
    write_background_line(&mut file_w, &mut out_w, b"both\n");
    flush_background_writers(&mut file_w, &mut out_w);
    let mut no_file: Option<BufWriter<File>> = None;
    let mut no_out: Option<BufWriter<Stdout>> = None;
    write_background_line(&mut no_file, &mut no_out, b"none\n");
    flush_background_writers(&mut no_file, &mut no_out);
    drop(file_w);
    drop(out_w);
    let file2: File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let tx: SyncSender<WriterCommand> = spawn_background_writer(Some(file2), true, 256).unwrap();
    let (idle_ack_tx, idle_ack_rx): (SyncSender<()>, Receiver<()>) = sync_channel(1);
    assert!(tx.send(WriterCommand::Flush(idle_ack_tx)).is_ok());
    assert!(idle_ack_rx.recv().is_ok());
    assert!(tx.send(WriterCommand::Line("single\n".to_owned())).is_ok());
    let (ack1_tx, ack1_rx): (SyncSender<()>, Receiver<()>) = sync_channel(1);
    assert!(tx.send(WriterCommand::Flush(ack1_tx)).is_ok());
    assert!(ack1_rx.recv().is_ok());
    for _ in 0..32usize {
        for _ in 0..8usize {
            let _: Result<(), SendError<WriterCommand>> =
                tx.send(WriterCommand::Line("burst\n".to_owned()));
        }
        let (b_tx, b_rx): (SyncSender<()>, Receiver<()>) = sync_channel(1);
        let _: Result<(), SendError<WriterCommand>> = tx.send(WriterCommand::Flush(b_tx));
        let _: Result<(), RecvError> = b_rx.recv();
    }
    drop(tx);
    let tx_none: SyncSender<WriterCommand> = spawn_background_writer(None, false, 0).unwrap();
    let (n_tx, n_rx): (SyncSender<()>, Receiver<()>) = sync_channel(1);
    assert!(
        tx_none
            .send(WriterCommand::Line("noop\n".to_owned()))
            .is_ok()
    );
    assert!(tx_none.send(WriterCommand::Flush(n_tx)).is_ok());
    assert!(n_rx.recv().is_ok());
    drop(tx_none);
    let _: io::Result<()> = remove_file(&path);
}

#[test]
fn test_logger_sanitize_exact_swar_tail() {
    assert_eq!(LoggerPlugin::sanitize_log_text("\rabcdefgh"), "\\rabcdefgh");
    let mut num_out: String = String::new();
    push_u128_ascii(42, &mut num_out);
    assert_eq!(num_out, "42");
    assert_eq!(
        find_first_plain_unsafe(b"0123456789abcdef0123456789abcdef"),
        None
    );
    assert_eq!(find_first_plain_unsafe(b"01234567\n89abcdef"), Some(8usize));
    assert_eq!(
        find_first_json_unsafe(b"0123456789abcdef0123456789abcdef"),
        None
    );
    assert_eq!(find_first_json_unsafe(b"01234567\"89abcdef"), Some(8usize));
    assert_eq!(find_first_plain_unsafe(b"0123456789abcdef"), None);
    assert_eq!(find_first_plain_unsafe(b"0123456789abcdef0123"), None);
    assert_eq!(
        find_first_plain_unsafe(b"0123456789abcdef012\n"),
        Some(19usize)
    );
    assert_eq!(find_first_json_unsafe(b"0123456789abcdef"), None);
    assert_eq!(find_first_json_unsafe(b"0123456789abcdef0123"), None);
    assert_eq!(
        find_first_json_unsafe(b"0123456789abcdef012\""),
        Some(19usize)
    );

    let mut ctx_small_miss: Context = Context::default();
    assert!(find_logger_started_at(&ctx_small_miss).is_none());
    ctx_small_miss.set_attribute("other", 1usize);
    assert!(find_logger_started_at(&ctx_small_miss).is_none());
    LoggerPlugin::put_started_at(&mut ctx_small_miss, Instant::now());
    assert!(find_logger_started_at(&ctx_small_miss).is_some());

    let mut ctx_large: Context = Context::default();
    for i in 0..20usize {
        ctx_large.set_attribute(format!("k_{i}"), i);
    }
    assert!(find_logger_started_at(&ctx_large).is_none());
    LoggerPlugin::put_started_at(&mut ctx_large, Instant::now());
    LoggerPlugin::put_started_at(&mut ctx_large, Instant::now());
    assert!(find_logger_started_at(&ctx_large).is_some());

    let mut big_u128_a: String = String::new();
    push_u128_ascii(u128::MAX, &mut big_u128_a);
    assert_eq!(big_u128_a, "340282366920938463463374607431768211455");
    let mut big_u128_b: String = String::new();
    push_u128_ascii(20_000_000_000_000_000_000u128, &mut big_u128_b);
    assert_eq!(big_u128_b, "20000000000000000000");
    let mut u64_ten: String = String::new();
    push_u128_ascii(1234, &mut u64_ten);
    assert_eq!(u64_ten, "1234");
    for m in [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
    ] {
        assert!(standard_method_str(&m).is_some());
    }
    assert!(standard_method_str(&Method::Unknown("CUSTOM".to_owned())).is_none());
    let mut sbuf: [MaybeUninit<u8>; ACCESS_LOG_STACK_CAP] =
        [MaybeUninit::uninit(); ACCESS_LOG_STACK_CAP];
    assert!(
        format_http_access_stack(
            LogFormat::Plain,
            &Method::Get,
            "/ok",
            200,
            u128::MAX,
            "m",
            &mut sbuf
        )
        .is_none()
    );
    assert_eq!(
        format_http_access_stack(LogFormat::Plain, &Method::Get, "", 200, 12, "m", &mut sbuf),
        Some("INFO GET - 200 12ms")
    );
    assert!(
        format_http_access_stack(
            LogFormat::Plain,
            &Method::Get,
            "/bad\npath",
            200,
            1,
            "m",
            &mut sbuf
        )
        .is_none()
    );
    assert!(
        format_http_access_stack(
            LogFormat::Json,
            &Method::Get,
            "/bad\"path",
            200,
            1,
            "m",
            &mut sbuf
        )
        .is_none()
    );
    let long_p: String = format!("/{}", "a".repeat(ACCESS_LOG_STACK_CAP));
    assert!(
        format_http_access_stack(
            LogFormat::Plain,
            &Method::Get,
            &long_p,
            200,
            1,
            "m",
            &mut sbuf
        )
        .is_none()
    );
}
