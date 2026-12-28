use super::*;

/// Implements [`fmt::Write`] for [`PlainSanitizingWriter`].
impl fmt::Write for PlainSanitizingWriter<'_> {
    /// Sanitizes and appends `s` directly into the wrapped line buffer.
    ///
    /// # Arguments
    ///
    /// - `&str` - Formatted chunk to sanitize.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Always `Ok(())`.
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { out } = self;
        push_sanitized_plain(s, out);
        Ok(())
    }
}

/// Implements [`fmt::Write`] for [`JsonSanitizingWriter`].
impl fmt::Write for JsonSanitizingWriter<'_> {
    /// JSON-escapes and appends `s` directly into the wrapped line buffer.
    ///
    /// # Arguments
    ///
    /// - `&str` - Formatted chunk to escape.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Always `Ok(())`.
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { out } = self;
        push_sanitized_json(s, out);
        Ok(())
    }
}

/// Formatting / debug-printing for [`LoggerConfig`].
impl Debug for LoggerConfig {
    /// Formats the [`LoggerConfig`] without requiring [`LogSink`] to implement [`Debug`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter receiving the formatted output.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_LOGGER_CONFIG)
            .field(DEBUG_FIELD_LEVEL, &self.level)
            .field(DEBUG_FIELD_FILE, &self.file)
            .field(DEBUG_FIELD_CONSOLE, &self.console)
            .field(DEBUG_FIELD_FORMAT, &self.format)
            .field(DEBUG_FIELD_CHANNEL_CAPACITY, &self.channel_capacity)
            .field(DEBUG_FIELD_HAS_SINK, &self.sink.is_some())
            .finish()
    }
}

/// Default construction for [`LoggerConfig`].
impl Default for LoggerConfig {
    /// Builds the configuration the logger uses when none is given.
    ///
    /// # Returns
    ///
    /// - `Self` - The default configuration.
    fn default() -> Self {
        Self {
            level: LevelFilter::Info,
            file: None,
            console: true,
            format: LogFormat::Plain,
            channel_capacity: DEFAULT_LOGGER_CHANNEL_CAPACITY,
            sink: None,
        }
    }
}

/// Inherent implementation of [`LoggerConfig`].
impl LoggerConfig {
    /// Creates a new [`LoggerConfig`] with the specified maximum log level.
    ///
    /// # Arguments
    ///
    /// - `LevelFilter` - Maximum severity level written by the logger.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed configuration.
    pub fn new(level: LevelFilter) -> Self {
        Self {
            level,
            ..Self::default()
        }
    }

    /// Returns the configured maximum [`LevelFilter`].
    ///
    /// # Returns
    ///
    /// - `LevelFilter` - Active maximum log level.
    #[inline(always)]
    pub fn get_level(&self) -> LevelFilter {
        self.level
    }

    /// Returns the optional log file path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Configured log file path, if any.
    #[inline(always)]
    pub fn get_file(&self) -> Option<&str> {
        self.file.as_deref()
    }

    /// Returns whether standard output console logging is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when console logging is enabled.
    #[inline(always)]
    pub fn get_console(&self) -> bool {
        self.console
    }

    /// Returns the active [`LogFormat`].
    ///
    /// # Returns
    ///
    /// - `LogFormat` - Plain or JSON output format.
    #[inline(always)]
    pub fn get_format(&self) -> LogFormat {
        self.format
    }

    /// Returns the bounded non-blocking background writer channel capacity.
    ///
    /// # Returns
    ///
    /// - `usize` - Maximum queued log records before dropping.
    #[inline(always)]
    pub fn get_channel_capacity(&self) -> usize {
        self.channel_capacity
    }

    /// Sets the maximum [`LevelFilter`] in place.
    ///
    /// # Arguments
    ///
    /// - `LevelFilter` - Desired maximum severity level.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_level(&mut self, level: LevelFilter) -> &mut Self {
        self.level = level;
        self
    }

    /// Sets the optional log file path in place.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional destination file path.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_file(&mut self, file: Option<String>) -> &mut Self {
        self.file = file;
        self
    }

    /// Enables or disables standard output console printing in place.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to write to stdout, `false` to skip console output.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_console(&mut self, enabled: bool) -> &mut Self {
        self.console = enabled;
        self
    }

    /// Selects the [`LogFormat`] in place.
    ///
    /// # Arguments
    ///
    /// - `LogFormat` - Desired record wire format.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_format(&mut self, format: LogFormat) -> &mut Self {
        self.format = format;
        self
    }

    /// Sets the bounded background channel capacity in place.
    ///
    /// # Arguments
    ///
    /// - `usize` - Channel capacity (clamped to `>= 1`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_channel_capacity(&mut self, capacity: usize) -> &mut Self {
        self.channel_capacity = capacity.max(1);
        self
    }

    /// Sets the custom extensible [`LogSink`] in place.
    ///
    /// # Arguments
    ///
    /// - `Option<Arc<dyn LogSink>>` - Optional custom sink implementation.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_sink(&mut self, sink: Option<Arc<dyn LogSink>>) -> &mut Self {
        self.sink = sink;
        self
    }

    /// Updates the maximum [`LevelFilter`].
    ///
    /// # Arguments
    ///
    /// - `LevelFilter` - Desired maximum severity level.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_level(mut self, level: LevelFilter) -> Self {
        self.set_level(level);
        self
    }

    /// Configures a file path for non-blocking buffered append logging.
    ///
    /// # Arguments
    ///
    /// - `P` - Destination file path convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_file<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_file(Some(path.into()));
        self
    }

    /// Enables or disables standard output console printing.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to write to stdout, `false` to skip console output.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_console(mut self, enabled: bool) -> Self {
        self.set_console(enabled);
        self
    }

    /// Selects the [`LogFormat`] emitted by the logger.
    ///
    /// # Arguments
    ///
    /// - `LogFormat` - Desired record wire format.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_format(mut self, format: LogFormat) -> Self {
        self.set_format(format);
        self
    }

    /// Sets the bounded background channel capacity for non-blocking file I/O.
    ///
    /// # Arguments
    ///
    /// - `usize` - Channel capacity (clamped to `>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_channel_capacity(mut self, capacity: usize) -> Self {
        self.set_channel_capacity(capacity);
        self
    }

    /// Attaches a custom extensible [`LogSink`] to receive every formatted log record.
    ///
    /// # Arguments
    ///
    /// - `Arc<dyn LogSink>` - Custom sink implementation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sink(mut self, sink: Arc<dyn LogSink>) -> Self {
        self.set_sink(Some(sink));
        self
    }
}

/// Implements `impl log::Log for LoggerPlugin`.
impl log::Log for LoggerPlugin {
    /// Reports whether the level is written.
    ///
    /// # Arguments
    ///
    /// - `&Metadata<'_>` - The metadata of the record.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the record is written.
    #[inline(always)]
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        CONFIG
            .get()
            .is_none_or(|config: &LoggerConfig| metadata.level() <= config.get_level())
    }

    /// Writes one sanitized record without blocking request threads on console or file I/O.
    ///
    /// # Arguments
    ///
    /// - `&Record<'_>` - The record to write.
    fn log(&self, record: &Record<'_>) {
        let config_opt: Option<&LoggerConfig> = CONFIG.get();
        if let Some(config) = config_opt
            && record.metadata().level() > config.get_level()
        {
            return;
        }
        let format: LogFormat = config_opt.map_or(LogFormat::Plain, LoggerConfig::get_format);
        let console: bool = config_opt.is_none_or(LoggerConfig::get_console);
        let sink: Option<&Arc<dyn LogSink>> =
            config_opt.and_then(|c: &LoggerConfig| c.sink.as_ref());
        let writer_tx: Option<&SyncSender<WriterCommand>> =
            WRITER_TX.get().and_then(Option::as_ref);
        let direct_console: bool = console && writer_tx.is_none();
        if !direct_console && sink.is_none() && writer_tx.is_none() {
            return;
        }
        let level_filter: LevelFilter = record.level().to_level_filter();
        if let Some(tx) = writer_tx {
            let mut line: String = String::with_capacity(128);
            format_log_record_into(record, format, &mut line);
            if let Some(custom_sink) = sink {
                custom_sink.write_record(level_filter, &line);
            }
            line.push('\n');
            if tx.try_send(WriterCommand::Line(line)).is_err() {
                DROPPED_RECORDS.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let dispatched: bool = LOG_LINE_BUF
            .try_with(|cell: &RefCell<String>| {
                if let Ok(mut buf) = cell.try_borrow_mut() {
                    buf.clear();
                    format_log_record_into(record, format, &mut buf);
                    if let Some(custom_sink) = sink {
                        custom_sink.write_record(level_filter, &buf);
                    }
                    if direct_console {
                        buf.push('\n');
                        let mut out: io::StdoutLock<'static> = stdout().lock();
                        let _: io::Result<()> = out.write_all(buf.as_bytes());
                    }
                    if buf.capacity() > 4096 {
                        buf.clear();
                        buf.shrink_to(256);
                    }
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if !dispatched {
            let mut line: String = String::with_capacity(128);
            format_log_record_into(record, format, &mut line);
            if let Some(custom_sink) = sink {
                custom_sink.write_record(level_filter, &line);
            }
            if direct_console {
                line.push('\n');
                let mut out: io::StdoutLock<'static> = stdout().lock();
                let _: io::Result<()> = out.write_all(line.as_bytes());
            }
        }
    }

    /// Flushes the background file writer and any attached custom sink.
    fn flush(&self) {
        if let Some(Some(tx)) = WRITER_TX.get() {
            let (ack_tx, ack_rx): (SyncSender<()>, Receiver<()>) = sync_channel(1);
            let _: Result<(), SendError<WriterCommand>> = tx.send(WriterCommand::Flush(ack_tx));
            let _: Result<(), RecvError> = ack_rx.recv();
        }
        if let Some(config) = CONFIG.get()
            && let Some(sink) = config.sink.as_ref()
        {
            sink.flush();
        }
    }
}

/// Inherent implementation of [`LoggerPlugin`].
impl LoggerPlugin {
    /// Escapes CR, LF, ESC, and control characters to prevent log forging and terminal injection.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw log text.
    ///
    /// # Returns
    ///
    /// - `String` - Single-line sanitized log text.
    #[inline]
    pub fn sanitize_log_text(input: &str) -> String {
        let Some(start) = find_first_plain_unsafe(input.as_bytes()) else {
            return input.to_owned();
        };
        let mut out: String = String::with_capacity(input.len() + 16);
        push_sanitized_plain_from(input, start, &mut out);
        out
    }

    /// Installs the logger with non-blocking buffered file output when configured.
    ///
    /// # Arguments
    ///
    /// - `LoggerConfig` - The configuration to work from.
    ///
    /// # Returns
    ///
    /// - `Result<(), String>` - Nothing, or the reason the logger was refused.
    pub fn init(config: LoggerConfig) -> Result<(), String> {
        if CONFIG.get().is_some() {
            return Err(ERROR_CONFIG_ALREADY_SET.to_owned());
        }
        if WRITER_TX.get().is_some() {
            return Err(ERROR_FILE_ALREADY_SET.to_owned());
        }
        let opened_file: Option<File> = match config.get_file() {
            Some(path) => {
                let file: File = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|error: io::Error| {
                        format!("the log file could not be opened: {error}")
                    })?;
                Some(file)
            }
            None => None,
        };
        let writer_tx: Option<SyncSender<WriterCommand>> =
            if opened_file.is_some() || config.get_console() {
                Some(spawn_background_writer(
                    opened_file,
                    config.get_console(),
                    config.get_channel_capacity(),
                )?)
            } else {
                None
            };
        let level: LevelFilter = config.get_level();
        let access_active: bool = level >= LevelFilter::Info
            && (config.get_console() || config.sink.is_some() || config.get_file().is_some());
        set_logger(&LoggerPlugin)
            .map_err(|_: SetLoggerError| ERROR_LOGGER_ALREADY_INSTALLED.to_owned())?;
        let _: Result<(), Option<SyncSender<WriterCommand>>> = WRITER_TX.set(writer_tx);
        let _: Result<(), LoggerConfig> = CONFIG.set(config);
        ACCESS_LOG_ACTIVE.store(access_active, Ordering::Release);
        set_max_level(level);
        Ok(())
    }

    /// The configuration the logger works from.
    ///
    /// # Returns
    ///
    /// - `Option<&'static LoggerConfig>` - The configuration, when it was set.
    #[inline(always)]
    pub fn get() -> Option<&'static LoggerConfig> {
        CONFIG.get()
    }

    /// Returns the total number of log records dropped due to background writer backpressure.
    ///
    /// # Returns
    ///
    /// - `u64` - Cumulative dropped record count.
    #[inline(always)]
    pub fn dropped_count() -> u64 {
        DROPPED_RECORDS.load(Ordering::Relaxed)
    }

    /// Writes a line at the info level.
    ///
    /// # Arguments
    ///
    /// - `T` - The line to write.
    pub fn log_info<T>(data: T)
    where
        T: AsRef<str>,
    {
        log::info!("{}", data.as_ref());
    }

    /// Writes a line at the error level.
    ///
    /// # Arguments
    ///
    /// - `T` - The line to write.
    pub fn log_error<T>(data: T)
    where
        T: AsRef<str>,
    {
        log::error!("{}", data.as_ref());
    }

    /// Writes a line at the warn level.
    ///
    /// # Arguments
    ///
    /// - `T` - The line to write.
    pub fn log_warn<T>(data: T)
    where
        T: AsRef<str>,
    {
        log::warn!("{}", data.as_ref());
    }

    /// Writes a line at the debug level.
    ///
    /// # Arguments
    ///
    /// - `T` - The line to write.
    pub fn log_debug<T>(data: T)
    where
        T: AsRef<str>,
    {
        log::debug!("{}", data.as_ref());
    }

    /// Stores the request arrival `Instant` in `ctx`, reusing any unique existing `Arc` slot and bypassing SipHash on small maps.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `Instant` - Arrival timestamp.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn put_started_at(ctx: &mut Context, started: Instant) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if !attrs.is_empty() {
            let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
                let mut found: Option<&mut ArcAnySendSync> = None;
                for (k, v) in attrs.iter_mut() {
                    if k == ATTRIBUTE_STARTED_AT_MAP_KEY {
                        found = Some(v);
                        break;
                    }
                }
                found
            } else {
                attrs.get_mut(ATTRIBUTE_STARTED_AT_MAP_KEY)
            };
            if let Some(slot) = slot_opt {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<Instant>()
                {
                    *existing = started;
                    return;
                }
                *slot = Arc::new(started);
                return;
            }
        }
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTRIBUTE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(started));
    }

    /// Writes a line at the trace level.
    ///
    /// # Arguments
    ///
    /// - `T` - The line to write.
    pub fn log_trace<T>(data: T)
    where
        T: AsRef<str>,
    {
        log::trace!("{}", data.as_ref());
    }

    /// Emits a formatted HTTP access log line directly into the non-blocking pipeline.
    ///
    /// # Arguments
    ///
    /// - `&LoggerConfig` - Active logger configuration.
    /// - `&Method` - Request HTTP method.
    /// - `&str` - Request path.
    /// - `usize` - Response HTTP status code.
    /// - `u128` - Request latency in milliseconds.
    #[inline]
    pub(crate) fn log_http_access(
        config: &LoggerConfig,
        method: &Method,
        path: &str,
        status: usize,
        elapsed: u128,
    ) {
        let format: LogFormat = config.get_format();
        let sink: Option<&Arc<dyn LogSink>> = config.sink.as_ref();
        let writer_tx: Option<&SyncSender<WriterCommand>> =
            WRITER_TX.get().and_then(Option::as_ref);
        let target: &str = module_path!();
        if let Some(tx) = writer_tx {
            let mut stack_buf: [MaybeUninit<u8>; ACCESS_LOG_STACK_CAP] =
                [const { MaybeUninit::uninit() }; ACCESS_LOG_STACK_CAP];
            let line: String = if let Some(line_str) = format_http_access_stack(
                format,
                method,
                path,
                status,
                elapsed,
                target,
                &mut stack_buf,
            ) {
                if let Some(custom_sink) = sink {
                    custom_sink.write_record(LevelFilter::Info, line_str);
                }
                let line_len: usize = line_str.len();
                let mut bytes: Vec<u8> = Vec::with_capacity(line_len + 1);
                // SAFETY: `bytes` has capacity `line_len + 1`, `line_str` is valid UTF-8, and `b'\n'` is ASCII.
                unsafe {
                    let dst: *mut u8 = bytes.as_mut_ptr();
                    copy_nonoverlapping(line_str.as_ptr(), dst, line_len);
                    dst.add(line_len).write(b'\n');
                    bytes.set_len(line_len + 1);
                    String::from_utf8_unchecked(bytes)
                }
            } else {
                let cap: usize = 64 + path.len();
                let mut heap_line: String = String::with_capacity(cap);
                format_http_access_into(
                    format,
                    method,
                    path,
                    status,
                    elapsed,
                    target,
                    &mut heap_line,
                );
                if let Some(custom_sink) = sink {
                    custom_sink.write_record(LevelFilter::Info, &heap_line);
                }
                heap_line.push('\n');
                heap_line
            };
            if tx.try_send(WriterCommand::Line(line)).is_err() {
                DROPPED_RECORDS.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let Some(custom_sink) = sink else {
            return;
        };
        let mut stack_buf: [MaybeUninit<u8>; ACCESS_LOG_STACK_CAP] =
            [MaybeUninit::uninit(); ACCESS_LOG_STACK_CAP];
        if let Some(line_str) = format_http_access_stack(
            format,
            method,
            path,
            status,
            elapsed,
            target,
            &mut stack_buf,
        ) {
            custom_sink.write_record(LevelFilter::Info, line_str);
            return;
        }
        let dispatched: bool = LOG_LINE_BUF
            .try_with(|cell: &RefCell<String>| {
                if let Ok(mut buf) = cell.try_borrow_mut() {
                    buf.clear();
                    format_http_access_into(
                        format, method, path, status, elapsed, target, &mut buf,
                    );
                    custom_sink.write_record(LevelFilter::Info, &buf);
                    if buf.capacity() > 4096 {
                        buf.clear();
                        buf.shrink_to(256);
                    }
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if !dispatched {
            let mut line: String = String::with_capacity(64 + path.len());
            format_http_access_into(format, method, path, status, elapsed, target, &mut line);
            custom_sink.write_record(LevelFilter::Info, &line);
        }
    }
}

/// Implements [`ServerHook`] for [`RequestLogger`].
impl ServerHook for RequestLogger {
    /// Builds the middleware.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Self` - The middleware.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously notes when the request arrived without constructing an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if !ACCESS_LOG_ACTIVE.load(Ordering::Relaxed) || max_level() < LevelFilter::Info {
            return Some(Status::Continue);
        }
        LoggerPlugin::put_started_at(ctx, Instant::now());
        Some(Status::Continue)
    }

    /// Notes when the request arrived.
    ///
    /// # Arguments
    ///
    /// - `Self` - The middleware.
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Status` - Whether the pipeline continues.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`ResponseLogger`].
impl ServerHook for ResponseLogger {
    /// Builds the middleware.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Self` - The middleware.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously writes the log line of the answered request without constructing an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(config) = CONFIG.get() else {
            return Some(Status::Continue);
        };
        if !ACCESS_LOG_ACTIVE.load(Ordering::Relaxed) || max_level() < LevelFilter::Info {
            return Some(Status::Continue);
        }
        let elapsed: u128 = find_logger_started_at(ctx)
            .map_or(0, |started_at: Instant| started_at.elapsed().as_millis());
        LoggerPlugin::log_http_access(
            config,
            ctx.get_request().get_method(),
            ctx.get_request().get_path().as_str(),
            ctx.get_response().get_status_code(),
            elapsed,
        );
        Some(Status::Continue)
    }

    /// Writes the line of the answered request.
    ///
    /// # Arguments
    ///
    /// - `Self` - The middleware.
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Status` - Whether the pipeline continues.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
