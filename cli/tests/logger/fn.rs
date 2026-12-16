use super::*;

#[test]
fn test_logger_unit_value_is_constructible() {
    let logger: Logger = Logger;
    let other: Logger = Logger;
    Log::flush(&logger);
    Log::flush(&other);
}

#[test]
fn test_logger_flush_is_a_noop() {
    let logger: Logger = Logger;
    Log::flush(&logger);
}

#[test]
fn test_logger_enabled_follows_max_level() {
    let _guard: MutexGuard<'_, ()> = LOGGER_TEST_LOCK.lock().unwrap();
    set_max_level(LevelFilter::Info);
    let logger: Logger = Logger;
    let error_metadata: Metadata<'_> = Metadata::builder()
        .level(Level::Error)
        .target("hyperlane-cli")
        .build();
    let trace_metadata: Metadata<'_> = Metadata::builder()
        .level(Level::Trace)
        .target("hyperlane-cli")
        .build();
    assert!(Log::enabled(&logger, &error_metadata));
    assert!(!Log::enabled(&logger, &trace_metadata));
}

#[test]
fn test_logger_init_sets_max_level() {
    let _guard: MutexGuard<'_, ()> = LOGGER_TEST_LOCK.lock().unwrap();
    Logger::init(LevelFilter::Trace);
    assert_eq!(max_level(), LevelFilter::Trace);
    let logger: Logger = Logger;
    for level in [
        Level::Trace,
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
    ] {
        let record: Record<'_> = Record::builder()
            .args(format_args!("msg"))
            .level(level)
            .target("hyperlane-cli")
            .file(Some("file.rs"))
            .line(Some(10))
            .build();
        Log::log(&logger, &record);
    }
    let fallback_mod: Record<'_> = Record::builder()
        .args(format_args!("mod_only"))
        .level(Level::Info)
        .target("hyperlane-cli")
        .module_path(Some("cli::mod"))
        .build();
    Log::log(&logger, &fallback_mod);
    let fallback_target: Record<'_> = Record::builder()
        .args(format_args!("target_only"))
        .level(Level::Info)
        .target("hyperlane-cli")
        .build();
    Log::log(&logger, &fallback_target);
    set_max_level(LevelFilter::Info);
    HelpPrinter::print_help();
    VersionPrinter::print_version();
    let skipped: Record<'_> = Record::builder()
        .args(format_args!("skipped"))
        .level(Level::Trace)
        .target("hyperlane-cli")
        .build();
    Log::log(&logger, &skipped);
}

#[test]
fn test_logger_new_constructs_instance() {
    let logger: Logger = Logger::new();
    Log::flush(&logger);
}
