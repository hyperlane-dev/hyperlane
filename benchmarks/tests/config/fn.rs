use super::*;

#[test]
fn parses_whitespace_separated_levels_and_rejects_invalid_numbers() {
    let levels: Vec<u32> = parse_levels("PERF_CONNECTIONS", "16 64 256").unwrap();
    assert_eq!(levels, vec![16, 64, 256]);
    let error: String = parse_levels("PERF_CONNECTIONS", "16 bad").unwrap_err();
    assert!(error.contains("invalid PERF_CONNECTIONS value bad"));
}

#[test]
fn falls_back_to_defaults_for_absent_env_values() {
    let missing_name: &str = "HYPERLANE_PERF_UNIT_TEST_ABSENT_VAR_9F2A";
    let value: String = env_string(missing_name, "fallback");
    assert_eq!(value, "fallback");
    let default_path: &Path = Path::new("/tmp/default-perf-path");
    let path: PathBuf = env_path(missing_name, default_path);
    assert_eq!(path, default_path);
}
