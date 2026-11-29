use super::*;

#[test]
fn test_format_hyperlane_attributes_is_idempotent() {
    let input: &str = "    #[methods( get ,  post ,  put )]\n    #[route( \"/api/v1/items\" )]\n    #[hyperlane::response_header( \"x-id\" , \"1\" )]\n    fn handle() {}\n";
    let (once, hits1): (String, usize) = format_hyperlane_attributes_in_source(input);
    assert_eq!(hits1, 3);
    assert!(once.contains("    #[methods(get, post, put)]\n"));
    assert!(once.contains("    #[route(\"/api/v1/items\")]\n"));
    assert!(once.contains("    #[hyperlane::response_header(\"x-id\", \"1\")]\n"));
    let (twice, hits2): (String, usize) = format_hyperlane_attributes_in_source(&once);
    assert_eq!(hits2, 0);
    assert_eq!(once, twice);
}

#[tokio::test]
async fn test_execute_fmt_runs_crate_cli_unified_then_hyperlane_attrs() {
    let dir: PathBuf = temp_dir().join("hyperlane_cli_unified_fmt_test");
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).unwrap();
    let md_path: PathBuf = dir.join("README.md");
    let yml_path: PathBuf = dir.join("ci.yml");
    let rs_path: PathBuf = dir.join("handler.rs");
    fs::write(&md_path, "# Title\n\n| A | B |\n|---|---|\n| 1 | 2 |\n").unwrap();
    fs::write(&yml_path, "name: \"CI\"\non:\n- push\n").unwrap();
    fs::write(&rs_path, "#[methods( get , post )]\nfn handler() {}\n").unwrap();
    let report: HyperlaneFmtReport = execute_fmt(&dir, false).await.unwrap();
    assert_eq!(report.get_text_files_formatted(), 2);
    assert_eq!(report.get_rust_files_formatted(), 1);
    let md_after: String = fs::read_to_string(&md_path).unwrap();
    let yml_after: String = fs::read_to_string(&yml_path).unwrap();
    let rs_after: String = fs::read_to_string(&rs_path).unwrap();
    assert!(md_after.contains("| --- | --- |"));
    assert!(yml_after.contains("name: 'CI'"));
    assert!(yml_after.contains("  - push"));
    assert_eq!(rs_after, "#[methods(get, post)]\nfn handler() {}\n");
    let check_report: HyperlaneFmtReport = execute_fmt(&dir, true).await.unwrap();
    assert_eq!(check_report.get_text_files_formatted(), 0);
    assert_eq!(check_report.get_rust_files_formatted(), 0);
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn test_format_hyperlane_attributes_handles_crlf_and_bare_cr() {
    let dir: PathBuf = temp_dir().join("hyperlane_cli_bare_cr_and_crlf_test");
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).unwrap();
    let bare_cr_path: PathBuf = dir.join("bare_cr.rs");
    let bare_cr_source: &str = "fn f() {\n    let s: &str = \"a\rb\";\n}\n";
    fs::write(&bare_cr_path, bare_cr_source).unwrap();
    let (scanned_write, changed_write): (usize, Vec<String>) =
        format_hyperlane_attributes_in_workspace(&bare_cr_path, false).unwrap();
    assert_eq!(scanned_write, 1);
    assert!(changed_write.is_empty());
    assert_eq!(fs::read_to_string(&bare_cr_path).unwrap(), bare_cr_source);
    let (scanned_check, changed_check): (usize, Vec<String>) =
        format_hyperlane_attributes_in_workspace(&bare_cr_path, true).unwrap();
    assert_eq!(scanned_check, 1);
    assert!(changed_check.is_empty());
    let crlf_path: PathBuf = dir.join("crlf.rs");
    fs::write(&crlf_path, "fn g() {}\r\n").unwrap();
    assert!(format_hyperlane_attributes_in_workspace(&crlf_path, true).is_err());
    let (scanned_crlf, changed_crlf): (usize, Vec<String>) =
        format_hyperlane_attributes_in_workspace(&crlf_path, false).unwrap();
    assert_eq!(scanned_crlf, 1);
    assert_eq!(changed_crlf.len(), 1);
    assert_eq!(fs::read_to_string(&crlf_path).unwrap(), "fn g() {}\n");
    let (scanned_after, changed_after): (usize, Vec<String>) =
        format_hyperlane_attributes_in_workspace(&crlf_path, true).unwrap();
    assert_eq!(scanned_after, 1);
    assert!(changed_after.is_empty());
    drop(fs::remove_dir_all(&dir));
}
