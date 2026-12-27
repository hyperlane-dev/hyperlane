use super::*;

#[test]
fn test_format_hyperlane_attributes_is_idempotent() {
    let input: &str = "    #[methods( get ,  post ,  put )]\n    #[route( \"/api/v1/items\" )]\n    #[hyperlane::response_header( \"x-id\" , \"1\" )]\n    fn handle() {}\n";
    let (once, hits1): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(input);
    assert_eq!(hits1, 3);
    assert!(once.contains("    #[methods(get, post, put)]\n"));
    assert!(once.contains("    #[route(\"/api/v1/items\")]\n"));
    assert!(once.contains("    #[hyperlane::response_header(\"x-id\", \"1\")]\n"));
    let (twice, hits2): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(&once);
    assert_eq!(hits2, 0);
    assert_eq!(once, twice);
    assert!(
        HYPERLANE_ATTR_NAMES
            .windows(2)
            .all(|w: &[&str]| w[0] < w[1])
    );
    let modern: &str = "#[openapi( summary = \"List\" , tag = \"users\" )]\n#[prologue_hooks( A , B )]\nfn modern() {}\n";
    let (modern_out, modern_hits): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(modern);
    assert_eq!(modern_hits, 2);
    assert_eq!(
        modern_out,
        "#[openapi(summary = \"List\", tag = \"users\")]\n#[prologue_hooks(A, B)]\nfn modern() {}\n"
    );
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
    let report: HyperlaneFmtReport = HyperlaneFormatter::execute_fmt(&dir, false).await.unwrap();
    assert_eq!(report.get_text_files_formatted(), 2);
    assert_eq!(report.get_rust_files_formatted(), 1);
    let md_after: String = fs::read_to_string(&md_path).unwrap();
    let yml_after: String = fs::read_to_string(&yml_path).unwrap();
    let rs_after: String = fs::read_to_string(&rs_path).unwrap();
    assert!(md_after.contains("| --- | --- |"));
    assert!(yml_after.contains("name: 'CI'"));
    assert!(yml_after.contains("  - push"));
    assert_eq!(rs_after, "#[methods(get, post)]\nfn handler() {}\n");
    let check_report: HyperlaneFmtReport =
        HyperlaneFormatter::execute_fmt(&dir, true).await.unwrap();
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
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&bare_cr_path, false).unwrap();
    assert_eq!(scanned_write, 1);
    assert!(changed_write.is_empty());
    assert_eq!(fs::read_to_string(&bare_cr_path).unwrap(), bare_cr_source);
    let (scanned_check, changed_check): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&bare_cr_path, true).unwrap();
    assert_eq!(scanned_check, 1);
    assert!(changed_check.is_empty());
    let crlf_path: PathBuf = dir.join("crlf.rs");
    fs::write(&crlf_path, "fn g() {}\r\n").unwrap();
    assert!(
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&crlf_path, true).is_err()
    );
    let (scanned_crlf, changed_crlf): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&crlf_path, false).unwrap();
    assert_eq!(scanned_crlf, 1);
    assert_eq!(changed_crlf.len(), 1);
    assert_eq!(fs::read_to_string(&crlf_path).unwrap(), "fn g() {}\n");
    let (scanned_after, changed_after): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&crlf_path, true).unwrap();
    assert_eq!(scanned_after, 1);
    assert!(changed_after.is_empty());
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn test_format_hyperlane_attributes_edge_cases() {
    let no_nl: &str = "#[methods( get , post )]";
    let (formatted_no_nl, hits_no_nl): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(no_nl);
    assert_eq!(hits_no_nl, 1);
    assert_eq!(formatted_no_nl, "#[methods(get, post)]");
    let crlf_no_nl: &str = "#[methods( get , post )]\r\nfn ok() {}";
    let (formatted_crlf, hits_crlf): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(crlf_no_nl);
    assert_eq!(hits_crlf, 1);
    assert_eq!(formatted_crlf, "#[methods(get, post)]\nfn ok() {}");
    let mixed: &str = concat!(
        "#[route_unclosed\n",
        "#[route_no_paren]\n",
        "#[route_missing_open)]\n",
        "#[route_unknown( a , b )]\n",
        "#[route(a)]\n",
        "#[methods(   )]\n",
        "#[route( \"/a,\\\"b\\\\c\\\"\" , (x, [y, {z}]) , , \"tail\" , )]\n",
        "fn keep() {}\n"
    );
    let (formatted_mixed, hits_mixed): (String, usize) =
        HyperlaneFormatter::format_hyperlane_attributes_in_source(mixed);
    assert_eq!(hits_mixed, 2);
    assert!(formatted_mixed.contains("#[methods()]"));
    assert!(formatted_mixed.contains("#[route(\"/a,\\\"b\\\\c\\\"\", (x, [y, {z}]), \"tail\")]"));
    assert!(formatted_mixed.contains("fn keep() {}\n"));
}

#[tokio::test]
async fn test_execute_fmt_single_file_and_cargo_workspace() {
    let dir: PathBuf = temp_dir().join("hyperlane_cli_cargo_fmt_cov_test");
    drop(fs::remove_dir_all(&dir));
    let src_dir: PathBuf = dir.join("src");
    let skip_dir: PathBuf = dir.join("target");
    let nested_dir: PathBuf = dir.join("extra");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&skip_dir).unwrap();
    fs::create_dir_all(&nested_dir).unwrap();
    let manifest_path: PathBuf = dir.join("Cargo.toml");
    let lib_path: PathBuf = src_dir.join("lib.rs");
    let txt_path: PathBuf = dir.join("note.txt");
    let skip_rs: PathBuf = skip_dir.join("ignored.rs");
    let nested_rs: PathBuf = nested_dir.join("sub.rs");
    fs::write(
        &manifest_path,
        "[package]\nname = \"tmp_fmt_cov\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(&lib_path, "#[methods( get , post )]\npub fn demo() {}\n").unwrap();
    fs::write(&txt_path, "hello\n").unwrap();
    fs::write(&skip_rs, "#[methods( get )]\nfn skip() {}\n").unwrap();
    fs::write(&nested_rs, "fn sub() {}\n").unwrap();
    #[cfg(unix)]
    {
        let link_dir: PathBuf = dir.join("link_extra");
        let link_file: PathBuf = dir.join("link_sub.rs");
        symlink(&nested_dir, &link_dir).unwrap();
        symlink(&nested_rs, &link_file).unwrap();
    }
    let missing_path: PathBuf = dir.join("does_not_exist");
    let (missing_scanned, missing_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&missing_path, false).unwrap();
    assert_eq!(missing_scanned, 0);
    assert!(missing_changed.is_empty());
    let (txt_scanned, txt_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&txt_path, false).unwrap();
    assert_eq!(txt_scanned, 0);
    assert!(txt_changed.is_empty());
    let single_report: HyperlaneFmtReport = HyperlaneFormatter::execute_fmt(&lib_path, false)
        .await
        .unwrap();
    assert_eq!(single_report.get_rust_files_formatted(), 1);
    let root_rs: PathBuf = dir.join("build.rs");
    fs::write(&root_rs, "#[methods( get , post )]\nfn main() {}\n").unwrap();
    let root_rs_report: HyperlaneFmtReport = HyperlaneFormatter::execute_fmt(&root_rs, false)
        .await
        .unwrap();
    assert_eq!(root_rs_report.get_rust_files_formatted(), 1);
    fs::write(&nested_rs, "#[methods( get , post )]\nfn sub() {}\n").unwrap();
    let ws_report: HyperlaneFmtReport = HyperlaneFormatter::execute_fmt(&manifest_path, false)
        .await
        .unwrap();
    assert_eq!(ws_report.get_rust_files_formatted(), 1);
    let clean_report: HyperlaneFmtReport =
        HyperlaneFormatter::execute_fmt(&dir, false).await.unwrap();
    assert_eq!(clean_report.get_rust_files_formatted(), 0);
    let check_ok: HyperlaneFmtReport = HyperlaneFormatter::execute_fmt(&dir, true).await.unwrap();
    assert_eq!(check_ok.get_rust_files_formatted(), 0);
    fs::write(&lib_path, "pub fn demo(){let x:i32=1;let _:i32=x;}\n").unwrap();
    assert!(HyperlaneFormatter::execute_fmt(&dir, true).await.is_err());
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn test_simd_attr_scanner_and_parallel_workspace_batch() {
    let mut scratch: String = String::new();
    let eof_hash: &str = "let x: i32 = 1; #";
    assert!(!source_needs_hyperlane_attr_format(eof_hash, &mut scratch));
    assert!(try_format_hyperlane_attributes_with_scratch(eof_hash, &mut scratch).is_none());

    let eof_attr_prefix: &str = "let x: i32 = 1; #[a";
    assert!(!source_needs_hyperlane_attr_format(
        eof_attr_prefix,
        &mut scratch
    ));
    assert!(try_format_hyperlane_attributes_with_scratch(eof_attr_prefix, &mut scratch).is_none());

    let non_hyperlane_attrs: &str =
        "#[derive(Clone, Debug)]\n#[inline(always)]\n#[cfg(test)]\nfn demo() {}\n";
    assert!(!source_needs_hyperlane_attr_format(
        non_hyperlane_attrs,
        &mut scratch
    ));
    assert!(
        try_format_hyperlane_attributes_with_scratch(non_hyperlane_attrs, &mut scratch).is_none()
    );

    let inline_attr: &str = "let raw: &str = \"#[route( a , b )]\";\nfn f() {}\n";
    assert!(!source_needs_hyperlane_attr_format(
        inline_attr,
        &mut scratch
    ));
    assert!(try_format_hyperlane_attributes_with_scratch(inline_attr, &mut scratch).is_none());

    let attr_with_crlf: &str = "fn lead() {}\n    #[route(\"/a\")]\r\nfn tail() {}\n";
    assert!(source_needs_hyperlane_attr_format(
        attr_with_crlf,
        &mut scratch
    ));
    let (fixed_crlf, hits_crlf): (String, usize) =
        try_format_hyperlane_attributes_with_scratch(attr_with_crlf, &mut scratch).unwrap();
    assert_eq!(hits_crlf, 0);
    assert_eq!(
        fixed_crlf,
        "fn lead() {}\n    #[route(\"/a\")]\nfn tail() {}\n"
    );

    let bare_cr_and_eof_attr: &str = "fn a() {}\rlet s = r#\"abc\"#;\n\t#[methods( get , post )]";
    assert!(source_needs_hyperlane_attr_format(
        bare_cr_and_eof_attr,
        &mut scratch
    ));
    let (fixed_eof, hits_eof): (String, usize) =
        try_format_hyperlane_attributes_with_scratch(bare_cr_and_eof_attr, &mut scratch).unwrap();
    assert_eq!(hits_eof, 1);
    assert!(fixed_eof.ends_with("\t#[methods(get, post)]"));

    let eof_clean_attr: &str = "    #[methods(get)]";
    assert!(!source_needs_hyperlane_attr_format(
        eof_clean_attr,
        &mut scratch
    ));
    assert!(try_format_hyperlane_attributes_with_scratch(eof_clean_attr, &mut scratch).is_none());
    assert!(!source_needs_hyperlane_attr_format(
        "#[route(a)]\n",
        &mut scratch
    ));

    let trailing_cr_only: &str = "fn a() {}\r";
    assert!(!source_needs_hyperlane_attr_format(
        trailing_cr_only,
        &mut scratch
    ));
    assert!(try_format_hyperlane_attributes_with_scratch(trailing_cr_only, &mut scratch).is_none());
    let long_gap_after_hash: &str = "#[derive(Clone)]\npub fn long_clean_body_padding_0123456789abcdef_0123456789abcdef() {}\n#[methods( get , post )]\npub fn after_gap() {}\n";
    assert!(source_needs_hyperlane_attr_format_from(
        long_gap_after_hash,
        0,
        &mut scratch
    ));

    let parallel_dir: PathBuf = temp_dir().join("hyperlane_cli_parallel_fmt_test");
    let _: Result<(), io::Error> = fs::remove_dir_all(&parallel_dir);
    fs::create_dir_all(&parallel_dir).unwrap();
    for idx in 0..18usize {
        let file_path: PathBuf = parallel_dir.join(format!("mod_{idx:02}.rs"));
        let content: String = if idx == 9 {
            "#[methods( get , post )]\npub fn hit() {}\n".to_owned()
        } else if idx == 10 {
            "pub fn utf8_ok() { let label: &str = \"café\"; let _: &str = label; }\n".to_owned()
        } else {
            format!("pub fn clean_{idx}() {{ let v: usize = {idx}; let _: usize = v; }}\n")
        };
        fs::write(&file_path, content).unwrap();
    }
    assert!(
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&parallel_dir, true).is_err()
    );
    let (scanned, changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&parallel_dir, false).unwrap();
    assert_eq!(scanned, 18);
    assert_eq!(changed.len(), 1);
    let (re_scanned, re_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&parallel_dir, true).unwrap();
    assert_eq!(re_scanned, 18);
    assert!(re_changed.is_empty());
    let invalid_utf8_path: PathBuf = parallel_dir.join("invalid_utf8.rs");
    fs::write(&invalid_utf8_path, [0xffu8, 0xfeu8]).unwrap();
    assert!(
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&invalid_utf8_path, true)
            .is_err()
    );
    let deep_dir: PathBuf = temp_dir().join("hyperlane_cli_deep_parallel_fmt_test");
    let _: Result<(), io::Error> = fs::remove_dir_all(&deep_dir);
    for idx in 0..6usize {
        let leaf: PathBuf = deep_dir
            .join("crates")
            .join(format!("pkg_{idx}"))
            .join("nested");
        fs::create_dir_all(&leaf).unwrap();
        let file_content: String = if idx == 3 {
            "#[methods( get , post )]\npub fn deep_hit() {}\n".to_owned()
        } else {
            format!("pub fn deep_{idx}() {{ let v: usize = {idx}; let _: usize = v; }}\n")
        };
        fs::write(leaf.join("lib.rs"), file_content).unwrap();
        fs::write(leaf.join("readme.txt"), "skip").unwrap();
        let skipped: PathBuf = leaf.join("target");
        fs::create_dir_all(&skipped).unwrap();
        fs::write(skipped.join("gen.rs"), "#[methods( get , post )]\n").unwrap();
    }
    let flat_leaf: PathBuf = deep_dir.join("crate_flat").join("src").join("sub_mod");
    fs::create_dir_all(&flat_leaf).unwrap();
    fs::write(flat_leaf.join("lib.rs"), "pub fn flat_mod() {}\n").unwrap();
    let linked_target: PathBuf = temp_dir().join("hyperlane_cli_deep_symlink_target");
    let _: Result<(), io::Error> = fs::remove_dir_all(&linked_target);
    fs::create_dir_all(&linked_target).unwrap();
    fs::write(linked_target.join("linked.rs"), "pub fn linked() {}\n").unwrap();
    #[cfg(unix)]
    {
        let _: Result<(), io::Error> = symlink(
            &linked_target,
            deep_dir
                .join("crates")
                .join("pkg_0")
                .join("nested")
                .join("sym"),
        );
    }
    let (deep_scanned, deep_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&deep_dir, false).unwrap();
    assert!(deep_scanned >= 6);
    assert_eq!(deep_changed.len(), 1);
    let serial_deep_dir: PathBuf = deep_dir.join("crates").join("pkg_0");
    let (serial_scanned, serial_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&serial_deep_dir, true)
            .unwrap();
    assert!(serial_scanned >= 2);
    assert!(serial_changed.is_empty());
    let (missing_scanned, missing_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(
            &deep_dir.join("does_not_exist"),
            true,
        )
        .unwrap();
    assert_eq!(missing_scanned, 0);
    assert!(missing_changed.is_empty());
    let mut collected: Vec<PathBuf> = Vec::new();
    collect_rs_files(&deep_dir.join("crates/pkg_0/nested/lib.rs"), &mut collected).unwrap();
    assert_eq!(collected.len(), 1);
    collect_rs_files(
        &deep_dir.join("crates/pkg_0/nested/readme.txt"),
        &mut collected,
    )
    .unwrap();
    assert_eq!(collected.len(), 1);
    collect_rs_files(&deep_dir.join("does_not_exist"), &mut collected).unwrap();
    assert_eq!(collected.len(), 1);
    collect_rs_files(&deep_dir, &mut collected).unwrap();
    assert!(collected.len() >= 7);
    let utf8_before_hash_32: String =
        "pub const A: &str = \"café_0123456789abcdef0123456789\";\n#[methods( get )]\n".to_string();
    let (h1, na1): (Option<usize>, bool) = scan_hash_cr_and_ascii(utf8_before_hash_32.as_bytes());
    assert!(h1.is_some());
    assert!(na1);
    let utf8_before_hash_16_tail: String =
        "pub const B: usize = 12345678901234; let s = \"é\"; #[methods(get)]\n".to_string();
    let (h2, na2): (Option<usize>, bool) =
        scan_hash_cr_and_ascii(utf8_before_hash_16_tail.as_bytes());
    assert!(h2.is_some());
    assert!(na2);
    let utf8_no_hash_long: String = format!("pub const C: &str = \"café_{}\";\n", "a".repeat(64));
    let (h3, na3): (Option<usize>, bool) = scan_hash_cr_and_ascii(utf8_no_hash_long.as_bytes());
    assert!(h3.is_none());
    assert!(na3);
    let utf8_after_hash_path: PathBuf = parallel_dir.join("utf8_after_hash.rs");
    fs::write(
        &utf8_after_hash_path,
        "#[methods(get)]\npub const D: &str = \"café\";\n",
    )
    .unwrap();
    let (u_scanned, u_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&utf8_after_hash_path, true)
            .unwrap();
    assert_eq!(u_scanned, 1);
    assert!(u_changed.is_empty());
    let utf8_in_16_block_before_hash: String =
        "let x = \"0123456789abcdef0123456789abcdef\"; let y = \"é_#0123456789\";\n".to_string();
    let (h4, na4): (Option<usize>, bool) =
        scan_hash_cr_and_ascii(utf8_in_16_block_before_hash.as_bytes());
    assert!(h4.is_some());
    assert!(na4);
    let utf8_before_hash_path: PathBuf = parallel_dir.join("utf8_before_hash.rs");
    fs::write(
        &utf8_before_hash_path,
        "pub const E: &str = \"0123456789abcdef0123456789abcdef\";\npub const F: &str = \"é\";\n#[methods(get)]\npub fn f_ok() {}\n",
    )
    .unwrap();
    let (ub_scanned, ub_changed): (usize, Vec<String>) =
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&utf8_before_hash_path, true)
            .unwrap();
    assert_eq!(ub_scanned, 1);
    assert!(ub_changed.is_empty());
    assert_eq!(scan_hash_cr_and_ascii(b"abc#def"), (Some(3), false));
    assert_eq!(scan_hash_cr_and_ascii(b"abc\rdef"), (Some(3), false));
    let bad_nested_dir: PathBuf = deep_dir
        .join("crates")
        .join("pkg_0")
        .join("nested")
        .join("bad_sub")
        .join("deeper");
    fs::create_dir_all(&bad_nested_dir).unwrap();
    fs::write(bad_nested_dir.join("bad.rs"), b"\xff\xfe").unwrap();
    assert!(
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(&serial_deep_dir, true)
            .is_err()
    );
    let bad_utf8_after_hash_path: PathBuf = parallel_dir.join("bad_utf8_after_hash.rs");
    fs::write(&bad_utf8_after_hash_path, b"#[methods(get)]\n\xff\xfe").unwrap();
    assert!(
        HyperlaneFormatter::format_hyperlane_attributes_in_workspace(
            &bad_utf8_after_hash_path,
            true
        )
        .is_err()
    );
    drop(fs::remove_dir_all(&linked_target));
    drop(fs::remove_dir_all(&deep_dir));
    drop(fs::remove_dir_all(&parallel_dir));
}
