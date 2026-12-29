use super::*;

#[test]
fn comparison_manifest_preserves_library_identity_and_dependencies() {
    let source: &str =
        "[workspace]\nmembers = []\n[workspace.dependencies]\ntoml_edit = \"0.25.17\"\n";
    let comparison: &str = "[package]\nname = \"library\"\nversion = \"1.2.3\"\n[workspace]\nmembers = [\"core\"]\n[workspace.dependencies]\nserde = \"1\"\n[profile.release]\nopt-level = 3\n";
    let rendered: String = render_context_manifest(source, comparison).unwrap();
    let before: DocumentMut = comparison.parse().unwrap();
    let after: DocumentMut = rendered.parse().unwrap();
    assert_eq!(before["package"].to_string(), after["package"].to_string());
    assert_eq!(before["profile"].to_string(), after["profile"].to_string());
    assert_eq!(
        before["workspace"]["dependencies"]["serde"].to_string(),
        after["workspace"]["dependencies"]["serde"].to_string()
    );
    let members: &Array = after["workspace"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for member in CONTEXT_MEMBERS {
        assert!(
            members
                .iter()
                .any(|value: &Value| value.as_str() == Some(member))
        );
    }
    assert_eq!(
        render_context_manifest(source, &rendered).unwrap(),
        rendered
    );
}

#[test]
fn comparison_manifest_rejects_invalid_or_missing_workspace_wiring() {
    let source: &str =
        "[workspace]\nmembers = []\n[workspace.dependencies]\ntoml_edit = \"0.25.17\"\n";
    assert!(render_context_manifest(source, "not toml").is_err());
    assert!(render_context_manifest(source, "[package]\nname = \"library\"\n").is_err());
    assert!(render_context_manifest(source, "[workspace]\nmembers = false\n").is_err());
}

#[test]
fn comparison_manifest_keeps_an_existing_editor_requirement() {
    let source: &str =
        "[workspace]\nmembers = []\n[workspace.dependencies]\ntoml_edit = \"0.25.17\"\n";
    let comparison: &str =
        "[workspace]\nmembers = []\n[workspace.dependencies]\ntoml_edit = \"0.24\"\n";
    let rendered: String = render_context_manifest(source, comparison).unwrap();
    let after: DocumentMut = rendered.parse().unwrap();
    assert_eq!(
        after["workspace"]["dependencies"]["toml_edit"].as_str(),
        Some("0.24")
    );
}

fn context_temp_dir(label: &str) -> PathBuf {
    let nonce: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir: PathBuf = env::temp_dir().join(format!("hyperlane-perf-ctx-{label}-{}-{nonce}", id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn comparison_manifest_rejects_bad_source_and_missing_dependencies() {
    assert!(render_context_manifest("not toml", "[workspace]\n").is_err());
    assert!(
        render_context_manifest(
            "[workspace]\nmembers = []\n[workspace.dependencies]\n",
            "[workspace]\nmembers = []\n[workspace.dependencies]\n",
        )
        .is_err()
    );
    assert!(
        render_context_manifest(
            "[workspace]\nmembers = []\n[workspace.dependencies]\ntoml_edit = \"0.25\"\n",
            "[workspace]\nmembers = []\n",
        )
        .is_err()
    );
}

#[test]
fn prepares_context_manifest_success_and_error_paths() {
    assert!(prepare_context_manifest(Path::new("/"), Path::new("/tmp")).is_err());
    let base: PathBuf = context_temp_dir("prep");
    let repo: PathBuf = base.join("repo");
    let source_perf: PathBuf = repo.join("benchmarks");
    let context: PathBuf = base.join("context");
    fs::create_dir_all(&source_perf).unwrap();
    fs::create_dir_all(&context).unwrap();
    assert!(prepare_context_manifest(&source_perf, &context).is_err());
    let source_manifest: &str =
        "[workspace]\nmembers = [\"benchmarks\"]\n[workspace.dependencies]\ntoml_edit = \"0.25\"\n";
    fs::write(repo.join("Cargo.toml"), source_manifest).unwrap();
    assert!(prepare_context_manifest(&source_perf, &context).is_err());
    fs::write(context.join("Cargo.toml"), "not valid toml").unwrap();
    assert!(prepare_context_manifest(&source_perf, &context).is_err());
    let comparison_manifest: &str =
        "[workspace]\nmembers = [\"core\"]\n[workspace.dependencies]\nserde = \"1\"\n";
    fs::write(context.join("Cargo.toml"), comparison_manifest).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(
            context.join("Cargo.toml"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        let write_err: Result<(), String> = prepare_context_manifest(&source_perf, &context);
        fs::set_permissions(
            context.join("Cargo.toml"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(write_err.is_err());
    }
    assert!(prepare_context_manifest(&source_perf, &context).is_err());
    fs::write(repo.join("Cargo.lock"), "version = 4\n").unwrap();
    prepare_context_manifest(&source_perf, &context).unwrap();
    assert_eq!(
        fs::read_to_string(context.join("Cargo.lock")).unwrap(),
        "version = 4\n"
    );
    prepare_context_manifest(&source_perf, &context).unwrap();
    let _: Result<(), io::Error> = fs::remove_dir_all(&base);
}
