use super::*;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_hyperlane")
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq: usize = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name: String = format!(
        "{}.tmp.{}.{}",
        path.file_name().unwrap().to_string_lossy(),
        process::id(),
        seq
    );
    let tmp_path: PathBuf = path.with_file_name(tmp_name);
    let mut file: File = File::create(&tmp_path).unwrap();
    file.write_all(body.as_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let mut perms: Permissions = fs::metadata(&tmp_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&tmp_path, perms).unwrap();
    fs::rename(&tmp_path, path).unwrap();
}

#[test]
fn test_bin_help_version_and_fmt() {
    let dir: TempDirGuard = TempDirGuard::new("help_ver_fmt");
    let help_out: Output = Command::new(bin_path()).arg("--help").output().unwrap();
    assert!(help_out.status.success());
    let ver_out: Output = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    let rs_file: PathBuf = dir.path().join("demo.rs");
    fs::write(&rs_file, "#[methods( get , post )]\nfn demo() {}\n").unwrap();
    let fmt_check_fail: Output = Command::new(bin_path())
        .args(["fmt", "--check", "--path"])
        .arg(&rs_file)
        .output()
        .unwrap();
    assert!(!fmt_check_fail.status.success());
    let fmt_default_cwd: Output = Command::new(bin_path())
        .arg("fmt")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(fmt_default_cwd.status.success());
    assert_eq!(
        fs::read_to_string(&rs_file).unwrap(),
        "#[methods(get, post)]\nfn demo() {}\n"
    );
    #[cfg(unix)]
    {
        let ws_dir: PathBuf = dir.path().join("ws_fail");
        let fake_bin: PathBuf = dir.path().join("fmt_fake_bin");
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"ws_fail\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(ws_dir.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        let flag_file: PathBuf = dir.path().join("cargo_called.flag");
        let cargo_script: String = format!(
            "#!/bin/sh\nif [ -f \"{}\" ]; then echo cargo_fmt_err >&2; exit 1; fi\n: > \"{}\"\nexit 0\n",
            flag_file.display(),
            flag_file.display()
        );
        write_executable(&fake_bin.join("cargo"), &cargo_script);
        let fmt_cargo_fail: Output = Command::new(bin_path())
            .args(["fmt", "--path"])
            .arg(&ws_dir)
            .env("PATH", format!("{}:/usr/bin:/bin", fake_bin.display()))
            .output()
            .unwrap();
        assert!(!fmt_cargo_fail.status.success());
    }
}

#[cfg(unix)]
#[test]
fn test_bin_new_all_paths() {
    let dir: TempDirGuard = TempDirGuard::new("new_paths");
    let fake_bin_fail: PathBuf = dir.path().join("fake_bin_fail");
    let fake_bin_ok: PathBuf = dir.path().join("fake_bin_ok");
    let fake_bin_clone_fail: PathBuf = dir.path().join("fake_bin_clone_fail");
    fs::create_dir_all(&fake_bin_fail).unwrap();
    fs::create_dir_all(&fake_bin_ok).unwrap();
    fs::create_dir_all(&fake_bin_clone_fail).unwrap();
    let missing_name: Output = Command::new(bin_path()).arg("new").output().unwrap();
    assert!(!missing_name.status.success());
    let invalid_name: Output = Command::new(bin_path())
        .args(["new", "bad/name"])
        .output()
        .unwrap();
    assert!(!invalid_name.status.success());
    let no_git: Output = Command::new(bin_path())
        .args(["new", "proj_no_git"])
        .current_dir(dir.path())
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!no_git.status.success());
    write_executable(&fake_bin_fail.join("git"), "#!/bin/sh\nexit 1\n");
    let git_ver_fail: Output = Command::new(bin_path())
        .args(["new", "proj_ver_fail"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin_fail)
        .output()
        .unwrap();
    assert!(!git_ver_fail.status.success());
    write_executable(
        &fake_bin_ok.join("git"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then exit 0; fi\nif [ \"$1\" = \"clone\" ]; then /bin/mkdir -p \"$3\"; exit 0; fi\nexit 1\n",
    );
    let ok_out: Output = Command::new(bin_path())
        .args(["new", "proj_ok"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin_ok)
        .output()
        .unwrap();
    assert!(ok_out.status.success());
    assert!(dir.path().join("proj_ok").is_dir());
    let exists_out: Output = Command::new(bin_path())
        .args(["new", "proj_ok"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin_ok)
        .output()
        .unwrap();
    assert!(!exists_out.status.success());
    write_executable(
        &fake_bin_clone_fail.join("git"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then exit 0; fi\necho clone_err >&2\nexit 1\n",
    );
    let clone_fail: Output = Command::new(bin_path())
        .args(["new", "proj_clone_fail"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin_clone_fail)
        .output()
        .unwrap();
    assert!(!clone_fail.status.success());
}

#[cfg(unix)]
#[test]
fn test_bin_template_all_types_and_errors() {
    let dir: TempDirGuard = TempDirGuard::new("template_all");
    let fake_bin: PathBuf = dir.path().join("fake_bin");
    fs::create_dir_all(&fake_bin).unwrap();
    write_executable(&fake_bin.join("cargo"), "#!/bin/sh\nexit 0\n");
    let missing_type: Output = Command::new(bin_path()).arg("template").output().unwrap();
    assert!(!missing_type.status.success());
    let missing_name: Output = Command::new(bin_path())
        .args(["template", "controller"])
        .output()
        .unwrap();
    assert!(!missing_name.status.success());
    let model_no_sub: Output = Command::new(bin_path())
        .args(["template", "model", "bad_sub", "user"])
        .output()
        .unwrap();
    assert!(!model_no_sub.status.success());
    let invalid_comp: Output = Command::new(bin_path())
        .args(["template", "controller", "bad!name"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin)
        .output()
        .unwrap();
    assert!(!invalid_comp.status.success());
    let dash_comp: Output = Command::new(bin_path())
        .args(["template", "controller", "a_b-1"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin)
        .output()
        .unwrap();
    assert!(dash_comp.status.success());
    let cases: [&[&str]; 11] = [
        &["template", "controller", "user"],
        &["template", "domain", "user"],
        &["template", "exception", "user"],
        &["template", "mapper", "user"],
        &["template", "repository", "user"],
        &["template", "service", "user"],
        &["template", "utils", "user"],
        &["template", "view", "user"],
        &["template", "model", "application", "app_item"],
        &["template", "model", "request", "req_item"],
        &["template", "model", "response", "resp_item"],
    ];
    for args in cases {
        let out: Output = Command::new(bin_path())
            .args(args)
            .current_dir(dir.path())
            .env("PATH", &fake_bin)
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let dup_out: Output = Command::new(bin_path())
        .args(["template", "controller", "user"])
        .current_dir(dir.path())
        .env("PATH", &fake_bin)
        .output()
        .unwrap();
    assert!(!dup_out.status.success());
    let outside: PathBuf = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let escape_dir: PathBuf = dir.path().join("escape_ws");
    fs::create_dir_all(escape_dir.join("application")).unwrap();
    symlink(&outside, escape_dir.join("application/controller")).unwrap();
    let escape_out: Output = Command::new(bin_path())
        .args(["template", "controller", "escaped"])
        .current_dir(&escape_dir)
        .env("PATH", &fake_bin)
        .output()
        .unwrap();
    assert!(!escape_out.status.success());
}

#[cfg(unix)]
#[test]
fn test_bin_watch_missing_src_and_reload_shutdown() {
    let dir: TempDirGuard = TempDirGuard::new("watch_flow");
    let no_src: Output = Command::new(bin_path())
        .arg("watch")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!no_src.status.success());
    let src_dir: PathBuf = dir.path().join("src");
    let fake_bin: PathBuf = dir.path().join("fake_bin");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    let log_file: PathBuf = dir.path().join("runs.log");
    let script: String = format!(
        "#!/bin/sh\necho run >> \"{}\"\nwhile true; do sleep 1; done\n",
        log_file.display()
    );
    write_executable(&fake_bin.join("cargo"), &script);
    let path_env: String = format!(
        "{}:{}",
        fake_bin.display(),
        env::var("PATH").unwrap_or_default()
    );
    let mut child: Child = Command::new(bin_path())
        .arg("watch")
        .current_dir(dir.path())
        .env("PATH", &path_env)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline: Instant = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if fs::read_to_string(&log_file)
            .map(|s: String| !s.is_empty())
            .unwrap_or(false)
        {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    sleep(Duration::from_millis(600));
    fs::write(src_dir.join("notes.txt"), "non-rust").unwrap();
    sleep(Duration::from_millis(250));
    let mut main_rev: usize = 0;
    fs::write(src_dir.join("main.rs"), "fn main() {}\n").unwrap();
    let mut next_nudge: Instant = Instant::now() + Duration::from_secs(2);
    let reload_deadline: Instant = Instant::now() + Duration::from_secs(20);
    while Instant::now() < reload_deadline {
        let count: usize = fs::read_to_string(&log_file)
            .map(|s: String| s.lines().count())
            .unwrap_or(0);
        if count >= 2 {
            break;
        }
        if Instant::now() >= next_nudge {
            main_rev += 1;
            fs::write(
                src_dir.join("main.rs"),
                format!("fn main() {{ let _v: usize = {main_rev}; }}\n"),
            )
            .unwrap();
            next_nudge = Instant::now() + Duration::from_secs(2);
        }
        sleep(Duration::from_millis(50));
    }
    let pid_str: String = child.id().to_string();
    let _: Output = Command::new("kill")
        .args(["-INT", &pid_str])
        .output()
        .unwrap();
    let status: ExitStatus = child.wait().unwrap();
    assert!(status.success());
    let run_count: usize = fs::read_to_string(&log_file)
        .map(|s: String| s.lines().count())
        .unwrap_or(0);
    assert!(run_count >= 2);
}
