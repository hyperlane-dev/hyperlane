use super::*;

fn perf_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperlane-performance")
}

fn server_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperlane-performance-server")
}

fn control_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperlane-performance-control")
}

fn loadgen_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperlane-performance-loadgen")
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn free_tcp_addr() -> String {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn free_udp_addr() -> String {
    let socket: UdpSocket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().to_string()
}

fn wait_for_log_marker(log_path: &Path, marker: &str, timeout_secs: u64) -> String {
    let deadline: Instant = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if let Ok(contents) = fs::read_to_string(log_path)
            && contents.contains(marker)
        {
            return contents;
        }
        sleep(Duration::from_millis(25));
    }
    fs::read_to_string(log_path).unwrap_or_default()
}

fn base_path_with(prefix: &Path) -> String {
    format!(
        "{}:{}",
        prefix.display(),
        env::var("PATH").unwrap_or_default()
    )
}

#[cfg(unix)]
#[test]
fn test_runner_cli_config_and_certificates() {
    let dir: TempDirGuard = TempDirGuard::new("cli_cfg_certs");
    let no_args: Output = Command::new(perf_bin()).env("PATH", "").output().unwrap();
    assert!(!no_args.status.success());
    let bad_cmds: [&[&str]; 6] = [
        &["unknown"],
        &["instrument"],
        &["build", "only-one"],
        &["bench", "only-one"],
        &["report", "a", "b"],
        &["certificates"],
    ];
    for args in bad_cmds {
        let out: Output = Command::new(perf_bin())
            .args(args)
            .env("PATH", "")
            .output()
            .unwrap();
        assert!(!out.status.success());
    }
    let deleted_cwd: Output = Command::new("/bin/sh")
        .args([
            "-c",
            "d=$(mktemp -d); cd \"$d\" && rmdir \"$d\" && exec \"$1\" report",
            "_",
            perf_bin(),
        ])
        .output()
        .unwrap();
    assert!(!deleted_cwd.status.success());
    let bad_env_cases: [(&str, &str); 4] = [
        ("PERF_REPEATS", "bad"),
        ("PERF_COOLDOWN_SHORT", "bad"),
        ("PERF_CONNECTIONS", "bad"),
        ("PERF_CONNECTIONS_SHORT", "bad"),
    ];
    for (key, value) in bad_env_cases {
        let out: Output = Command::new(perf_bin())
            .arg("report")
            .env(key, value)
            .env("PATH", "")
            .output()
            .unwrap();
        assert!(!out.status.success());
    }
    let ws_dir: PathBuf = dir.path().join("ws");
    let perf_sub: PathBuf = ws_dir.join("performance");
    let results_dir: PathBuf = perf_sub.join("results");
    fs::create_dir_all(&results_dir).unwrap();
    let sample_rows: &str = concat!(
        "{\"variant\":\"baseline\",\"protocol\":\"h1\",\"mode\":\"keepalive\",\"connections\":64,\"repeat\":1,\"result\":{\"errors\":0,\"rps\":100.0,\"p50_us\":10,\"p99_us\":20}}\n",
        "{\"variant\":\"candidate\",\"protocol\":\"h1\",\"mode\":\"keepalive\",\"connections\":64,\"repeat\":1,\"result\":{\"errors\":0,\"rps\":120.0,\"p50_us\":10,\"p99_us\":20}}\n"
    );
    let raw_file: PathBuf = results_dir.join("raw.jsonl");
    fs::write(&raw_file, sample_rows).unwrap();
    let default_report: Output = Command::new(perf_bin())
        .arg("report")
        .current_dir(&ws_dir)
        .env("PERF_NETWORK", "")
        .env("PERF_ROOT", "")
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(default_report.status.success());
    let explicit_report: Output = Command::new(perf_bin())
        .args(["report", &raw_file.display().to_string()])
        .current_dir(dir.path())
        .env("PERF_NETWORK", "custom-net")
        .env("PERF_ROOT", &perf_sub)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(explicit_report.status.success());
    let real_certs: PathBuf = dir.path().join("real_certs");
    let real_cert_out: Output = Command::new(perf_bin())
        .args(["certificates", &real_certs.display().to_string()])
        .output()
        .unwrap();
    assert!(real_cert_out.status.success());
    let no_openssl: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("no_ossl").display().to_string(),
        ])
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!no_openssl.status.success());
    let bad_tmpdir: PathBuf = dir.path().join("tmpfile");
    fs::write(&bad_tmpdir, b"x").unwrap();
    let tmp_fail: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("tmp_fail").display().to_string(),
        ])
        .env("TMPDIR", &bad_tmpdir)
        .output()
        .unwrap();
    assert!(!tmp_fail.status.success());
    let fake_bin: PathBuf = dir.path().join("fake_ossl_bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let work_log: PathBuf = dir.path().join("work_dir.txt");
    let fake_openssl: &str = r#"#!/bin/sh
mode="$FAKE_OSSL_MODE"
if [ "$mode" = "fail" ]; then
  echo "fake openssl failure" >&2
  exit 1
fi
if [ "$mode" = "noop" ]; then
  exit 0
fi
out_path=""
key_path=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-out" ]; then out_path="$arg"; fi
  if [ "$prev" = "-keyout" ]; then key_path="$arg"; fi
  prev="$arg"
done
if [ -n "$out_path" ]; then
  work_dir=$(dirname "$out_path")
  printf '%s' "$work_dir" > "$FAKE_WORK_LOG"
  printf 'dummy' > "$out_path"
fi
if [ -n "$key_path" ]; then
  printf 'dummy' > "$key_path"
fi
if [ "$mode" = "chmod_work_on_leaf" ] && [ "$1" = "req" ]; then
  case "$*" in
    *-x509*) ;;
    *) chmod 555 "$work_dir" ;;
  esac
fi
if [ "$mode" = "rm_work_on_verify" ] && [ "$1" = "verify" ]; then
  work_dir=$(cat "$FAKE_WORK_LOG")
  rm -rf "$work_dir"
fi
exit 0
"#;
    write_executable(&fake_bin.join("openssl"), fake_openssl);
    let path_env: String = base_path_with(&fake_bin);
    let fail_out: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("ossl_fail").display().to_string(),
        ])
        .env("PATH", &path_env)
        .env("FAKE_OSSL_MODE", "fail")
        .env("FAKE_WORK_LOG", &work_log)
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    let noop_out: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("ossl_noop").display().to_string(),
        ])
        .env("PATH", &path_env)
        .env("FAKE_OSSL_MODE", "noop")
        .env("FAKE_WORK_LOG", &work_log)
        .output()
        .unwrap();
    assert!(!noop_out.status.success());
    let ro_work_out: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("ossl_ro").display().to_string(),
        ])
        .env("PATH", &path_env)
        .env("FAKE_OSSL_MODE", "chmod_work_on_leaf")
        .env("FAKE_WORK_LOG", &work_log)
        .output()
        .unwrap();
    if let Ok(recorded) = fs::read_to_string(&work_log) {
        let recorded_path: PathBuf = PathBuf::from(recorded.trim());
        let _: Result<(), io::Error> =
            fs::set_permissions(&recorded_path, Permissions::from_mode(0o755));
        let _: Result<(), io::Error> = fs::remove_dir_all(&recorded_path);
    }
    assert!(!ro_work_out.status.success());
    let perm_dir: PathBuf = dir.path().join("ossl_perm");
    fs::create_dir_all(&perm_dir).unwrap();
    symlink("/dev/null", perm_dir.join("leaf.key")).unwrap();
    let perm_out: Output = Command::new(perf_bin())
        .args(["certificates", &perm_dir.display().to_string()])
        .env("PATH", &path_env)
        .env("FAKE_OSSL_MODE", "ok")
        .env("FAKE_WORK_LOG", &work_log)
        .output()
        .unwrap();
    assert!(!perm_out.status.success());
    let cleanup_out: Output = Command::new(perf_bin())
        .args([
            "certificates",
            &dir.path().join("ossl_rm").display().to_string(),
        ])
        .env("PATH", &path_env)
        .env("FAKE_OSSL_MODE", "rm_work_on_verify")
        .env("FAKE_WORK_LOG", &work_log)
        .output()
        .unwrap();
    assert!(!cleanup_out.status.success());
}

#[cfg(unix)]
#[test]
fn test_runner_instrument_build_and_sync_harness() {
    let dir: TempDirGuard = TempDirGuard::new("inst_build_sync");
    let fake_bin: PathBuf = dir.path().join("fake_bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let docker_script: &str = r#"#!/bin/sh
mode="$FAKE_DOCKER_MODE"
if [ "$1" = "ps" ]; then
  if [ "$FAKE_PS_MODE" = "fail" ]; then exit 1; fi
  if [ "$FAKE_PS_MODE" = "list" ]; then echo "perf-c1 perf-c2"; fi
  exit 0
fi
if [ "$1" = "rm" ]; then exit 0; fi
if [ "$1" = "network" ] && [ "$2" = "inspect" ]; then
  if [ "$mode" = "net_create_ok" ] || [ "$mode" = "net_create_fail" ]; then exit 1; fi
  if [ "$mode" = "net_create_spawn_err" ]; then /bin/rm -f "$0"; exit 1; fi
  if [ "$mode" = "build_spawn_err" ]; then /bin/rm -f "$0"; exit 0; fi
  exit 0
fi
if [ "$1" = "network" ] && [ "$2" = "create" ]; then
  if [ "$mode" = "net_create_fail" ]; then exit 1; fi
  exit 0
fi
if [ "$1" = "build" ]; then
  if [ "$mode" = "build_fail" ]; then exit 1; fi
  if [ "$mode" = "build_fail_control" ]; then
    case "$*" in
      *control-runtime*) exit 1 ;;
    esac
  fi
  exit 0
fi
exit 0
"#;
    let cargo_script: &str = r#"#!/bin/sh
if [ "$FAKE_CARGO_MODE" = "fail" ]; then
  echo "fake cargo lock mismatch" >&2
  exit 1
fi
exit 0
"#;
    let openssl_script: &str = r#"#!/bin/sh
out_path=""
key_path=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-out" ]; then out_path="$arg"; fi
  if [ "$prev" = "-keyout" ]; then key_path="$arg"; fi
  prev="$arg"
done
if [ -n "$out_path" ]; then printf 'cert' > "$out_path"; fi
if [ -n "$key_path" ]; then printf 'key' > "$key_path"; fi
exit 0
"#;
    let docker_path: PathBuf = fake_bin.join("docker");
    let cargo_path: PathBuf = fake_bin.join("cargo");
    write_executable(&docker_path, docker_script);
    write_executable(&cargo_path, cargo_script);
    write_executable(&fake_bin.join("openssl"), openssl_script);
    let path_env: String = base_path_with(&fake_bin);
    let repo: PathBuf = dir.path().join("repo");
    let root: PathBuf = repo.join("performance");
    let certs: PathBuf = dir.path().join("certs");
    fs::create_dir_all(root.join("docker")).unwrap();
    fs::write(root.join("docker/Dockerfile.perf"), "FROM scratch\n").unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nmembers = [\"performance\"]\n[workspace.dependencies]\ntoml_edit = \"0.25\"\n",
    )
    .unwrap();
    fs::write(repo.join("Cargo.lock"), "version = 4\n").unwrap();
    let no_docker: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!no_docker.status.success());
    let net_create_fail: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "net_create_fail")
        .output()
        .unwrap();
    assert!(!net_create_fail.status.success());
    let net_create_ok: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "net_create_ok")
        .output()
        .unwrap();
    assert!(net_create_ok.status.success());
    let missing_cert_files: [&str; 3] = ["ca.pem", "leaf.pem", "leaf.key"];
    for file_name in missing_cert_files {
        fs::remove_file(certs.join(file_name)).unwrap();
        let out: Output = Command::new(perf_bin())
            .args(["build", "baseline", &repo.display().to_string()])
            .env("PATH", &path_env)
            .env("PERF_ROOT", &root)
            .env("PERF_CERTS", &certs)
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let build_fail: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "build_fail")
        .output()
        .unwrap();
    assert!(!build_fail.status.success());
    let build_fail_ctrl: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "build_fail_control")
        .output()
        .unwrap();
    assert!(!build_fail_ctrl.status.success());
    let no_lib_manifest: PathBuf = dir.path().join("empty_ctx");
    fs::create_dir_all(&no_lib_manifest).unwrap();
    let missing_manifest_out: Output = Command::new(perf_bin())
        .args(["build", "baseline", &no_lib_manifest.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    assert!(!missing_manifest_out.status.success());
    let bad_root_missing: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", dir.path().join("does_not_exist"))
        .output()
        .unwrap();
    assert!(!bad_root_missing.status.success());
    let bad_root_no_df: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &no_lib_manifest)
        .output()
        .unwrap();
    assert!(!bad_root_no_df.status.success());
    let bad_ctx_missing: Output = Command::new(perf_bin())
        .args([
            "instrument",
            &dir.path().join("absent_ctx").display().to_string(),
        ])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .output()
        .unwrap();
    assert!(!bad_ctx_missing.status.success());
    let same_ctx_root: Output = Command::new(perf_bin())
        .args(["instrument", &root.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    assert!(!same_ctx_root.status.success());
    let ctx: PathBuf = dir.path().join("comparison_ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(
        ctx.join("Cargo.toml"),
        "[workspace]\nmembers = [\"core\"]\n[workspace.dependencies]\nserde = \"1\"\n",
    )
    .unwrap();
    let sync_ok: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    assert!(sync_ok.status.success());
    let sync_cargo_fail: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_CARGO_MODE", "fail")
        .output()
        .unwrap();
    assert!(!sync_cargo_fail.status.success());
    fs::remove_dir_all(ctx.join("performance")).unwrap();
    fs::write(ctx.join("performance"), b"stale file").unwrap();
    let sync_file_rm: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    assert!(sync_file_rm.status.success());
    fs::set_permissions(&ctx, Permissions::from_mode(0o555)).unwrap();
    let rm_err: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::set_permissions(&ctx, Permissions::from_mode(0o755)).unwrap();
    assert!(!rm_err.status.success());
    fs::remove_dir_all(ctx.join("performance")).unwrap();
    fs::set_permissions(&ctx, Permissions::from_mode(0o555)).unwrap();
    let mkdir_err: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::set_permissions(&ctx, Permissions::from_mode(0o755)).unwrap();
    assert!(!mkdir_err.status.success());
    let locked_ctx: PathBuf = dir.path().join("locked_ctx");
    fs::create_dir_all(&locked_ctx).unwrap();
    fs::set_permissions(&locked_ctx, Permissions::from_mode(0o000)).unwrap();
    let inspect_err: Output = Command::new(perf_bin())
        .args(["instrument", &locked_ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::set_permissions(&locked_ctx, Permissions::from_mode(0o755)).unwrap();
    assert!(!inspect_err.status.success());
    let unreadable_dir: PathBuf = root.join("unreadable_sub");
    fs::create_dir_all(&unreadable_dir).unwrap();
    fs::set_permissions(&unreadable_dir, Permissions::from_mode(0o000)).unwrap();
    let read_dir_err: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::set_permissions(&unreadable_dir, Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(&unreadable_dir).unwrap();
    assert!(!read_dir_err.status.success());
    let unreadable_file: PathBuf = root.join("unreadable_file");
    fs::write(&unreadable_file, b"secret").unwrap();
    fs::set_permissions(&unreadable_file, Permissions::from_mode(0o000)).unwrap();
    let copy_file_err: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::set_permissions(&unreadable_file, Permissions::from_mode(0o644)).unwrap();
    fs::remove_file(&unreadable_file).unwrap();
    assert!(!copy_file_err.status.success());
    let link_in_root: PathBuf = root.join("bad_link");
    symlink("docker/Dockerfile.perf", &link_in_root).unwrap();
    let link_err: Output = Command::new(perf_bin())
        .args(["build", "candidate", &ctx.display().to_string()])
        .env("PATH", &path_env)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .output()
        .unwrap();
    fs::remove_file(&link_in_root).unwrap();
    assert!(!link_err.status.success());
    let self_del_bin: PathBuf = dir.path().join("self_del_bin");
    fs::create_dir_all(&self_del_bin).unwrap();
    write_executable(&self_del_bin.join("docker"), docker_script);
    let silent_spawn_err: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &self_del_bin)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "net_create_spawn_err")
        .output()
        .unwrap();
    assert!(!silent_spawn_err.status.success());
    write_executable(&self_del_bin.join("docker"), docker_script);
    let run_cmd_spawn_err: Output = Command::new(perf_bin())
        .args(["instrument", &repo.display().to_string()])
        .env("PATH", &self_del_bin)
        .env("PERF_ROOT", &root)
        .env("PERF_CERTS", &certs)
        .env("FAKE_DOCKER_MODE", "build_spawn_err")
        .output()
        .unwrap();
    assert!(!run_cmd_spawn_err.status.success());
}

#[cfg(unix)]
#[test]
fn test_runner_bench_pair_control_and_cleanup() {
    let dir: TempDirGuard = TempDirGuard::new("bench_matrix");
    let fake_bin: PathBuf = dir.path().join("fake_bin");
    let state_dir: PathBuf = dir.path().join("state");
    let results: PathBuf = dir.path().join("results");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let docker_script: &str = r#"#!/bin/sh
mode="$FAKE_BENCH_MODE"
state="$FAKE_STATE_DIR"
if [ "$1" = "ps" ]; then
  if [ "$FAKE_PS_MODE" = "fail" ]; then exit 1; fi
  if [ "$FAKE_PS_MODE" = "list" ]; then echo "perf-c1"; fi
  exit 0
fi
if [ "$1" = "rm" ]; then exit 0; fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  img="$5"
  if [ "$mode" = "img_fail" ]; then exit 1; fi
  if [ "$mode" = "img_empty_first" ]; then
    case "$img" in *:baseline) echo ""; exit 0 ;; esac
  fi
  if [ "$mode" = "img_empty_second" ]; then
    case "$img" in *:candidate) echo ""; exit 0 ;; esac
  fi
  if [ "$mode" = "img_same" ]; then echo "sha256:same"; exit 0; fi
  echo "sha256:$img"
  exit 0
fi
if [ "$1" = "run" ]; then
  if [ "$2" = "-d" ]; then
    if [ "$mode" = "server_run_fail" ]; then exit 1; fi
    if [ "$mode" = "server_del_after_run" ]; then /bin/rm -f "$0"; exit 0; fi
    exit 0
  fi
  if [ "$mode" = "pair_empty" ]; then exit 0; fi
  if [ "$mode" = "pair_rm_out" ]; then
    /bin/rm -f "$PERF_RESULTS"/first-*.json
    exit 0
  fi
  if [ "$mode" = "pair_ro_raw" ]; then
    /bin/chmod 444 "$PERF_RESULTS/raw.jsonl"
    echo '{"errors":0,"rps":100.0,"p50_us":10,"p99_us":20}'
    exit 0
  fi
  case "$*" in
    *perf-loadgen-control-*)
      if [ "$mode" = "ctrl_drive_fail" ]; then exit 1; fi
      if [ "$mode" = "ctrl_drive_empty" ]; then exit 0; fi
      ;;
  esac
  echo '{"errors":0,"rps":100.0,"p50_us":10,"p99_us":20}'
  exit 0
fi
if [ "$1" = "logs" ]; then
  c="$2"
  if [ "$mode" = "server_never_ready" ]; then
    echo "booting"
    exit 0
  fi
  if [ "$mode" = "server_ready_second" ]; then
    f="$state/$c.seen"
    if [ ! -f "$f" ]; then
      : > "$f"
      echo "starting"
      exit 0
    fi
  fi
  if [ "$mode" = "pair_ro_results" ]; then
    case "$c" in *candidate*) /bin/chmod 555 "$PERF_RESULTS" ;; esac
  fi
  if [ "$mode" = "pair_del_before_spawn" ]; then
    case "$c" in *candidate*) /bin/rm -f "$0" ;; esac
  fi
  if [ "$mode" = "ctrl_del_before_drive" ]; then
    case "$c" in *perf-server-control-*) /bin/rm -f "$0" ;; esac
  fi
  echo "ready on 0.0.0.0:8080"
  exit 0
fi
if [ "$1" = "inspect" ]; then
  if [ "$mode" = "server_never_ready" ]; then exit 1; fi
  exit 0
fi
exit 0
"#;
    write_executable(&fake_bin.join("docker"), docker_script);
    let path_env: String = base_path_with(&fake_bin);
    let blocker: PathBuf = dir.path().join("blocker");
    fs::write(&blocker, b"x").unwrap();
    let res_mkdir_err: Output = Command::new(perf_bin())
        .args(["bench", "baseline", "candidate"])
        .env("PATH", &path_env)
        .env("PERF_RESULTS", blocker.join("sub"))
        .output()
        .unwrap();
    assert!(!res_mkdir_err.status.success());
    let dir_raw_res: PathBuf = dir.path().join("dir_raw");
    fs::create_dir_all(dir_raw_res.join("raw.jsonl")).unwrap();
    let trunc_err: Output = Command::new(perf_bin())
        .args(["bench", "baseline", "candidate"])
        .env("PATH", &path_env)
        .env("PERF_RESULTS", &dir_raw_res)
        .output()
        .unwrap();
    assert!(!trunc_err.status.success());
    let fail_modes: [&str; 12] = [
        "img_fail",
        "img_empty_first",
        "img_empty_second",
        "img_same",
        "server_run_fail",
        "server_never_ready",
        "pair_empty",
        "pair_rm_out",
        "pair_ro_raw",
        "pair_ro_results",
        "ctrl_drive_fail",
        "ctrl_drive_empty",
    ];
    for mode in fail_modes {
        let mode_res: PathBuf = dir.path().join(format!("res_{mode}"));
        let out: Output = Command::new(perf_bin())
            .args(["bench", "baseline", "candidate"])
            .env("PATH", &path_env)
            .env("PERF_RESULTS", &mode_res)
            .env("PERF_PROTOCOLS", "h1")
            .env("PERF_MODES", "keepalive")
            .env("PERF_CONNECTIONS", "2")
            .env("PERF_REPEATS", "1")
            .env("PERF_COOLDOWN_SHORT", "0")
            .env("FAKE_BENCH_MODE", mode)
            .env("FAKE_STATE_DIR", &state_dir)
            .env("FAKE_PS_MODE", "fail")
            .output()
            .unwrap();
        let _: Result<(), io::Error> =
            fs::set_permissions(&mode_res, Permissions::from_mode(0o755));
        let _: Result<(), io::Error> =
            fs::set_permissions(mode_res.join("raw.jsonl"), Permissions::from_mode(0o644));
        assert!(!out.status.success(), "mode {mode} should fail");
    }
    let self_del_modes: [&str; 3] = [
        "server_del_after_run",
        "pair_del_before_spawn",
        "ctrl_del_before_drive",
    ];
    for mode in self_del_modes {
        let del_bin: PathBuf = dir.path().join(format!("del_bin_{mode}"));
        fs::create_dir_all(&del_bin).unwrap();
        write_executable(&del_bin.join("docker"), docker_script);
        let mode_res: PathBuf = dir.path().join(format!("res_{mode}"));
        let out: Output = Command::new(perf_bin())
            .args(["bench", "baseline", "candidate"])
            .env("PATH", &del_bin)
            .env("PERF_RESULTS", &mode_res)
            .env("PERF_PROTOCOLS", "h1")
            .env("PERF_MODES", "keepalive")
            .env("PERF_CONNECTIONS", "2")
            .env("PERF_REPEATS", "1")
            .env("FAKE_BENCH_MODE", mode)
            .env("FAKE_STATE_DIR", &state_dir)
            .output()
            .unwrap();
        assert!(!out.status.success(), "self-del mode {mode} should fail");
    }
    let full_matrix: Output = Command::new(perf_bin())
        .args(["bench", "baseline", "candidate"])
        .env("PATH", &path_env)
        .env("PERF_RESULTS", &results)
        .env("PERF_PROTOCOLS", "h1 h1-tls h2c h2-tls h3 custom")
        .env("PERF_MODES", "keepalive short")
        .env("PERF_CONNECTIONS", "2")
        .env("PERF_CONNECTIONS_SHORT", "2")
        .env("PERF_REPEATS", "2")
        .env("PERF_COOLDOWN_SHORT", "0")
        .env("FAKE_BENCH_MODE", "server_ready_second")
        .env("FAKE_STATE_DIR", &state_dir)
        .env("FAKE_PS_MODE", "list")
        .output()
        .unwrap();
    assert!(full_matrix.status.success());
    let raw_contents: String = fs::read_to_string(results.join("raw.jsonl")).unwrap();
    assert!(raw_contents.contains("\"protocol\":\"h3\""));
    assert!(raw_contents.contains("\"mode\":\"short\""));
}

#[cfg(unix)]
#[test]
fn test_server_control_and_loadgen_binaries_loopback() {
    let dir: TempDirGuard = TempDirGuard::new("loopback");
    let certs: PathBuf = dir.path().join("certs");
    let cert_out: Output = Command::new(perf_bin())
        .args(["certificates", &certs.display().to_string()])
        .output()
        .unwrap();
    assert!(cert_out.status.success());
    let ca: String = certs.join("ca.pem").display().to_string();
    let leaf: String = certs.join("leaf.pem").display().to_string();
    let key: String = certs.join("leaf.key").display().to_string();
    let lg_bad: Output = Command::new(loadgen_bin())
        .arg("--nonsense")
        .output()
        .unwrap();
    assert_eq!(lg_bad.status.code(), Some(2));
    let srv_bad_proto: Output = Command::new(server_bin())
        .env_remove("BENCH_ADDR")
        .env("BENCH_PROTOCOL", "bad")
        .output()
        .unwrap();
    assert!(!srv_bad_proto.status.success());
    let srv_bad_addr: Output = Command::new(server_bin())
        .env("BENCH_ADDR", "999.999.999.999:0")
        .env_remove("BENCH_PROTOCOL")
        .output()
        .unwrap();
    assert!(!srv_bad_addr.status.success());
    let srv_missing_tls: Output = Command::new(server_bin())
        .env("BENCH_ADDR", "127.0.0.1:0")
        .env("BENCH_PROTOCOL", "http1-tls")
        .env_remove("BENCH_TLS_CERT")
        .env_remove("BENCH_TLS_KEY")
        .output()
        .unwrap();
    assert!(!srv_missing_tls.status.success());
    let srv_h1_addr: String = free_tcp_addr();
    let srv_h1_log: PathBuf = dir.path().join("srv_h1.log");
    let srv_h1_file: File = File::create(&srv_h1_log).unwrap();
    let mut srv_h1: ChildGuard = ChildGuard::new(
        Command::new(server_bin())
            .env("BENCH_ADDR", &srv_h1_addr)
            .env("BENCH_PROTOCOL", "http1")
            .stdout(Stdio::from(srv_h1_file))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let ready_text: String = wait_for_log_marker(&srv_h1_log, "ready on", 10);
    assert!(ready_text.contains("ready on"));
    let lg_srv_h1: Output = Command::new(loadgen_bin())
        .args([
            "--addr",
            &srv_h1_addr,
            "--protocol",
            "h1",
            "--mode",
            "keepalive",
            "--connections",
            "1",
            "--duration",
            "1",
            "--warmup",
            "0",
        ])
        .output()
        .unwrap();
    assert!(lg_srv_h1.status.success());
    let lg_srv_stdout: String = String::from_utf8_lossy(&lg_srv_h1.stdout).into_owned();
    assert!(lg_srv_stdout.contains("\"requests\":"));
    let watchdog_text: String = wait_for_log_marker(&srv_h1_log, "allocations_per_request", 3);
    assert!(watchdog_text.contains("ready on"));
    let srv_h1_status: ExitStatus = srv_h1.stop_gracefully();
    assert!(srv_h1_status.success());
    let srv_tls_addr: String = free_tcp_addr();
    let srv_tls_log: PathBuf = dir.path().join("srv_tls.log");
    let srv_tls_file: File = File::create(&srv_tls_log).unwrap();
    let mut srv_tls: ChildGuard = ChildGuard::new(
        Command::new(server_bin())
            .env("BENCH_ADDR", &srv_tls_addr)
            .env("BENCH_PROTOCOL", "http1-tls")
            .env("BENCH_TLS_CERT", &leaf)
            .env("BENCH_TLS_KEY", &key)
            .stdout(Stdio::from(srv_tls_file))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(wait_for_log_marker(&srv_tls_log, "ready on", 10).contains("ready on"));
    let lg_srv_tls: Output = Command::new(loadgen_bin())
        .args([
            "--addr",
            &srv_tls_addr,
            "--protocol",
            "h1-tls",
            "--mode",
            "short",
            "--connections",
            "1",
            "--duration",
            "1",
            "--warmup",
            "0",
            "--ca",
            &ca,
        ])
        .output()
        .unwrap();
    assert!(lg_srv_tls.status.success());
    assert!(srv_tls.stop_gracefully().success());
    let ctrl_bad_proto: Output = Command::new(control_bin())
        .env_remove("BENCH_ADDR")
        .env("BENCH_PROTOCOL", "bad")
        .output()
        .unwrap();
    assert!(!ctrl_bad_proto.status.success());
    let ctrl_bad_addr: Output = Command::new(control_bin())
        .env("BENCH_ADDR", "999.999.999.999:0")
        .env_remove("BENCH_PROTOCOL")
        .output()
        .unwrap();
    assert!(!ctrl_bad_addr.status.success());
    let ctrl_stream_cases: [(&str, &str, bool); 4] = [
        ("http1", "h1", false),
        ("http1-tls", "h1-tls", true),
        ("http2", "h2c", false),
        ("http2-tls", "h2-tls", true),
    ];
    for (srv_proto, lg_proto, tls) in ctrl_stream_cases {
        let addr: String = free_tcp_addr();
        let log_path: PathBuf = dir.path().join(format!("ctrl_{srv_proto}.log"));
        let log_file: File = File::create(&log_path).unwrap();
        let mut cmd: Command = Command::new(control_bin());
        cmd.env("BENCH_ADDR", &addr)
            .env("BENCH_PROTOCOL", srv_proto)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::null());
        if tls {
            cmd.env("BENCH_TLS_CERT", &leaf).env("BENCH_TLS_KEY", &key);
        }
        let mut ctrl: ChildGuard = ChildGuard::new(cmd.spawn().unwrap());
        assert!(wait_for_log_marker(&log_path, "ready on", 10).contains("ready on"));
        if tls
            && srv_proto == "http1-tls"
            && let Ok(mut raw) = TcpStream::connect(&addr)
        {
            let _: Result<(), io::Error> = raw.write_all(b"not-tls-handshake\r\n");
        }
        let mut lg_cmd: Command = Command::new(loadgen_bin());
        lg_cmd.args([
            "--addr",
            &addr,
            "--protocol",
            lg_proto,
            "--mode",
            "keepalive",
            "--connections",
            "1",
            "--duration",
            "1",
            "--warmup",
            "0",
        ]);
        if tls {
            lg_cmd.args(["--ca", &ca]);
        }
        let lg_out: Output = lg_cmd.output().unwrap();
        assert!(lg_out.status.success());
        assert!(ctrl.stop_gracefully().success());
    }
    let ctrl_h3_addr: String = free_udp_addr();
    let ctrl_h3_log: PathBuf = dir.path().join("ctrl_h3.log");
    let ctrl_h3_file: File = File::create(&ctrl_h3_log).unwrap();
    let mut ctrl_h3: ChildGuard = ChildGuard::new(
        Command::new(control_bin())
            .env("BENCH_ADDR", &ctrl_h3_addr)
            .env("BENCH_PROTOCOL", "http3")
            .env("BENCH_TLS_CERT", &leaf)
            .env("BENCH_TLS_KEY", &key)
            .stdout(Stdio::from(ctrl_h3_file))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(wait_for_log_marker(&ctrl_h3_log, "ready on", 10).contains("ready on"));
    let other_certs: PathBuf = dir.path().join("other_certs");
    let other_cert_out: Output = Command::new(perf_bin())
        .args(["certificates", &other_certs.display().to_string()])
        .output()
        .unwrap();
    assert!(other_cert_out.status.success());
    let wrong_ca: String = other_certs.join("ca.pem").display().to_string();
    let lg_h3_bad_ca: Output = Command::new(loadgen_bin())
        .args([
            "--addr",
            &ctrl_h3_addr,
            "--protocol",
            "h3",
            "--mode",
            "keepalive",
            "--connections",
            "1",
            "--duration",
            "1",
            "--warmup",
            "0",
            "--ca",
            &wrong_ca,
        ])
        .output()
        .unwrap();
    assert!(lg_h3_bad_ca.status.success());
    let lg_h3: Output = Command::new(loadgen_bin())
        .args([
            "--addr",
            &ctrl_h3_addr,
            "--protocol",
            "h3",
            "--mode",
            "keepalive",
            "--connections",
            "1",
            "--duration",
            "1",
            "--warmup",
            "0",
            "--ca",
            &ca,
        ])
        .output()
        .unwrap();
    assert!(lg_h3.status.success());
    assert!(ctrl_h3.stop_gracefully().success());
    let emfile_addr: String = free_tcp_addr();
    let emfile_log: PathBuf = dir.path().join("ctrl_emfile.log");
    let emfile_file: File = File::create(&emfile_log).unwrap();
    let mut emfile_child: ChildGuard = ChildGuard::new(
        Command::new("/bin/sh")
            .args(["-c", "ulimit -n 24 && exec \"$1\"", "_", control_bin()])
            .env("BENCH_ADDR", &emfile_addr)
            .env("BENCH_PROTOCOL", "http1")
            .stdout(Stdio::from(emfile_file))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(wait_for_log_marker(&emfile_log, "ready on", 10).contains("ready on"));
    let mut held: Vec<TcpStream> = Vec::new();
    for _ in 0..40 {
        if let Ok(stream) = TcpStream::connect(&emfile_addr) {
            held.push(stream);
        }
        if let Some(child) = emfile_child.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            assert!(!status.success());
            drop(emfile_child.child.take());
            break;
        }
        sleep(Duration::from_millis(10));
    }
    drop(held);
}
