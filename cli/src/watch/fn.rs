use super::*;

/// Spawns `cargo run` as a managed child process that terminates cleanly on restart or drop.
///
/// # Returns
///
/// - `Result<Child, io::Error>` - The spawned child process handle.
pub(crate) fn spawn_cargo_run() -> Result<Child, io::Error> {
    Command::new(CARGO_RUN_PROGRAM)
        .arg("run")
        .kill_on_drop(true)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
}

/// Terminates an active watched child process before restarting or shutting down.
///
/// # Arguments
///
/// - `Child` - The active child process handle.
pub(crate) async fn stop_cargo_run(mut process: Child) {
    let _: Result<(), io::Error> = process.kill().await;
    let _: Result<_, io::Error> = process.wait().await;
}
