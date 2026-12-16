use super::*;

/// Static methods for [`WatchRunner`].
impl WatchRunner {
    /// Execute watch command using notify crate to monitor file changes
    /// and restart `cargo run` when source files are modified.
    ///
    /// # Returns
    ///
    /// - `Result<(), io::Error>` - Success or error.
    pub async fn execute_watch() -> Result<(), io::Error> {
        let src_path: PathBuf = PathBuf::from("src");
        if !src_path.exists() {
            return Err(io::Error::other(ERROR_SRC_DIRECTORY_NOT_FOUND));
        }
        let mut active_child: Child = spawn_cargo_run()?;
        let (tx, mut rx): (Sender<Option<Event>>, Receiver<Option<Event>>) = channel(None);
        let shutdown_tx: Sender<Option<Event>> = tx.clone();
        let shutdown_task: JoinHandle<()> = spawn(async move {
            let _: Result<(), io::Error> = ctrl_c().await;
            let _: Result<(), SendError<Option<Event>>> = shutdown_tx.send(None);
        });
        let mut watcher: RecommendedWatcher =
            recommended_watcher(move |result: Result<Event, Error>| {
                let _: Option<Result<(), SendError<Option<Event>>>> =
                    result.ok().map(|event: Event| tx.send(Some(event)));
            })
            .map_err(io::Error::other)?;
        watcher
            .watch(&src_path, RecursiveMode::Recursive)
            .map_err(io::Error::other)?;
        log::info!("Watching src/ for changes...");
        let mut debounce: Interval = interval(Duration::from_millis(500));
        debounce.tick().await;
        loop {
            let _: Result<(), RecvError> = rx.changed().await;
            let Some(event) = rx.borrow().clone() else {
                break;
            };
            let has_rust_change: bool = event
                .paths
                .iter()
                .any(|path: &PathBuf| path.extension().is_some_and(|ext: &OsStr| ext == "rs"));
            if !has_rust_change {
                continue;
            }
            log::warn!("File change detected: {}", event.paths[0].display());
            debounce.reset();
            sleep(Duration::from_millis(300)).await;
            stop_cargo_run(active_child).await;
            active_child = spawn_cargo_run()?;
        }
        shutdown_task.abort();
        stop_cargo_run(active_child).await;
        Ok(())
    }
}
