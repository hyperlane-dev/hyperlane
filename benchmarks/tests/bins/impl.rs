use super::*;

impl TempDirGuard {
    pub(crate) fn new(name: &str) -> Self {
        let nonce: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path: PathBuf = temp_dir().join(format!(
            "hyperlane_perf_bins_{name}_{}_{nonce}",
            process::id()
        ));
        let _: Result<(), io::Error> = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn restore_tree_permissions(dir: &Path) {
        let _: Result<(), io::Error> = fs::set_permissions(dir, Permissions::from_mode(0o755));
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let entry_path: PathBuf = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&entry_path) {
                if meta.file_type().is_dir() {
                    Self::restore_tree_permissions(&entry_path);
                } else if meta.file_type().is_file() {
                    let _: Result<(), io::Error> =
                        fs::set_permissions(&entry_path, Permissions::from_mode(0o644));
                }
            }
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        Self::restore_tree_permissions(&self.path);
        let _: Result<(), io::Error> = fs::remove_dir_all(&self.path);
    }
}

impl ChildGuard {
    pub(crate) fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    pub(crate) fn stop_gracefully(&mut self) -> ExitStatus {
        let mut child: Child = self.child.take().unwrap();
        #[cfg(unix)]
        {
            let pid_str: String = child.id().to_string();
            let _: Result<Output, io::Error> =
                Command::new("kill").args(["-INT", &pid_str]).output();
        }
        let deadline: Instant = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                return status;
            }
            sleep(Duration::from_millis(25));
        }
        let _: Result<(), io::Error> = child.kill();
        child.wait().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            {
                let pid_str: String = child.id().to_string();
                let _: Result<Output, io::Error> =
                    Command::new("kill").args(["-INT", &pid_str]).output();
            }
            let deadline: Instant = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                sleep(Duration::from_millis(20));
            }
            let _: Result<(), io::Error> = child.kill();
            let _: Result<ExitStatus, io::Error> = child.wait();
        }
    }
}
