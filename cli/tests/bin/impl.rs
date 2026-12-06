use super::*;

impl TempDirGuard {
    pub(crate) fn new(name: &str) -> Self {
        let path: PathBuf = temp_dir().join(format!("hyperlane_cli_bin_{name}_{}", process::id()));
        let _: Result<(), io::Error> = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _: Result<(), io::Error> = fs::remove_dir_all(&self.path);
    }
}
