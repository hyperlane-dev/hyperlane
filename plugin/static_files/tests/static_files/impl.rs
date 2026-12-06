use super::*;

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let Self { path } = self;
        let _: io::Result<()> = remove_dir_all(path);
    }
}
