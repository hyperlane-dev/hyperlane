use super::*;

pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}
