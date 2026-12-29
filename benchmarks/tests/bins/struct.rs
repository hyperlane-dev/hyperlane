use super::*;

pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}

pub(crate) struct ChildGuard {
    pub(crate) child: Option<Child>,
}
