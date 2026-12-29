use super::*;

pub(crate) struct MockTransport {
    pub(crate) reads: VecDeque<io::Result<Vec<u8>>>,
    pub(crate) fail_write: bool,
    pub(crate) written: Vec<u8>,
}

pub(crate) struct TempCertDir {
    pub(crate) path: PathBuf,
}
