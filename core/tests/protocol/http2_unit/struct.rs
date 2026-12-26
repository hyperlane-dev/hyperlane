use super::*;

pub(super) struct SlowH2Route;

pub(super) struct FastH2Route;

pub(super) struct GatedH2Route;

pub(super) struct DeferredPanicH2Route;

pub(super) struct DeferredSilentH2Route;

pub(super) struct SilentH2Route;

pub(super) struct MockH2Io {
    pub(super) read_chunks: VecDeque<Poll<io::Result<Vec<u8>>>>,
    pub(super) write_results: VecDeque<Poll<io::Result<usize>>>,
    pub(super) written: Vec<u8>,
}
