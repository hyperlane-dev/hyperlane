use super::*;

pub(super) struct GatedH3Route;

pub(super) struct FastH3Route;

pub(super) struct BigSlabH3Route;

pub(super) struct UniDrainH3Route;

pub(super) struct SyncPanicH3Route;

pub(super) struct AsyncPanicH3Route;

pub(super) struct AsyncBackpressureH3Route;

pub(super) struct H3TestServerEndpoint {
    pub(super) stop_tx: watch::Sender<()>,
    pub(super) task: JoinHandle<()>,
}
