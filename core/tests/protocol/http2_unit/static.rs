use super::*;

pub(super) static GATE_NOTIFY: Notify = Notify::const_new();

pub(super) static GATE_ARRIVED: AtomicUsize = AtomicUsize::new(0);
