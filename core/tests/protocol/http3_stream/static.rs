use super::*;

pub(super) static H3_GATE_NOTIFY: Notify = Notify::const_new();

pub(super) static H3_GATE_ARRIVED: AtomicUsize = AtomicUsize::new(0);
