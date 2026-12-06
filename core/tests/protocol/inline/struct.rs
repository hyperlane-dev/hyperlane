pub(super) struct YieldOnceInlineHook {
    pub(super) reject: bool,
    pub(super) close_hdr: bool,
}

pub(super) struct BigYieldHook {
    pub(super) reject: bool,
    pub(super) _pad: [u64; 128],
}

pub(super) struct PendingThenStatus {
    pub(super) polled: bool,
    pub(super) reject: bool,
    pub(super) _pad: [u64; 128],
}

pub(super) struct SmallPendingStatus {
    pub(super) remaining_pending: u8,
    pub(super) reject: bool,
}

pub(super) struct SyncStatusHook {
    pub(super) reject: bool,
}

pub(super) struct YieldOnceRejectHook;

pub(super) struct SyncRejectHook;
