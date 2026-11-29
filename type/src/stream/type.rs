use super::*;

/// Runtime-scoped mutex-guarded registry of shared WebSocket heartbeat wheels.
pub(crate) type WsHeartbeatRegistry = sync::Mutex<HashMap<(Id, u64), Arc<WsHeartbeatWheel>>>;
