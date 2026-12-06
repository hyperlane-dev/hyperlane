#[hyperlane::route("/macro-users/{id:[0-9]+}")]
pub(super) struct MacroUserRoute;

#[hyperlane::route("/macro-orders")]
pub(super) struct MacroCreateOrderRoute;
