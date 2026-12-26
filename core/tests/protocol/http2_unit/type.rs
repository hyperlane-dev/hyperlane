use super::*;

pub(super) type H2TestClientPair = (SendRequest<Bytes>, JoinHandle<()>);
