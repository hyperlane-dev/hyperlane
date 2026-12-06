use super::*;

pub(super) enum MockUdpStep {
    Packets(Vec<(Vec<u8>, usize)>),
    Err(ErrorKind),
}
