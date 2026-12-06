#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct CustomBroadcastKey(pub(super) String);

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct FixedBytesBroadcastKey {
    pub(super) bytes: Vec<u8>,
    pub(super) text: String,
}
