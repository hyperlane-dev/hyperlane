use super::*;

impl Display for CustomBroadcastKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl BroadcastTypeTrait for CustomBroadcastKey {}

impl Display for FixedBytesBroadcastKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl BroadcastTypeTrait for FixedBytesBroadcastKey {
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        if self.bytes.len() > buf.len() {
            return None;
        }
        buf[..self.bytes.len()].copy_from_slice(&self.bytes);
        Some(self.bytes.len())
    }
}
