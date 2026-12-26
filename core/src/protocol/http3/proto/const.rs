/// Maximum number of UDP datagrams received in one batched `quinn_udp` call.
pub(crate) const H3_UDP_BATCH_SIZE: usize = 32;

/// Number of rotating `BytesMut` slabs in the UDP receive ring so multi-core workers always reclaim in place.
pub(crate) const H3_RECV_SLAB_COUNT: usize = 8;

/// Capacity of each rotating `BytesMut` slab supplying zero-alloc packet buffers to `quinn-proto`.
pub(crate) const H3_RECV_SLAB_CAPACITY: usize = 64 * 1024;

/// Maximum number of UDP datagrams transmitted per connection poll before yielding.
pub(crate) const H3_MAX_TRANSMIT_DATAGRAMS: usize = 64;

/// Maximum total UDP datagrams processed in one endpoint turn before yielding to Tokio.
pub(crate) const H3_RECV_MAX_DATAGRAMS: usize = 128;

/// Advertised QUIC maximum UDP payload size keeping per-batch receive buffers L2-cache resident.
pub(crate) const H3_ENDPOINT_MAX_UDP_PAYLOAD: u16 = 4096;

/// Maximum single UDP receive payload size capped for per-slot buffer allocation.
pub(crate) const H3_MAX_UDP_PAYLOAD_CAP: usize = 64 * 1024;

/// Error message returned when a QUIC stream operation runs on a closed connection.
pub(crate) const H3_PROTO_CONNECTION_CLOSED: &str = "quic connection closed";

/// Error message returned when a QUIC stream was already closed or reset.
pub(crate) const H3_PROTO_STREAM_CLOSED: &str = "quic stream closed";

/// Error message returned when the peer stops accepting data on a send stream.
pub(crate) const H3_PROTO_STREAM_STOPPED: &str = "quic stream stopped";

/// Error message returned when the peer resets a receive stream.
pub(crate) const H3_PROTO_STREAM_RESET: &str = "quic stream reset";
