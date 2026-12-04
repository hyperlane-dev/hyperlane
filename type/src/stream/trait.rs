use super::*;

/// A bidirectional byte pipe that a request/response cycle can run over.
///
/// The transport is the only part of the server that knows what is carrying
/// the bytes. Everything above this trait is protocol agnostic: a plain TCP
/// socket, a TLS session and a per-request duplex stream are the same thing to
/// the parsing pipeline once they are type erased behind `Transport`.
///
/// Implementations report their own socket metadata, so a transport without a
/// socket identity (a duplex pair, an in-memory pipe) answers with an error
/// instead of pretending to have an address.
pub trait Transport: AsyncRead + AsyncWrite + Debug + Unpin + Send + Sync {
    /// Reports the address of the remote end of the transport.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The remote address, or an error when the
    ///   transport has no socket identity.
    fn peer_addr(&self) -> Result<SocketAddr, io::Error>;

    /// Reports the address of the local end of the transport.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The local address, or an error when the
    ///   transport has no socket identity.
    fn local_addr(&self) -> Result<SocketAddr, io::Error>;

    /// Exposes a mutable dynamic reference for internal protocol transport downcasting.
    ///
    /// # Returns
    ///
    /// - `Option<&mut dyn Any>` - Concrete transport handle when supported.
    #[doc(hidden)]
    #[inline(always)]
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        None
    }

    /// Reports whether this transport can frame a [`Response`] directly without HTTP/1.1 serialization.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when [`Transport::poll_write_response`] is implemented.
    #[doc(hidden)]
    #[inline(always)]
    fn supports_direct_response(&self) -> bool {
        false
    }

    /// Directly frames and writes an HTTP [`Response`] onto a structured transport (HTTP/2 or HTTP/3).
    ///
    /// Returns `None` when the transport prefers falling back to standard wire serialization.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut Context<'_>` - The async task waker context.
    /// - `&mut Response` - The response to emit directly.
    /// - `bool` - Whether only the response head (`HEAD` request) must be transmitted.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<io::Result<()>>>` - Direct framing poll result, or `None` to fall back.
    #[doc(hidden)]
    #[inline(always)]
    fn poll_write_response(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _response: &mut Response,
        _is_head: bool,
    ) -> Option<Poll<io::Result<()>>> {
        None
    }
}
