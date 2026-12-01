use super::*;

/// Concrete asynchronous HTTP/1.1 client transport avoiding heap boxing and vtable dispatch on direct TCP/TLS.
pub(crate) enum AsyncClientTransport {
    /// Direct cleartext TCP socket (zero heap allocation).
    Tcp(tokio::net::TcpStream),
    /// Direct TLS-wrapped TCP socket.
    Tls(Box<TlsStream<tokio::net::TcpStream>>),
    /// Tunnelled proxy transport.
    Proxy(Box<dyn AsyncReadWrite>),
}

/// Concrete synchronous HTTP/1.1 client transport avoiding heap boxing and vtable dispatch on direct TCP/TLS.
pub(crate) enum SyncClientTransport {
    /// Direct cleartext TCP socket (zero heap allocation).
    Tcp(TcpStream),
    /// Direct TLS-wrapped TCP socket.
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    /// Tunnelled proxy transport.
    Proxy(Box<dyn ReadWrite>),
}
