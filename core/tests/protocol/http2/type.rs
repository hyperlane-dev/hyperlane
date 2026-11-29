use super::*;

pub(crate) type H2TlsSession = (
    SendRequest<Bytes>,
    h2::client::Connection<TlsStream<TcpStream>, Bytes>,
);

pub(crate) type H2Reply = (u16, Version, Vec<u8>);
