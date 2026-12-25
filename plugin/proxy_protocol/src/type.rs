use super::*;

/// Parsed RFC 7239 `Forwarded` element `(client_ip, optional_port, optional_proto, optional_host)`.
pub(crate) type ForwardedElement<'a> = (IpAddr, Option<u16>, Option<&'a str>, Option<&'a str>);
