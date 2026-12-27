use super::*;

pub(super) type RejectCase<'a> = (
    Method,
    HttpVersion,
    Option<&'a str>,
    Option<&'a str>,
    Vec<u8>,
    usize,
);
