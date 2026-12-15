use super::*;

/// Destination request, target buffer, and connection-local header pool populated during HTTP/3 QPACK decoding.
pub(crate) type H3DecodeDest<'a> = (
    &'a mut Request,
    &'a mut String,
    &'a mut Vec<(String, VecDeque<String>)>,
);
