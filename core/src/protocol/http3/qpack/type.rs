use super::*;

/// Destination request, target buffer, and connection-local header pool populated during HTTP/3 QPACK decoding.
pub(crate) type H3DecodeDest<'a> = (
    &'a mut Request,
    &'a mut String,
    &'a mut Vec<(String, VecDeque<String>)>,
);

/// Mutable `host` header tracking state passed to outlined special-header QPACK validation.
pub(crate) type QpackHostState<'a> = (
    &'a mut bool,
    &'a mut bool,
    &'a mut StackBuf<u8, 128>,
    &'a mut Option<String>,
);
