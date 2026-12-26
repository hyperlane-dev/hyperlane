/// Completed HTTP/2 header block descriptor `(stream_id, end_stream, is_trailer, inline_span)`.
pub(crate) type H2CompletedHeaderBlock = (u32, bool, bool, Option<(usize, usize)>);
