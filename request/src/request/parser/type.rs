use super::*;

/// The body framing and optional redirect location of the final response.
pub(crate) type ResponseHeadFields = (ResponseFraming, Option<Vec<u8>>);
