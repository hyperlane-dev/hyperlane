use super::*;

/// An alias for `HashMapXxHash3_64<String, VecDeque<String>>`, representing all headers to be sent with the HTTP response.
pub type ResponseHeaders = HashMapXxHash3_64<String, VecDeque<String>>;
