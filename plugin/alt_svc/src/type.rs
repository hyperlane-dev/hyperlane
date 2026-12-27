use super::*;

/// Internal exact-path override entry `(normalized_path, optional_header)`.
pub(crate) type ExactPathEntry = (Box<str>, Option<Arc<str>>);

/// Internal exact-path partition `(linear_slice, hash_map_opt)`.
pub(crate) type ExactPathPartition = (
    Box<[ExactPathEntry]>,
    Option<HashMapXxHash3_64<Box<str>, Option<Arc<str>>>>,
);

/// Internal allowed `Alt-Used` host partition `(linear_slice, hash_set_opt)`.
pub(crate) type AllowedHostPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);
