/// Pre-joined header string and deduplicated client-hint token list produced by hint compilation.
pub(crate) type CompiledHintList = (Option<Box<str>>, Box<[Box<str>]>);
