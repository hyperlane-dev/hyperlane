mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../../../../tests/protocol/http3_proto/mod.rs"]
mod tests;

pub(crate) use {r#const::*, r#fn::*, r#static::*, r#struct::*};

use super::*;
