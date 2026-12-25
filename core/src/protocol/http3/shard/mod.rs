mod r#const;
mod r#fn;
mod r#struct;

#[cfg(test)]
#[path = "../../../../tests/protocol/http3_shard/mod.rs"]
mod tests;

pub(crate) use {r#const::*, r#fn::*, r#struct::*};

use super::*;
