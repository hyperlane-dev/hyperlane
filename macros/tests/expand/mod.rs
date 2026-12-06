mod r#fn;
mod r#impl;
mod r#struct;

use r#struct::*;

use std::{fmt, mem::size_of_val};

use {hyperlane::*, serde::Deserialize};
