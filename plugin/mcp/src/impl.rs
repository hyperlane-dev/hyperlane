use super::*;

/// Implements [`Hasher`] for [`McpU128Hasher`] using 2-instruction Fibonacci mixing for `u128` session tokens.
impl Hasher for McpU128Hasher {
    /// Returns the computed 64-bit hash digest.
    ///
    /// # Returns
    ///
    /// - `u64` - Mixed 64-bit hash value.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes raw bytes into the hash state (fallback for generic `Hasher` contract).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(SPLITMIX_GAMMA);
        }
        *state = h;
    }

    /// Hashes a 128-bit session token in two ALU instructions without looping.
    ///
    /// # Arguments
    ///
    /// - `u128` - Decoded 128-bit session key.
    #[inline(always)]
    fn write_u128(&mut self, i: u128) {
        let Self { state } = self;
        let folded: u64 = (i as u64) ^ ((i >> 64) as u64);
        *state = folded.wrapping_mul(SPLITMIX_GAMMA);
    }
}

/// Formatting / debug-printing for [`McpError`].
impl Display for McpError {
    /// Formats the [`McpError`] via the supplied formatter.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter receiving the formatted output.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - A `fmt::Result` value.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(msg) | Self::NotFound(msg) | Self::Internal(msg) => {
                f.write_str(msg)
            }
        }
    }
}

/// Implements [`Error`] for [`McpError`].
impl Error for McpError {}

/// Zero-allocation Serde [`Visitor`] borrowing strings directly from raw JSON slices.
impl<'de> Visitor<'de> for McpBorrowStrVisitor {
    type Value = McpBorrowStr<'de>;

    /// Describes the expected JSON string value.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_FIELD)
    }

    /// Borrows an unescaped string slice directly from the request bytes without allocating.
    ///
    /// # Arguments
    ///
    /// - `&'de str` - Borrowed JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Borrowed string wrapper.
    #[inline]
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpBorrowStr(Cow::Borrowed(v)))
    }

    /// Clones a transient unescaped string slice when borrowing is unavailable.
    ///
    /// # Arguments
    ///
    /// - `&str` - Transient JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Owned string wrapper.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpBorrowStr(Cow::Owned(v.to_owned())))
    }

    /// Moves an already-owned string without re-allocating.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Owned string wrapper.
    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpBorrowStr(Cow::Owned(v)))
    }
}

/// Implements [`Deserialize`] for [`McpBorrowStr`].
impl<'de> Deserialize<'de> for McpBorrowStr<'de> {
    /// Deserializes a JSON string borrowing directly when unescaped.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Borrowed or owned string wrapper.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(McpBorrowStrVisitor)
    }
}

/// Permissive zero-allocation Serde [`Visitor`] returning `Some` for strings and draining non-strings into `None`.
impl<'de> Visitor<'de> for McpOptBorrowStrVisitor {
    type Value = McpOptBorrowStr<'de>;

    /// Describes expected JSON values.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_PARAMS)
    }

    /// Borrows an unescaped JSON string directly from the input slice.
    ///
    /// # Arguments
    ///
    /// - `&'de str` - Borrowed JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `Some` borrowed string wrapper.
    #[inline]
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(Some(Cow::Borrowed(v))))
    }

    /// Clones a transient unescaped JSON string slice.
    ///
    /// # Arguments
    ///
    /// - `&str` - Transient JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `Some` owned string wrapper.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(Some(Cow::Owned(v.to_owned()))))
    }

    /// Takes ownership of an already-allocated JSON string.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned JSON string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `Some` owned string wrapper.
    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(Some(Cow::Owned(v))))
    }

    /// Discards a JSON `null` value as `None`.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `None` wrapper.
    #[inline]
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(None))
    }

    /// Discards a JSON boolean value as `None`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored boolean value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `None` wrapper.
    #[inline]
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(None))
    }

    /// Discards a signed integer JSON value as `None`.
    ///
    /// # Arguments
    ///
    /// - `i64` - Ignored signed integer value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `None` wrapper.
    #[inline]
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(None))
    }

    /// Discards an unsigned integer JSON value as `None`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Ignored unsigned integer value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `None` wrapper.
    #[inline]
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(None))
    }

    /// Discards a floating-point JSON value as `None`.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored floating-point value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `None` wrapper.
    #[inline]
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpOptBorrowStr(None))
    }

    /// Drains a JSON array without allocating and returns `None`.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - `None` wrapper.
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(McpOptBorrowStr(None))
    }

    /// Drains a JSON object without allocating and returns `None`.
    ///
    /// # Arguments
    ///
    /// - `A` - Map access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - `None` wrapper.
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(McpOptBorrowStr(None))
    }
}

/// Implements [`Deserialize`] for [`McpOptBorrowStr`].
impl<'de> Deserialize<'de> for McpOptBorrowStr<'de> {
    /// Deserializes any JSON value into `Some(str)` when a string or `None` otherwise.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Permissive string wrapper.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(McpOptBorrowStrVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] decoding JSON-RPC 2.0 request field names.
impl<'de> Visitor<'de> for McpRpcFieldVisitor {
    type Value = McpRpcField;

    /// Describes expected JSON-RPC field keys.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_FIELD)
    }

    /// Matches JSON-RPC field names without allocating.
    ///
    /// # Arguments
    ///
    /// - `&str` - Decoded field name.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field discriminator.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match v {
            KEY_JSONRPC => McpRpcField::JsonRpc,
            KEY_METHOD => McpRpcField::Method,
            KEY_ID => McpRpcField::Id,
            KEY_PARAMS => McpRpcField::Params,
            _ => McpRpcField::Ignore,
        })
    }
}

/// Implements [`Deserialize`] for [`McpRpcField`].
impl<'de> Deserialize<'de> for McpRpcField {
    /// Deserializes a JSON-RPC request field identifier without allocation.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Matched field variant.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(McpRpcFieldVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] decoding JSON-RPC 2.0 correlation ids.
impl<'de> Visitor<'de> for McpRpcIdVisitor {
    type Value = McpRpcId<'de>;

    /// Describes expected correlation id values.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_ID)
    }

    /// Decodes `null` correlation ids.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Null`].
    #[inline]
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::Null)
    }

    /// Decodes unsigned integer correlation ids without allocation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unsigned integer id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::U64`].
    #[inline]
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::U64(v))
    }

    /// Decodes signed integer correlation ids without allocation.
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed integer id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::I64`].
    #[inline]
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::I64(v))
    }

    /// Borrows an unescaped string correlation id directly from request bytes.
    ///
    /// # Arguments
    ///
    /// - `&'de str` - Borrowed string id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Str`].
    #[inline]
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::Str(Cow::Borrowed(v)))
    }

    /// Clones a transient string correlation id.
    ///
    /// # Arguments
    ///
    /// - `&str` - Transient string id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Str`].
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::Str(Cow::Owned(v.to_owned())))
    }

    /// Takes ownership of an already-allocated string correlation id.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned string id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Str`].
    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::Str(Cow::Owned(v)))
    }

    /// Decodes boolean correlation ids into fallback [`Value`].
    ///
    /// # Arguments
    ///
    /// - `bool` - Boolean value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Other`].
    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpRpcId::Other(Value::Bool(v)))
    }

    /// Decodes floating-point correlation ids into fallback [`Value`].
    ///
    /// # Arguments
    ///
    /// - `f64` - Floating-point value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpRpcId::Other`] or [`McpRpcId::Null`].
    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Number::from_f64(v).map_or(McpRpcId::Null, |n: Number| {
            McpRpcId::Other(Value::Number(n))
        }))
    }
}

/// Implements [`Deserialize`] for [`McpRpcId`].
impl<'de> Deserialize<'de> for McpRpcId<'de> {
    /// Deserializes a JSON-RPC correlation id without allocating for common integer/string/null ids.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed correlation id.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(McpRpcIdVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] for `tools/call` and `prompts/get` parameter field names.
impl<'de> Visitor<'de> for McpNamedParamsFieldVisitor {
    type Value = McpNamedParamsField;

    /// Describes expected parameter field names.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_FIELD)
    }

    /// Matches `"name"` and `"arguments"` parameter keys without allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Parameter key name.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field variant.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match v {
            KEY_NAME => McpNamedParamsField::Name,
            KEY_ARGUMENTS => McpNamedParamsField::Arguments,
            _ => McpNamedParamsField::Ignore,
        })
    }
}

/// Implements [`Deserialize`] for [`McpNamedParamsField`].
impl<'de> Deserialize<'de> for McpNamedParamsField {
    /// Deserializes a named-call parameter field identifier.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Field variant.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(McpNamedParamsFieldVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] decoding `tools/call` / `prompts/get` params directly.
impl<'de> Visitor<'de> for McpNamedParamsVisitor {
    type Value = McpNamedParamsSeed<'de>;

    /// Describes expected parameter JSON values.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_PARAMS)
    }

    /// Extracts `"name"` and `"arguments"` directly from a JSON object without building an outer `Map`.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde map access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Decoded named parameters.
    #[inline]
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut name: Option<Cow<'de, str>> = None;
        let mut arguments: Option<Value> = None;
        while let Some(field) = map.next_key::<McpNamedParamsField>()? {
            match field {
                McpNamedParamsField::Name => {
                    let val: McpOptBorrowStr<'de> = map.next_value()?;
                    name = val.0;
                }
                McpNamedParamsField::Arguments => {
                    arguments = Some(map.next_value()?);
                }
                McpNamedParamsField::Ignore => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(McpNamedParamsSeed(McpParsedParams::Named {
            name,
            arguments,
        }))
    }

    /// Marks `null` params as invalid object params.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks boolean params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks signed integer params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `i64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks unsigned integer params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `u64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks float params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks string params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `&str` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }

    /// Drains and marks array params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - [`McpParsedParams::Invalid`].
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(McpNamedParamsSeed(McpParsedParams::Invalid))
    }
}

/// Implements [`Deserialize`] for [`McpNamedParamsSeed`].
impl<'de> Deserialize<'de> for McpNamedParamsSeed<'de> {
    /// Deserializes named call params directly via [`McpNamedParamsVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed params wrapper.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(McpNamedParamsVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] for `resources/read` parameter field names.
impl<'de> Visitor<'de> for McpUriParamsFieldVisitor {
    type Value = McpUriParamsField;

    /// Describes expected resource parameter field names.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_FIELD)
    }

    /// Matches `"uri"` without allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Field key name.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field variant.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(if v == KEY_URI {
            McpUriParamsField::Uri
        } else {
            McpUriParamsField::Ignore
        })
    }
}

/// Implements [`Deserialize`] for [`McpUriParamsField`].
impl<'de> Deserialize<'de> for McpUriParamsField {
    /// Deserializes a resource-read parameter field identifier.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Field variant.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(McpUriParamsFieldVisitor)
    }
}

/// Zero-allocation Serde [`Visitor`] decoding `resources/read` params directly.
impl<'de> Visitor<'de> for McpUriParamsVisitor {
    type Value = McpUriParamsSeed<'de>;

    /// Describes expected resource parameter JSON values.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_PARAMS)
    }

    /// Extracts `"uri"` directly without allocating an outer `serde_json::Map`.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde map access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Decoded resource URI parameters.
    #[inline]
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut uri: Option<String> = None;
        while let Some(field) = map.next_key::<McpUriParamsField>()? {
            match field {
                McpUriParamsField::Uri => {
                    let val: McpOptBorrowStr<'de> = map.next_value()?;
                    uri = val.0.map(Cow::into_owned);
                }
                McpUriParamsField::Ignore => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(McpUriParamsSeed(McpParsedParams::Uri { uri }))
    }

    /// Marks `null` params as invalid object params.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks boolean params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks signed integer params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `i64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks unsigned integer params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `u64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks float params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Marks string params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `&str` - Ignored value.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - [`McpParsedParams::Invalid`].
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }

    /// Drains and marks array params as invalid object params.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - [`McpParsedParams::Invalid`].
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(McpUriParamsSeed(McpParsedParams::Invalid))
    }
}

/// Implements [`Deserialize`] for [`McpUriParamsSeed`].
impl<'de> Deserialize<'de> for McpUriParamsSeed<'de> {
    /// Deserializes resource-read params directly via [`McpUriParamsVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed params wrapper.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(McpUriParamsVisitor)
    }
}

/// Single-pass zero-allocation Serde [`Visitor`] for [`McpRpcRequest`].
impl<'de> Visitor<'de> for McpRpcRequestVisitor {
    type Value = McpRpcRequest<'de>;

    /// Describes expected JSON-RPC 2.0 request objects.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_MCP_REQUEST)
    }

    /// Decodes a JSON-RPC 2.0 envelope skipping or directly decoding `"params"` based on `"method"`.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde map access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Decoded [`McpRpcRequest`].
    #[inline]
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut jsonrpc: Option<Cow<'de, str>> = None;
        let mut method: Option<Cow<'de, str>> = None;
        let mut id: Option<McpRpcId<'de>> = None;
        let mut params: McpParsedParams<'de> = McpParsedParams::None;
        while let Some(field) = map.next_key::<McpRpcField>()? {
            match field {
                McpRpcField::JsonRpc => {
                    let val: Option<McpBorrowStr<'de>> = map.next_value()?;
                    jsonrpc = val.map(|s: McpBorrowStr<'de>| s.0);
                }
                McpRpcField::Method => {
                    let val: Option<McpBorrowStr<'de>> = map.next_value()?;
                    method = val.map(|s: McpBorrowStr<'de>| s.0);
                }
                McpRpcField::Id => {
                    id = Some(map.next_value()?);
                }
                McpRpcField::Params => {
                    params = match method.as_deref() {
                        Some(
                            METHOD_INITIALIZE
                            | METHOD_PING
                            | METHOD_TOOLS_LIST
                            | METHOD_RESOURCES_LIST
                            | METHOD_PROMPTS_LIST
                            | METHOD_NOTIF_INITIALIZED,
                        ) => {
                            let _: IgnoredAny = map.next_value()?;
                            McpParsedParams::None
                        }
                        Some(METHOD_TOOLS_CALL | METHOD_PROMPTS_GET) => {
                            let seed: McpNamedParamsSeed<'de> = map.next_value()?;
                            seed.0
                        }
                        Some(METHOD_RESOURCES_READ) => {
                            let seed: McpUriParamsSeed<'de> = map.next_value()?;
                            seed.0
                        }
                        _ => McpParsedParams::Raw(map.next_value()?),
                    };
                }
                McpRpcField::Ignore => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(McpRpcRequest {
            jsonrpc,
            method,
            id,
            params,
        })
    }
}

/// Implements [`Deserialize`] for [`McpRpcRequest`].
impl<'de> Deserialize<'de> for McpRpcRequest<'de> {
    /// Deserializes a JSON-RPC 2.0 request envelope directly via [`McpRpcRequestVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Decoded request envelope.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(McpRpcRequestVisitor)
    }
}

/// Default construction for [`McpServerConfig`].
impl Default for McpServerConfig {
    /// Constructs a default [`McpServerConfig`] value.
    fn default() -> Self {
        Self {
            name: DEFAULT_MCP_SERVER_NAME.to_owned(),
            version: DEFAULT_MCP_SERVER_VERSION.to_owned(),
            protocol_version: DEFAULT_MCP_PROTOCOL_VERSION.to_owned(),
            endpoint: DEFAULT_MCP_ENDPOINT.to_owned(),
            allowed_origins: Vec::new(),
            max_sessions: DEFAULT_MCP_MAX_SESSIONS,
            max_body_size: DEFAULT_MCP_MAX_BODY_SIZE,
            session_ttl_ms: DEFAULT_MCP_SESSION_TTL_MS,
        }
    }
}

/// Inherent fluent builders for [`McpServerConfig`].
impl McpServerConfig {
    /// Returns a configuration with the given advertised server name.
    ///
    /// # Arguments
    ///
    /// - `N` - Server name convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_name<N>(mut self, name: N) -> Self
    where
        N: Into<String>,
    {
        self.set_name(name.into());
        self
    }

    /// Returns a configuration with the given advertised server version.
    ///
    /// # Arguments
    ///
    /// - `V` - Version string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_version<V>(mut self, version: V) -> Self
    where
        V: Into<String>,
    {
        self.set_version(version.into());
        self
    }

    /// Returns a configuration with the given MCP endpoint path.
    ///
    /// # Arguments
    ///
    /// - `E` - Endpoint path convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint<E>(mut self, endpoint: E) -> Self
    where
        E: Into<String>,
    {
        self.set_endpoint(endpoint.into());
        self
    }

    /// Returns a configuration with the given allowed `Origin` allowlist.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Allowed `Origin` header values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_origins(mut self, allowed_origins: Vec<String>) -> Self {
        self.set_allowed_origins(allowed_origins);
        self
    }

    /// Returns a configuration with the given maximum concurrent session count.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum tracked concurrent sessions.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.set_max_sessions(max_sessions);
        self
    }

    /// Returns a configuration with the given maximum incoming body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum request body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_size(mut self, max_body_size: usize) -> Self {
        self.set_max_body_size(max_body_size);
        self
    }

    /// Returns a configuration with the given session idle TTL in milliseconds (`0` disables expiration).
    ///
    /// # Arguments
    ///
    /// - `u64` - Session TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_session_ttl_ms(mut self, session_ttl_ms: u64) -> Self {
        self.set_session_ttl_ms(session_ttl_ms);
        self
    }
}

/// Inherent implementation of [`McpToolResult`].
impl McpToolResult {
    /// Creates a plain-text MCP tool result block.
    ///
    /// # Arguments
    ///
    /// - `T` - Text content convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Non-error text tool result.
    pub fn text<T>(text: T) -> Self
    where
        T: Into<String>,
    {
        Self {
            content: vec![mcp_text_content(text.into())],
            is_error: false,
        }
    }

    /// Creates an error-flagged text MCP tool result block.
    ///
    /// # Arguments
    ///
    /// - `T` - Error message convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Tool result with `is_error == true`.
    pub fn error_text<T>(text: T) -> Self
    where
        T: Into<String>,
    {
        Self {
            content: vec![mcp_text_content(text.into())],
            is_error: true,
        }
    }
}

/// Default construction for [`McpRegistry`].
impl Default for McpRegistry {
    /// Constructs a default [`McpRegistry`] value.
    fn default() -> Self {
        Self::new()
    }
}

/// Inherent implementation of [`McpRegistry`].
impl McpRegistry {
    /// Creates an empty [`McpRegistry`] with a sharded session table.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready MCP registry.
    pub fn new() -> Self {
        let shards: Arc<[McpSessionShard; MCP_SESSION_SHARD_COUNT]> =
            Arc::new(from_fn(|_: usize| McpSessionShard {
                map: RwLock::new(McpSessionMap::with_hasher(BuildHasherDefault::default())),
            }));
        Self {
            small_tools: Vec::new(),
            small_tools_len_mask: 0,
            small_resources: Vec::new(),
            small_resources_len_mask: 0,
            small_prompts: Vec::new(),
            small_prompts_len_mask: 0,
            tools: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            resources: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            prompts: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            tools_list_cache: Arc::new(OnceLock::new()),
            resources_list_cache: Arc::new(OnceLock::new()),
            prompts_list_cache: Arc::new(OnceLock::new()),
            session_shards: shards,
            session_count: Arc::new(AtomicUsize::new(0)),
            next_session_seq: Arc::new(AtomicU64::new(1)),
            session_seed: mcp_random_seed(),
            epoch: Instant::now(),
        }
    }

    /// Inserts a boxed tool entry into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `McpTool` - Tool metadata.
    /// - `McpToolHandler` - Boxed tool handler.
    fn register_tool_inner(&mut self, meta: McpTool, boxed: McpToolHandler) {
        let Self {
            small_tools,
            small_tools_len_mask,
            tools,
            tools_list_cache,
            ..
        } = self;
        let key: String = meta.get_name().clone();
        let klen: usize = key.len();
        let entry: RegisteredTool = RegisteredTool {
            meta,
            handler: boxed,
        };
        tools.insert(key.clone(), entry.clone());
        if tools.len() <= MCP_SMALL_REGISTRY_LIMIT {
            if klen < 64 {
                *small_tools_len_mask |= 1u64 << klen;
            } else {
                *small_tools_len_mask |= 1u64;
            }
            if let Some((_, slot)) = small_tools
                .iter_mut()
                .find(|(existing, _): &&mut (String, RegisteredTool)| existing == &key)
            {
                *slot = entry;
            } else {
                small_tools.push((key, entry));
            }
        } else {
            small_tools.clear();
            *small_tools_len_mask = 0;
        }
        *tools_list_cache = Arc::new(OnceLock::new());
    }

    /// Inserts a boxed resource entry into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `McpResource` - Resource metadata.
    /// - `McpResourceHandler` - Boxed resource handler.
    fn register_resource_inner(&mut self, meta: McpResource, boxed: McpResourceHandler) {
        let Self {
            small_resources,
            small_resources_len_mask,
            resources,
            resources_list_cache,
            ..
        } = self;
        let key: String = meta.get_uri().clone();
        let klen: usize = key.len();
        let entry: RegisteredResource = RegisteredResource {
            meta,
            handler: boxed,
        };
        resources.insert(key.clone(), entry.clone());
        if resources.len() <= MCP_SMALL_REGISTRY_LIMIT {
            if klen < 64 {
                *small_resources_len_mask |= 1u64 << klen;
            } else {
                *small_resources_len_mask |= 1u64;
            }
            if let Some((_, slot)) = small_resources
                .iter_mut()
                .find(|(existing, _): &&mut (String, RegisteredResource)| existing == &key)
            {
                *slot = entry;
            } else {
                small_resources.push((key, entry));
            }
        } else {
            small_resources.clear();
            *small_resources_len_mask = 0;
        }
        *resources_list_cache = Arc::new(OnceLock::new());
    }

    /// Inserts a boxed prompt entry into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `McpPrompt` - Prompt metadata.
    /// - `McpPromptHandler` - Boxed prompt handler.
    fn register_prompt_inner(&mut self, meta: McpPrompt, boxed: McpPromptHandler) {
        let Self {
            small_prompts,
            small_prompts_len_mask,
            prompts,
            prompts_list_cache,
            ..
        } = self;
        let key: String = meta.get_name().clone();
        let klen: usize = key.len();
        let entry: RegisteredPrompt = RegisteredPrompt {
            meta,
            handler: boxed,
        };
        prompts.insert(key.clone(), entry.clone());
        if prompts.len() <= MCP_SMALL_REGISTRY_LIMIT {
            if klen < 64 {
                *small_prompts_len_mask |= 1u64 << klen;
            } else {
                *small_prompts_len_mask |= 1u64;
            }
            if let Some((_, slot)) = small_prompts
                .iter_mut()
                .find(|(existing, _): &&mut (String, RegisteredPrompt)| existing == &key)
            {
                *slot = entry;
            } else {
                small_prompts.push((key, entry));
            }
        } else {
            small_prompts.clear();
            *small_prompts_len_mask = 0;
        }
        *prompts_list_cache = Arc::new(OnceLock::new());
    }

    /// Registers an MCP tool and its async handler.
    ///
    /// # Arguments
    ///
    /// - `McpTool` - Tool metadata and JSON input schema.
    /// - `F` - Async handler invoked on `tools/call`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This registry for fluent chaining.
    pub fn register_tool<F, Fut>(&mut self, meta: McpTool, handler: F) -> &mut Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<McpToolResult, McpError>> + Send + 'static,
    {
        let boxed: McpToolHandler = Arc::new(move |args: Value| Box::pin(handler(args)));
        self.register_tool_inner(meta, boxed);
        self
    }

    /// Registers an MCP resource and its async content reader.
    ///
    /// # Arguments
    ///
    /// - `McpResource` - Resource metadata.
    /// - `F` - Async handler invoked on `resources/read`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This registry for fluent chaining.
    pub fn register_resource<F, Fut>(&mut self, meta: McpResource, handler: F) -> &mut Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<McpResourceContent, McpError>> + Send + 'static,
    {
        let boxed: McpResourceHandler = Arc::new(move |uri: String| Box::pin(handler(uri)));
        self.register_resource_inner(meta, boxed);
        self
    }

    /// Registers an MCP prompt template and its async renderer.
    ///
    /// # Arguments
    ///
    /// - `McpPrompt` - Prompt metadata and declared arguments.
    /// - `F` - Async handler invoked on `prompts/get`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This registry for fluent chaining.
    pub fn register_prompt<F, Fut>(&mut self, meta: McpPrompt, handler: F) -> &mut Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, McpError>> + Send + 'static,
    {
        let boxed: McpPromptHandler = Arc::new(move |args: Value| Box::pin(handler(args)));
        self.register_prompt_inner(meta, boxed);
        self
    }

    /// Looks up a registered tool by name using linear scan for small registries and `XxHash3_64` otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - Tool name.
    ///
    /// # Returns
    ///
    /// - `Option<&RegisteredTool>` - Registered tool entry if present.
    #[inline(always)]
    fn find_tool(&self, name: &str) -> Option<&RegisteredTool> {
        let Self {
            small_tools,
            small_tools_len_mask,
            tools,
            ..
        } = self;
        if !small_tools.is_empty() {
            let nb: &[u8] = name.as_bytes();
            let nlen: usize = nb.len();
            let bit: u64 = if nlen < 64 { 1u64 << nlen } else { 1u64 };
            if (*small_tools_len_mask & bit) == 0 {
                return None;
            }
            for (registered, entry) in small_tools {
                if registered.len() == nlen && registered.as_bytes() == nb {
                    return Some(entry);
                }
            }
            return None;
        }
        tools.get(name)
    }

    /// Looks up a registered resource by URI using linear scan for small registries and `XxHash3_64` otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - Resource URI.
    ///
    /// # Returns
    ///
    /// - `Option<&RegisteredResource>` - Registered resource entry if present.
    #[inline(always)]
    fn find_resource(&self, uri: &str) -> Option<&RegisteredResource> {
        let Self {
            small_resources,
            small_resources_len_mask,
            resources,
            ..
        } = self;
        if !small_resources.is_empty() {
            let nb: &[u8] = uri.as_bytes();
            let nlen: usize = nb.len();
            let bit: u64 = if nlen < 64 { 1u64 << nlen } else { 1u64 };
            if (*small_resources_len_mask & bit) == 0 {
                return None;
            }
            for (registered, entry) in small_resources {
                if registered.len() == nlen && registered.as_bytes() == nb {
                    return Some(entry);
                }
            }
            return None;
        }
        resources.get(uri)
    }

    /// Looks up a registered prompt by name using linear scan for small registries and `XxHash3_64` otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - Prompt name.
    ///
    /// # Returns
    ///
    /// - `Option<&RegisteredPrompt>` - Registered prompt entry if present.
    #[inline(always)]
    fn find_prompt(&self, name: &str) -> Option<&RegisteredPrompt> {
        let Self {
            small_prompts,
            small_prompts_len_mask,
            prompts,
            ..
        } = self;
        if !small_prompts.is_empty() {
            let nb: &[u8] = name.as_bytes();
            let nlen: usize = nb.len();
            let bit: u64 = if nlen < 64 { 1u64 << nlen } else { 1u64 };
            if (*small_prompts_len_mask & bit) == 0 {
                return None;
            }
            for (registered, entry) in small_prompts {
                if registered.len() == nlen && registered.as_bytes() == nb {
                    return Some(entry);
                }
            }
            return None;
        }
        prompts.get(name)
    }

    /// Removes an active session identifier on `DELETE` teardown.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier from `Mcp-Session-Id`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the session existed and was terminated.
    #[inline]
    pub fn close_session(&self, session_id: &str) -> bool {
        let Self {
            session_shards,
            session_count,
            ..
        } = self;
        if session_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let Some(key) = parse_mcp_session_key(session_id) else {
            return false;
        };
        let shard_idx: usize = mcp_session_shard_index(key);
        let removed: bool = session_shards[shard_idx]
            .map
            .write()
            .map(|mut map: RwLockWriteGuard<'_, McpSessionMap>| map.remove(&key).is_some())
            .unwrap_or(false);
        if removed {
            session_count.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    /// Returns the number of currently active MCP sessions in `O(1)` time without locking.
    ///
    /// # Returns
    ///
    /// - `usize` - Count of live sessions.
    #[inline(always)]
    pub fn session_count(&self) -> usize {
        let Self { session_count, .. } = self;
        session_count.load(Ordering::Relaxed)
    }

    /// Evicts all sessions whose elapsed lifetime exceeds `ttl_ms`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Session TTL in milliseconds (`0` disables expiration).
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired sessions removed.
    pub fn purge_expired_sessions(&self, ttl_ms: u64) -> usize {
        let Self {
            session_shards,
            session_count,
            ..
        } = self;
        if ttl_ms == 0 || session_count.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        let ttl: Duration = Duration::from_millis(ttl_ms);
        let now: Instant = Instant::now();
        let mut evicted: usize = 0;
        for shard in session_shards.iter() {
            let mut map: RwLockWriteGuard<'_, McpSessionMap> =
                shard.map.write().unwrap_or_else(PoisonError::into_inner);
            if map.is_empty() {
                continue;
            }
            let before: usize = map.len();
            map.retain(|_: &u128, seen: &mut Instant| now.duration_since(*seen) <= ttl);
            evicted += before.saturating_sub(map.len());
        }
        if evicted > 0 {
            session_count.fetch_sub(evicted, Ordering::Relaxed);
        }
        evicted
    }

    /// Allocates and stores one new session id within `max_sessions`, reclaiming expired ones first.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum allowed concurrent sessions.
    /// - `u64` - Session TTL in milliseconds (`0` disables expiration).
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Newly created session identifier, or `None` when at capacity.
    fn create_session(&self, max_sessions: usize, ttl_ms: u64) -> Option<String> {
        let Self {
            session_shards,
            session_count,
            next_session_seq,
            session_seed,
            epoch,
            ..
        } = self;
        if session_count.load(Ordering::Relaxed) >= max_sessions && ttl_ms > 0 {
            let _: usize = self.purge_expired_sessions(ttl_ms);
        }
        if session_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |observed: usize| {
                (observed < max_sessions).then_some(observed.wrapping_add(1))
            })
            .is_err()
        {
            return None;
        }
        let seq: u64 = next_session_seq.fetch_add(1, Ordering::Relaxed);
        let now: Instant = Instant::now();
        let elapsed: Duration = now.saturating_duration_since(*epoch);
        let nanos: u64 = elapsed
            .as_secs()
            .wrapping_mul(1_000_000_000)
            .wrapping_add(u64::from(elapsed.subsec_nanos()));
        let (key, id): (u128, String) = mint_mcp_session_id(*session_seed, seq, nanos);
        let shard_idx: usize = mcp_session_shard_index(key);
        let mut map: RwLockWriteGuard<'_, McpSessionMap> = session_shards[shard_idx]
            .map
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        map.insert(key, now);
        Some(id)
    }

    /// Removes a single expired session entry under a write lock on the cold expiry path.
    ///
    /// # Arguments
    ///
    /// - `usize` - Session shard index.
    /// - `u128` - Decoded 128-bit session key.
    #[cold]
    #[inline(never)]
    fn evict_expired_session(&self, shard_idx: usize, key: u128) {
        let Self {
            session_shards,
            session_count,
            ..
        } = self;
        let removed: usize = usize::from(
            session_shards[shard_idx]
                .map
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key)
                .is_some(),
        );
        session_count.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Checks whether `session_id` is active and unexpired in this registry.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier to verify.
    /// - `u64` - Session TTL in milliseconds (`0` disables expiration).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when active and unexpired.
    #[inline]
    fn has_session(&self, session_id: &str, ttl_ms: u64) -> bool {
        let Self {
            session_shards,
            session_count,
            ..
        } = self;
        if session_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let Some(key) = parse_mcp_session_key(session_id) else {
            return false;
        };
        let shard_idx: usize = mcp_session_shard_index(key);
        let seen_opt: Option<Instant> = session_shards[shard_idx]
            .map
            .read()
            .ok()
            .and_then(|map: RwLockReadGuard<'_, McpSessionMap>| map.get(&key).copied());
        let Some(seen) = seen_opt else {
            return false;
        };
        if ttl_ms == 0 {
            return true;
        }
        let ttl: Duration = Duration::from_millis(ttl_ms);
        if Instant::now().duration_since(seen) <= ttl {
            return true;
        }
        self.evict_expired_session(shard_idx, key);
        false
    }

    /// Synchronously parses JSON-RPC 2.0 input and resolves synchronous methods or invokes an async handler future.
    ///
    /// Keeping envelope parsing out of `async fn` ensures parsed request temporaries do not bloat the future state.
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - Incoming JSON request bytes.
    /// - `Option<&str>` - Optional `Mcp-Session-Id` header value.
    /// - `&McpServerConfig` - Server metadata and session caps.
    ///
    /// # Returns
    ///
    /// - `McpPreparedDispatch<'a>` - Completed synchronous outcome or pending handler future.
    pub(crate) fn prepare_dispatch<'a>(
        &self,
        raw: &'a [u8],
        session_id: Option<&str>,
        config: &McpServerConfig,
    ) -> McpPreparedDispatch<'a> {
        let Self {
            tools,
            resources,
            prompts,
            tools_list_cache,
            resources_list_cache,
            prompts_list_cache,
            ..
        } = self;
        let parsed: McpRpcRequest<'a> = if let Some(fast) = try_parse_mcp_request_fast(raw) {
            fast
        } else {
            match from_slice(raw) {
                Ok(req) => req,
                Err(err) => {
                    let code: i64 = if err.is_data() {
                        MCP_ERR_INVALID_REQUEST
                    } else {
                        MCP_ERR_PARSE
                    };
                    let msg: &str = if err.is_data() {
                        MSG_MCP_INVALID_REQUEST
                    } else {
                        MSG_MCP_PARSE_ERROR
                    };
                    return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                        body: mcp_json_error(&McpRpcId::Null, code, msg),
                        new_session_id: None,
                    });
                }
            }
        };
        let McpRpcRequest {
            jsonrpc,
            method: method_opt,
            id: id_opt,
            params,
        } = parsed;
        let version_ok: bool = jsonrpc.as_deref() == Some(MCP_JSONRPC_VERSION);
        let Some(method_cow) = method_opt else {
            let err_id: &McpRpcId<'a> = id_opt.as_ref().unwrap_or(&McpRpcId::Null);
            return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                body: mcp_json_error(err_id, MCP_ERR_INVALID_REQUEST, MSG_MCP_INVALID_REQUEST),
                new_session_id: None,
            });
        };
        let method: &str = method_cow.as_ref();
        if !version_ok {
            let err_id: &McpRpcId<'a> = id_opt.as_ref().unwrap_or(&McpRpcId::Null);
            return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                body: mcp_json_error(err_id, MCP_ERR_INVALID_REQUEST, MSG_MCP_INVALID_REQUEST),
                new_session_id: None,
            });
        }
        if method != METHOD_INITIALIZE
            && let Some(sid) = session_id
            && !self.has_session(sid, config.get_session_ttl_ms())
        {
            return McpPreparedDispatch::Ready(McpDispatchOutcome::UnknownSession);
        }
        if method == METHOD_NOTIF_INITIALIZED {
            return McpPreparedDispatch::Ready(McpDispatchOutcome::Accepted);
        }
        let Some(id) = id_opt else {
            return McpPreparedDispatch::Ready(McpDispatchOutcome::Accepted);
        };
        match method {
            METHOD_INITIALIZE => {
                let Some(new_sid) =
                    self.create_session(config.get_max_sessions(), config.get_session_ttl_ms())
                else {
                    return McpPreparedDispatch::Ready(McpDispatchOutcome::SessionLimitReached);
                };
                McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                    body: mcp_json_initialize(&id, config),
                    new_session_id: Some(new_sid),
                })
            }
            METHOD_PING => McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                body: mcp_json_ping(&id),
                new_session_id: None,
            }),
            METHOD_TOOLS_LIST => {
                let cached: &[u8] = tools_list_cache.get_or_init(|| {
                    let mut list: Vec<&McpTool> = Vec::with_capacity(tools.len());
                    for item in tools.values() {
                        list.push(&item.meta);
                    }
                    to_vec(&McpToolsListResult { tools: &list })
                        .unwrap_or_default()
                        .into_boxed_slice()
                });
                McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                    body: mcp_json_raw_result(&id, cached),
                    new_session_id: None,
                })
            }
            METHOD_TOOLS_CALL => {
                let (name_cow, args_opt): (Cow<'a, str>, Option<Value>) = match params {
                    McpParsedParams::Named {
                        name: Some(name),
                        arguments,
                    } => (name, arguments),
                    McpParsedParams::Raw(Value::Object(mut obj)) => {
                        let Some(Value::String(name_owned)) = obj.remove(KEY_NAME) else {
                            return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                                body: mcp_json_error(
                                    &id,
                                    MCP_ERR_INVALID_PARAMS,
                                    MSG_MCP_INVALID_PARAMS,
                                ),
                                new_session_id: None,
                            });
                        };
                        (Cow::Owned(name_owned), obj.remove(KEY_ARGUMENTS))
                    }
                    _ => {
                        return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                            body: mcp_json_error(
                                &id,
                                MCP_ERR_INVALID_PARAMS,
                                MSG_MCP_INVALID_PARAMS,
                            ),
                            new_session_id: None,
                        });
                    }
                };
                let Some(entry) = self.find_tool(name_cow.as_ref()) else {
                    return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                        body: mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, MSG_MCP_UNKNOWN_TOOL),
                        new_session_id: None,
                    });
                };
                let args: Value = args_opt.unwrap_or_else(|| Value::Object(Map::new()));
                McpPreparedDispatch::ToolCall {
                    id,
                    fut: (entry.handler)(args),
                }
            }
            METHOD_RESOURCES_LIST => {
                let cached: &[u8] = resources_list_cache.get_or_init(|| {
                    let mut list: Vec<&McpResource> = Vec::with_capacity(resources.len());
                    for item in resources.values() {
                        list.push(&item.meta);
                    }
                    to_vec(&McpResourcesListResult { resources: &list })
                        .unwrap_or_default()
                        .into_boxed_slice()
                });
                McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                    body: mcp_json_raw_result(&id, cached),
                    new_session_id: None,
                })
            }
            METHOD_RESOURCES_READ => {
                let uri_owned: String = match params {
                    McpParsedParams::Uri { uri: Some(uri) } => uri,
                    McpParsedParams::Raw(Value::Object(mut obj)) => {
                        let Some(Value::String(uri)) = obj.remove(KEY_URI) else {
                            return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                                body: mcp_json_error(
                                    &id,
                                    MCP_ERR_INVALID_PARAMS,
                                    MSG_MCP_INVALID_PARAMS,
                                ),
                                new_session_id: None,
                            });
                        };
                        uri
                    }
                    _ => {
                        return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                            body: mcp_json_error(
                                &id,
                                MCP_ERR_INVALID_PARAMS,
                                MSG_MCP_INVALID_PARAMS,
                            ),
                            new_session_id: None,
                        });
                    }
                };
                let Some(entry) = self.find_resource(uri_owned.as_str()) else {
                    return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                        body: mcp_json_error(
                            &id,
                            MCP_ERR_METHOD_NOT_FOUND,
                            MSG_MCP_UNKNOWN_RESOURCE,
                        ),
                        new_session_id: None,
                    });
                };
                McpPreparedDispatch::ResourceRead {
                    id,
                    fut: (entry.handler)(uri_owned),
                }
            }
            METHOD_PROMPTS_LIST => {
                let cached: &[u8] = prompts_list_cache.get_or_init(|| {
                    let mut list: Vec<&McpPrompt> = Vec::with_capacity(prompts.len());
                    for item in prompts.values() {
                        list.push(&item.meta);
                    }
                    to_vec(&McpPromptsListResult { prompts: &list })
                        .unwrap_or_default()
                        .into_boxed_slice()
                });
                McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                    body: mcp_json_raw_result(&id, cached),
                    new_session_id: None,
                })
            }
            METHOD_PROMPTS_GET => {
                let (name_cow, args_opt): (Cow<'a, str>, Option<Value>) = match params {
                    McpParsedParams::Named {
                        name: Some(name),
                        arguments,
                    } => (name, arguments),
                    McpParsedParams::Raw(Value::Object(mut obj)) => {
                        let Some(Value::String(name_owned)) = obj.remove(KEY_NAME) else {
                            return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                                body: mcp_json_error(
                                    &id,
                                    MCP_ERR_INVALID_PARAMS,
                                    MSG_MCP_INVALID_PARAMS,
                                ),
                                new_session_id: None,
                            });
                        };
                        (Cow::Owned(name_owned), obj.remove(KEY_ARGUMENTS))
                    }
                    _ => {
                        return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                            body: mcp_json_error(
                                &id,
                                MCP_ERR_INVALID_PARAMS,
                                MSG_MCP_INVALID_PARAMS,
                            ),
                            new_session_id: None,
                        });
                    }
                };
                let Some(entry) = self.find_prompt(name_cow.as_ref()) else {
                    return McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                        body: mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, MSG_MCP_UNKNOWN_PROMPT),
                        new_session_id: None,
                    });
                };
                let args: Value = args_opt.unwrap_or_else(|| Value::Object(Map::new()));
                McpPreparedDispatch::PromptGet {
                    id,
                    fut: (entry.handler)(args),
                }
            }
            _ => McpPreparedDispatch::Ready(McpDispatchOutcome::Response {
                body: mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, MSG_MCP_METHOD_NOT_FOUND),
                new_session_id: None,
            }),
        }
    }

    /// Dispatches one raw MCP JSON-RPC 2.0 request body with session enforcement.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Incoming JSON request bytes.
    /// - `Option<&str>` - Optional `Mcp-Session-Id` header value.
    /// - `&McpServerConfig` - Server metadata and session caps.
    ///
    /// # Returns
    ///
    /// - `McpDispatchOutcome` - Serialized JSON response, `202 Accepted`, or session error.
    pub async fn handle_json_bytes(
        &self,
        raw: &[u8],
        session_id: Option<&str>,
        config: &McpServerConfig,
    ) -> McpDispatchOutcome {
        match self.prepare_dispatch(raw, session_id, config) {
            McpPreparedDispatch::Ready(outcome) => outcome,
            McpPreparedDispatch::ToolCall { id, fut } => {
                let body: Vec<u8> = match fut.await {
                    Ok(res) => mcp_json_tool_result(&id, &res),
                    Err(McpError::InvalidParams(msg)) => {
                        mcp_json_error(&id, MCP_ERR_INVALID_PARAMS, &msg)
                    }
                    Err(McpError::NotFound(msg)) => {
                        mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, &msg)
                    }
                    Err(McpError::Internal(msg)) => mcp_json_error(&id, MCP_ERR_INTERNAL, &msg),
                };
                McpDispatchOutcome::Response {
                    body,
                    new_session_id: None,
                }
            }
            McpPreparedDispatch::ResourceRead { id, fut } => {
                let body: Vec<u8> = match fut.await {
                    Ok(content) => mcp_json_resource_read(&id, &content),
                    Err(McpError::InvalidParams(msg)) => {
                        mcp_json_error(&id, MCP_ERR_INVALID_PARAMS, &msg)
                    }
                    Err(McpError::NotFound(msg)) => {
                        mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, &msg)
                    }
                    Err(McpError::Internal(msg)) => mcp_json_error(&id, MCP_ERR_INTERNAL, &msg),
                };
                McpDispatchOutcome::Response {
                    body,
                    new_session_id: None,
                }
            }
            McpPreparedDispatch::PromptGet { id, fut } => {
                let body: Vec<u8> = match fut.await {
                    Ok(rendered) => mcp_json_success(&id, &rendered),
                    Err(McpError::InvalidParams(msg)) => {
                        mcp_json_error(&id, MCP_ERR_INVALID_PARAMS, &msg)
                    }
                    Err(McpError::NotFound(msg)) => {
                        mcp_json_error(&id, MCP_ERR_METHOD_NOT_FOUND, &msg)
                    }
                    Err(McpError::Internal(msg)) => mcp_json_error(&id, MCP_ERR_INTERNAL, &msg),
                };
                McpDispatchOutcome::Response {
                    body,
                    new_session_id: None,
                }
            }
        }
    }
}

/// Inherent implementation of [`McpPlugin`].
impl McpPlugin {
    /// Initializes the global [`McpPlugin`] once with `config` and `registry`.
    ///
    /// # Arguments
    ///
    /// - `McpServerConfig` - MCP server settings and allowed origins.
    /// - `McpRegistry` - Tool, resource, and prompt registry.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: McpServerConfig, registry: McpRegistry) -> &'static Self {
        MCP_PLUGIN.get_or_init(|| Self { config, registry })
    }

    /// Returns the initialized global [`McpPlugin`], if [`McpPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        MCP_PLUGIN.get()
    }

    /// Returns the active [`McpServerConfig`].
    ///
    /// # Returns
    ///
    /// - `&McpServerConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &McpServerConfig {
        &self.config
    }

    /// Returns the active [`McpRegistry`].
    ///
    /// # Returns
    ///
    /// - `&McpRegistry` - Registered tools, resources, prompts, and sessions.
    #[inline(always)]
    pub fn get_registry(&self) -> &McpRegistry {
        &self.registry
    }
}

/// Implements [`ServerHook`] for [`McpHook`].
impl ServerHook for McpHook {
    /// Constructs a per-request [`McpHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously passes through unconfigured and non-MCP paths without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for unmatched requests, or `None` for the MCP endpoint.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = McpPlugin::get() else {
            return Some(Status::Continue);
        };
        if ctx.get_request().get_path() != plugin.get_config().get_endpoint() {
            return Some(Status::Continue);
        }
        None
    }

    /// Handles MCP Streamable HTTP (`POST` and `DELETE`) requests on the configured endpoint.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured or path does not match; `Status::Reject` once answered.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = McpPlugin::get() else {
            return Status::Continue;
        };
        let config: &McpServerConfig = plugin.get_config();
        let req: &Request = ctx.get_request();
        if req.get_path() != config.get_endpoint() {
            return Status::Continue;
        }
        let allowed_origins: &[String] = config.get_allowed_origins().as_slice();
        if !allowed_origins.is_empty()
            && !is_origin_allowed(request_header_back(req, ORIGIN), allowed_origins)
        {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Forbidden.code())
                .set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        let session_id: Option<&str> = request_header_back(req, MCP_SESSION_ID_HEADER);
        if req.get_method().is_delete() {
            let closed: bool =
                session_id.is_some_and(|sid: &str| plugin.get_registry().close_session(sid));
            let code: usize = if closed {
                HttpStatus::NoContent.code()
            } else {
                HttpStatus::NotFound.code()
            };
            ctx.get_mut_response()
                .set_status_code(code)
                .set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        if !req.get_method().is_post() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        if req.get_body().len() > config.get_max_body_size() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::PayloadTooLarge.code())
                .set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        let outcome: McpDispatchOutcome = plugin
            .get_registry()
            .handle_json_bytes(req.get_body(), session_id, config)
            .await;
        match outcome {
            McpDispatchOutcome::Response {
                body: resp_body,
                new_session_id,
            } => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, APPLICATION_JSON)
                    .set_body(resp_body);
                if let Some(sid) = new_session_id {
                    ctx.get_mut_response()
                        .set_header(MCP_SESSION_ID_HEADER, sid);
                }
            }
            McpDispatchOutcome::Accepted => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Accepted.code())
                    .set_body(&[] as &[u8]);
            }
            McpDispatchOutcome::UnknownSession => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::NotFound.code())
                    .set_body(&[] as &[u8]);
            }
            McpDispatchOutcome::SessionLimitReached => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::ServiceUnavailable.code())
                    .set_header(CONTENT_TYPE, APPLICATION_JSON)
                    .set_body(mcp_json_error(
                        &McpRpcId::Null,
                        MCP_ERR_INTERNAL,
                        MSG_MCP_SESSION_LIMIT,
                    ));
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }
}
