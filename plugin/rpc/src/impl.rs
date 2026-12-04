use super::*;

/// Implements [`Hasher`] for [`FxHasher`] with zero heap allocations and 8-byte word mixing.
impl Hasher for FxHasher {
    /// Finalizes the 64-bit hash state.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized 64-bit hash.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` into the hash state 8 bytes at a time without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(FX_HASH_K);
        }
        let mut tail: &[u8] = rem;
        if tail.len() >= 4 {
            let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
            h = (h.rotate_left(5) ^ u64::from(word)).wrapping_mul(FX_HASH_K);
            tail = &tail[4..];
        }
        if tail.len() >= 2 {
            let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
            h = (h.rotate_left(5) ^ u64::from(half)).wrapping_mul(FX_HASH_K);
            tail = &tail[2..];
        }
        if let Some(&b) = tail.first() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_HASH_K);
        }
        *state = h;
    }

    /// Mixes a single `u8` byte directly into the hash state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }
}

/// Implements [`Visitor`] for [`RpcFieldKeyVisitor`] without string allocation.
impl<'de> Visitor<'de> for RpcFieldKeyVisitor {
    type Value = RpcFieldKey;

    /// Describes the expected JSON-RPC field key for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_FIELD_KEY)
    }

    /// Maps a field name slice directly to [`RpcFieldKey`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Field key string slice.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field key variant.
    #[inline(always)]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match v {
            FIELD_JSONRPC => RpcFieldKey::Jsonrpc,
            FIELD_METHOD => RpcFieldKey::Method,
            FIELD_PARAMS => RpcFieldKey::Params,
            FIELD_ID => RpcFieldKey::Id,
            _ => RpcFieldKey::Other,
        })
    }
}

/// Zero-copy [`Deserialize`] implementation for [`RpcFieldKey`].
impl<'de> Deserialize<'de> for RpcFieldKey {
    /// Deserializes an object key identifier directly via [`RpcFieldKeyVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed key variant.
    #[inline(always)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(RpcFieldKeyVisitor)
    }
}

/// Implements [`Visitor`] for [`LenientStrVisitor`], borrowing escape-free strings and discarding mismatched JSON types.
impl<'de> Visitor<'de> for LenientStrVisitor {
    type Value = LenientStr<'de>;

    /// Describes the expected JSON value for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_LENIENT_STR)
    }

    /// Borrows an unescaped JSON string directly from the input buffer.
    ///
    /// # Arguments
    ///
    /// - `&'de str` - Borrowed string slice.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid borrowed string.
    #[inline(always)]
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Valid(Cow::Borrowed(v)))
    }

    /// Clones a transient string slice when escaping required decoding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Decoded string slice.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid owned string.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Valid(Cow::Owned(v.to_owned())))
    }

    /// Takes ownership of an already-allocated string.
    ///
    /// # Arguments
    ///
    /// - `String` - Decoded owned string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid owned string.
    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Valid(Cow::Owned(v)))
    }

    /// Marks boolean field values invalid.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored boolean.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Invalid)
    }

    /// Marks signed integer field values invalid.
    ///
    /// # Arguments
    ///
    /// - `i64` - Ignored integer.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Invalid)
    }

    /// Marks unsigned integer field values invalid.
    ///
    /// # Arguments
    ///
    /// - `u64` - Ignored integer.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Invalid)
    }

    /// Marks floating-point field values invalid.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored float.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Invalid)
    }

    /// Accepts JSON `null` matching `Option<Cow<'de, str>>` semantics while preserving correlation `id`.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Null`.
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientStr::Null)
    }

    /// Drains an unexpected JSON array and marks the field invalid.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Always `Invalid`.
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(LenientStr::Invalid)
    }

    /// Drains an unexpected JSON object and marks the field invalid.
    ///
    /// # Arguments
    ///
    /// - `A` - Map access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Always `Invalid`.
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(LenientStr::Invalid)
    }
}

/// Streaming [`Deserialize`] implementation for [`LenientStr`].
impl<'de> Deserialize<'de> for LenientStr<'de> {
    /// Deserializes a JSON string or discards a wrong JSON type in one pass.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed lenient string outcome.
    #[inline(always)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(LenientStrVisitor)
    }
}

/// Implements [`Visitor`] for [`LenientIdVisitor`] without `#[serde(untagged)]` content buffering.
impl<'de> Visitor<'de> for LenientIdVisitor {
    type Value = LenientId;

    /// Describes the expected JSON-RPC correlation id for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_RPC_ID)
    }

    /// Accepts a signed integer correlation id directly.
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed integer id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid numeric id.
    #[inline(always)]
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Valid(Some(RpcId::Number(v))))
    }

    /// Accepts an unsigned integer correlation id when representable as `i64`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unsigned integer id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid numeric id or `Invalid` on overflow.
    #[inline(always)]
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match i64::try_from(v) {
            Ok(n) => LenientId::Valid(Some(RpcId::Number(n))),
            Err(_) => LenientId::Invalid,
        })
    }

    /// Accepts a string correlation id.
    ///
    /// # Arguments
    ///
    /// - `&str` - String id slice.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid text id.
    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Valid(Some(RpcId::Text(v.to_owned()))))
    }

    /// Accepts an owned string correlation id without re-cloning.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned string id.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid text id.
    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Valid(Some(RpcId::Text(v))))
    }

    /// Accepts explicit JSON `null` matching `Option<RpcId>` notification semantics.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - `Valid(None)`.
    #[inline(always)]
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Valid(None))
    }

    /// Marks boolean ids invalid.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored boolean.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Invalid)
    }

    /// Marks floating-point ids invalid.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored float.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Invalid)
    }

    /// Drains an unexpected JSON array id and marks it invalid.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Always `Invalid`.
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(LenientId::Invalid)
    }

    /// Drains an unexpected JSON object id and marks it invalid.
    ///
    /// # Arguments
    ///
    /// - `A` - Map access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Always `Invalid`.
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(LenientId::Invalid)
    }
}

/// Streaming [`Deserialize`] implementation for [`LenientId`].
impl<'de> Deserialize<'de> for LenientId {
    /// Deserializes a JSON-RPC correlation id directly via [`LenientIdVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed lenient id outcome.
    #[inline(always)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(LenientIdVisitor)
    }
}

/// Implements single-pass streaming [`Visitor`] for [`BorrowedBatchItemVisitor`].
impl<'de> Visitor<'de> for BorrowedBatchItemVisitor {
    type Value = BorrowedBatchItem<'de>;

    /// Describes the expected JSON-RPC request item for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_BATCH_ITEM)
    }

    /// Streams a JSON object directly into [`BorrowedRpcRequest`] without intermediate buffering.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde map access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Parsed request or `Invalid` on field type mismatch.
    #[inline]
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut jsonrpc: Option<Cow<'de, str>> = None;
        let mut method: Option<Cow<'de, str>> = None;
        let mut params: Option<Value> = None;
        let mut id: Option<RpcId> = None;
        let mut seen: u8 = 0;
        let mut bad: bool = false;
        while let Some(key) = map.next_key::<RpcFieldKey>()? {
            match key {
                RpcFieldKey::Jsonrpc => {
                    if (seen & 0x01) != 0 {
                        bad = true;
                    }
                    seen |= 0x01;
                    match map.next_value::<LenientStr<'de>>()? {
                        LenientStr::Valid(s) => jsonrpc = Some(s),
                        LenientStr::Null => jsonrpc = None,
                        LenientStr::Invalid => bad = true,
                    }
                }
                RpcFieldKey::Method => {
                    if (seen & 0x02) != 0 {
                        bad = true;
                    }
                    seen |= 0x02;
                    match map.next_value::<LenientStr<'de>>()? {
                        LenientStr::Valid(s) => method = Some(s),
                        LenientStr::Null => method = None,
                        LenientStr::Invalid => bad = true,
                    }
                }
                RpcFieldKey::Params => {
                    if (seen & 0x04) != 0 {
                        bad = true;
                    }
                    seen |= 0x04;
                    params = map.next_value::<Option<Value>>()?;
                }
                RpcFieldKey::Id => {
                    if (seen & 0x08) != 0 {
                        bad = true;
                    }
                    seen |= 0x08;
                    match map.next_value::<LenientId>()? {
                        LenientId::Valid(parsed) => id = parsed,
                        LenientId::Invalid => bad = true,
                    }
                }
                RpcFieldKey::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        if bad {
            return Ok(BorrowedBatchItem::Invalid);
        }
        Ok(BorrowedBatchItem::Request(BorrowedRpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }))
    }

    /// Marks boolean JSON elements invalid.
    ///
    /// # Arguments
    ///
    /// - `bool` - Ignored boolean.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Marks signed integer JSON elements invalid.
    ///
    /// # Arguments
    ///
    /// - `i64` - Ignored integer.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Marks unsigned integer JSON elements invalid.
    ///
    /// # Arguments
    ///
    /// - `u64` - Ignored integer.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Marks floating-point JSON elements invalid.
    ///
    /// # Arguments
    ///
    /// - `f64` - Ignored float.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Marks string JSON elements invalid.
    ///
    /// # Arguments
    ///
    /// - `&str` - Ignored string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Marks JSON `null` elements invalid.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Always `Invalid`.
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BorrowedBatchItem::Invalid)
    }

    /// Drains nested JSON array elements and marks them invalid.
    ///
    /// # Arguments
    ///
    /// - `A` - Sequence access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Always `Invalid`.
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(BorrowedBatchItem::Invalid)
    }
}

/// Zero-copy streaming [`Deserialize`] implementation for [`BorrowedBatchItem`].
impl<'de> Deserialize<'de> for BorrowedBatchItem<'de> {
    /// Parses a JSON-RPC object or invalid JSON element in a single pass with zero content buffering.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed batch/single item.
    #[inline(always)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BorrowedBatchItemVisitor)
    }
}

/// Formatting / debug-printing for [`RpcError`].
impl Display for RpcError {
    /// Formats the [`RpcError`] via the supplied formatter.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter receiving the formatted output.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - A `fmt::Result` value.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON-RPC error {}: {}",
            self.get_code(),
            self.get_message()
        )
    }
}

/// Implements [`Error`] for [`RpcError`].
impl Error for RpcError {}

/// Inherent implementation of [`RpcError`].
impl RpcError {
    /// Builds a JSON-RPC 2.0 Parse Error (`-32700`).
    ///
    /// # Returns
    ///
    /// - `Self` - Parse error object.
    pub fn parse_error() -> Self {
        Self::custom(RPC_PARSE_ERROR, MSG_PARSE_ERROR, None)
    }

    /// Builds a JSON-RPC 2.0 Invalid Request error (`-32600`).
    ///
    /// # Returns
    ///
    /// - `Self` - Invalid request error object.
    pub fn invalid_request() -> Self {
        Self::custom(RPC_INVALID_REQUEST, MSG_INVALID_REQUEST, None)
    }

    /// Builds a JSON-RPC 2.0 Method Not Found error (`-32601`).
    ///
    /// # Returns
    ///
    /// - `Self` - Method not found error object.
    pub fn method_not_found() -> Self {
        Self::custom(RPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND, None)
    }

    /// Builds a JSON-RPC 2.0 Invalid Params error (`-32602`).
    ///
    /// # Arguments
    ///
    /// - `Option<Value>` - Optional detail describing the parameter validation failure.
    ///
    /// # Returns
    ///
    /// - `Self` - Invalid params error object.
    pub fn invalid_params(data: Option<Value>) -> Self {
        Self::custom(RPC_INVALID_PARAMS, MSG_INVALID_PARAMS, data)
    }

    /// Builds a JSON-RPC 2.0 Internal Error (`-32603`).
    ///
    /// # Arguments
    ///
    /// - `Option<Value>` - Optional detail payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Internal error object.
    pub fn internal_error(data: Option<Value>) -> Self {
        Self::custom(RPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR, data)
    }

    /// Builds a custom JSON-RPC error with explicit code, message, and optional data.
    ///
    /// # Arguments
    ///
    /// - `i64` - Numeric error code.
    /// - `M` - Error message convertible into `String`.
    /// - `Option<Value>` - Optional structured error payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Custom error object.
    pub fn custom<M>(code: i64, message: M, data: Option<Value>) -> Self
    where
        M: Into<String>,
    {
        Self {
            code,
            message: message.into(),
            data,
        }
    }
}

/// Inherent implementation of [`RpcResponse`].
impl RpcResponse {
    /// Creates a success [`RpcResponse`] carrying `result`.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Request correlation identifier.
    /// - `Value` - Method return value.
    ///
    /// # Returns
    ///
    /// - `Self` - JSON-RPC 2.0 success response.
    pub fn success(id: RpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            result: Some(result),
            error: None,
            id,
        }
    }

    /// Creates an error [`RpcResponse`] carrying `error`.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Request correlation identifier (`RpcId::Null` when unparseable).
    /// - `RpcError` - Structured error object.
    ///
    /// # Returns
    ///
    /// - `Self` - JSON-RPC 2.0 error response.
    pub fn failure(id: RpcId, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            result: None,
            error: Some(error),
            id,
        }
    }
}

/// Default construction for [`RpcConfig`].
impl Default for RpcConfig {
    /// Constructs a default [`RpcConfig`] value.
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_RPC_ENDPOINT.to_owned(),
            max_body_size: DEFAULT_RPC_MAX_BODY_SIZE,
            max_batch_size: DEFAULT_RPC_MAX_BATCH_SIZE,
        }
    }
}

/// Inherent implementation of [`RpcConfig`].
impl RpcConfig {
    /// Sets the HTTP endpoint path matched by [`RpcHook`].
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

    /// Sets the maximum accepted JSON-RPC request body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_size(mut self, max_body_size: usize) -> Self {
        self.set_max_body_size(max_body_size);
        self
    }

    /// Sets the maximum batch array length permitted per request.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum items per batch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.set_max_batch_size(max_batch_size);
        self
    }
}

/// Default construction for [`RpcRouter`].
impl Default for RpcRouter {
    /// Constructs an empty [`RpcRouter`].
    fn default() -> Self {
        Self {
            methods: HashMap::default(),
            interceptors: Vec::new(),
        }
    }
}

/// Inherent constructors for [`CompactRpcResponse`].
impl CompactRpcResponse {
    /// Builds a compact success envelope borrowing the static JSON-RPC version string.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Correlation identifier.
    /// - `Value` - Result payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Success response envelope.
    #[inline(always)]
    pub(crate) fn success(id: RpcId, result: Value) -> Self {
        Self {
            body: CompactRpcBody::Result(result),
            id,
        }
    }

    /// Builds a compact dynamic error envelope serialized directly with static framing.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Correlation identifier.
    /// - `RpcError` - Structured error object.
    ///
    /// # Returns
    ///
    /// - `Self` - Error response envelope.
    #[inline(always)]
    pub(crate) fn failure(id: RpcId, error: RpcError) -> Self {
        Self {
            body: CompactRpcBody::Error(error),
            id,
        }
    }

    /// Builds a zero-allocation compact error envelope referencing a pre-serialized error fragment.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Correlation identifier.
    /// - `&'static [u8]` - Pre-serialized JSON error object bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Static error response envelope.
    #[inline(always)]
    pub(crate) fn static_error(id: RpcId, raw_error: &'static [u8]) -> Self {
        Self {
            body: CompactRpcBody::StaticError(raw_error),
            id,
        }
    }
}

/// Inherent implementation of [`RpcRouter`].
impl RpcRouter {
    /// Creates an empty [`RpcRouter`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an extensible [`RpcInterceptor`] invoked before every method dispatch.
    ///
    /// # Arguments
    ///
    /// - `Arc<dyn RpcInterceptor>` - Interceptor implementation.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn add_interceptor(&mut self, interceptor: Arc<dyn RpcInterceptor>) -> &mut Self {
        let Self { interceptors, .. } = self;
        interceptors.push(interceptor);
        self
    }

    /// Registers an async method handler under `name`.
    ///
    /// # Arguments
    ///
    /// - `N` - Method name convertible into `String`.
    /// - `F` - Async callback accepting `Option<Value>` and returning `Fut`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn register<N, F, Fut>(&mut self, name: N, handler: F) -> &mut Self
    where
        N: Into<String>,
        F: Fn(Option<Value>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, RpcError>> + Send + 'static,
    {
        let Self { methods, .. } = self;
        let boxed: RpcHandler = Arc::new(move |params: Option<Value>| Box::pin(handler(params)));
        methods.insert(name.into(), boxed);
        self
    }

    /// Reports whether `name` is registered on this router.
    ///
    /// # Arguments
    ///
    /// - `&str` - Method name to check.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when registered.
    pub fn has_method(&self, name: &str) -> bool {
        let Self { methods, .. } = self;
        methods.contains_key(name)
    }

    /// Returns a list of all registered method names.
    ///
    /// # Returns
    ///
    /// - `Vec<String>` - Registered method names.
    pub fn method_names(&self) -> Vec<String> {
        let Self { methods, .. } = self;
        methods.keys().cloned().collect()
    }

    /// Resolves one incoming JSON value into either an immediate response or a ready async call.
    ///
    /// # Arguments
    ///
    /// - `Value` - Raw JSON object value.
    ///
    /// # Returns
    ///
    /// - `PreparedRpcCall` - Executable handler tuple or immediate reply/notification skip.
    fn prepare_call(&self, raw: Value) -> PreparedRpcCall {
        let Self {
            methods,
            interceptors,
        } = self;
        let req: RpcRequest = match from_value(raw) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Err(Some(Box::new(RpcResponse::failure(
                    RpcId::Null,
                    RpcError::invalid_request(),
                ))));
            }
        };
        let RpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }: RpcRequest = req;
        if jsonrpc != JSONRPC_VERSION || method.is_empty() {
            return Err(Some(Box::new(RpcResponse::failure(
                id.unwrap_or(RpcId::Null),
                RpcError::invalid_request(),
            ))));
        }
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(&method, &params) {
                return Err(id.map(|corr: RpcId| Box::new(RpcResponse::failure(corr, err))));
            }
        }
        let Some(handler) = methods.get(method.as_str()) else {
            return Err(id.map(|corr: RpcId| {
                Box::new(RpcResponse::failure(corr, RpcError::method_not_found()))
            }));
        };
        Ok((Arc::clone(handler), params, id))
    }

    /// Resolves one zero-copy [`BorrowedRpcRequest`] into an immediate compact reply or a borrowed handler call.
    ///
    /// # Arguments
    ///
    /// - `BorrowedRpcRequest<'_>` - Deserialized request envelope borrowing method/version slices.
    ///
    /// # Returns
    ///
    /// - `PreparedBorrowedCall<'_>` - Ready call or unboxed short-circuit reply.
    #[inline]
    fn prepare_borrowed_call(&self, req: BorrowedRpcRequest<'_>) -> PreparedBorrowedCall<'_> {
        let Self {
            methods,
            interceptors,
        } = self;
        let BorrowedRpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }: BorrowedRpcRequest<'_> = req;
        let Some(method_name) = method else {
            return Err(Some(CompactRpcResponse::static_error(
                id.unwrap_or(RpcId::Null),
                STATIC_ERR_INVALID_REQUEST,
            )));
        };
        let version_ok: bool = matches!(
            jsonrpc.as_deref(),
            Some(ver) if ver == JSONRPC_VERSION
        );
        if !version_ok || method_name.is_empty() {
            return Err(Some(CompactRpcResponse::static_error(
                id.unwrap_or(RpcId::Null),
                STATIC_ERR_INVALID_REQUEST,
            )));
        }
        let method_str: &str = method_name.as_ref();
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(method_str, &params) {
                return Err(id.map(|corr: RpcId| CompactRpcResponse::failure(corr, err)));
            }
        }
        let Some(handler) = methods.get(method_str) else {
            return Err(id.map(|corr: RpcId| {
                CompactRpcResponse::static_error(corr, STATIC_ERR_METHOD_NOT_FOUND)
            }));
        };
        Ok((handler, params, id))
    }

    /// Evaluates one single JSON-RPC object payload (`first_byte == '{'`) into a [`CompactRpcResponse`].
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw single-object JSON payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Option<CompactRpcResponse>, &'static [u8]>` - Compact response (`None` for notification) or prebuilt static error bytes.
    #[inline]
    async fn dispatch_single_object(
        &self,
        raw: &[u8],
    ) -> Result<Option<CompactRpcResponse>, &'static [u8]> {
        let item: BorrowedBatchItem<'_> = match from_slice(raw) {
            Ok(parsed) => parsed,
            Err(_) => return Err(PREBUILT_PARSE_ERROR),
        };
        let BorrowedBatchItem::Request(req) = item else {
            return Err(PREBUILT_INVALID_REQUEST);
        };
        match self.prepare_borrowed_call(req) {
            Ok((handler, params, id_opt)) => {
                let outcome: Result<Value, RpcError> = handler(params).await;
                let Some(id) = id_opt else {
                    return Ok(None);
                };
                let compact: CompactRpcResponse = match outcome {
                    Ok(value) => CompactRpcResponse::success(id, value),
                    Err(err) => CompactRpcResponse::failure(id, err),
                };
                Ok(Some(compact))
            }
            Err(immediate) => Ok(immediate),
        }
    }

    /// Dispatches one parsed JSON value representing a single JSON-RPC 2.0 call or notification.
    ///
    /// # Arguments
    ///
    /// - `Value` - Raw JSON object value.
    ///
    /// # Returns
    ///
    /// - `Option<RpcResponse>` - `None` for valid notifications, otherwise the response envelope.
    pub async fn dispatch_value(&self, raw: Value) -> Option<RpcResponse> {
        match self.prepare_call(raw) {
            Ok((handler, params, id_opt)) => {
                let outcome: Result<Value, RpcError> = handler(params).await;
                let id: RpcId = id_opt?;
                match outcome {
                    Ok(value) => Some(RpcResponse::success(id, value)),
                    Err(err) => Some(RpcResponse::failure(id, err)),
                }
            }
            Err(immediate) => immediate.map(|resp: Box<RpcResponse>| *resp),
        }
    }

    /// Parses and dispatches raw JSON-RPC 2.0 request bytes (single call, notification, or concurrent batch).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP request payload bytes.
    /// - `&RpcConfig` - Batch and payload safety bounds.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<u8>>` - Serialized JSON response bytes, or `None` when every call was a notification.
    pub async fn dispatch_bytes(&self, raw: &[u8], config: &RpcConfig) -> Option<Vec<u8>> {
        let Some(first_byte) = first_non_ws_byte(raw) else {
            return Some(PREBUILT_PARSE_ERROR.to_vec());
        };
        if first_byte == BYTE_LBRACE {
            return match self.dispatch_single_object(raw).await {
                Ok(Some(compact)) => Some(encode_compact_response(&compact)),
                Ok(None) => None,
                Err(static_err) => Some(static_err.to_vec()),
            };
        }
        if first_byte == BYTE_LBRACKET {
            let items: Vec<BorrowedBatchItem<'_>> = match from_slice(raw) {
                Ok(parsed) => parsed,
                Err(_) => return Some(PREBUILT_PARSE_ERROR.to_vec()),
            };
            if items.is_empty() {
                return Some(PREBUILT_INVALID_REQUEST.to_vec());
            }
            if items.len() > config.get_max_batch_size() {
                return Some(PREBUILT_BATCH_TOO_LARGE.to_vec());
            }
            let mut slots: Vec<Option<BatchDispatchSlot>> = Vec::with_capacity(items.len());
            let mut stack_active: [usize; DEFAULT_RPC_MAX_BATCH_SIZE] =
                [0usize; DEFAULT_RPC_MAX_BATCH_SIZE];
            let mut stack_active_len: usize = 0;
            let mut heap_active: Vec<usize> = Vec::new();
            for item in items {
                match item {
                    BorrowedBatchItem::Request(req) => match self.prepare_borrowed_call(req) {
                        Ok((handler, params, id)) => {
                            let idx: usize = slots.len();
                            if stack_active_len < DEFAULT_RPC_MAX_BATCH_SIZE {
                                stack_active[stack_active_len] = idx;
                                stack_active_len += 1;
                            } else {
                                if heap_active.is_empty() {
                                    heap_active.extend_from_slice(&stack_active);
                                }
                                heap_active.push(idx);
                            }
                            slots.push(Some(BatchDispatchSlot::Pending {
                                future: handler(params),
                                id,
                            }));
                        }
                        Err(immediate) => {
                            slots.push(immediate.map(BatchDispatchSlot::Ready));
                        }
                    },
                    BorrowedBatchItem::Invalid => {
                        slots.push(Some(BatchDispatchSlot::Ready(
                            CompactRpcResponse::static_error(
                                RpcId::Null,
                                STATIC_ERR_INVALID_REQUEST,
                            ),
                        )));
                    }
                }
            }
            if !heap_active.is_empty() {
                poll_fn(|cx: &mut task::Context<'_>| {
                    let mut i: usize = 0;
                    while i < heap_active.len() {
                        let slot_idx: usize = heap_active[i];
                        let slot_opt: &mut Option<BatchDispatchSlot> = &mut slots[slot_idx];
                        if let Some(BatchDispatchSlot::Pending { future, .. }) = slot_opt
                            && let Poll::Ready(outcome) = future.as_mut().poll(cx)
                        {
                            let ready_slot: Option<BatchDispatchSlot> = match slot_opt.take() {
                                Some(BatchDispatchSlot::Pending { id: Some(corr), .. }) => {
                                    let compact: CompactRpcResponse = match outcome {
                                        Ok(value) => CompactRpcResponse::success(corr, value),
                                        Err(err) => CompactRpcResponse::failure(corr, err),
                                    };
                                    Some(BatchDispatchSlot::Ready(compact))
                                }
                                _ => None,
                            };
                            *slot_opt = ready_slot;
                            let _: usize = heap_active.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }
                    if heap_active.is_empty() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            } else if stack_active_len > 0 {
                poll_fn(|cx: &mut task::Context<'_>| {
                    let mut i: usize = 0;
                    while i < stack_active_len {
                        let slot_idx: usize = stack_active[i];
                        let slot_opt: &mut Option<BatchDispatchSlot> = &mut slots[slot_idx];
                        if let Some(BatchDispatchSlot::Pending { future, .. }) = slot_opt
                            && let Poll::Ready(outcome) = future.as_mut().poll(cx)
                        {
                            let ready_slot: Option<BatchDispatchSlot> = match slot_opt.take() {
                                Some(BatchDispatchSlot::Pending { id: Some(corr), .. }) => {
                                    let compact: CompactRpcResponse = match outcome {
                                        Ok(value) => CompactRpcResponse::success(corr, value),
                                        Err(err) => CompactRpcResponse::failure(corr, err),
                                    };
                                    Some(BatchDispatchSlot::Ready(compact))
                                }
                                _ => None,
                            };
                            *slot_opt = ready_slot;
                            stack_active_len -= 1;
                            stack_active[i] = stack_active[stack_active_len];
                        } else {
                            i += 1;
                        }
                    }
                    if stack_active_len == 0 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            return encode_ready_batch_slots(&slots);
        }
        if from_slice::<IgnoredAny>(raw).is_ok() {
            Some(PREBUILT_INVALID_REQUEST.to_vec())
        } else {
            Some(PREBUILT_PARSE_ERROR.to_vec())
        }
    }

    /// Dispatches `raw` and writes the HTTP/1.1 JSON response directly onto `stream` with zero header-map overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `&[u8]` - Raw HTTP request body bytes.
    /// - `&RpcConfig` - Batch and payload safety bounds.
    #[inline]
    pub(crate) async fn dispatch_and_send_http11(
        &self,
        stream: &mut Stream,
        raw: &[u8],
        config: &RpcConfig,
    ) {
        let Some(first_byte) = first_non_ws_byte(raw) else {
            let mut wire_stack: [u8; RPC_WIRE_STACK_CAP] = [0u8; RPC_WIRE_STACK_CAP];
            if let Some(len) = format_http11_json_wire_stack(PREBUILT_PARSE_ERROR, &mut wire_stack)
            {
                let _: Result<(), ResponseError> = stream.try_send(&wire_stack[..len]).await;
            }
            return;
        };
        if first_byte == BYTE_LBRACE {
            match self.dispatch_single_object(raw).await {
                Ok(Some(compact)) => {
                    let mut payload_stack: [u8; RPC_PAYLOAD_STACK_CAP] =
                        [0u8; RPC_PAYLOAD_STACK_CAP];
                    if let Some(plen) = write_compact_response_stack(&compact, &mut payload_stack) {
                        let mut wire_stack: [u8; RPC_WIRE_STACK_CAP] = [0u8; RPC_WIRE_STACK_CAP];
                        if let Some(wlen) =
                            format_http11_json_wire_stack(&payload_stack[..plen], &mut wire_stack)
                        {
                            let _: Result<(), ResponseError> =
                                stream.try_send(&wire_stack[..wlen]).await;
                            return;
                        }
                    }
                    let payload: Vec<u8> = encode_compact_response(&compact);
                    let wire: Vec<u8> = build_http11_json_wire_vec(&payload);
                    let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                }
                Ok(None) => {
                    let wire: &[u8] =
                        get_prebuilt_empty_wire(&WIRE_204_CACHE, HttpStatus::NoContent);
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                }
                Err(static_err) => {
                    let mut wire_stack: [u8; RPC_WIRE_STACK_CAP] = [0u8; RPC_WIRE_STACK_CAP];
                    if let Some(wlen) = format_http11_json_wire_stack(static_err, &mut wire_stack) {
                        let _: Result<(), ResponseError> =
                            stream.try_send(&wire_stack[..wlen]).await;
                    }
                }
            }
            return;
        }
        match self.dispatch_bytes(raw, config).await {
            Some(payload) => {
                let mut wire_stack: [u8; RPC_WIRE_STACK_CAP] = [0u8; RPC_WIRE_STACK_CAP];
                if let Some(wlen) = format_http11_json_wire_stack(&payload, &mut wire_stack) {
                    let _: Result<(), ResponseError> = stream.try_send(&wire_stack[..wlen]).await;
                } else {
                    let wire: Vec<u8> = build_http11_json_wire_vec(&payload);
                    let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                }
            }
            None => {
                let wire: &[u8] = get_prebuilt_empty_wire(&WIRE_204_CACHE, HttpStatus::NoContent);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
            }
        }
    }
}

/// Inherent implementation of [`RpcPlugin`].
impl RpcPlugin {
    /// Initializes the global [`RpcPlugin`] once with `config` and `router`.
    ///
    /// # Arguments
    ///
    /// - `RpcConfig` - JSON-RPC server configuration.
    /// - `RpcRouter` - Registered method router.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: RpcConfig, router: RpcRouter) -> &'static Self {
        RPC_PLUGIN.get_or_init(|| Self { config, router })
    }

    /// Returns the initialized global [`RpcPlugin`], if [`RpcPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        RPC_PLUGIN.get()
    }

    /// Returns the active [`RpcConfig`].
    ///
    /// # Returns
    ///
    /// - `&RpcConfig` - Active configuration.
    pub fn get_config(&self) -> &RpcConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the active [`RpcRouter`].
    ///
    /// # Returns
    ///
    /// - `&RpcRouter` - Registered method router.
    pub fn get_router(&self) -> &RpcRouter {
        let Self { router, .. } = self;
        router
    }
}

/// Implements [`ServerHook`] for [`RpcHook`].
impl ServerHook for RpcHook {
    /// Constructs a per-request [`RpcHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Handles JSON-RPC 2.0 `POST` requests matching the configured endpoint.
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
        let Some(plugin) = RpcPlugin::get() else {
            return Status::Continue;
        };
        let config: &RpcConfig = plugin.get_config();
        if ctx.get_request().get_path() != config.get_endpoint() {
            return Status::Continue;
        }
        let resp: &Response = ctx.get_response();
        let can_fast_wire: bool = ctx.get_request().get_version().is_http1_1()
            && resp.get_version().is_http1_1()
            && resp.get_headers().is_empty()
            && (resp.get_reason_phrase().is_empty() || resp.get_reason_phrase().as_str() == OK);
        if !ctx.get_request().get_method().is_post() {
            if can_fast_wire {
                let wire: &[u8] =
                    get_prebuilt_empty_wire(&WIRE_405_CACHE, HttpStatus::MethodNotAllowed);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                return Status::Reject;
            }
            ctx.get_mut_response()
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_body(Vec::new());
            let wire: Vec<u8> = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        let body: &[u8] = ctx.get_request().get_body();
        if body.len() > config.get_max_body_size() {
            if can_fast_wire {
                let wire: &[u8] =
                    get_prebuilt_empty_wire(&WIRE_413_CACHE, HttpStatus::PayloadTooLarge);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                return Status::Reject;
            }
            ctx.get_mut_response()
                .set_status_code(HttpStatus::PayloadTooLarge.code())
                .set_body(Vec::new());
            let wire: Vec<u8> = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        if can_fast_wire {
            plugin
                .get_router()
                .dispatch_and_send_http11(stream, body, config)
                .await;
            return Status::Reject;
        }
        match plugin.get_router().dispatch_bytes(body, config).await {
            Some(payload) => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, APPLICATION_JSON);
                *ctx.get_mut_response().get_mut_body() = payload;
            }
            None => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::NoContent.code())
                    .get_mut_body()
                    .clear();
            }
        }
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }

    /// Synchronous fast path avoiding future construction when unconfigured or path does not match.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for non-RPC paths, or `None` to dispatch RPC.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = RpcPlugin::get() else {
            return Some(Status::Continue);
        };
        if ctx.get_request().get_path() != plugin.get_config().get_endpoint() {
            return Some(Status::Continue);
        }
        None
    }
}
