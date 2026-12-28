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
    type Value = LenientId<'de>;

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
        Ok(LenientId::Valid(Some(BorrowedRpcId::Number(v))))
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
            Ok(n) => LenientId::Valid(Some(BorrowedRpcId::Number(n))),
            Err(_) => LenientId::Invalid,
        })
    }

    /// Borrows an escape-free string correlation id directly from the input slice.
    ///
    /// # Arguments
    ///
    /// - `&'de str` - Borrowed string id slice.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Valid borrowed text id.
    #[inline(always)]
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(LenientId::Valid(Some(BorrowedRpcId::Text(Cow::Borrowed(
            v,
        )))))
    }

    /// Accepts a string slice correlation id (also invoked by serde's default `visit_string`).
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
        Ok(LenientId::Valid(Some(BorrowedRpcId::Text(Cow::Owned(
            v.to_owned(),
        )))))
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
impl<'de> Deserialize<'de> for LenientId<'de> {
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
        let mut id: Option<BorrowedRpcId<'de>> = None;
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

/// Implements [`Visitor`] for [`BoundedBatchSeed`] with early exit above `max_batch_size`.
impl<'de> Visitor<'de> for BoundedBatchSeed {
    type Value = BatchParseOutcome<'de>;

    /// Describes the expected JSON-RPC batch array for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_BATCH_SEQ)
    }

    /// Streams batch elements up to `max_batch_size`, aborting immediately if another element exists.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde sequence access.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Parsed items or [`BatchParseOutcome::TooLarge`].
    #[inline]
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let Self { max_batch_size } = self;
        let cap: usize = seq.size_hint().unwrap_or(0).min(max_batch_size);
        let mut items: Vec<BorrowedBatchItem<'de>> = Vec::with_capacity(cap);
        while items.len() < max_batch_size {
            let Some(item) = seq.next_element::<BorrowedBatchItem<'de>>()? else {
                return Ok(BatchParseOutcome::Items(items));
            };
            items.push(item);
        }
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Ok(BatchParseOutcome::TooLarge);
        }
        Ok(BatchParseOutcome::Items(items))
    }
}

/// Implements [`DeserializeSeed`] for [`BoundedBatchSeed`] streaming directly from a JSON sequence.
impl<'de> DeserializeSeed<'de> for BoundedBatchSeed {
    type Value = BatchParseOutcome<'de>;

    /// Deserializes a bounded JSON-RPC batch array.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, D::Error>` - Bounded batch parse outcome.
    #[inline]
    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

/// Inherent bitmask wakeup methods for [`BatchWakeHub`].
impl BatchWakeHub {
    /// Creates a [`BatchWakeHub`] sized for `slot_count` active pending slots.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of active pending slots.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized zeroed bitmask wakeup hub.
    #[inline]
    pub(crate) fn new(slot_count: usize) -> Self {
        let words: usize = slot_count.div_ceil(64).max(1);
        let mut vec: Vec<AtomicU64> = Vec::with_capacity(words);
        for _ in 0..words {
            vec.push(AtomicU64::new(0));
        }
        Self {
            ready_bits: vec.into_boxed_slice(),
            parent: Mutex::new(None),
        }
    }

    /// Registers or updates the parent task waker if it differs from the stored waker.
    ///
    /// # Arguments
    ///
    /// - `&Waker` - Current parent task waker.
    #[inline]
    pub(crate) fn set_parent_waker(&self, waker: &Waker) {
        let Self { parent, .. } = self;
        if let Ok(mut guard) = parent.lock() {
            match guard.as_mut() {
                Some(existing) if existing.will_wake(waker) => {}
                _ => *guard = Some(waker.clone()),
            }
        }
    }

    /// Marks `active_idx` ready and wakes the parent task if registered.
    ///
    /// # Arguments
    ///
    /// - `usize` - Active pending-slot index to mark ready.
    #[inline]
    pub(crate) fn wake_slot(&self, active_idx: usize) {
        let Self { ready_bits, parent } = self;
        let word_idx: usize = active_idx >> 6;
        let bit_mask: u64 = 1u64 << (active_idx & 63);
        let _: u64 = ready_bits[word_idx].fetch_or(bit_mask, Ordering::Release);
        let waker_opt: Option<Waker> = parent
            .lock()
            .ok()
            .and_then(|guard: MutexGuard<'_, Option<Waker>>| guard.clone());
        if let Some(waker) = waker_opt {
            waker.wake();
        }
    }
}

/// Implements [`Wake`] for [`SlotWaker`], marking only its slot bit in [`BatchWakeHub`].
impl Wake for SlotWaker {
    /// Marks this slot ready and wakes the parent batch task.
    ///
    /// # Arguments
    ///
    /// - `Arc<Self>` - Owned slot waker handle.
    #[inline]
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    /// Marks this slot ready and wakes the parent batch task without consuming the handle.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Self>` - Borrowed slot waker handle.
    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        let Self { hub, active_idx } = self.as_ref();
        hub.wake_slot(*active_idx);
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
            small_methods: Vec::new(),
            methods: HashMap::default(),
            interceptors: Vec::new(),
        }
    }
}

/// Inherent constructors for [`CompactRpcResponse`].
impl<'a> CompactRpcResponse<'a> {
    /// Builds a compact success envelope borrowing the static JSON-RPC version string.
    ///
    /// # Arguments
    ///
    /// - `BorrowedRpcId<'a>` - Borrowed correlation identifier.
    /// - `Value` - Result payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Success response envelope.
    #[inline(always)]
    pub(crate) fn success(id: BorrowedRpcId<'a>, result: Value) -> Self {
        Self {
            body: CompactRpcBody::Result(result),
            id,
        }
    }

    /// Builds a compact dynamic error envelope serialized directly with static framing.
    ///
    /// # Arguments
    ///
    /// - `BorrowedRpcId<'a>` - Borrowed correlation identifier.
    /// - `RpcError` - Structured error object.
    ///
    /// # Returns
    ///
    /// - `Self` - Error response envelope.
    #[inline(always)]
    pub(crate) fn failure(id: BorrowedRpcId<'a>, error: RpcError) -> Self {
        Self {
            body: CompactRpcBody::Error(error),
            id,
        }
    }

    /// Builds a zero-allocation compact error envelope referencing a pre-serialized error fragment.
    ///
    /// # Arguments
    ///
    /// - `BorrowedRpcId<'a>` - Borrowed correlation identifier.
    /// - `&'static [u8]` - Pre-serialized JSON error object bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Static error response envelope.
    #[inline(always)]
    pub(crate) fn static_error(id: BorrowedRpcId<'a>, raw_error: &'static [u8]) -> Self {
        Self {
            body: CompactRpcBody::StaticError(raw_error),
            id,
        }
    }
}

/// Marks [`InlineRpcFuture`] as `Send` because constructors require `Fut: Send + 'static`.
unsafe impl Send for InlineRpcFuture {}

/// Inherent construction for [`InlineRpcFuture`].
impl InlineRpcFuture {
    /// Stores `fut` inline in 128-byte aligned storage when it fits, falling back to `Box::pin` otherwise.
    ///
    /// # Arguments
    ///
    /// - `Fut` - Concrete async handler future.
    ///
    /// # Returns
    ///
    /// - `Self` - Inline-or-boxed future wrapper.
    #[inline(always)]
    pub(crate) fn new<Fut>(fut: Fut) -> Self
    where
        Fut: Future<Output = Result<Value, RpcError>> + Send + 'static,
    {
        if InlineStorage::<INLINE_FUT_WORDS>::fits::<Fut>() {
            let mut buf: InlineStorage<INLINE_FUT_WORDS> = InlineStorage::uninit();
            let _: RawPtr<Fut> = unsafe { buf.write_in_place(fut) };
            return Self {
                storage: InlineRpcFutureStorage::Inline {
                    buf,
                    poll_fn: InlineStorage::<INLINE_FUT_WORDS>::poll_in_place::<Fut>,
                    drop_fn: InlineStorage::<INLINE_FUT_WORDS>::drop_in_place::<Fut>,
                },
                _pinned: PhantomPinned,
            };
        }
        Self {
            storage: InlineRpcFutureStorage::Heap(Box::pin(fut)),
            _pinned: PhantomPinned,
        }
    }
}

/// Implements [`Future`] for [`InlineRpcFuture`] dispatching inline or heap-boxed polls.
impl Future for InlineRpcFuture {
    type Output = Result<Value, RpcError>;

    /// Polls the underlying concrete future without moving inline storage.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned future handle.
    /// - `&mut task::Context<'_>` - Async task wakeup context.
    ///
    /// # Returns
    ///
    /// - `Poll<Self::Output>` - Ready result or pending status.
    #[inline(always)]
    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let Self { storage, .. } = this;
        match storage {
            InlineRpcFutureStorage::Inline { buf, poll_fn, .. } => unsafe {
                poll_fn(buf.as_mut_bytes_ptr(), cx)
            },
            InlineRpcFutureStorage::Heap(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// Drops any concrete future stored inline inside [`InlineRpcFuture`].
impl Drop for InlineRpcFuture {
    /// Invokes the monomorphized destructor for inline futures; heap futures drop automatically.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { storage, .. } = self;
        if let InlineRpcFutureStorage::Inline { buf, drop_fn, .. } = storage {
            unsafe {
                drop_fn(buf.as_mut_bytes_ptr());
            }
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

    /// Inserts a boxed RPC handler into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `String` - RPC method name.
    /// - `RpcMethodHandler` - Boxed RPC handler.
    fn register_inner(&mut self, key: String, wrapped: RpcMethodHandler) {
        let Self {
            small_methods,
            methods,
            ..
        } = self;
        let _: Option<RpcMethodHandler> = methods.insert(key.clone(), Arc::clone(&wrapped));
        if methods.len() <= RPC_SMALL_METHODS_LIMIT {
            if let Some((_, slot)) = small_methods
                .iter_mut()
                .find(|(existing, _): &&mut (String, RpcMethodHandler)| existing == &key)
            {
                *slot = wrapped;
            } else {
                small_methods.push((key, wrapped));
            }
        } else {
            small_methods.clear();
        }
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
        let key: String = name.into();
        let wrapped: RpcMethodHandler =
            Arc::new(move |params: Option<Value>| InlineRpcFuture::new(handler(params)));
        self.register_inner(key, wrapped);
        self
    }

    /// Looks up a registered method handler using linear scan on small routers and `FxHasher` otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - RPC method name.
    ///
    /// # Returns
    ///
    /// - `Option<&RpcMethodHandler>` - Registered handler if found.
    #[inline(always)]
    fn find_method(&self, name: &str) -> Option<&RpcMethodHandler> {
        let Self {
            small_methods,
            methods,
            ..
        } = self;
        if !small_methods.is_empty() {
            let nbytes: &[u8] = name.as_bytes();
            let nlen: usize = nbytes.len();
            let last: u8 = if nlen > 0 { nbytes[nlen - 1] } else { 0 };
            for (k, h) in small_methods {
                let kb: &[u8] = k.as_bytes();
                if kb.len() == nlen && (nlen == 0 || kb[nlen - 1] == last) && kb == nbytes {
                    return Some(h);
                }
            }
            return None;
        }
        methods.get(name)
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
        self.find_method(name).is_some()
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
        let Self { interceptors, .. } = self;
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
        let Some(handler) = self.find_method(method.as_str()) else {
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
    /// - `&'a self` - Dispatcher registry reference.
    /// - `BorrowedRpcRequest<'a>` - Deserialized request envelope borrowing method/version slices.
    ///
    /// # Returns
    ///
    /// - `PreparedBorrowedCall<'a>` - Ready call or unboxed short-circuit reply.
    #[inline]
    fn prepare_borrowed_call<'a>(
        &'a self,
        req: BorrowedRpcRequest<'a>,
    ) -> PreparedBorrowedCall<'a> {
        let Self { interceptors, .. } = self;
        let BorrowedRpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }: BorrowedRpcRequest<'a> = req;
        let Some(method_name) = method else {
            return Err(Some(CompactRpcResponse::static_error(
                id.unwrap_or(BorrowedRpcId::Null),
                STATIC_ERR_INVALID_REQUEST,
            )));
        };
        let version_ok: bool = matches!(
            jsonrpc.as_deref(),
            Some(ver) if ver == JSONRPC_VERSION
        );
        if !version_ok || method_name.is_empty() {
            return Err(Some(CompactRpcResponse::static_error(
                id.unwrap_or(BorrowedRpcId::Null),
                STATIC_ERR_INVALID_REQUEST,
            )));
        }
        let method_str: &str = method_name.as_ref();
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(method_str, &params) {
                return Err(
                    id.map(|corr: BorrowedRpcId<'a>| CompactRpcResponse::failure(corr, err))
                );
            }
        }
        let Some(handler) = self.find_method(method_str) else {
            return Err(id.map(|corr: BorrowedRpcId<'a>| {
                CompactRpcResponse::static_error(corr, STATIC_ERR_METHOD_NOT_FOUND)
            }));
        };
        Ok((handler, params, id))
    }

    /// Evaluates one single JSON-RPC object payload (`first_byte == '{'`) into a [`CompactRpcResponse`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Dispatcher registry reference.
    /// - `&'a [u8]` - Raw single-object JSON payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Option<CompactRpcResponse<'a>>, StaticRpcErrorKind>` - Compact response (`None` for notification) or static error kind.
    #[inline]
    async fn dispatch_single_object<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> Result<Option<CompactRpcResponse<'a>>, StaticRpcErrorKind> {
        let req: BorrowedRpcRequest<'a> = match try_parse_single_rpc_fast(raw) {
            Some(fast_req) => fast_req,
            None => {
                let item: BorrowedBatchItem<'a> = match from_slice(raw) {
                    Ok(parsed) => parsed,
                    Err(_) => return Err(StaticRpcErrorKind::ParseError),
                };
                let BorrowedBatchItem::Request(parsed_req) = item else {
                    return Err(StaticRpcErrorKind::InvalidRequest);
                };
                parsed_req
            }
        };
        match self.prepare_borrowed_call(req) {
            Ok((handler, params, id_opt)) => {
                let outcome: Result<Value, RpcError> = handler(params).await;
                let Some(id) = id_opt else {
                    return Ok(None);
                };
                let compact: CompactRpcResponse<'a> = match outcome {
                    Ok(value) => CompactRpcResponse::success(id, value),
                    Err(err) => CompactRpcResponse::failure(id, err),
                };
                Ok(Some(compact))
            }
            Err(immediate) => Ok(immediate),
        }
    }

    /// Parses and executes a JSON-RPC batch array (`first_byte == '['`) with bounded early abort and O(K) async polling.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Dispatcher registry reference.
    /// - `&'a [u8]` - Raw JSON batch payload bytes.
    /// - `&RpcConfig` - Batch safety bounds.
    ///
    /// # Returns
    ///
    /// - `Result<Pin<Box<[Option<BatchDispatchSlot<'a>>]>>, StaticRpcErrorKind>` - Completed dispatch slots or static error kind.
    async fn dispatch_batch_slots<'a>(
        &'a self,
        raw: &'a [u8],
        config: &RpcConfig,
    ) -> Result<Pin<Box<[Option<BatchDispatchSlot<'a>>]>>, StaticRpcErrorKind> {
        let mut slots: Vec<Option<BatchDispatchSlot<'a>>>;
        let mut active: Vec<usize>;
        if let Some(fast_reqs) = try_parse_batch_rpc_fast(raw, config.get_max_batch_size()) {
            slots = Vec::with_capacity(fast_reqs.len());
            active = Vec::with_capacity(fast_reqs.len());
            for req in fast_reqs {
                match self.prepare_borrowed_call(req) {
                    Ok((handler, params, id)) => {
                        active.push(slots.len());
                        slots.push(Some(BatchDispatchSlot::Pending {
                            future: handler(params),
                            id,
                        }));
                    }
                    Err(immediate) => {
                        slots.push(immediate.map(BatchDispatchSlot::Ready));
                    }
                }
            }
        } else {
            let items: Vec<BorrowedBatchItem<'a>> =
                match parse_bounded_batch(raw, config.get_max_batch_size()) {
                    Ok(BatchParseOutcome::Items(parsed)) => parsed,
                    Ok(BatchParseOutcome::TooLarge) => {
                        return Err(StaticRpcErrorKind::BatchTooLarge);
                    }
                    Err(_) => return Err(StaticRpcErrorKind::ParseError),
                };
            if items.is_empty() {
                return Err(StaticRpcErrorKind::InvalidRequest);
            }
            slots = Vec::with_capacity(items.len());
            active = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    BorrowedBatchItem::Request(req) => match self.prepare_borrowed_call(req) {
                        Ok((handler, params, id)) => {
                            active.push(slots.len());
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
                                BorrowedRpcId::Null,
                                STATIC_ERR_INVALID_REQUEST,
                            ),
                        )));
                    }
                }
            }
        }
        let mut pinned_slots: Pin<Box<[Option<BatchDispatchSlot<'a>>]>> =
            Pin::from(slots.into_boxed_slice());
        poll_batch_slots(pinned_slots.as_mut(), active).await;
        Ok(pinned_slots)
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
                Err(kind) => Some(get_static_rpc_error_bytes(kind).to_vec()),
            };
        }
        if first_byte == BYTE_LBRACKET {
            return match self.dispatch_batch_slots(raw, config).await {
                Ok(slots) => encode_ready_batch_slots(&slots),
                Err(kind) => Some(get_static_rpc_error_bytes(kind).to_vec()),
            };
        }
        if from_slice::<IgnoredAny>(raw).is_ok() {
            Some(PREBUILT_INVALID_REQUEST.to_vec())
        } else {
            Some(PREBUILT_PARSE_ERROR.to_vec())
        }
    }

    /// Dispatches `raw` and writes the HTTP/1.1 JSON response directly onto `stream` using pooled wire buffers.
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
            let wire: &[u8] = get_static_rpc_error_wire(StaticRpcErrorKind::ParseError);
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        };
        if first_byte == BYTE_LBRACE {
            match self.dispatch_single_object(raw).await {
                Ok(Some(compact)) => {
                    let mut buf: Vec<u8> = take_wire_buf(RPC_SINGLE_RESPONSE_CAP);
                    write_compact_response(&compact, &mut buf);
                    let start: usize = finalize_http11_json_wire_in_place(&mut buf);
                    let _: Result<(), ResponseError> = stream.try_send(&buf[start..]).await;
                    return_wire_buf(buf);
                }
                Ok(None) => {
                    let wire: &[u8] =
                        get_prebuilt_empty_wire(&WIRE_204_CACHE, HttpStatus::NoContent);
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                }
                Err(kind) => {
                    let wire: &[u8] = get_static_rpc_error_wire(kind);
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                }
            }
            return;
        }
        if first_byte == BYTE_LBRACKET {
            match self.dispatch_batch_slots(raw, config).await {
                Ok(slots) => {
                    let mut buf: Vec<u8> = take_wire_buf(slots.len() * RPC_BATCH_ITEM_EST_CAP);
                    if write_ready_batch_slots_into(&slots, &mut buf) {
                        let start: usize = finalize_http11_json_wire_in_place(&mut buf);
                        let _: Result<(), ResponseError> = stream.try_send(&buf[start..]).await;
                        return_wire_buf(buf);
                    } else {
                        return_wire_buf(buf);
                        let wire: &[u8] =
                            get_prebuilt_empty_wire(&WIRE_204_CACHE, HttpStatus::NoContent);
                        let _: Result<(), ResponseError> = stream.try_send(wire).await;
                    }
                }
                Err(kind) => {
                    let wire: &[u8] = get_static_rpc_error_wire(kind);
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                }
            }
            return;
        }
        let kind: StaticRpcErrorKind = if from_slice::<IgnoredAny>(raw).is_ok() {
            StaticRpcErrorKind::InvalidRequest
        } else {
            StaticRpcErrorKind::ParseError
        };
        let wire: &[u8] = get_static_rpc_error_wire(kind);
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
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
            && ctx.get_request().is_enable_keep_alive()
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
                .get_mut_body()
                .clear();
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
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
                .get_mut_body()
                .clear();
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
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
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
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
