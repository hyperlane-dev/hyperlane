use super::*;

/// Implementation of `Default` trait for `Context`.
impl Default for Context {
    /// Creates a default `Context` instance.
    ///
    /// # Returns
    ///
    /// - `Context` - A new context with default values and a static default server.
    #[inline(always)]
    fn default() -> Self {
        Self {
            request: Request::default(),
            response: Response::default(),
            route_params: HashMapXxHash3_64::default(),
            original_target: None,
            original_head: None,
            attributes: ThreadSafeAttributeStore::default(),
        }
    }
}

/// Implementation of `PartialEq` trait for `Context`.
impl PartialEq for Context {
    /// Compares two `Context` instances for equality.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The first `Context` instance.
    /// - `&Self` - The second `Context` instance.
    ///
    /// # Returns
    ///
    /// - `bool` - True if the instances are equal, otherwise false.
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.get_request() == other.get_request()
            && self.get_response() == other.get_response()
            && self.get_route_params() == other.get_route_params()
            && self.get_attributes().len() == other.get_attributes().len()
    }
}

/// Implementation of `Eq` trait for `Context`.
impl Eq for Context {}

/// Structured response serialization for [`Context`].
impl Context {
    /// Builds the response for the incoming request without sending it.
    ///
    /// A wire `HEAD` request receives only the status line and headers, even if
    /// middleware rewrites the request method. A standalone context uses its
    /// current request method. Explicit raw stream writes are not affected.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - The serialized response bytes.
    #[inline(always)]
    #[must_use]
    pub fn build_response(&mut self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        self.build_response_into(&mut out);
        out
    }

    /// Appends the serialized response for the incoming request into `out`.
    ///
    /// Preserves the same `HEAD` handling as [`Context::build_response`] while
    /// reusing `out` without per-request heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination wire buffer.
    #[inline(always)]
    pub fn build_response_into(&mut self, out: &mut Vec<u8>) {
        let is_head: bool = self
            .try_get_original_head()
            .unwrap_or_else(|| self.get_request().get_method().is_head());
        if is_head {
            self.get_mut_response().build_head_into(out);
        } else {
            self.get_mut_response().build_into(out);
        }
    }

    /// Serializes and sends the response over `stream` without per-response allocation.
    ///
    /// Preserves the same `HEAD` handling as [`Context::build_response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The active response stream.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Ok on success or transport error.
    #[inline(always)]
    pub async fn try_send_response(&mut self, stream: &mut Stream) -> Result<(), ResponseError> {
        let is_head: bool = self
            .try_get_original_head()
            .unwrap_or_else(|| self.get_request().get_method().is_head());
        if is_head {
            stream.try_send_response_head(self.get_mut_response()).await
        } else {
            stream.try_send_response(self.get_mut_response()).await
        }
    }
}

/// Implementation of `From` trait for converting `usize` address into `&Context`.
impl From<usize> for &'static Context {
    /// Converts a memory address into a reference to `Context`.
    ///
    /// # Arguments
    ///
    /// - `usize` - The memory address of the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `&'static Context` - A reference to the `Context` at the given address.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Context` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    fn from(address: usize) -> &'static Context {
        unsafe { RawAddr::ref_from_addr::<Context>(address) }
    }
}

/// Implementation of `From` trait for converting `usize` address into `&mut Context`.
impl<'a> From<usize> for &'a mut Context {
    /// Converts a memory address into a mutable reference to `Context`.
    ///
    /// # Arguments
    ///
    /// - `usize` - The memory address of the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `&'a mut Context` - A mutable reference to the `Context` at the given address.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Context` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    fn from(address: usize) -> &'a mut Context {
        unsafe { RawAddr::mut_from_addr::<Context>(address) }
    }
}

/// Implementation of `From` trait for converting `&Context` into `usize` address.
impl From<&Context> for usize {
    /// Converts a reference to `Context` into its memory address.
    ///
    /// # Arguments
    ///
    /// - `&Context` - The reference to the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `usize` - The memory address of the `Context` instance.
    #[inline(always)]
    fn from(ctx: &Context) -> Self {
        RawAddr::addr_from_ref(ctx)
    }
}

/// Implementation of `From` trait for converting `&mut Context` into `usize` address.
impl From<&mut Context> for usize {
    /// Converts a mutable reference to `Context` into its memory address.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - The mutable reference to the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `usize` - The memory address of the `Context` instance.
    #[inline(always)]
    fn from(ctx: &mut Context) -> Self {
        RawAddr::addr_from_mut(ctx)
    }
}

/// Implementation of `AsRef` trait for `Context`.
impl AsRef<Context> for Context {
    /// Returns a shared reference to the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `&Self` - A reference to the `Context` instance.
    #[inline(always)]
    fn as_ref(&self) -> &Self {
        self
    }
}

/// Implementation of `AsMut` trait for `Context`.
impl AsMut<Context> for Context {
    /// Returns a mutable reference to the `Context` instance.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to the `Context` instance.
    #[inline(always)]
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

/// Implementation of `Lifetime` trait for `Context`.
impl Lifetime for Context {
    /// Converts a reference to the context into a `'static` reference.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - A reference to the context with a `'static` lifetime.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Self` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    unsafe fn leak(&self) -> &'static Self {
        unsafe { RawAddr::extend_lifetime(self) }
    }

    /// Converts a reference to the context into a `'static` mutable reference.
    ///
    /// # Returns
    ///
    /// - `&'static mut Self` - A mutable reference to the context with a `'static` lifetime.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Self` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    unsafe fn leak_mut(&self) -> &'static mut Self {
        unsafe { RawAddr::extend_lifetime_mut_from_ref(self) }
    }
}

/// Implementation of methods for `Context` structure.
impl Context {
    /// Copies the incoming request [`HttpVersion`] onto the response when the two differ.
    ///
    /// Outlined cold so keep-alive and multiplexed pipelines skip `HttpVersion::clone`
    /// and `Option<HttpVersion>` stack drop-glue on steady-state requests.
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_response_version_from_request(&mut self) {
        let Self {
            request, response, ..
        } = self;
        response.set_version(request.get_version().clone());
    }

    /// Clears the attributes the application set for the previous request.
    ///
    /// The original request target lives in its own field, so every attribute
    /// in the map is request-local and the map is emptied outright. The map
    /// keeps its capacity, so a connection that sets the same attributes over
    /// and over stops allocating for them.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - The context ready for the next request.
    #[inline(always)]
    pub(crate) fn reset_request_attributes(&mut self) -> &mut Self {
        let attrs: &mut ThreadSafeAttributeStore = self.get_mut_attributes();
        if !attrs.is_empty() {
            return_attr_entries(attrs.drain());
        }
        self
    }

    /// Clears all route parameters while retaining the map's allocated capacity.
    ///
    /// Used between keep-alive requests on the same connection to avoid
    /// reallocating the parameter map for every request.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub(crate) fn clear_route_params(&mut self) -> &mut Self {
        let params: &mut HashMapXxHash3_64<String, String> = self.get_mut_route_params();
        if !params.is_empty() {
            return_route_param_entries(params.drain());
        }
        self
    }

    /// Attempts to retrieve a specific route parameter by its name.
    ///
    /// # Arguments
    ///
    /// - `T` - The name of the route parameter to retrieve.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The value of the route parameter if it exists.
    #[inline(always)]
    pub fn try_get_route_param<T>(&self, name: T) -> Option<String>
    where
        T: AsRef<str>,
    {
        self.get_route_params().get(name.as_ref()).cloned()
    }

    /// Retrieves a specific route parameter by its name, panicking if not found.
    ///
    /// # Arguments
    ///
    /// - `T` - The name of the route parameter to retrieve.
    ///
    /// # Returns
    ///
    /// - `String` - The value of the route parameter if it exists.
    ///
    /// # Panics
    ///
    /// - If the route parameter is not found.
    #[inline(always)]
    pub fn get_route_param<T>(&self, name: T) -> String
    where
        T: AsRef<str>,
    {
        self.try_get_route_param(name).unwrap()
    }

    /// Returns the original wire request target before routing or query-map conversion.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The unchanged path and query, or none for a manually constructed context.
    pub fn get_request_target(&self) -> Option<String> {
        self.get_request_target_ref().cloned()
    }

    /// Returns the original wire request target without copying it.
    ///
    /// # Returns
    ///
    /// - `Option<&String>` - The unchanged path and query, or none for a manually constructed context.
    pub(crate) fn get_request_target_ref(&self) -> Option<&String> {
        self.original_target.as_ref()
    }

    /// Takes the original target string out of the context for pooling.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The previously stored target string, if any.
    #[inline(always)]
    pub(crate) fn take_original_target(&mut self) -> Option<String> {
        self.get_mut_original_target().take()
    }

    /// Stores the original target for the current request before user middleware runs.
    ///
    /// # Arguments
    ///
    /// - `T` - The unmodified target supplied by the protocol transport.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - The context retaining its request-local target snapshot.
    pub(crate) fn set_request_target<T>(&mut self, target: T) -> &mut Self
    where
        T: AsRef<str> + Into<String>,
    {
        let stored: &mut Option<String> = &mut self.original_target;
        match stored {
            Some(existing) => {
                let target_ref: &str = target.as_ref();
                if existing.as_str() != target_ref {
                    existing.clear();
                    existing.push_str(target_ref);
                }
            }
            None => {
                *stored = Some(target.into());
            }
        }
        self
    }

    /// Validates and formats a plain external attribute key into a caller-provided stack buffer in a single pass.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate external attribute key.
    /// - `&'a mut StackBuf<u8, 128>` - Uninitialized stack buffer receiving `External("<key>")`.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed formatted attribute map key when all bytes are unescaped printable ASCII.
    #[inline(always)]
    fn try_format_plain_external_key<'a>(
        key: &str,
        buf: &'a mut StackBuf<u8, 128>,
    ) -> Option<&'a str> {
        let key_bytes: &[u8] = key.as_bytes();
        if key_bytes.len() > EXTERNAL_ATTR_STACK_LIMIT {
            return None;
        }
        for &b in key_bytes {
            if !(0x20..0x7f).contains(&b)
                || b == EXTERNAL_ATTR_QUOTE
                || b == EXTERNAL_ATTR_BACKSLASH
            {
                return None;
            }
        }
        let _: bool = buf.try_extend_from_slice(EXTERNAL_ATTR_PREFIX);
        let _: bool = buf.try_extend_from_slice(key_bytes);
        let _: bool = buf.try_extend_from_slice(EXTERNAL_ATTR_SUFFIX);
        // SAFETY: Prefix, suffix, and every validated byte in `key_bytes` are printable ASCII.
        Some(unsafe { from_utf8_unchecked(buf.as_slice()) })
    }

    /// Returns the static map key for an internal framework attribute.
    ///
    /// # Arguments
    ///
    /// - `InternalAttribute` - The internal attribute variant.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Formatted map key matching `Attribute::Internal(key).to_string()`.
    #[inline(always)]
    fn internal_attribute_key(key: InternalAttribute) -> &'static str {
        match key {
            InternalAttribute::TaskPanicData => INTERNAL_TASK_PANIC_KEY,
            InternalAttribute::RequestErrorData => INTERNAL_REQUEST_ERROR_KEY,
        }
    }

    /// Attempts to borrow a specific attribute by its key without cloning the stored value.
    ///
    /// # Arguments
    ///
    /// - `K` - The key of the attribute to retrieve.
    ///
    /// # Returns
    ///
    /// - `Option<&V>` - Borrowed reference to the attribute value if present and of type `V`.
    #[inline(always)]
    pub fn try_get_attribute_ref<V, K>(&self, key: K) -> Option<&V>
    where
        V: AnySendSyncClone,
        K: AsRef<str>,
    {
        if self.get_attributes().is_empty() {
            return None;
        }
        let key: &str = key.as_ref();
        let mut stack_buf: StackBuf<u8, 128> = StackBuf::new();
        if let Some(formatted) = Self::try_format_plain_external_key(key, &mut stack_buf) {
            return self
                .get_attributes()
                .get(formatted)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<V>());
        }
        self.get_attributes()
            .get(&Attribute::External(key.to_owned()).to_string())
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<V>())
    }

    /// Attempts to retrieve a specific attribute by its key, casting it to the specified type.
    ///
    /// The original request target is readable under its own key, because the
    /// framework stores it in its own field rather than in the attribute map.
    ///
    /// # Arguments
    ///
    /// - `K` - The key of the attribute to retrieve.
    ///
    /// # Returns
    ///
    /// - `Option<V>` - The attribute value if it exists and can be cast to the specified type.
    #[inline(always)]
    pub fn try_get_attribute<V, K>(&self, key: K) -> Option<V>
    where
        V: AnySendSyncClone,
        K: AsRef<str>,
    {
        let key: &str = key.as_ref();
        if key == REQUEST_TARGET_ATTRIBUTE {
            let target: Option<&String> = self.get_request_target_ref();
            return match target {
                Some(target) => {
                    let any_target: &dyn Any = target;
                    any_target.downcast_ref::<V>().cloned()
                }
                None => None,
            };
        }
        if self.get_attributes().is_empty() {
            return None;
        }
        let mut stack_buf: StackBuf<u8, 128> = StackBuf::new();
        if let Some(formatted) = Self::try_format_plain_external_key(key, &mut stack_buf) {
            return self
                .get_attributes()
                .get(formatted)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<V>())
                .cloned();
        }
        self.get_attributes()
            .get(&Attribute::External(key.to_owned()).to_string())
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<V>())
            .cloned()
    }

    /// Retrieves a specific attribute by its key, casting it to the specified type, panicking if not found.
    ///
    /// # Arguments
    ///
    /// - `K` - The key of the attribute to retrieve.
    ///
    /// # Returns
    ///
    /// - `V` - The attribute value if it exists and can be cast to the specified type.
    ///
    /// # Panics
    ///
    /// - If the attribute is not found.
    #[inline(always)]
    pub fn get_attribute<V, K>(&self, key: K) -> V
    where
        V: AnySendSyncClone,
        K: AsRef<str>,
    {
        self.try_get_attribute(key).unwrap()
    }

    /// Sets an attribute in the context.
    ///
    /// # Arguments
    ///
    /// - `K` - The key of the attribute to set.
    /// - `V` - The value of the attribute.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A reference to the modified context.
    #[inline(always)]
    pub fn set_attribute<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<str>,
        V: AnySendSyncClone,
    {
        let key_str: &str = key.as_ref();
        let mut stack_buf: StackBuf<u8, 128> = StackBuf::new();
        if let Some(formatted) = Self::try_format_plain_external_key(key_str, &mut stack_buf) {
            let attrs: &mut ThreadSafeAttributeStore = self.get_mut_attributes();
            if let Some(existing) = attrs.get_mut(formatted) {
                if let Some(inner) = Arc::get_mut(existing)
                    && let Some(typed) = inner.downcast_mut::<V>()
                {
                    *typed = value;
                    return self;
                }
                *existing = Arc::new(value);
            } else {
                let mut key_buf: String = take_attr_key_buffer();
                key_buf.push_str(formatted);
                attrs.insert(key_buf, Arc::new(value));
            }
            return self;
        }
        let map_key: String = Attribute::External(key_str.to_owned()).to_string();
        let attrs: &mut ThreadSafeAttributeStore = self.get_mut_attributes();
        if let Some(existing) = attrs.get_mut(&map_key)
            && let Some(inner) = Arc::get_mut(existing)
            && let Some(typed) = inner.downcast_mut::<V>()
        {
            *typed = value;
            return self;
        }
        attrs.insert(map_key, Arc::new(value));
        self
    }

    /// Removes an attribute from the context.
    ///
    /// # Arguments
    ///
    /// - `K` - The key of the attribute to remove.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A reference to the modified context.
    #[inline(always)]
    pub fn remove_attribute<K>(&mut self, key: K) -> &mut Self
    where
        K: AsRef<str>,
    {
        let key_str: &str = key.as_ref();
        let mut stack_buf: StackBuf<u8, 128> = StackBuf::new();
        if let Some(formatted) = Self::try_format_plain_external_key(key_str, &mut stack_buf) {
            self.get_mut_attributes().remove(formatted);
            return self;
        }
        self.get_mut_attributes()
            .remove(&Attribute::External(key_str.to_owned()).to_string());
        self
    }

    /// Clears all attributes from the context.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A reference to the modified context.
    #[inline(always)]
    pub fn clear_attribute(&mut self) -> &mut Self {
        self.get_mut_attributes().clear();
        self
    }

    /// Retrieves an internal framework attribute.
    ///
    /// # Arguments
    ///
    /// - `InternalAttribute` - The internal attribute key to retrieve.
    ///
    /// # Returns
    ///
    /// - `Option<V>` - The attribute value if it exists and can be cast to the specified type.
    #[inline(always)]
    fn try_get_internal_attribute<V>(&self, key: InternalAttribute) -> Option<V>
    where
        V: AnySendSyncClone,
    {
        self.get_attributes()
            .get(Self::internal_attribute_key(key))
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<V>())
            .cloned()
    }

    /// Retrieves an internal framework attribute.
    ///
    /// # Arguments
    ///
    /// - `InternalAttribute` - The internal attribute key to retrieve.
    ///
    /// # Returns
    ///
    /// - `V` - The attribute value if it exists and can be cast to the specified type.
    ///
    /// # Panics
    ///
    /// - If the attribute is not found.
    #[inline(always)]
    fn get_internal_attribute<V>(&self, key: InternalAttribute) -> V
    where
        V: AnySendSyncClone,
    {
        self.try_get_internal_attribute(key).unwrap()
    }

    /// Sets an internal framework attribute.
    ///
    /// # Arguments
    ///
    /// - `InternalAttribute` - The internal attribute key to set.
    /// - `V` - The value of the attribute.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A reference to the modified context.
    #[inline(always)]
    fn set_internal_attribute<V>(&mut self, key: InternalAttribute, value: V) -> &mut Self
    where
        V: AnySendSyncClone,
    {
        self.get_mut_attributes().insert(
            Self::internal_attribute_key(key).to_owned(),
            Arc::new(value),
        );
        self
    }

    /// Stores panic data for the current task context.
    ///
    /// # Arguments
    ///
    /// - `PanicData` - The panic data specific to the current task.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Reference to the modified context for method chaining.
    #[inline(always)]
    pub fn set_task_panic(&mut self, panic_data: PanicData) -> &mut Self {
        self.set_internal_attribute(InternalAttribute::TaskPanicData, panic_data)
    }

    /// Retrieves panic data associated with the current task.
    ///
    /// # Returns
    ///
    /// - `Option<PanicData>` - Task panic data if a panic was caught during execution.
    #[inline(always)]
    pub fn try_get_task_panic_data(&self) -> Option<PanicData> {
        self.try_get_internal_attribute(InternalAttribute::TaskPanicData)
    }

    /// Retrieves panic data associated with the current task.
    ///
    /// # Returns
    ///
    /// - `PanicData` - Task panic data if available.
    ///
    /// # Panics
    ///
    /// - If no task panic data is found.
    #[inline(always)]
    pub fn get_task_panic_data(&self) -> PanicData {
        self.get_internal_attribute(InternalAttribute::TaskPanicData)
    }

    /// Sets the request error information for the context.
    ///
    /// # Arguments
    ///
    /// - `RequestError` - The request error information to store.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A reference to the modified context.
    #[inline(always)]
    pub(crate) fn set_request_error_data(&mut self, request_error: RequestError) -> &mut Self {
        self.set_internal_attribute(InternalAttribute::RequestErrorData, request_error)
    }

    /// Retrieves request error information if an error occurred during handling.
    ///
    /// # Returns
    ///
    /// - `Option<RequestError>` - The request error information if an error was caught.
    #[inline(always)]
    pub fn try_get_request_error_data(&self) -> Option<RequestError> {
        self.try_get_internal_attribute(InternalAttribute::RequestErrorData)
    }

    /// Retrieves request error information if an error occurred during handling.
    ///
    /// # Returns
    ///
    /// - `RequestError` - The request error information if an error was caught.
    ///
    /// # Panics
    ///
    /// - If the request error information is not found.
    #[inline(always)]
    pub fn get_request_error_data(&self) -> RequestError {
        self.get_internal_attribute(InternalAttribute::RequestErrorData)
    }
}
