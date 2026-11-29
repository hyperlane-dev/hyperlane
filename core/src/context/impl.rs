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
        let is_head: bool = self
            .try_get_original_head()
            .unwrap_or_else(|| self.get_request().get_method().is_head());
        if is_head {
            self.get_mut_response().build_head()
        } else {
            self.get_mut_response().build()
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
        unsafe { &*(address as *const Context) }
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
        unsafe { &mut *(address as *mut Context) }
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
        ctx as *const Context as usize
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
        ctx as *mut Context as usize
    }
}

/// Implementation of `AsRef` trait for `Context`.
impl AsRef<Context> for Context {
    /// Converts `&Context` to `&Context` via memory address conversion.
    ///
    /// # Returns
    ///
    /// - `&Self` - A reference to the `Context` instance.
    #[inline(always)]
    fn as_ref(&self) -> &Self {
        let address: usize = self.into();
        address.into()
    }
}

/// Implementation of `AsMut` trait for `Context`.
impl AsMut<Context> for Context {
    /// Converts `&mut Context` to `&mut Context` via memory address conversion.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to the `Context` instance.
    #[inline(always)]
    fn as_mut(&mut self) -> &mut Self {
        let address: usize = self.into();
        address.into()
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
        let address: usize = self.into();
        address.into()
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
        let address: usize = self.into();
        address.into()
    }
}

/// Implementation of methods for `Context` structure.
impl Context {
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
    pub(crate) fn reset_request_attributes(&mut self) -> &mut Self {
        self.get_mut_attributes().clear();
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
            for pair in params.drain() {
                return_route_param_entry(pair);
            }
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
                existing.clear();
                existing.push_str(target.as_ref());
            }
            None => {
                *stored = Some(target.into());
            }
        }
        self
    }

    /// Reports whether an external attribute key formats identically to raw ASCII without debug escaping.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate external attribute key.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when every byte is printable ASCII excluding `"` and `\`.
    #[inline(always)]
    fn is_plain_external_key(key: &str) -> bool {
        key.len() <= EXTERNAL_ATTR_STACK_LIMIT
            && key.bytes().all(|byte: u8| {
                (0x20..0x7f).contains(&byte)
                    && byte != EXTERNAL_ATTR_QUOTE
                    && byte != EXTERNAL_ATTR_BACKSLASH
            })
    }

    /// Formats a plain external attribute key into a caller-provided uninitialized stack buffer.
    ///
    /// # Arguments
    ///
    /// - `&str` - Plain external attribute key verified by [`Self::is_plain_external_key`].
    /// - `&'a mut [MaybeUninit<u8>; 128]` - Uninitialized stack buffer receiving `External("<key>")`.
    ///
    /// # Returns
    ///
    /// - `&'a str` - Borrowed formatted attribute map key.
    #[inline(always)]
    fn format_plain_external_key<'a>(key: &str, buf: &'a mut [MaybeUninit<u8>; 128]) -> &'a str {
        let prefix_len: usize = EXTERNAL_ATTR_PREFIX.len();
        let key_bytes: &[u8] = key.as_bytes();
        let key_len: usize = key_bytes.len();
        let suffix_len: usize = EXTERNAL_ATTR_SUFFIX.len();
        let total: usize = prefix_len + key_len + suffix_len;
        // SAFETY: `is_plain_external_key` guarantees `total <= 128` and every byte is printable
        // ASCII (< 0x80), so copying all three parts initializes `0..total` as valid UTF-8.
        unsafe {
            let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
            ptr::copy_nonoverlapping(EXTERNAL_ATTR_PREFIX.as_ptr(), dst, prefix_len);
            ptr::copy_nonoverlapping(key_bytes.as_ptr(), dst.add(prefix_len), key_len);
            ptr::copy_nonoverlapping(
                EXTERNAL_ATTR_SUFFIX.as_ptr(),
                dst.add(prefix_len + key_len),
                suffix_len,
            );
            from_utf8_unchecked(slice::from_raw_parts(dst, total))
        }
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
                    // The target is held as a plain string, so it is boxed
                    // here to take the same downcast the map takes. This path
                    // is not on the request path: the framework stores and
                    // reads the target through its own field.
                    let value: ArcAnySendSync = Arc::new(target.clone());
                    value.downcast_ref::<V>().cloned()
                }
                None => None,
            };
        }
        if Self::is_plain_external_key(key) {
            let mut stack_buf: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
            let formatted: &str = Self::format_plain_external_key(key, &mut stack_buf);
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
        let boxed: ArcAnySendSync = Arc::new(value);
        if Self::is_plain_external_key(key_str) {
            let mut stack_buf: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
            let formatted: &str = Self::format_plain_external_key(key_str, &mut stack_buf);
            let attrs: &mut ThreadSafeAttributeStore = self.get_mut_attributes();
            if let Some(existing) = attrs.get_mut(formatted) {
                *existing = boxed;
            } else {
                attrs.insert(formatted.to_owned(), boxed);
            }
            return self;
        }
        let map_key: String = Attribute::External(key_str.to_owned()).to_string();
        self.get_mut_attributes().insert(map_key, boxed);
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
        if Self::is_plain_external_key(key_str) {
            let mut stack_buf: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
            let formatted: &str = Self::format_plain_external_key(key_str, &mut stack_buf);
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
