use super::*;

/// Removes the inline registry entry when the owning hook handler is dropped.
impl Drop for InlineHookGuard {
    /// Unregisters the associated handler address from the global inline registry.
    fn drop(&mut self) {
        let Self { key } = self;
        let value: usize = key.load(sync::atomic::Ordering::Relaxed);
        unregister_inline_hook(value);
    }
}

/// Inherent implementation of [`RouteTrie`].
impl RouteTrie {
    /// Inserts one parsed [`RoutePattern`] and its [`CompiledHook`] into the trie.
    ///
    /// # Arguments
    ///
    /// - `&RoutePattern` - The parsed pattern segments to index.
    /// - `CompiledHook` - The compiled route handler.
    pub(super) fn insert(&mut self, pattern: &RoutePattern, hook: CompiledHook) {
        let Self { nodes } = self;
        if nodes.is_empty() {
            nodes.push(RouteTrieNode::default());
        }
        let mut node_idx: usize = 0;
        let fast_classes: &[Option<FastAsciiClass>] = pattern.fast_ascii_classes();
        for (seg_idx, segment) in pattern.get_0().iter().enumerate() {
            node_idx = match segment {
                RouteSegment::Static(literal) => {
                    let existing: Option<usize> = nodes[node_idx]
                        .small_static
                        .iter()
                        .find(|(lit, _): &&(String, usize)| lit == literal)
                        .map(|(_, child): &(String, usize)| *child);
                    if let Some(child) = existing {
                        child
                    } else {
                        let next_idx: usize = nodes.len();
                        nodes.push(RouteTrieNode::default());
                        nodes[node_idx]
                            .small_static
                            .push((literal.clone(), next_idx));
                        next_idx
                    }
                }
                RouteSegment::Dynamic(param_name) => {
                    let existing: Option<usize> = nodes[node_idx]
                        .dynamic_children
                        .iter()
                        .find(|(name, _): &&(String, usize)| name == param_name)
                        .map(|(_, child): &(String, usize)| *child);
                    if let Some(child) = existing {
                        child
                    } else {
                        let next_idx: usize = nodes.len();
                        nodes.push(RouteTrieNode::default());
                        nodes[node_idx]
                            .dynamic_children
                            .push((param_name.clone(), next_idx));
                        next_idx
                    }
                }
                RouteSegment::Regex(param_name, regex) => {
                    let fast: Option<FastAsciiClass> = fast_classes.get(seg_idx).copied().flatten();
                    let existing: Option<usize> = nodes[node_idx]
                        .regex_children
                        .iter()
                        .find(
                            |(name, rx, _, _): &&(String, Regex, Option<FastAsciiClass>, usize)| {
                                name == param_name && rx.as_str() == regex.as_str()
                            },
                        )
                        .map(
                            |(_, _, _, child): &(String, Regex, Option<FastAsciiClass>, usize)| {
                                *child
                            },
                        );
                    if let Some(child) = existing {
                        child
                    } else {
                        let next_idx: usize = nodes.len();
                        nodes.push(RouteTrieNode::default());
                        nodes[node_idx].regex_children.push((
                            param_name.clone(),
                            regex.clone(),
                            fast,
                            next_idx,
                        ));
                        next_idx
                    }
                }
            };
        }
        if nodes[node_idx].leaf.is_none() {
            nodes[node_idx].leaf = Some(hook);
        }
    }

    /// Promotes nodes with large static fan-out from linear scan to hash-map lookup.
    pub(super) fn finalize(&mut self) {
        let Self { nodes } = self;
        for node in nodes {
            if node.small_static.len() > SMALL_TRIE_STATIC_LIMIT {
                let mut map: HashMapXxHash3_64<String, usize> =
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
                map.reserve(node.small_static.len());
                for (literal, child_idx) in node.small_static.drain(..) {
                    map.insert(literal, child_idx);
                }
                node.static_map = map;
            }
        }
    }

    /// Matches pre-split non-empty path segments recursively, recording captured parameters in `captured`.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - The route trie being traversed.
    /// - `usize` - Current node index inside `self.nodes`.
    /// - `&[&'p str]` - Non-empty path segments.
    /// - `usize` - Current segment depth.
    /// - `&mut [MaybeUninit<(&'a str, &'p str)>; MAX_STACK_ROUTE_SEGS]` - Stack capture buffer.
    /// - `&mut usize` - Active count of initialized stack captures.
    /// - `&mut Option<Vec<(&'a str, &'p str)>>` - Overflow captures when depth exceeds stack capacity.
    ///
    /// # Returns
    ///
    /// - `Option<&'a CompiledHook>` - The matched hook when a complete path reaches a leaf.
    fn match_node<'a, 'p>(
        &'a self,
        node_idx: usize,
        segments: &[&'p str],
        depth: usize,
        captured: &mut [MaybeUninit<(&'a str, &'p str)>; MAX_STACK_ROUTE_SEGS],
        captured_len: &mut usize,
        overflow: &mut Option<Vec<(&'a str, &'p str)>>,
    ) -> Option<&'a CompiledHook> {
        let Self { nodes } = self;
        let node: &RouteTrieNode = &nodes[node_idx];
        if depth == segments.len() {
            return node.leaf.as_ref();
        }
        let part: &'p str = segments[depth];
        if !node.small_static.is_empty() {
            let part_bytes: &[u8] = part.as_bytes();
            for (literal, child_idx) in &node.small_static {
                if literal.as_bytes() == part_bytes {
                    if let Some(hook) = self.match_node(
                        *child_idx,
                        segments,
                        depth + 1,
                        captured,
                        captured_len,
                        overflow,
                    ) {
                        return Some(hook);
                    }
                    break;
                }
            }
        } else if !node.static_map.is_empty()
            && let Some(&child_idx) = node.static_map.get(part)
            && let Some(hook) = self.match_node(
                child_idx,
                segments,
                depth + 1,
                captured,
                captured_len,
                overflow,
            )
        {
            return Some(hook);
        }
        for (param_name, child_idx) in &node.dynamic_children {
            let prev_len: usize = *captured_len;
            let prev_overflow_len: usize = overflow.as_ref().map_or(0, Vec::len);
            if *captured_len < MAX_STACK_ROUTE_SEGS {
                captured[*captured_len].write((param_name.as_str(), part));
                *captured_len += 1;
            } else {
                overflow
                    .get_or_insert_with(Vec::new)
                    .push((param_name.as_str(), part));
            }
            if let Some(hook) = self.match_node(
                *child_idx,
                segments,
                depth + 1,
                captured,
                captured_len,
                overflow,
            ) {
                return Some(hook);
            }
            *captured_len = prev_len;
            if let Some(extra) = overflow.as_mut() {
                extra.truncate(prev_overflow_len);
            }
        }
        for (param_name, regex, fast, child_idx) in &node.regex_children {
            let matched: bool = match fast {
                Some(class) => class.is_match(part),
                None => regex.is_match(part),
            };
            if !matched {
                continue;
            }
            let prev_len: usize = *captured_len;
            let prev_overflow_len: usize = overflow.as_ref().map_or(0, Vec::len);
            if *captured_len < MAX_STACK_ROUTE_SEGS {
                captured[*captured_len].write((param_name.as_str(), part));
                *captured_len += 1;
            } else {
                overflow
                    .get_or_insert_with(Vec::new)
                    .push((param_name.as_str(), part));
            }
            if let Some(hook) = self.match_node(
                *child_idx,
                segments,
                depth + 1,
                captured,
                captured_len,
                overflow,
            ) {
                return Some(hook);
            }
            *captured_len = prev_len;
            if let Some(extra) = overflow.as_mut() {
                extra.truncate(prev_overflow_len);
            }
        }
        None
    }

    /// Resolves pre-split non-empty path segments and fills `params` in place on match.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - The route trie being queried.
    /// - `&[&str]` - Pre-split non-empty path segments.
    /// - `&mut HashMapXxHash3_64<String, String>` - Recycled parameter map populated on match.
    ///
    /// # Returns
    ///
    /// - `Option<&'a CompiledHook>` - The matched compiled hook, if any.
    #[inline(always)]
    pub(super) fn try_match_segments<'a>(
        &'a self,
        segments: &[&str],
        params: &mut HashMapXxHash3_64<String, String>,
    ) -> Option<&'a CompiledHook> {
        let Self { nodes } = self;
        if nodes.is_empty() {
            return None;
        }
        let mut captured: [MaybeUninit<(&str, &str)>; MAX_STACK_ROUTE_SEGS] =
            [const { MaybeUninit::uninit() }; MAX_STACK_ROUTE_SEGS];
        let mut captured_len: usize = 0;
        let mut overflow: Option<Vec<(&str, &str)>> = None;
        let hook: &CompiledHook = self.match_node(
            0,
            segments,
            0,
            &mut captured,
            &mut captured_len,
            &mut overflow,
        )?;
        if overflow.is_none() && params.len() == captured_len && captured_len > 0 {
            if captured_len == 1 {
                // SAFETY: Slot `0` was initialized via `MaybeUninit::write` since `captured_len == 1`.
                let (param_name, part): (&str, &str) = unsafe { captured[0].assume_init() };
                let mut matched_single: bool = false;
                for (existing_key, existing_val) in params.iter_mut() {
                    if existing_key.as_str() == param_name {
                        if existing_val.as_str() != part {
                            existing_val.clear();
                            existing_val.push_str(part);
                        }
                        matched_single = true;
                        break;
                    }
                }
                if matched_single {
                    return Some(hook);
                }
            } else {
                let mut all_present: bool = true;
                for slot in &captured[..captured_len] {
                    // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                    let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                    if let Some(existing) = params.get_mut(param_name) {
                        if existing.as_str() != part {
                            existing.clear();
                            existing.push_str(part);
                        }
                    } else {
                        all_present = false;
                        break;
                    }
                }
                if all_present {
                    return Some(hook);
                }
            }
        }
        if !params.is_empty() {
            return_route_param_entries(params.drain());
        }
        if captured_len > 0 {
            ROUTE_PARAM_POOL.with(|pool: &RefCell<Vec<(String, String)>>| {
                let mut pool: RefMut<'_, Vec<(String, String)>> = pool.borrow_mut();
                for slot in &captured[..captured_len] {
                    // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                    let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                    let (key, mut val): (String, String) = if let Some(pos) = pool
                        .iter()
                        .rposition(|entry: &(String, String)| entry.0.as_str() == param_name)
                    {
                        pool.swap_remove(pos)
                    } else {
                        let mut pair: (String, String) = pool.pop().unwrap_or_default();
                        pair.0.clear();
                        pair.0.push_str(param_name);
                        pair
                    };
                    if val.as_str() != part {
                        val.clear();
                        val.push_str(part);
                    }
                    let _: Option<String> = params.insert(key, val);
                }
                if let Some(extra) = overflow {
                    for (param_name, part) in extra {
                        let (mut key, mut val): (String, String) = pool.pop().unwrap_or_default();
                        key.clear();
                        val.clear();
                        key.push_str(param_name);
                        val.push_str(part);
                        let _: Option<String> = params.insert(key, val);
                    }
                }
            });
        }
        Some(hook)
    }
}

/// SAFETY: `InlineRequestFuture` only stores `Send` references, `Send + Sync` hooks,
/// and `Send` futures constructed via `start_inline_future` or `ServerHookHandler`.
unsafe impl Send for InlineRequestFuture<'_> {}

/// Inherent helpers for [`InlineRequestFuture`].
impl<'a> InlineRequestFuture<'a> {
    /// Constructs an idle pinned pipeline slot ready for repeated zero-copy in-place resets.
    ///
    /// # Arguments
    ///
    /// - `&'a CompiledPipeline` - Compiled pipeline table bound to this connection slot.
    ///
    /// # Returns
    ///
    /// - `Self` - Idle inline future whose 384-byte inline storage remains untouched across resets.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn idle(pipeline: &'a CompiledPipeline) -> Self {
        Self {
            pipeline,
            stream: RawPtr::null(),
            ctx: RawPtr::null(),
            phase: InlinePipelinePhase::Done,
            index: 0,
            keep_alive: false,
            check_keep_alive: false,
            state: InlinePollState::Uninit,
            storage: InlineStorage::uninit(),
            _marker: PhantomData,
            _pinned: PhantomPinned,
        }
    }

    /// Drops any suspended hook state inside this pinned slot without copying [`InlineStorage`].
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - A `Pin<&mut Self>` parameter.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn clear_active_state(self: Pin<&mut Self>) {
        // SAFETY: `storage` is never moved; dropping any active hook leaves `state = Uninit`.
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let Self {
            phase,
            state,
            storage,
            ..
        } = this;
        *phase = InlinePipelinePhase::Done;
        let previous: InlinePollState = mem::replace(state, InlinePollState::Uninit);
        if let InlinePollState::Inline { drop_fn, .. } = previous {
            let ptr: *mut u8 = storage.as_mut_bytes_ptr();
            // SAFETY: `state` was `Inline`, so `storage` holds an initialized future dropped once.
            unsafe {
                drop_fn(ptr);
            }
        }
    }

    /// Prepares and resets this pinned slot in place for an HTTP/1.x keep-alive request
    /// without copying or initializing [`InlineStorage`].
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned request future slot to re-arm.
    /// - `RawPtr<Stream>` - Stationary pointer to the active HTTP/1.x stream.
    /// - `RawPtr<Context>` - Stationary pointer to the active request context.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn reset_h1(
        self: Pin<&mut Self>,
        new_stream: RawPtr<Stream>,
        new_ctx: RawPtr<Context>,
    ) {
        // SAFETY: Only header fields are updated; `storage` remains stationary and uninitialized.
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let Self {
            pipeline,
            stream,
            ctx,
            phase,
            index,
            keep_alive,
            check_keep_alive,
            ..
        } = this;
        // SAFETY: Caller guarantees `new_stream` and `new_ctx` remain exclusively borrowed and
        // stationary until this slot completes or is cleared.
        let (req_keep_alive, initial_phase): (bool, InlinePipelinePhase) =
            unsafe { pipeline.prepare_h1_request(new_stream.as_mut(), new_ctx.as_mut()) };
        *stream = new_stream;
        *ctx = new_ctx;
        *phase = initial_phase;
        *index = 0;
        *keep_alive = req_keep_alive;
        *check_keep_alive = true;
    }

    /// Prepares and resets this pinned slot in place for a multiplexed protocol request
    /// without copying or initializing [`InlineStorage`].
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned request future slot to re-arm.
    /// - `RawPtr<Stream>` - Stationary pointer to the bound protocol stream.
    /// - `RawPtr<Context>` - Stationary pointer to the active request context.
    /// - `String` - Complete original request target.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn reset_protocol(
        self: Pin<&mut Self>,
        new_stream: RawPtr<Stream>,
        new_ctx: RawPtr<Context>,
        target: String,
    ) {
        // SAFETY: Only header fields are updated; `storage` remains stationary and uninitialized.
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let Self {
            pipeline,
            stream,
            ctx,
            phase,
            index,
            keep_alive,
            check_keep_alive,
            ..
        } = this;
        // SAFETY: Caller guarantees `new_stream` and `new_ctx` remain exclusively borrowed and
        // stationary until this slot completes or is cleared.
        let initial_phase: InlinePipelinePhase = unsafe {
            pipeline.prepare_protocol_request(new_stream.as_mut(), new_ctx.as_mut(), target)
        };
        *stream = new_stream;
        *ctx = new_ctx;
        *phase = initial_phase;
        *index = 0;
        *keep_alive = false;
        *check_keep_alive = false;
    }

    /// Computes final connection keep-alive eligibility when a request finishes or rejects.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - The active stream.
    /// - `&Context` - The completed request context.
    /// - `bool` - Whether keep-alive checking is enabled for this protocol.
    /// - `bool` - Whether the incoming request allowed keep-alive.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the connection may remain open for another request.
    #[inline(always)]
    fn finish_keep_alive(
        stream: &Stream,
        ctx: &Context,
        check_keep_alive: bool,
        keep_alive: bool,
    ) -> bool {
        check_keep_alive
            && stream.is_keep_alive(CompiledPipeline::response_allows_keep_alive(
                ctx, keep_alive,
            ))
    }

    /// Marks the pipeline complete after a hook rejection and computes keep-alive eligibility.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether keep-alive remains enabled for the connection.
    #[cold]
    #[inline(never)]
    fn reject_and_finish_keep_alive(&mut self) -> bool {
        let Self {
            phase,
            stream,
            ctx,
            check_keep_alive,
            keep_alive,
            ..
        } = self;
        *phase = InlinePipelinePhase::Done;
        let stream_ref: &Stream = unsafe { stream.as_ref() };
        let ctx_ref: &Context = unsafe { ctx.as_ref() };
        Self::finish_keep_alive(stream_ref, ctx_ref, *check_keep_alive, *keep_alive)
    }

    /// Outlined resume path for a suspended in-place inline hook future.
    ///
    /// # Arguments
    ///
    /// - `InlinePollFn` - Poll function pointer for the pinned inline future.
    /// - `unsafe fn(*mut u8)` - Drop function pointer for the pinned inline future.
    /// - `&mut task::Context<'_>` - Current task waker context.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<bool>>` - `None` to advance to the next hook, or `Some(Poll)` to suspend or finish.
    #[cold]
    #[inline(never)]
    fn poll_pending_inline(
        &mut self,
        poll_entry: InlinePollFn,
        drop_entry: unsafe fn(*mut u8),
        cx: &mut task::Context<'_>,
    ) -> Option<Poll<bool>> {
        let rejected: bool = {
            let Self { state, storage, .. } = self;
            let ptr: *mut u8 = storage.as_mut_bytes_ptr();
            // SAFETY: `storage` holds the pinned active hook future.
            match unsafe { poll_entry(ptr, cx) } {
                Poll::Ready(status) => {
                    *state = InlinePollState::Uninit;
                    // SAFETY: Completed future is dropped once before advancing.
                    unsafe {
                        drop_entry(ptr);
                    }
                    status.is_reject()
                }
                Poll::Pending => return Some(Poll::Pending),
            }
        };
        if rejected {
            return Some(Poll::Ready(self.reject_and_finish_keep_alive()));
        }
        None
    }

    /// Outlined resume path for a suspended boxed hook future.
    ///
    /// # Arguments
    ///
    /// - `&mut FutureBox<Status>` - Pinned boxed hook future to resume.
    /// - `&mut task::Context<'_>` - Current task waker context.
    ///
    /// # Returns
    ///
    /// - `Poll<bool>` - `Poll::Pending` when still suspended, or `Poll::Ready(is_reject)`.
    #[cold]
    #[inline(never)]
    fn poll_boxed_future(future: &mut FutureBox<Status>, cx: &mut task::Context<'_>) -> Poll<bool> {
        match future.as_mut().poll(cx) {
            Poll::Ready(status) => Poll::Ready(status.is_reject()),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Outlined dispatch path for dynamic boxed [`ServerHookHandler`] hooks.
    ///
    /// # Arguments
    ///
    /// - `&ServerHookHandler` - Dynamic closure handler to invoke.
    /// - `&mut task::Context<'_>` - Current task waker context.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<bool>>` - `None` to advance immediately, or `Some(Poll)` to suspend or finish.
    #[cold]
    #[inline(never)]
    fn dispatch_dynamic_hook(
        &mut self,
        handler: &ServerHookHandler,
        cx: &mut task::Context<'_>,
    ) -> Option<Poll<bool>> {
        let rejected: bool = {
            let Self {
                stream, ctx, state, ..
            } = self;
            let stream_mut: &mut Stream = unsafe { stream.as_mut() };
            let ctx_mut: &mut Context = unsafe { ctx.as_mut() };
            let mut future: FutureBox<Status> = handler(stream_mut, ctx_mut);
            match future.as_mut().poll(cx) {
                Poll::Ready(status) => status.is_reject(),
                Poll::Pending => {
                    *state = InlinePollState::Boxed(future);
                    return Some(Poll::Pending);
                }
            }
        };
        if rejected {
            return Some(Poll::Ready(self.reject_and_finish_keep_alive()));
        }
        None
    }

    /// Starts and polls one compiled hook, returning `Some(poll)` when the pipeline suspends or terminates.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The active inline request future.
    /// - `&CompiledHook` - The hook to execute.
    /// - `&mut task::Context<'_>` - Current task waker context.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<bool>>` - `None` to advance immediately, or `Some(Poll)` to suspend or finish.
    #[inline(always)]
    fn dispatch_hook(
        &mut self,
        hook: &CompiledHook,
        cx: &mut task::Context<'_>,
    ) -> Option<Poll<bool>> {
        match hook {
            CompiledHook::Inline { start, .. } => {
                let rejected: bool = {
                    let Self {
                        stream,
                        ctx,
                        state,
                        storage,
                        ..
                    } = self;
                    let stream_addr: usize = stream.addr();
                    let ctx_addr: usize = ctx.addr();
                    let slot: *mut u8 = storage.as_mut_bytes_ptr();
                    let slot_len: usize = InlineStorage::<INLINE_FUTURE_WORDS>::capacity_bytes();
                    match (*start)(stream_addr, ctx_addr, slot, slot_len, cx) {
                        InlineStartOutcome::Ready(status) => status.is_reject(),
                        InlineStartOutcome::PendingInline { poll_fn, drop_fn } => {
                            *state = InlinePollState::Inline { poll_fn, drop_fn };
                            return Some(Poll::Pending);
                        }
                        InlineStartOutcome::PendingBoxed(future) => {
                            *state = InlinePollState::Boxed(future);
                            return Some(Poll::Pending);
                        }
                    }
                };
                if rejected {
                    return Some(Poll::Ready(self.reject_and_finish_keep_alive()));
                }
                None
            }
            CompiledHook::Dynamic(handler) => self.dispatch_dynamic_hook(handler, cx),
        }
    }
}

/// Drops any active suspended inline future if the request pipeline is cancelled or unwound.
impl Drop for InlineRequestFuture<'_> {
    /// Drops the in-place future when active.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { state, storage, .. } = self;
        let previous: InlinePollState = mem::replace(state, InlinePollState::Uninit);
        if let InlinePollState::Inline { drop_fn, .. } = previous {
            let ptr: *mut u8 = storage.as_mut_bytes_ptr();
            // SAFETY: `state` was `Inline`, so `storage` holds an initialized future dropped once.
            unsafe {
                drop_fn(ptr);
            }
        }
    }
}

/// Drives request middleware, route matching/execution, and response middleware in one inline slot.
impl Future for InlineRequestFuture<'_> {
    type Output = bool;

    /// Resumes any pending hook and advances through all remaining phases synchronously when ready.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned pipeline future.
    /// - `&mut task::Context<'_>` - The task waker context.
    ///
    /// # Returns
    ///
    /// - `Poll<Self::Output>` - Whether the connection remains eligible for keep-alive once complete.
    #[inline(always)]
    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `storage` is never moved once initialized; field projections preserve pinning.
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let pipeline: &CompiledPipeline = {
            let pending_inline: Option<PendingInlineEntry> = {
                let Self { state, .. } = this;
                match state {
                    InlinePollState::Uninit => None,
                    InlinePollState::Inline { poll_fn, drop_fn } => Some((*poll_fn, *drop_fn)),
                    InlinePollState::Boxed(future) => match Self::poll_boxed_future(future, cx) {
                        Poll::Ready(rejected) => {
                            *state = InlinePollState::Uninit;
                            if rejected {
                                return Poll::Ready(this.reject_and_finish_keep_alive());
                            }
                            None
                        }
                        Poll::Pending => return Poll::Pending,
                    },
                }
            };
            if let Some((poll_entry, drop_entry)) = pending_inline
                && let Some(result) = this.poll_pending_inline(poll_entry, drop_entry, cx)
            {
                return result;
            }
            let Self { pipeline, .. } = this;
            pipeline
        };
        loop {
            let current_phase: InlinePipelinePhase = {
                let Self { phase, .. } = this;
                *phase
            };
            match current_phase {
                InlinePipelinePhase::RequestMiddleware => {
                    let hooks: &[CompiledHook] = pipeline.request_middleware.as_slice();
                    let total: usize = hooks.len();
                    loop {
                        let current: usize = {
                            let Self { index, .. } = this;
                            if *index >= total {
                                break;
                            }
                            let current: usize = *index;
                            *index += 1;
                            current
                        };
                        if let Some(result) = this.dispatch_hook(&hooks[current], cx) {
                            return result;
                        }
                    }
                    let Self { phase, index, .. } = this;
                    *phase = InlinePipelinePhase::Route;
                    *index = 0;
                }
                InlinePipelinePhase::Route => {
                    let matched_hook: Option<&CompiledHook> = {
                        let Self {
                            phase, index, ctx, ..
                        } = this;
                        *phase = InlinePipelinePhase::ResponseMiddleware;
                        *index = 0;
                        let ctx_mut: &mut Context = unsafe { ctx.as_mut() };
                        let path: &str = ctx_mut.request.get_path().as_str();
                        pipeline.resolve_route(&mut ctx_mut.route_params, path)
                    };
                    if let Some(hook) = matched_hook
                        && let Some(result) = this.dispatch_hook(hook, cx)
                    {
                        return result;
                    }
                }
                InlinePipelinePhase::ResponseMiddleware => {
                    let hooks: &[CompiledHook] = pipeline.response_middleware.as_slice();
                    let total: usize = hooks.len();
                    loop {
                        let current: usize = {
                            let Self { index, .. } = this;
                            if *index >= total {
                                break;
                            }
                            let current: usize = *index;
                            *index += 1;
                            current
                        };
                        if let Some(result) = this.dispatch_hook(&hooks[current], cx) {
                            return result;
                        }
                    }
                    let Self {
                        phase,
                        stream,
                        ctx,
                        check_keep_alive,
                        keep_alive,
                        ..
                    } = this;
                    *phase = InlinePipelinePhase::Done;
                    let stream_ref: &Stream = unsafe { stream.as_ref() };
                    let ctx_ref: &Context = unsafe { ctx.as_ref() };
                    return Poll::Ready(Self::finish_keep_alive(
                        stream_ref,
                        ctx_ref,
                        *check_keep_alive,
                        *keep_alive,
                    ));
                }
                InlinePipelinePhase::Done => return Poll::Ready(false),
            }
        }
    }
}

/// Inherent implementation of [`CompiledPipeline`].
impl CompiledPipeline {
    /// Compiles a server's routes and middleware once before accepting connections.
    ///
    /// # Arguments
    ///
    /// - `&Server` - The configured server instance.
    ///
    /// # Returns
    ///
    /// - `Self` - The compiled zero-lock dispatch table.
    pub(crate) fn from_server(server: &Server) -> Self {
        let matcher: &RouteMatcher = server.get_route_matcher();
        let mut root_route: Option<CompiledHook> = None;
        let has_root: bool = matcher.get_static_route().contains_key(DEFAULT_HTTP_PATH);
        let static_count: usize = matcher
            .get_static_route()
            .len()
            .saturating_sub(usize::from(has_root));
        let mut small_static_routes: SmallStaticRoutes = if static_count <= SMALL_STATIC_ROUTE_LIMIT
        {
            Vec::with_capacity(static_count)
        } else {
            Vec::new()
        };
        let mut static_routes: HashMapXxHash3_64<String, CompiledHook> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut min_static_len: usize = usize::MAX;
        let mut max_static_len: usize = 0;
        let mut static_len_mask: u64 = 0;
        for (path, handler) in matcher.get_static_route().iter() {
            let compiled: CompiledHook = lookup_inline_hook(handler);
            if path.as_str() == DEFAULT_HTTP_PATH {
                root_route = Some(compiled);
                continue;
            }
            let len: usize = path.len();
            if len < min_static_len {
                min_static_len = len;
            }
            if len > max_static_len {
                max_static_len = len;
            }
            if len < 64 {
                static_len_mask |= 1u64 << len;
            }
            if static_count <= SMALL_STATIC_ROUTE_LIMIT {
                small_static_routes.push((path.clone(), compiled));
            } else {
                static_routes.insert(path.clone(), compiled);
            }
        }
        small_static_routes.sort_unstable_by(
            |a: &(String, CompiledHook), b: &(String, CompiledHook)| {
                a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0))
            },
        );
        let max_dyn_seg: usize = matcher
            .get_dynamic_route()
            .keys()
            .copied()
            .max()
            .unwrap_or(0);
        let has_dynamic: bool = !matcher.get_dynamic_route().is_empty();
        let mut dynamic_tries: CompiledRouteTries = if has_dynamic {
            vec![RouteTrie::default(); max_dyn_seg + 1]
        } else {
            Vec::new()
        };
        for (&count, list) in matcher.get_dynamic_route().iter() {
            let trie: &mut RouteTrie = &mut dynamic_tries[count];
            for (pattern, handler) in list.iter() {
                trie.insert(pattern, lookup_inline_hook(handler));
            }
            trie.finalize();
        }
        let max_regex_seg: usize = matcher.get_regex_route().keys().copied().max().unwrap_or(0);
        let has_regex: bool = !matcher.get_regex_route().is_empty();
        let mut regex_tries: CompiledRouteTries = if has_regex {
            vec![RouteTrie::default(); max_regex_seg + 1]
        } else {
            Vec::new()
        };
        let mut regex_tail_routes: CompiledTailRegexRoutes = Vec::new();
        for (&count, list) in matcher.get_regex_route().iter() {
            let trie: &mut RouteTrie = &mut regex_tries[count];
            for (pattern, handler) in list.iter() {
                let hook: CompiledHook = lookup_inline_hook(handler);
                if pattern.has_tail_regex() {
                    regex_tail_routes.push((count, pattern.clone(), hook.clone()));
                }
                trie.insert(pattern, hook);
            }
            trie.finalize();
        }
        let request_middleware: Vec<CompiledHook> = server
            .get_request_middleware()
            .iter()
            .map(lookup_inline_hook)
            .collect();
        let response_middleware: Vec<CompiledHook> = server
            .get_response_middleware()
            .iter()
            .map(lookup_inline_hook)
            .collect();
        Self {
            root_route,
            small_static_routes,
            static_routes,
            min_static_len,
            max_static_len,
            static_len_mask,
            dynamic_tries,
            has_dynamic,
            regex_tries,
            regex_tail_routes,
            has_regex,
            request_middleware,
            response_middleware,
        }
    }

    /// Resolves a route path into a compiled hook, filling `params` in place for dynamic/regex routes.
    ///
    /// # Arguments
    ///
    /// - `&mut HashMapXxHash3_64<String, String>` - The context route parameter map to fill.
    /// - `&str` - The request path to match.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledHook>` - The matched compiled hook, if any.
    #[inline(always)]
    pub(crate) fn resolve_route(
        &self,
        params: &mut HashMapXxHash3_64<String, String>,
        path: &str,
    ) -> Option<&CompiledHook> {
        let Self {
            root_route,
            small_static_routes,
            static_routes,
            min_static_len,
            max_static_len,
            static_len_mask,
            has_dynamic,
            has_regex,
            ..
        } = self;
        let path_len: usize = path.len();
        if path_len == 1
            && path.as_bytes()[0] == DEFAULT_HTTP_PATH_BYTES[0]
            && let Some(hook) = root_route.as_ref()
        {
            if !params.is_empty() {
                return_route_param_entries(params.drain());
            }
            return Some(hook);
        }
        if path_len >= *min_static_len
            && path_len <= *max_static_len
            && (path_len >= 64 || ((*static_len_mask >> path_len) & 1) != 0)
        {
            if !small_static_routes.is_empty() {
                let path_bytes: &[u8] = path.as_bytes();
                for (route_path, hook) in small_static_routes.iter() {
                    let route_len: usize = route_path.len();
                    if route_len > path_len {
                        break;
                    }
                    if route_len == path_len && route_path.as_bytes() == path_bytes {
                        if !params.is_empty() {
                            return_route_param_entries(params.drain());
                        }
                        return Some(hook);
                    }
                }
            } else if let Some(hook) = static_routes.get(path) {
                if !params.is_empty() {
                    return_route_param_entries(params.drain());
                }
                return Some(hook);
            }
        }
        if !*has_dynamic && !*has_regex {
            if !params.is_empty() {
                return_route_param_entries(params.drain());
            }
            return None;
        }
        self.resolve_dynamic_or_regex_route(params, path)
    }

    /// Outlined dynamic and regex route resolution keeping the static-route fast path compact in L1 I-cache.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - The compiled request pipeline.
    /// - `&mut HashMapXxHash3_64<String, String>` - Recycled route parameter map.
    /// - `&str` - The incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&'a CompiledHook>` - The matched dynamic or regex hook, if any.
    #[inline(never)]
    fn resolve_dynamic_or_regex_route<'a>(
        &'a self,
        params: &mut HashMapXxHash3_64<String, String>,
        path: &str,
    ) -> Option<&'a CompiledHook> {
        let Self {
            dynamic_tries,
            has_dynamic,
            regex_tries,
            regex_tail_routes,
            has_regex,
            ..
        } = self;
        let trimmed: &str = path.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(path);
        let mut stack_segs: [MaybeUninit<&str>; MAX_STACK_ROUTE_SEGS] =
            [const { MaybeUninit::uninit() }; MAX_STACK_ROUTE_SEGS];
        let mut overflow_segs: Option<Vec<&str>> = None;
        let mut segment_count: usize = 0;
        let mut has_empty_segment: bool = false;
        if !trimmed.is_empty() {
            let sep: u8 = DEFAULT_HTTP_PATH_BYTES[0];
            let trimmed_bytes: &[u8] = trimmed.as_bytes();
            let mut seg_start: usize = 0;
            for (idx, &byte) in trimmed_bytes.iter().enumerate() {
                if byte == sep {
                    let part: &str = &trimmed[seg_start..idx];
                    if part.is_empty() {
                        has_empty_segment = true;
                    }
                    if segment_count < MAX_STACK_ROUTE_SEGS {
                        stack_segs[segment_count].write(part);
                    } else {
                        let vec: &mut Vec<&str> = overflow_segs.get_or_insert_with(|| {
                            // SAFETY: All `MAX_STACK_ROUTE_SEGS` slots were initialized before overflow.
                            unsafe {
                                RawCast::uninit_slice_assume_init(&stack_segs, MAX_STACK_ROUTE_SEGS)
                            }
                            .to_vec()
                        });
                        vec.push(part);
                    }
                    segment_count += 1;
                    seg_start = idx + 1;
                }
            }
            let last_part: &str = &trimmed[seg_start..];
            if last_part.is_empty() {
                has_empty_segment = true;
            }
            if segment_count < MAX_STACK_ROUTE_SEGS {
                stack_segs[segment_count].write(last_part);
            } else {
                let vec: &mut Vec<&str> = overflow_segs.get_or_insert_with(|| {
                    // SAFETY: All `MAX_STACK_ROUTE_SEGS` slots were initialized before overflow.
                    unsafe { RawCast::uninit_slice_assume_init(&stack_segs, MAX_STACK_ROUTE_SEGS) }
                        .to_vec()
                });
                vec.push(last_part);
            }
            segment_count += 1;
        }
        let seg_slice: &[&str] = match overflow_segs.as_deref() {
            Some(vec) => vec,
            // SAFETY: Exactly `0..segment_count` elements of `stack_segs` were initialized above.
            None => unsafe { RawCast::uninit_slice_assume_init(&stack_segs, segment_count) },
        };
        if !has_empty_segment {
            if *has_dynamic
                && let Some(trie) = dynamic_tries.get(segment_count)
                && let Some(hook) = trie.try_match_segments(seg_slice, params)
            {
                return Some(hook);
            }
            if *has_regex
                && let Some(trie) = regex_tries.get(segment_count)
                && let Some(hook) = trie.try_match_segments(seg_slice, params)
            {
                return Some(hook);
            }
        }
        if *has_regex {
            for (pattern_seg_count, pattern, hook) in regex_tail_routes.iter() {
                let eligible: bool = if has_empty_segment {
                    *pattern_seg_count <= segment_count + 1
                } else {
                    *pattern_seg_count != segment_count && *pattern_seg_count <= segment_count + 1
                };
                if eligible && pattern.try_match_path_into(path, params) {
                    return Some(hook);
                }
            }
        }
        if !params.is_empty() {
            return_route_param_entries(params.drain());
        }
        None
    }

    /// Checks whether both the request and response allow keeping the connection open.
    ///
    /// # Arguments
    ///
    /// - `&Context` - The request context after running hooks.
    /// - `bool` - Whether the request itself allowed keep-alive.
    ///
    /// # Returns
    ///
    /// - `bool` - `false` when the request or response demands closing the connection.
    #[inline(always)]
    pub(super) fn response_allows_keep_alive(ctx: &Context, req_keep_alive: bool) -> bool {
        if !req_keep_alive {
            return false;
        }
        let headers: &ResponseHeaders = ctx.get_response().get_headers();
        if headers.is_empty() {
            return true;
        }
        for (name, values) in headers {
            if name.len() == CONNECTION.len() && name.eq_ignore_ascii_case(CONNECTION) {
                for header_value in values {
                    if header_value == KEEP_ALIVE {
                        continue;
                    }
                    for token in header_value.split(COMMA_U8 as char) {
                        if token.trim().eq_ignore_ascii_case(CLOSE) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    /// Resets response status, headers, body, version, route params, attributes, and stream state.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The active stream.
    /// - `&mut Context` - The active request context.
    ///
    /// # Returns
    ///
    /// - `InlinePipelinePhase` - Starting pipeline phase (`RequestMiddleware` or `Route`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn reset_request_response_state(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> InlinePipelinePhase {
        ctx.set_original_head(Some(ctx.get_request().get_method().is_head()));
        if ctx.get_response().get_version() != ctx.get_request().get_version() {
            ctx.sync_response_version_from_request();
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(HttpStatus::Ok.code());
        let stored_reason: &mut String = resp.get_mut_reason_phrase();
        if stored_reason.as_str() != OK {
            stored_reason.clear();
            stored_reason.push_str(OK);
        }
        if !resp.get_headers().is_empty() {
            resp.clear_headers();
        }
        resp.get_mut_body().clear();
        let Self {
            request_middleware, ..
        } = self;
        let initial_phase: InlinePipelinePhase = if request_middleware.is_empty() {
            InlinePipelinePhase::Route
        } else {
            ctx.clear_route_params();
            InlinePipelinePhase::RequestMiddleware
        };
        ctx.reset_request_attributes();
        stream.set_closed(false);
        initial_phase
    }

    /// Resets per-request response, attribute, and target state on `(stream, ctx)` for HTTP/1.x keep-alive.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The active HTTP/1.x stream.
    /// - `&mut Context` - The active request context.
    ///
    /// # Returns
    ///
    /// - `(bool, InlinePipelinePhase)` - Request keep-alive flag and starting pipeline phase.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(super) fn prepare_h1_request(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> (bool, InlinePipelinePhase) {
        let keep_alive: bool = stream
            .get_parsed_keep_alive()
            .unwrap_or_else(|| ctx.get_request().is_enable_keep_alive());
        let initial_phase: InlinePipelinePhase = self.reset_request_response_state(stream, ctx);
        let parsed_target: Option<&str> = stream.get_request_target_slice().or_else(|| {
            let line: &str = stream.get_line_buffer();
            line.split_ascii_whitespace().nth(1)
        });
        if let Some(target) = parsed_target {
            ctx.set_request_target(target);
        } else {
            let _: Option<String> = ctx.take_original_target();
        }
        (keep_alive, initial_phase)
    }

    /// Resets per-request response, attribute, and target state on `(stream, ctx)` for multiplexed protocols.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The active protocol stream.
    /// - `&mut Context` - The active request context.
    /// - `String` - The complete original request target.
    ///
    /// # Returns
    ///
    /// - `InlinePipelinePhase` - Starting pipeline phase (`RequestMiddleware` or `Route`).
    #[inline(always)]
    fn prepare_protocol_request(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        target: String,
    ) -> InlinePipelinePhase {
        let initial_phase: InlinePipelinePhase = self.reset_request_response_state(stream, ctx);
        ctx.set_request_target(target);
        initial_phase
    }

    /// Executes a multiplexed protocol request pipeline synchronously via `ServerHook::try_handle_sync`,
    /// bypassing [`InlineRequestFuture`] construction completely when every phase finishes synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The bound protocol stream.
    /// - `&mut Context` - The active request context.
    /// - `String` - The complete original request target.
    ///
    /// # Returns
    ///
    /// - `Option<(InlinePipelinePhase, usize)>` - `None` if the pipeline completed synchronously,
    ///   or `Some((phase, index))` identifying the first hook requiring async execution.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn try_run_protocol_request_sync(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        target: String,
    ) -> Option<(InlinePipelinePhase, usize)> {
        let _: InlinePipelinePhase = self.prepare_protocol_request(stream, ctx, target);
        let Self {
            request_middleware,
            response_middleware,
            ..
        } = self;
        for (idx, hook) in request_middleware.iter().enumerate() {
            match hook {
                CompiledHook::Inline { try_sync, .. } => match try_sync(stream, ctx) {
                    Some(status) if status.is_reject() => return None,
                    Some(_) => {}
                    None => return Some((InlinePipelinePhase::RequestMiddleware, idx)),
                },
                CompiledHook::Dynamic(_) => {
                    return Some((InlinePipelinePhase::RequestMiddleware, idx));
                }
            }
        }
        let path: &str = ctx.request.get_path().as_str();
        if let Some(hook) = self.resolve_route(&mut ctx.route_params, path) {
            match hook {
                CompiledHook::Inline { try_sync, .. } => match try_sync(stream, ctx) {
                    Some(status) if status.is_reject() => return None,
                    Some(_) => {}
                    None => return Some((InlinePipelinePhase::Route, 0)),
                },
                CompiledHook::Dynamic(_) => return Some((InlinePipelinePhase::Route, 0)),
            }
        }
        for (idx, hook) in response_middleware.iter().enumerate() {
            match hook {
                CompiledHook::Inline { try_sync, .. } => match try_sync(stream, ctx) {
                    Some(status) if status.is_reject() => return None,
                    Some(_) => {}
                    None => return Some((InlinePipelinePhase::ResponseMiddleware, idx)),
                },
                CompiledHook::Dynamic(_) => {
                    return Some((InlinePipelinePhase::ResponseMiddleware, idx));
                }
            }
        }
        None
    }

    /// Executes the full request pipeline inline in a single pinned storage slot.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - The compiled request pipeline.
    /// - `&'a mut Stream` - The active stream.
    /// - `&'a mut Context` - The active request context.
    /// - `Option<String>` - The original request target supplied by multiplexed protocols.
    ///
    /// # Returns
    ///
    /// - `InlineRequestFuture<'a>` - Future resolving to whether keep-alive remains enabled.
    #[inline(always)]
    pub(crate) fn run_request<'a>(
        &'a self,
        stream: &'a mut Stream,
        ctx: &'a mut Context,
        target: Option<String>,
    ) -> InlineRequestFuture<'a> {
        let (check_keep_alive, keep_alive, initial_phase): (bool, bool, InlinePipelinePhase) =
            match target {
                Some(target) => (
                    false,
                    false,
                    self.prepare_protocol_request(stream, ctx, target),
                ),
                None => {
                    let (req_keep_alive, phase): (bool, InlinePipelinePhase) =
                        self.prepare_h1_request(stream, ctx);
                    (true, req_keep_alive, phase)
                }
            };
        InlineRequestFuture {
            pipeline: self,
            stream: RawPtr::from_mut(stream),
            ctx: RawPtr::from_mut(ctx),
            phase: initial_phase,
            index: 0,
            keep_alive,
            check_keep_alive,
            state: InlinePollState::Uninit,
            storage: InlineStorage::uninit(),
            _marker: PhantomData,
            _pinned: PhantomPinned,
        }
    }
}
