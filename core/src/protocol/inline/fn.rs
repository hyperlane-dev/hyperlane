use super::*;

/// Returns the global inline hook registry.
///
/// # Returns
///
/// - `&'static sync::RwLock<HashMap<usize, InlineHookEntry>>` - The registry lock.
fn registry() -> &'static sync::RwLock<HashMap<usize, InlineHookEntry>> {
    INLINE_HOOK_REGISTRY.get_or_init(|| sync::RwLock::new(HashMap::new()))
}

/// Registers an inline start function and synchronous fast path for a [`Hook::factory`] handler address.
///
/// # Arguments
///
/// - `usize` - The raw `Arc` pointer address of the handler.
/// - `InlineStartFn` - The monomorphized inline starter.
/// - `InlineSyncFn` - The zero-future synchronous fast path.
pub(crate) fn register_inline_hook(key: usize, start: InlineStartFn, try_sync: InlineSyncFn) {
    let mut map: RwLockWriteGuard<'_, HashMap<usize, InlineHookEntry>> =
        registry().write().unwrap_or_else(PoisonError::into_inner);
    map.insert(key, (start, try_sync));
}

/// Removes an inline initializer when its handler `Arc` is dropped.
///
/// # Arguments
///
/// - `usize` - The raw `Arc` pointer address of the handler.
pub(crate) fn unregister_inline_hook(key: usize) {
    if key == 0 {
        return;
    }
    let mut map: RwLockWriteGuard<'_, HashMap<usize, InlineHookEntry>> =
        registry().write().unwrap_or_else(PoisonError::into_inner);
    map.remove(&key);
}

/// Resolves a [`ServerHookHandler`] into a compiled inline or dynamic hook.
///
/// # Arguments
///
/// - `&ServerHookHandler` - The registered server hook handler.
///
/// # Returns
///
/// - `CompiledHook` - An inline hook when registered by [`Hook::factory`], or dynamic fallback.
pub(crate) fn lookup_inline_hook(handler: &ServerHookHandler) -> CompiledHook {
    let key: usize = RawAddr::addr_from_arc(handler);
    let map: RwLockReadGuard<'_, HashMap<usize, InlineHookEntry>> =
        registry().read().unwrap_or_else(PoisonError::into_inner);
    if let Some(&(start, try_sync)) = map.get(&key) {
        let _: InlineSyncFn = try_sync;
        return CompiledHook::Inline {
            start,
            #[cfg(test)]
            try_sync,
        };
    }
    CompiledHook::Dynamic(Arc::clone(handler))
}

/// Executes a concrete [`ServerHook`] given raw stream and context addresses.
///
/// # Arguments
///
/// - `usize` - The memory address of the active `&mut Stream`.
/// - `usize` - The memory address of the active `&mut Context`.
///
/// # Returns
///
/// - `Status` - The hook lifecycle decision.
async fn execute_server_hook<R>(stream_addr: usize, ctx_addr: usize) -> Status
where
    R: ServerHook,
{
    let stream: &mut Stream = stream_addr.into();
    let ctx: &mut Context = ctx_addr.into();
    R::new(stream, ctx).await.handle(stream, ctx).await
}

/// Outlined cold path boxing and polling a hook future that exceeds inline storage capacity.
///
/// # Arguments
///
/// - `F` - The oversized concrete future to box and start.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `InlineStartOutcome` - Ready status when completed synchronously, or boxed pending handle.
#[cold]
#[inline(never)]
fn start_boxed_future<F>(future: F, cx: &mut task::Context<'_>) -> InlineStartOutcome
where
    F: Future<Output = Status> + Send + 'static,
{
    let mut boxed: FutureBox<Status> = Box::pin(future);
    match boxed.as_mut().poll(cx) {
        Poll::Ready(status) => InlineStartOutcome::Ready(status),
        Poll::Pending => InlineStartOutcome::PendingBoxed(boxed),
    }
}

/// Places a concrete sendable future into the stack slot when it fits and polls it once.
///
/// # Arguments
///
/// - `F` - The concrete future to store and start.
/// - `*mut u8` - The destination inline storage pointer.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `InlineStartOutcome` - Ready status when completed synchronously, or pending handle.
#[inline(always)]
fn start_inline_future<F>(
    future: F,
    slot: *mut u8,
    cx: &mut task::Context<'_>,
) -> InlineStartOutcome
where
    F: Future<Output = Status> + Send + 'static,
{
    if InlineStorage::<INLINE_FUTURE_WORDS>::fits_in_bytes::<F>(
        InlineStorage::<INLINE_FUTURE_WORDS>::capacity_bytes(),
    ) {
        let dst: RawPtr<F> = RawPtr::from_ptr(slot.cast::<F>());
        // SAFETY: `slot` is `usize`-aligned with at least `capacity_bytes() >= size_of::<F>()` bytes.
        let guard: InlineDropGuard<F> = unsafe {
            dst.write(future);
            InlineDropGuard::new(dst)
        };
        // SAFETY: `slot` points to a valid, pinned `F` inside caller inline storage.
        match unsafe { InlineStorage::<INLINE_FUTURE_WORDS>::poll_in_place::<F>(slot, cx) } {
            Poll::Ready(status) => {
                drop(guard);
                InlineStartOutcome::Ready(status)
            }
            Poll::Pending => {
                guard.disarm();
                InlineStartOutcome::PendingInline {
                    poll_fn: InlineStorage::<INLINE_FUTURE_WORDS>::poll_in_place::<F>,
                    drop_fn: InlineStorage::<INLINE_FUTURE_WORDS>::drop_in_place::<F>,
                }
            }
        }
    } else {
        start_boxed_future(future, cx)
    }
}

/// Monomorphized fused starter registered by [`Hook::factory`] for concrete hook `R`.
///
/// # Arguments
///
/// - `usize` - The memory address of the active `&mut Stream`.
/// - `usize` - The memory address of the active `&mut Context`.
/// - `*mut u8` - The destination inline storage pointer.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `InlineStartOutcome` - Ready status when completed synchronously, or pending handle.
pub(crate) fn inline_start_hook<R>(
    stream_addr: usize,
    ctx_addr: usize,
    slot: *mut u8,
    cx: &mut task::Context<'_>,
) -> InlineStartOutcome
where
    R: ServerHook,
{
    let stream: &mut Stream = stream_addr.into();
    let ctx: &mut Context = ctx_addr.into();
    if let Some(status) = R::try_handle_sync(stream, ctx) {
        return InlineStartOutcome::Ready(status);
    }
    start_inline_future(execute_server_hook::<R>(stream_addr, ctx_addr), slot, cx)
}
