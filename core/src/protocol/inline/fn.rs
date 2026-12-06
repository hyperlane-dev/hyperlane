use super::*;

/// Returns the global inline hook registry.
///
/// # Returns
///
/// - `&'static sync::RwLock<HashMap<usize, InlineStartFn>>` - The registry lock.
fn registry() -> &'static sync::RwLock<HashMap<usize, InlineStartFn>> {
    INLINE_HOOK_REGISTRY.get_or_init(|| sync::RwLock::new(HashMap::new()))
}

/// Registers an inline start function for a [`Hook::factory`] handler address.
///
/// # Arguments
///
/// - `usize` - The raw `Arc` pointer address of the handler.
/// - `InlineStartFn` - The monomorphized inline starter.
pub(crate) fn register_inline_hook(key: usize, start: InlineStartFn) {
    let mut map: RwLockWriteGuard<'_, HashMap<usize, InlineStartFn>> =
        registry().write().unwrap_or_else(PoisonError::into_inner);
    map.insert(key, start);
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
    let mut map: RwLockWriteGuard<'_, HashMap<usize, InlineStartFn>> =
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
    let key: usize = Arc::as_ptr(handler) as *const () as usize;
    let map: RwLockReadGuard<'_, HashMap<usize, InlineStartFn>> =
        registry().read().unwrap_or_else(PoisonError::into_inner);
    if let Some(&init) = map.get(&key) {
        return CompiledHook::Inline(init);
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

/// Polls an inline future stored at `ptr`.
///
/// # Arguments
///
/// - `*mut u8` - Pointer to the pinned concrete future `F`.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `Poll<Status>` - The poll result of the concrete future.
///
/// # Safety
///
/// - `ptr` must point to a valid, pinned instance of `F` with proper alignment.
unsafe fn poll_inline_future<F>(ptr: *mut u8, cx: &mut task::Context<'_>) -> Poll<Status>
where
    F: Future<Output = Status> + Send,
{
    // SAFETY: Caller guarantees `ptr` points to a pinned, initialized `F`.
    let future: Pin<&mut F> = unsafe { Pin::new_unchecked(&mut *ptr.cast::<F>()) };
    future.poll(cx)
}

/// Drops an inline future stored at `ptr`.
///
/// # Arguments
///
/// - `*mut u8` - Pointer to the initialized concrete future `F`.
///
/// # Safety
///
/// - `ptr` must point to a valid initialized `F` that will not be used again.
unsafe fn drop_inline_future<F>(ptr: *mut u8)
where
    F: Future<Output = Status> + Send,
{
    // SAFETY: Caller guarantees `ptr` points to a valid initialized `F` dropped at most once.
    unsafe {
        ptr::drop_in_place(ptr.cast::<F>());
    }
}

/// Places a concrete sendable future into the stack slot when it fits and polls it once.
///
/// # Arguments
///
/// - `F` - The concrete future to store and start.
/// - `*mut u8` - The destination inline storage pointer.
/// - `usize` - The size in bytes of the destination inline storage.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `InlineStartOutcome` - Ready status when completed synchronously, or pending handle.
#[inline(always)]
fn start_inline_future<F>(
    future: F,
    slot: *mut u8,
    slot_len: usize,
    cx: &mut task::Context<'_>,
) -> InlineStartOutcome
where
    F: Future<Output = Status> + Send + 'static,
{
    if mem::size_of::<F>() <= slot_len && mem::align_of::<F>() <= mem::align_of::<usize>() {
        let dst: *mut F = slot.cast::<F>();
        // SAFETY: `slot` is `usize`-aligned with at least `slot_len >= size_of::<F>()` bytes.
        unsafe {
            ptr::write(dst, future);
        }
        let guard: InlineDropGuard<F> = InlineDropGuard { ptr: dst };
        // SAFETY: `dst` points to a valid, pinned `F` inside caller inline storage.
        let pinned: Pin<&mut F> = unsafe { Pin::new_unchecked(&mut *dst) };
        match pinned.poll(cx) {
            Poll::Ready(status) => {
                drop(guard);
                InlineStartOutcome::Ready(status)
            }
            Poll::Pending => {
                mem::forget(guard);
                InlineStartOutcome::PendingInline {
                    poll_fn: poll_inline_future::<F>,
                    drop_fn: drop_inline_future::<F>,
                }
            }
        }
    } else {
        let mut boxed: FutureBox<Status> = Box::pin(future);
        match boxed.as_mut().poll(cx) {
            Poll::Ready(status) => InlineStartOutcome::Ready(status),
            Poll::Pending => InlineStartOutcome::PendingBoxed(boxed),
        }
    }
}

/// Monomorphized fused starter registered by [`Hook::factory`] for concrete hook `R`.
///
/// # Arguments
///
/// - `usize` - The memory address of the active `&mut Stream`.
/// - `usize` - The memory address of the active `&mut Context`.
/// - `*mut u8` - The destination inline storage pointer.
/// - `usize` - The byte capacity of the inline storage.
/// - `&mut task::Context<'_>` - The current task waker context.
///
/// # Returns
///
/// - `InlineStartOutcome` - Ready status when completed synchronously, or pending handle.
pub(crate) fn inline_start_hook<R>(
    stream_addr: usize,
    ctx_addr: usize,
    slot: *mut u8,
    slot_len: usize,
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
    start_inline_future(
        execute_server_hook::<R>(stream_addr, ctx_addr),
        slot,
        slot_len,
        cx,
    )
}
