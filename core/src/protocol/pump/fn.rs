use super::*;

/// Takes a recycled context from the worker-local pool, or builds a fresh one.
///
/// # Returns
///
/// - `Context` - A clean context ready for one request or connection.
pub(crate) fn take_pooled_context() -> Context {
    CONTEXT_POOL.with(|pool: &RefCell<Vec<Context>>| pool.borrow_mut().pop().unwrap_or_default())
}

/// Resets a reusable context in place and trims oversized buffers, returning any attached target buffer.
///
/// # Arguments
///
/// - `&mut Context` - The context to clean for reuse.
///
/// # Returns
///
/// - `Option<String>` - Any detached `original_target` buffer ready for direct reuse or pooling.
pub(crate) fn reset_pooled_context(ctx: &mut Context) -> Option<String> {
    {
        let req: &mut Request = ctx.get_mut_request();
        let has_headers: bool = !req.get_headers().is_empty();
        let has_querys: bool = !req.get_querys().is_empty();
        if has_headers || has_querys {
            let _: Option<()> = PROTOCOL_HEADER_POOL
                .try_with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
                    let mut pool: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
                    if has_headers {
                        for (key, values) in req.get_mut_headers().drain() {
                            if pool.len() < MAX_POOLED_PROTOCOL_HEADERS
                                && key.capacity() <= MAX_POOLED_STRING_CAPACITY
                                && values.capacity() <= B_4
                                && values.iter().all(|value: &String| {
                                    value.capacity() <= MAX_POOLED_STRING_CAPACITY
                                })
                            {
                                pool.push((key, values));
                            }
                        }
                    }
                    if has_querys {
                        for (key, values) in req.get_mut_querys().drain() {
                            if pool.len() < MAX_POOLED_PROTOCOL_HEADERS
                                && key.capacity() <= MAX_POOLED_STRING_CAPACITY
                                && values.capacity() <= B_4
                                && values.iter().all(|value: &String| {
                                    value.capacity() <= MAX_POOLED_STRING_CAPACITY
                                })
                            {
                                pool.push((key, values));
                            }
                        }
                    }
                })
                .ok();
        }
    }
    ctx.get_mut_request().reset();
    if ctx.get_request().get_headers().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
        *ctx.get_mut_request().get_mut_headers() = RequestHeaders::default();
    }
    if ctx.get_request().get_querys().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
        *ctx.get_mut_request().get_mut_querys() = RequestQuerys::default();
    }
    if ctx.get_request().get_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
        *ctx.get_mut_request().get_mut_body() = Vec::new();
    }
    if ctx.get_request().get_path().capacity() > MAX_POOLED_STRING_CAPACITY {
        *ctx.get_mut_request().get_mut_path() = String::new();
    }
    if ctx.get_request().get_host().capacity() > MAX_POOLED_STRING_CAPACITY {
        *ctx.get_mut_request().get_mut_host() = String::new();
    }
    ctx.get_mut_response().reset();
    if ctx.get_response().get_headers().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
        *ctx.get_mut_response().get_mut_headers() = ResponseHeaders::default();
    }
    if ctx.get_response().get_reason_phrase().capacity() > MAX_POOLED_STRING_CAPACITY {
        *ctx.get_mut_response().get_mut_reason_phrase() = String::new();
    }
    if ctx.get_response().get_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
        *ctx.get_mut_response().get_mut_body() = Vec::new();
    }
    ctx.clear_route_params();
    ctx.reset_request_attributes();
    ctx.set_original_head(None);
    ctx.take_original_target()
}

/// Outlined cold path trimming oversized request/response buffers on a reused protocol slot.
///
/// # Arguments
///
/// - `&mut Context` - The slot-owned context carrying at least one oversized buffer or map.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header/query entry cache.
#[cold]
#[inline(never)]
fn trim_oversized_protocol_slot_context(
    ctx: &mut Context,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
) {
    let req: &mut Request = ctx.get_mut_request();
    if req.get_headers().len() > MAX_PROTOCOL_REUSED_HEADERS
        || req.get_headers().capacity() > MAX_POOLED_PROTOCOL_HEADERS
    {
        drain_protocol_headers_to_pool(req.get_mut_headers(), local_pool);
        if req.get_headers().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
            *req.get_mut_headers() = RequestHeaders::default();
        }
    }
    if req.get_querys().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
        *req.get_mut_querys() = RequestQuerys::default();
    }
    if req.get_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
        *req.get_mut_body() = Vec::new();
    }
    if req.get_path().capacity() > MAX_POOLED_STRING_CAPACITY {
        *req.get_mut_path() = String::new();
    }
    if req.get_host().capacity() > MAX_POOLED_STRING_CAPACITY {
        *req.get_mut_host() = String::new();
    }
    let resp: &mut Response = ctx.get_mut_response();
    if resp.get_headers().capacity() > MAX_POOLED_PROTOCOL_HEADERS {
        *resp.get_mut_headers() = ResponseHeaders::default();
    }
    if resp.get_reason_phrase().capacity() > MAX_POOLED_STRING_CAPACITY {
        *resp.get_mut_reason_phrase() = String::new();
    }
    if resp.get_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
        *resp.get_mut_body() = Vec::new();
    }
}

/// Resets a connection-local protocol slot context between requests while preserving reusable headers in place.
///
/// # Arguments
///
/// - `&mut Context` - The slot-owned context to clean between consecutive requests.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header/query entry cache.
///
/// # Returns
///
/// - `Option<String>` - Any detached `original_target` buffer ready for direct reuse.
#[inline(always)]
pub(crate) fn reset_protocol_slot_context(
    ctx: &mut Context,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
) -> Option<String> {
    let req: &mut Request = ctx.get_mut_request();
    drain_protocol_headers_to_pool(req.get_mut_querys(), local_pool);
    if !req.get_body().is_empty() {
        req.get_mut_body().clear();
    }
    let req_hdr_len: usize = req.get_headers().len();
    let max_map_cap: usize = req
        .get_headers()
        .capacity()
        .max(req.get_querys().capacity())
        .max(ctx.get_response().get_headers().capacity());
    let max_str_cap: usize = ctx
        .get_request()
        .get_path()
        .capacity()
        .max(ctx.get_request().get_host().capacity())
        .max(ctx.get_response().get_reason_phrase().capacity());
    let max_body_cap: usize = ctx
        .get_request()
        .get_body()
        .capacity()
        .max(ctx.get_response().get_body().capacity());
    let oversized: bool = (req_hdr_len > MAX_PROTOCOL_REUSED_HEADERS)
        | (max_map_cap > MAX_POOLED_PROTOCOL_HEADERS)
        | (max_str_cap > MAX_POOLED_STRING_CAPACITY)
        | (max_body_cap > MAX_POOLED_BUFFER_CAPACITY);
    if oversized {
        trim_oversized_protocol_slot_context(ctx, local_pool);
    }
    ctx.set_original_head(None);
    ctx.take_original_target()
}

/// Resets and returns a context to the worker-local pool for reuse.
///
/// Oversized buffers are released before pooling so a single large request or
/// response never pins excessive memory on a worker thread.
///
/// # Arguments
///
/// - `Context` - The context to recycle.
pub(crate) fn return_pooled_context(mut ctx: Context) {
    if let Some(target) = reset_pooled_context(&mut ctx) {
        return_target_buffer(target);
    }
    let _: Option<()> = CONTEXT_POOL
        .try_with(|pool: &RefCell<Vec<Context>>| {
            let mut pool: RefMut<'_, Vec<Context>> = pool.borrow_mut();
            if pool.len() < MAX_POOLED_CONTEXTS {
                pool.push(ctx);
            }
        })
        .ok();
}

/// Takes a recycled target string buffer from the worker-local pool.
///
/// # Returns
///
/// - `String` - An empty string with retained capacity when available.
pub(crate) fn take_target_buffer() -> String {
    TARGET_BUFFER_POOL.with(|pool: &RefCell<Vec<String>>| {
        let mut buffer: String = pool.borrow_mut().pop().unwrap_or_default();
        buffer.clear();
        buffer
    })
}

/// Returns a target string buffer to the worker-local pool.
///
/// # Arguments
///
/// - `String` - The target buffer to recycle.
pub(crate) fn return_target_buffer(mut buffer: String) {
    if buffer.capacity() == 0 || buffer.capacity() > MAX_POOLED_STRING_CAPACITY {
        return;
    }
    buffer.clear();
    let _: Option<()> = TARGET_BUFFER_POOL
        .try_with(|pool: &RefCell<Vec<String>>| {
            let mut pool: RefMut<'_, Vec<String>> = pool.borrow_mut();
            if pool.len() < MAX_POOLED_CONTEXTS {
                pool.push(buffer);
            }
        })
        .ok();
}

/// Returns multiple drained route parameter pairs in a single thread-local borrow.
///
/// # Arguments
///
/// - `I` - Iterator yielding `(String, String)` pairs drained from a route param map.
#[cold]
#[inline(never)]
pub(crate) fn return_route_param_entries<I>(entries: I)
where
    I: Iterator<Item = (String, String)>,
{
    let _: Option<()> = ROUTE_PARAM_POOL
        .try_with(|pool: &RefCell<Vec<(String, String)>>| {
            let mut pool: RefMut<'_, Vec<(String, String)>> = pool.borrow_mut();
            for (key, val) in entries {
                if pool.len() >= MAX_POOLED_PROTOCOL_HEADERS {
                    break;
                }
                if key.capacity() <= MAX_POOLED_STRING_CAPACITY
                    && val.capacity() <= MAX_POOLED_STRING_CAPACITY
                {
                    pool.push((key, val));
                }
            }
        })
        .ok();
}

/// Takes a recycled request attribute key string from the worker-local pool.
///
/// # Returns
///
/// - `String` - A cleared string retaining previous heap capacity.
#[inline(always)]
pub(crate) fn take_attr_key_buffer() -> String {
    ATTR_KEY_POOL.with(|pool: &RefCell<Vec<String>>| {
        let mut key: String = pool.borrow_mut().pop().unwrap_or_default();
        key.clear();
        key
    })
}

/// Returns drained request attribute key strings to the worker-local pool in one borrow.
///
/// # Arguments
///
/// - `I` - Iterator yielding `(String, ArcAnySendSync)` pairs drained from `Context::attributes`.
#[cold]
#[inline(never)]
pub(crate) fn return_attr_entries<I>(entries: I)
where
    I: Iterator<Item = (String, ArcAnySendSync)>,
{
    let _: Option<()> = ATTR_KEY_POOL
        .try_with(|pool: &RefCell<Vec<String>>| {
            let mut pool: RefMut<'_, Vec<String>> = pool.borrow_mut();
            for (mut key, _val) in entries {
                if pool.len() < MAX_POOLED_PROTOCOL_HEADERS
                    && key.capacity() > 0
                    && key.capacity() <= MAX_POOLED_STRING_CAPACITY
                {
                    key.clear();
                    pool.push(key);
                }
            }
        })
        .ok();
}

/// Polls a future once before lazily arming or reusing a connection-scoped sleep timer.
///
/// # Arguments
///
/// - `Pin<&mut F>` - The future to drive.
/// - `&mut Option<Pin<Box<Sleep>>>` - Reusable sleep slot owned by the connection slot.
/// - `Duration` - Maximum wait time once the first poll returns `Poll::Pending`.
///
/// # Returns
///
/// - `Option<F::Output>` - `Some` with the completed value, or `None` on timeout.
pub(crate) async fn poll_with_reused_timeout<F>(
    mut future: Pin<&mut F>,
    timer_slot: &mut Option<Pin<Box<Sleep>>>,
    duration: Duration,
) -> Option<F::Output>
where
    F: Future,
{
    let mut exact_deadline: Option<Instant> = None;
    poll_fn(|context: &mut task::Context<'_>| {
        if let Poll::Ready(value) = future.as_mut().poll(context) {
            return Poll::Ready(Some(value));
        }
        let deadline: Instant = *exact_deadline.get_or_insert_with(|| Instant::now() + duration);
        let timer: &mut Pin<Box<Sleep>> = match timer_slot {
            Some(existing) => {
                if existing.deadline() > deadline {
                    existing.as_mut().reset(deadline);
                }
                existing
            }
            None => timer_slot.insert(Box::pin(sleep_until(deadline))),
        };
        loop {
            match timer.as_mut().poll(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    if Instant::now() < deadline {
                        timer.as_mut().reset(deadline);
                        continue;
                    }
                    return Poll::Ready(None);
                }
            }
        }
    })
    .await
}

/// Reports whether a response may not announce an entity length.
///
/// A length may only survive on a response that does promise a representation:
/// a `HEAD` and a `304` both describe the entity a matching `GET` would return
/// and carry no body bytes of their own, so their length is real information
/// about the message and stays. The informational statuses and `204` promise no
/// representation at all, so a length there contradicts the message itself and
/// is dropped — for `HEAD` exactly as it is for every other method, because the
/// status decides this and not the method.
///
/// # Arguments
///
/// - `usize` - The response status code.
///
/// # Returns
///
/// - `bool` - `true` when the head must not carry a content length.
pub(crate) fn hides_entity_length(status_code: usize) -> bool {
    status_code < HttpStatus::Ok.code() || status_code == HttpStatus::NoContent.code()
}

/// Reports whether one more body chunk runs past the announced length.
///
/// The check happens before the chunk is forwarded, so an overlong body is
/// refused at the byte that exceeded the head rather than after the client has
/// already received a body it will treat as complete.
///
/// # Arguments
///
/// - `Option<usize>` - The length the head announced, if it announced one.
/// - `usize` - The body bytes already forwarded.
///
/// # Returns
///
/// - `bool` - `true` when forwarding them would exceed the announced length.
pub(crate) fn check_body_budget(
    announced_len: Option<usize>,
    forwarded: usize,
    incoming: usize,
) -> bool {
    match announced_len {
        Some(announced) => forwarded.saturating_add(incoming) > announced,
        None => false,
    }
}

/// Rejects a status code the protocol cannot carry on the wire.
///
/// A code outside the three digit range is not a status at all, and the framer
/// would fail on it while building the response — after the head has already
/// been accepted as valid. Checking it here keeps one status decision in one
/// place.
///
/// # Arguments
///
/// - `usize` - The parsed status code.
///
/// # Returns
///
/// - `Result<(), ResponseError>` - `Ok(())` when the protocol may carry the code.
pub(crate) fn validate_status_code(status_code: usize) -> Result<(), ResponseError> {
    let is_code: bool = (MIN_STATUS_CODE..=MAX_STATUS_CODE).contains(&status_code);
    if !is_code {
        return Err(ResponseError::Send(INVALID_RESPONSE_STATUS.to_owned()));
    }
    Ok(())
}

/// Parses a Linux cgroup v2 `cpu.max` content string (`"<quota> <period>"` or `"max <period>"`).
///
/// # Arguments
///
/// - `&str` - Raw file content read from `cpu.max`.
///
/// # Returns
///
/// - `Option<usize>` - Rounded-up CPU quota count, or `None` when unlimited or invalid.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v2_cpu_max(content: &str) -> Option<usize> {
    let mut parts: SplitWhitespace<'_> = content.split_whitespace();
    let quota_str: &str = parts.next()?;
    let period_str: &str = parts.next()?;
    if quota_str == CGROUP_MAX_TOKEN {
        return None;
    }
    let quota: u64 = quota_str.parse::<u64>().ok()?;
    let period: u64 = period_str.parse::<u64>().ok()?;
    if quota == 0 || period == 0 {
        return None;
    }
    Some(usize::try_from(quota.div_ceil(period)).unwrap_or(1).max(1))
}

/// Parses Linux cgroup v1 `cpu.cfs_quota_us` and `cpu.cfs_period_us` strings.
///
/// # Arguments
///
/// - `&str` - Raw quota string (`<= 0` means unlimited).
/// - `&str` - Raw period string.
///
/// # Returns
///
/// - `Option<usize>` - Rounded-up CPU quota count, or `None` when unlimited or invalid.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v1_cpu_quota(quota_str: &str, period_str: &str) -> Option<usize> {
    let quota: i64 = quota_str.trim().parse::<i64>().ok()?;
    let period: i64 = period_str.trim().parse::<i64>().ok()?;
    if quota <= 0 || period <= 0 {
        return None;
    }
    let quota_u64: u64 = quota as u64;
    let period_u64: u64 = period as u64;
    Some(
        usize::try_from(quota_u64.div_ceil(period_u64))
            .unwrap_or(1)
            .max(1),
    )
}

/// Reads an optional container CPU quota from cgroup v2 or v1 paths.
///
/// # Arguments
///
/// - `&str` - Cgroup v2 `cpu.max` path.
/// - `&str` - Cgroup v1 `cpu.cfs_quota_us` path.
/// - `&str` - Cgroup v1 `cpu.cfs_period_us` path.
///
/// # Returns
///
/// - `Option<usize>` - Parsed container CPU limit when bounded, or `None`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_cgroup_cpu_limit_from_paths(
    v2_path: &str,
    v1_quota_path: &str,
    v1_period_path: &str,
) -> Option<usize> {
    if let Ok(content) = fs::read_to_string(v2_path)
        && let Some(limit) = parse_cgroup_v2_cpu_max(&content)
    {
        return Some(limit);
    }
    let quota: String = fs::read_to_string(v1_quota_path).ok()?;
    let period: String = fs::read_to_string(v1_period_path).ok()?;
    parse_cgroup_v1_cpu_quota(&quota, &period)
}

/// Clamps runtime worker count against an optional container CPU quota.
///
/// # Arguments
///
/// - `usize` - Worker count reported by the Tokio runtime.
/// - `Option<usize>` - Optional container CPU quota.
///
/// # Returns
///
/// - `usize` - Effective worker count (`>= 1`).
#[cfg(any(target_os = "linux", test))]
#[inline(always)]
pub(crate) fn resolve_effective_workers(
    tokio_workers: usize,
    cgroup_limit: Option<usize>,
) -> usize {
    match cgroup_limit {
        Some(limit) => tokio_workers.min(limit).max(1),
        None => tokio_workers.max(1),
    }
}

/// Computes the effective CPU-bounded worker count for sharded I/O subsystems.
///
/// Inside single-CPU containers running on multi-core hosts (e.g., `docker run --cpus 1`),
/// Tokio defaults to host CPU count unless overridden; clamping to the cgroup CPU quota
/// prevents multi-thread CFS throttling and unnecessary UDP/io_uring sharding overhead.
///
/// # Arguments
///
/// - `usize` - Worker count reported by the Tokio runtime.
///
/// # Returns
///
/// - `usize` - Effective worker count (`>= 1`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn effective_worker_count(tokio_workers: usize) -> usize {
    resolve_effective_workers(
        tokio_workers,
        read_cgroup_cpu_limit_from_paths(
            CGROUP_V2_CPU_MAX_PATH,
            CGROUP_V1_CPU_QUOTA_PATH,
            CGROUP_V1_CPU_PERIOD_PATH,
        ),
    )
}
