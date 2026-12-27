/// 256-bit mixed path prefilter mask over non-root paths.
pub(crate) type PathMixMask = [u64; 4];

/// Return tuple produced by building a 256-bit mixed path prefilter mask.
pub(crate) type CompiledPathMask = (PathMixMask, usize, usize, bool);

/// Uninitialized 5-byte stack buffer used for zero-allocation `0..=10_000` bucket formatting.
pub(crate) type BucketStackBuf = [super::MaybeUninit<u8>; super::BUCKET_STACK_BUF_LEN];

/// Uninitialized 128-byte stack buffer used for zero-allocation `X-Canary-Trace` formatting.
pub(crate) type TraceStackBuf = [super::MaybeUninit<u8>; super::TRACE_STACK_BUF_LEN];

/// Uninitialized 48-byte stack buffer used for zero-allocation IP address formatting.
pub(crate) type IpStackBuf = [super::MaybeUninit<u8>; super::IP_STACK_BUF_LEN];

/// Tuple returned by single-pass canary request header scanning `(override_val, cookie_vals, key_val)`.
pub(crate) type ScannedCanaryHeaders<'a> = (
    Option<&'a str>,
    Option<&'a super::VecDeque<String>>,
    Option<&'a str>,
);
