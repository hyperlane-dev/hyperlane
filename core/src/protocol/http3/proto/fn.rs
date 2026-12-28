use super::*;

/// Returns the calling thread's unique non-zero [`H3ConnCell`] ownership tag.
///
/// # Returns
///
/// - `usize` - Non-zero per-thread ownership tag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_h3_thread_tag() -> usize {
    H3_THREAD_TAG.with(|tag: &u8| RawAddr::addr_from_ref(tag))
}

/// Stores `waker` into `slot` without cloning when the existing waker already matches.
///
/// # Arguments
///
/// - `&mut Option<Waker>` - Destination waker slot.
/// - `&Waker` - Current task waker.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if let Some(existing) = slot.as_ref()
        && existing.will_wake(waker)
    {
        return;
    }
    *slot = Some(waker.clone());
}

/// Converts a `quinn-udp` ECN codepoint into the `quinn-proto` equivalent.
///
/// # Arguments
///
/// - `quinn_udp::EcnCodepoint` - Platform UDP ECN codepoint.
///
/// # Returns
///
/// - `EcnCodepoint` - Protocol ECN codepoint.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn proto_ecn(ecn: quinn_udp::EcnCodepoint) -> EcnCodepoint {
    match ecn {
        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    }
}

/// Converts a `quinn-proto` ECN codepoint into the `quinn-udp` equivalent.
///
/// # Arguments
///
/// - `EcnCodepoint` - Protocol ECN codepoint.
///
/// # Returns
///
/// - `quinn_udp::EcnCodepoint` - Platform UDP ECN codepoint.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn udp_ecn(ecn: EcnCodepoint) -> quinn_udp::EcnCodepoint {
    match ecn {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    }
}

/// Builds a `quinn-udp` transmit view from a `quinn-proto` transmit and payload slice.
///
/// # Arguments
///
/// - `&Transmit` - Protocol transmit descriptor.
/// - `&'a [u8]` - Encoded datagram bytes.
///
/// # Returns
///
/// - `quinn_udp::Transmit<'a>` - Socket transmit view.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn build_udp_transmit<'a>(
    transmit: &Transmit,
    contents: &'a [u8],
) -> quinn_udp::Transmit<'a> {
    quinn_udp::Transmit {
        destination: transmit.destination,
        ecn: transmit.ecn.map(udp_ecn),
        contents,
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    }
}

/// Creates a pre-allocated empty [`H3TxQueueState`] for [`H3SharedUdp`].
///
/// # Returns
///
/// - `Mutex<H3TxQueueState>` - Ready flat-combining TX queue state.
pub(crate) fn new_h3_tx_queue() -> Mutex<H3TxQueueState> {
    Mutex::new(H3TxQueueState {
        flushing: false,
        metas: Vec::with_capacity(64),
        payloads: Vec::with_capacity(H3_TX_QUEUE_PAYLOAD_CAP),
        spare_metas: Vec::with_capacity(64),
        spare_payloads: Vec::with_capacity(H3_TX_QUEUE_PAYLOAD_CAP),
    })
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Transmits up to `cnt` datagrams on socket `s` in one XNU `sendmsg_x(2)` syscall.
    ///
    /// # Arguments
    ///
    /// - `c_int` - Raw UDP socket file descriptor.
    /// - `*const H3MsghdrX` - Pointer to initialized `msghdr_x` array.
    /// - `c_uint` - Number of messages to transmit.
    /// - `c_int` - Socket transmission flags.
    ///
    /// # Returns
    ///
    /// - `isize` - Number of messages transmitted, or `-1` on OS error.
    fn sendmsg_x(s: c_int, msgp: *const H3MsghdrX, cnt: c_uint, flags: c_int) -> isize;

    /// Receives up to `cnt` datagrams on socket `s` in one XNU `recvmsg_x(2)` syscall.
    ///
    /// # Arguments
    ///
    /// - `c_int` - Raw UDP socket file descriptor.
    /// - `*mut H3MsghdrX` - Pointer to initialized `msghdr_x` array populated by the kernel.
    /// - `c_uint` - Maximum number of messages to receive.
    /// - `c_int` - Socket receive flags.
    ///
    /// # Returns
    ///
    /// - `isize` - Number of messages received, or `-1` on OS error.
    fn recvmsg_x(s: c_int, msgp: *mut H3MsghdrX, cnt: c_uint, flags: c_int) -> isize;
}

/// Converts a kernel-filled `sockaddr_storage` into a Rust [`SocketAddr`] on macOS.
///
/// # Arguments
///
/// - `&sockaddr_storage` - Peer socket address populated by `recvmsg_x`.
///
/// # Returns
///
/// - `Option<SocketAddr>` - Decoded IPv4 or IPv6 peer address, if recognized.
#[cfg(target_os = "macos")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn decode_macos_sockaddr(storage: &sockaddr_storage) -> Option<SocketAddr> {
    let family: c_int = c_int::from(storage.ss_family);
    if family == AF_INET {
        // SAFETY: `ss_family == AF_INET` guarantees the kernel wrote a valid `sockaddr_in`.
        let sin: &sockaddr_in = unsafe { &*ptr::from_ref(storage).cast::<sockaddr_in>() };
        let ip: Ipv4Addr = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port: u16 = u16::from_be(sin.sin_port);
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if family == AF_INET6 {
        // SAFETY: `ss_family == AF_INET6` guarantees the kernel wrote a valid `sockaddr_in6`.
        let sin6: &sockaddr_in6 = unsafe { &*ptr::from_ref(storage).cast::<sockaddr_in6>() };
        let ip: Ipv6Addr = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port: u16 = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    } else {
        None
    }
}

/// Builds a compact [`H3RawSockAddr`] directly into `slot` without 128-byte `sockaddr_storage` zeroing.
///
/// # Arguments
///
/// - `SocketAddr` - Target peer IPv4 or IPv6 socket address.
/// - `&mut MaybeUninit<H3RawSockAddr>` - Destination storage pinned for the duration of the syscall.
///
/// # Returns
///
/// - `(*const c_void, socklen_t)` - Pointer to the encoded kernel `sockaddr_in`/`sockaddr_in6` and its byte length.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn encode_raw_sockaddr(
    addr: SocketAddr,
    slot: &mut MaybeUninit<H3RawSockAddr>,
) -> (*const c_void, socklen_t) {
    match addr {
        SocketAddr::V4(v4) => {
            let raw: sockaddr_in = sockaddr_in {
                #[cfg(target_os = "macos")]
                sin_len: mem::size_of::<sockaddr_in>() as u8,
                sin_family: AF_INET as sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let dst: *mut sockaddr_in = slot.as_mut_ptr().cast::<sockaddr_in>();
            // SAFETY: `H3RawSockAddr` is 4-byte aligned and sized to `size_of::<sockaddr_in6>() >= size_of::<sockaddr_in>()`.
            unsafe {
                dst.write(raw);
            }
            (
                dst.cast::<c_void>().cast_const(),
                mem::size_of::<sockaddr_in>() as socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let raw: sockaddr_in6 = sockaddr_in6 {
                #[cfg(target_os = "macos")]
                sin6_len: mem::size_of::<sockaddr_in6>() as u8,
                sin6_family: AF_INET6 as sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            let dst: *mut sockaddr_in6 = slot.as_mut_ptr().cast::<sockaddr_in6>();
            // SAFETY: `H3RawSockAddr` is 4-byte aligned and sized to `size_of::<sockaddr_in6>()`.
            unsafe {
                dst.write(raw);
            }
            (
                dst.cast::<c_void>().cast_const(),
                mem::size_of::<sockaddr_in6>() as socklen_t,
            )
        }
    }
}

/// Allocates and initializes a persistent [`H3MacosRecvScratch`] bound to `recv_buf` chunks.
///
/// # Arguments
///
/// - `&mut [u8]` - Stationary `Box<[u8]>` receive buffer sliced into `H3_UDP_BATCH_SIZE` slots.
/// - `usize` - Byte length of each receive slot in `recv_buf`.
///
/// # Returns
///
/// - `H3MacosRecvScratch` - Pre-wired descriptor tables ready for zero-init `recvmsg_x(2)` loops.
#[cfg(target_os = "macos")]
pub(super) fn init_macos_recv_scratch(recv_buf: &mut [u8], slot_len: usize) -> H3MacosRecvScratch {
    let mut addrs: Box<[MaybeUninit<sockaddr_storage>; H3_UDP_BATCH_SIZE]> =
        Box::new([const { MaybeUninit::uninit() }; H3_UDP_BATCH_SIZE]);
    let mut raw_iovs: Box<[MaybeUninit<iovec>; H3_UDP_BATCH_SIZE]> =
        Box::new([const { MaybeUninit::uninit() }; H3_UDP_BATCH_SIZE]);
    let mut hdrs: Box<[MaybeUninit<H3MsghdrX>; H3_UDP_BATCH_SIZE]> =
        Box::new([const { MaybeUninit::uninit() }; H3_UDP_BATCH_SIZE]);
    let base_ptr: *mut u8 = recv_buf.as_mut_ptr();
    for idx in 0..H3_UDP_BATCH_SIZE {
        // SAFETY: `recv_buf` has length `slot_len * H3_UDP_BATCH_SIZE`.
        let slot_ptr: *mut u8 = unsafe { base_ptr.add(idx * slot_len) };
        let iov_ref: &mut iovec = raw_iovs[idx].write(iovec {
            iov_base: slot_ptr.cast::<c_void>(),
            iov_len: slot_len,
        });
        hdrs[idx].write(H3MsghdrX {
            msg_name: addrs[idx].as_mut_ptr().cast::<c_void>(),
            msg_namelen: mem::size_of::<sockaddr_storage>() as socklen_t,
            msg_iov: ptr::from_mut(iov_ref),
            msg_iovlen: 1,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: 0,
        });
    }
    H3MacosRecvScratch {
        addrs,
        _raw_iovs: raw_iovs,
        hdrs,
        dirty_count: 0,
    }
}

/// Receives up to [`H3_UDP_BATCH_SIZE`] datagrams in one zero-`cmsg` XNU `recvmsg_x(2)` syscall
/// using persistent descriptor tables so only slots consumed by the prior call are reset.
///
/// # Arguments
///
/// - `c_int` - Raw non-blocking UDP socket file descriptor.
/// - `&mut H3MacosRecvScratch` - Persistent pre-wired `msghdr_x` descriptor tables.
/// - `IpAddr` - Known bound local IP address stamped as `dst_ip`.
/// - `&mut [RecvMeta; H3_UDP_BATCH_SIZE]` - Output per-datagram metadata array.
///
/// # Returns
///
/// - `io::Result<usize>` - Number of datagrams received, or `WouldBlock` / OS error.
#[cfg(target_os = "macos")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn try_recv_udp_batch_macos(
    fd: c_int,
    scratch: &mut H3MacosRecvScratch,
    local_ip: IpAddr,
    metas: &mut [RecvMeta; H3_UDP_BATCH_SIZE],
) -> io::Result<usize> {
    let namelen: socklen_t = mem::size_of::<sockaddr_storage>() as socklen_t;
    for idx in 0..scratch.dirty_count {
        // SAFETY: All `H3_UDP_BATCH_SIZE` headers were initialized in `init_macos_recv_scratch`.
        let hdr: &mut H3MsghdrX = unsafe { scratch.hdrs[idx].assume_init_mut() };
        hdr.msg_namelen = namelen;
        hdr.msg_flags = 0;
    }
    scratch.dirty_count = 0;
    // SAFETY: All `H3_UDP_BATCH_SIZE` entries of `hdrs`, `raw_iovs`, and `addrs` are initialized
    // and pinned on the heap for the duration of the synchronous `recvmsg_x` call.
    let n: isize = unsafe {
        recvmsg_x(
            fd,
            scratch.hdrs.as_mut_ptr().cast::<H3MsghdrX>(),
            H3_UDP_BATCH_SIZE as c_uint,
            0,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let count: usize = n as usize;
    scratch.dirty_count = count;
    for idx in 0..count {
        // SAFETY: Kernel populated entries `0..count` in `hdrs` and `addrs`.
        let hdr: &H3MsghdrX = unsafe { scratch.hdrs[idx].assume_init_ref() };
        // SAFETY: Kernel wrote a valid socket address into `addrs[idx]`.
        let addr_storage: &sockaddr_storage = unsafe { scratch.addrs[idx].assume_init_ref() };
        let addr: SocketAddr =
            decode_macos_sockaddr(addr_storage).unwrap_or(SocketAddr::new(local_ip, 0));
        let len: usize = hdr.msg_datalen;
        let mut meta: RecvMeta = RecvMeta::default();
        meta.addr = addr;
        meta.len = len;
        meta.stride = len.max(1);
        meta.ecn = None;
        meta.dst_ip = Some(local_ip);
        metas[idx] = meta;
    }
    Ok(count)
}

/// Returns whether `transmit` can bypass `quinn-udp` ancillary `cmsg` encoding on `udp`.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and socket-level default ECN state.
/// - `&Transmit` - Protocol transmit descriptor.
///
/// # Returns
///
/// - `bool` - `true` when single-segment, matching socket ECN, and matching bound local IP.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn is_zero_cmsg_fast_tx(udp: &H3SharedUdp, transmit: &Transmit) -> bool {
    let src_matches_bound: bool = match transmit.src_ip {
        None => true,
        Some(ip) => !udp.local_addr.ip().is_unspecified() && ip == udp.local_addr.ip(),
    };
    transmit.segment_size.is_none() && transmit.ecn == udp.default_ecn && src_matches_bound
}

/// Attempts a direct non-blocking OS UDP transmit without Tokio readiness contention.
///
/// Uses a zero-`cmsg` raw `sendto` fast path for single-segment datagrams whenever `ecn`
/// matches the socket's configured default TOS/TCLASS and `src_ip` is unset or matches the
/// socket's bound non-unspecified local IP, avoiding `quinn-udp`'s `msghdr_x`/`cmsg` overhead,
/// and delegates GSO/non-default-ECN/mismatched-src-ip transmits to `quinn-udp`.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&Transmit` - Protocol transmit descriptor.
/// - `&[u8]` - Encoded datagram bytes.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` on send, or `WouldBlock`/I/O error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn try_send_udp(
    udp: &H3SharedUdp,
    transmit: &Transmit,
    payload: &[u8],
) -> io::Result<()> {
    if is_zero_cmsg_fast_tx(udp, transmit) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let mut raw_addr: MaybeUninit<H3RawSockAddr> = MaybeUninit::uninit();
            let (addr_ptr, addr_len): (*const c_void, socklen_t) =
                encode_raw_sockaddr(transmit.destination, &mut raw_addr);
            // SAFETY: `raw_addr` is initialized for the duration of `sendto`, and `payload` is valid.
            let n: isize = unsafe {
                sendto(
                    udp.socket.as_raw_fd(),
                    payload.as_ptr().cast::<c_void>(),
                    payload.len(),
                    0,
                    addr_ptr.cast::<sockaddr>(),
                    addr_len,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let sock_ref: SockRef<'_> = SockRef::from(&udp.socket);
            return sock_ref
                .send_to(payload, &transmit.destination.into())
                .map(|_: usize| ());
        }
    }
    let udp_tx: quinn_udp::Transmit<'_> = build_udp_transmit(transmit, payload);
    udp.udp_state.try_send((&udp.socket).into(), &udp_tx)
}

/// Sends a batch of zero-`cmsg` UDP datagrams in a single macOS `sendmsg_x` syscall,
/// falling back to [`try_send_udp`] for single items or non-default-ECN/GSO transmits.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&[H3TxQueued]` - Ordered transmit descriptors referencing slices in `payloads`.
/// - `&[u8]` - Contiguous backing byte buffer for all payloads in `items`.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` when every datagram in `items` was handed to the kernel.
#[cfg(target_os = "macos")]
#[inline(never)]
pub(super) fn try_send_udp_batch(
    udp: &H3SharedUdp,
    items: &[H3TxQueued],
    payloads: &[u8],
) -> io::Result<()> {
    if items.len() == 1 {
        let item: &H3TxQueued = &items[0];
        let end: usize = item.offset + item.transmit.size;
        return try_send_udp(udp, &item.transmit, &payloads[item.offset..end]);
    }
    let fd: c_int = udp.socket.as_raw_fd();
    let mut addrs: [MaybeUninit<H3RawSockAddr>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut iovs: [MaybeUninit<iovec>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut hdrs: [MaybeUninit<H3MsghdrX>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut idx: usize = 0;
    while idx < items.len() {
        let first: &H3TxQueued = &items[idx];
        if !is_zero_cmsg_fast_tx(udp, &first.transmit) {
            let end: usize = first.offset + first.transmit.size;
            try_send_udp(udp, &first.transmit, &payloads[first.offset..end])?;
            idx += 1;
            continue;
        }
        let mut cnt: usize = 0;
        let mut prev_dest: Option<(SocketAddr, *const c_void, socklen_t)> = None;
        while idx + cnt < items.len() && cnt < H3_UDP_TX_BATCH_SIZE {
            let item: &H3TxQueued = &items[idx + cnt];
            if !is_zero_cmsg_fast_tx(udp, &item.transmit) {
                break;
            }
            let (addr_ptr, addr_len): (*const c_void, socklen_t) = match prev_dest {
                Some((dest, cached_ptr, cached_len)) if dest == item.transmit.destination => {
                    (cached_ptr, cached_len)
                }
                _ => {
                    let pair: (*const c_void, socklen_t) =
                        encode_raw_sockaddr(item.transmit.destination, &mut addrs[cnt]);
                    prev_dest = Some((item.transmit.destination, pair.0, pair.1));
                    pair
                }
            };
            let slice: &[u8] = &payloads[item.offset..item.offset + item.transmit.size];
            let iov_ref: &mut iovec = iovs[cnt].write(iovec {
                iov_base: slice.as_ptr() as *mut c_void,
                iov_len: slice.len(),
            });
            hdrs[cnt].write(H3MsghdrX {
                msg_name: addr_ptr as *mut c_void,
                msg_namelen: addr_len,
                msg_iov: ptr::from_mut(iov_ref),
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: slice.len(),
            });
            cnt += 1;
        }
        let mut sent: usize = 0;
        while sent < cnt {
            // SAFETY: Entries `0..cnt` of `hdrs`, `iovs`, and `addrs` are initialized and
            // remain pinned on the stack for the duration of the synchronous `sendmsg_x` call.
            let n: isize = unsafe {
                sendmsg_x(
                    fd,
                    hdrs.as_ptr().cast::<H3MsghdrX>().add(sent),
                    (cnt - sent) as c_uint,
                    0,
                )
            };
            if n <= 0 {
                return Err(io::Error::last_os_error());
            }
            sent += n as usize;
        }
        idx += cnt;
    }
    Ok(())
}

/// Sends a batch of zero-`cmsg` UDP datagrams in a single Linux `sendmmsg` syscall,
/// falling back to [`try_send_udp`] for single items or non-default-ECN/GSO transmits.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&[H3TxQueued]` - Ordered transmit descriptors referencing slices in `payloads`.
/// - `&[u8]` - Contiguous backing byte buffer for all payloads in `items`.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` when every datagram in `items` was handed to the kernel.
#[cfg(target_os = "linux")]
#[inline(never)]
pub(super) fn try_send_udp_batch(
    udp: &H3SharedUdp,
    items: &[H3TxQueued],
    payloads: &[u8],
) -> io::Result<()> {
    if items.len() == 1 {
        let item: &H3TxQueued = &items[0];
        let end: usize = item.offset + item.transmit.size;
        return try_send_udp(udp, &item.transmit, &payloads[item.offset..end]);
    }
    let fd: c_int = udp.socket.as_raw_fd();
    let mut addrs: [MaybeUninit<H3RawSockAddr>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut iovs: [MaybeUninit<iovec>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut hdrs: [MaybeUninit<mmsghdr>; H3_UDP_TX_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; H3_UDP_TX_BATCH_SIZE];
    let mut idx: usize = 0;
    while idx < items.len() {
        let first: &H3TxQueued = &items[idx];
        if !is_zero_cmsg_fast_tx(udp, &first.transmit) {
            let end: usize = first.offset + first.transmit.size;
            try_send_udp(udp, &first.transmit, &payloads[first.offset..end])?;
            idx += 1;
            continue;
        }
        let mut cnt: usize = 0;
        let mut prev_dest: Option<(SocketAddr, *const c_void, socklen_t)> = None;
        while idx + cnt < items.len() && cnt < H3_UDP_TX_BATCH_SIZE {
            let item: &H3TxQueued = &items[idx + cnt];
            if !is_zero_cmsg_fast_tx(udp, &item.transmit) {
                break;
            }
            let (addr_ptr, addr_len): (*const c_void, socklen_t) = match prev_dest {
                Some((dest, cached_ptr, cached_len)) if dest == item.transmit.destination => {
                    (cached_ptr, cached_len)
                }
                _ => {
                    let pair: (*const c_void, socklen_t) =
                        encode_raw_sockaddr(item.transmit.destination, &mut addrs[cnt]);
                    prev_dest = Some((item.transmit.destination, pair.0, pair.1));
                    pair
                }
            };
            let slice: &[u8] = &payloads[item.offset..item.offset + item.transmit.size];
            let iov_ref: &mut iovec = iovs[cnt].write(iovec {
                iov_base: slice.as_ptr() as *mut c_void,
                iov_len: slice.len(),
            });
            // SAFETY: Zeroed `msghdr` is valid on Linux before populating address and iov fields.
            let mut msg_hdr: msghdr = unsafe { mem::zeroed() };
            msg_hdr.msg_name = addr_ptr as *mut c_void;
            msg_hdr.msg_namelen = addr_len;
            msg_hdr.msg_iov = ptr::from_mut(iov_ref);
            msg_hdr.msg_iovlen = 1;
            hdrs[cnt].write(mmsghdr {
                msg_hdr,
                msg_len: 0,
            });
            cnt += 1;
        }
        let mut sent: usize = 0;
        while sent < cnt {
            // SAFETY: Entries `0..cnt` of `hdrs`, `iovs`, and `addrs` are initialized and
            // remain pinned on the stack for the duration of the synchronous `sendmmsg` call.
            let n: c_int = unsafe {
                sendmmsg(
                    fd,
                    hdrs.as_mut_ptr().cast::<mmsghdr>().add(sent),
                    (cnt - sent) as c_uint,
                    0,
                )
            };
            if n <= 0 {
                return Err(io::Error::last_os_error());
            }
            sent += n as usize;
        }
        idx += cnt;
    }
    Ok(())
}

/// Sends a batch of UDP datagrams sequentially on platforms without `sendmsg_x`/`sendmmsg`.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&[H3TxQueued]` - Ordered transmit descriptors referencing slices in `payloads`.
/// - `&[u8]` - Contiguous backing byte buffer for all payloads in `items`.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` when every datagram in `items` was handed to the kernel.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[inline(never)]
pub(super) fn try_send_udp_batch(
    udp: &H3SharedUdp,
    items: &[H3TxQueued],
    payloads: &[u8],
) -> io::Result<()> {
    for item in items {
        let end: usize = item.offset + item.transmit.size;
        try_send_udp(udp, &item.transmit, &payloads[item.offset..end])?;
    }
    Ok(())
}

/// Sends an optional `quinn-proto` response datagram when present.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `Option<&Transmit>` - Optional transmit descriptor.
/// - `&[u8]` - Backing response buffer containing encoded datagram bytes.
#[cold]
#[inline(never)]
pub(super) fn send_optional_udp(udp: &H3SharedUdp, transmit: Option<&Transmit>, buf: &[u8]) {
    if let Some(tx) = transmit {
        let _: io::Result<()> = try_send_udp(udp, tx, &buf[..tx.size]);
    }
}

/// Returns how many individual UDP datagrams a `quinn-proto` transmit represents (accounting for GSO).
///
/// # Arguments
///
/// - `&Transmit` - Protocol transmit descriptor.
///
/// # Returns
///
/// - `usize` - Number of UDP datagrams in the transmit.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn transmit_datagram_count(transmit: &Transmit) -> usize {
    match transmit.segment_size {
        None => 1,
        Some(seg) => transmit.size.div_ceil(seg),
    }
}

/// Returns the earlier of two optional monotonic deadlines.
///
/// # Arguments
///
/// - `Option<time::Instant>` - First candidate deadline.
/// - `Option<time::Instant>` - Second candidate deadline.
///
/// # Returns
///
/// - `Option<time::Instant>` - Earliest active deadline, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn select_next_deadline(
    first: Option<time::Instant>,
    second: Option<time::Instant>,
) -> Option<time::Instant> {
    match (first, second) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Lazily arms or resets a connection sleep timer only when `earliest` moves earlier or expired.
///
/// # Arguments
///
/// - `&mut Option<Pin<Box<Sleep>>>` - Reusable connection timer future.
/// - `&mut Option<time::Instant>` - Currently armed monotonic deadline.
/// - `Option<time::Instant>` - Next required deadline.
/// - `time::Instant` - Current monotonic timestamp.
/// - `&mut task::Context<'_>` - Task context used to register wakeup.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn arm_conn_timer(
    timer: &mut Option<Pin<Box<Sleep>>>,
    armed_deadline: &mut Option<time::Instant>,
    earliest: Option<time::Instant>,
    now: time::Instant,
    cx: &mut task::Context<'_>,
) {
    let Some(deadline) = earliest else {
        *armed_deadline = None;
        return;
    };
    let need_rearm: bool = match *armed_deadline {
        None => true,
        Some(armed) => {
            deadline < armed
                || now >= armed
                || timer
                    .as_ref()
                    .is_some_and(|sleep_timer: &Pin<Box<Sleep>>| sleep_timer.is_elapsed())
        }
    };
    if need_rearm {
        let target: Instant = Instant::from_std(deadline);
        let sleep_timer: &mut Pin<Box<Sleep>> =
            timer.get_or_insert_with(|| Box::pin(sleep_until(target)));
        sleep_timer.as_mut().reset(target);
        *armed_deadline = Some(deadline);
        if sleep_timer.as_mut().poll(cx).is_ready() {
            *armed_deadline = None;
            cx.waker().wake_by_ref();
        }
    }
}

/// Reports whether a `quinn-proto` connection negotiated the HTTP/3 (`h3`) ALPN identifier.
///
/// # Arguments
///
/// - `&Connection` - The QUIC connection after handshake data is ready.
///
/// # Returns
///
/// - `bool` - `true` when `h3` was negotiated.
pub(crate) fn proto_alpn_is_h3(proto: &Connection) -> bool {
    proto
        .crypto_session()
        .handshake_data()
        .and_then(|data: Box<dyn Any>| data.downcast::<HandshakeData>().ok())
        .is_some_and(|hs: Box<HandshakeData>| {
            hs.protocol.as_deref() == Some(ServerProtocol::Http3.get_alpn_protocol())
        })
}

/// Reads up to `bufs.len()` chunks plus immediate `FIN` status from an already-locked [`H3ConnInner`].
///
/// # Arguments
///
/// - `&mut H3ConnInner` - Locked QUIC connection state.
/// - `StreamId` - Receive stream identifier.
/// - `&mut task::Context<'_>` - Task context.
/// - `&mut [Bytes]` - Destination chunk slice.
///
/// # Returns
///
/// - `Poll<Result<(usize, bool), io::Error>>` - `(chunk_count, fin_seen)` or error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn read_chunks_with_fin_locked(
    inner: &mut H3ConnInner,
    id: StreamId,
    cx: &mut task::Context<'_>,
    bufs: &mut [Bytes],
) -> Poll<Result<(usize, bool), io::Error>> {
    let (read_result, should_tx): (Result<(usize, bool, bool), io::Error>, bool) = {
        let mut should_tx: bool = false;
        let res: Result<(usize, bool, bool), io::Error> =
            match inner.proto.recv_stream(id).read(true) {
                Ok(mut chunks) => {
                    let mut count: usize = 0;
                    let mut fin_seen: bool = false;
                    let mut blocked: bool = false;
                    let mut reset_err: Option<io::Error> = None;
                    while count < bufs.len() {
                        match chunks.next(usize::MAX) {
                            Ok(Some(chunk)) => {
                                bufs[count] = chunk.bytes;
                                count += 1;
                            }
                            Ok(None) => {
                                fin_seen = true;
                                break;
                            }
                            Err(ReadError::Blocked) => {
                                blocked = true;
                                break;
                            }
                            Err(ReadError::Reset(_)) => {
                                reset_err = Some(io::Error::other(H3_PROTO_STREAM_RESET));
                                break;
                            }
                        }
                    }
                    should_tx = chunks.finalize().should_transmit();
                    if let Some(err) = reset_err {
                        Err(err)
                    } else if count == 0 && blocked {
                        Ok((0, false, true))
                    } else {
                        Ok((count, fin_seen, false))
                    }
                }
                Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => {
                    Ok((0, true, false))
                }
            };
        (res, should_tx)
    };
    if should_tx {
        inner.dirty_transmit = true;
    }
    match read_result {
        Ok((0, false, true)) => {
            if inner.closed {
                return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
            }
            inner.blocked_readers.insert(id, cx.waker().clone());
            Poll::Pending
        }
        Ok((count, fin_seen, _)) => Poll::Ready(Ok((count, fin_seen))),
        Err(err) => Poll::Ready(Err(err)),
    }
}

/// Shared zero-copy chunk read helper operating directly on `&H3ConnCell` and `StreamId`.
///
/// # Arguments
///
/// - `&H3ConnCell` - Owning lock-free connection cell.
/// - `StreamId` - Receive stream identifier.
/// - `&mut task::Context<'_>` - Task context.
/// - `&mut [Bytes]` - Destination chunk slice.
///
/// # Returns
///
/// - `Poll<Result<(usize, bool), io::Error>>` - `(chunk_count, fin_seen)` or error.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn poll_read_chunks_with_fin_cell(
    cell: &H3ConnCell,
    id: StreamId,
    cx: &mut task::Context<'_>,
    bufs: &mut [Bytes],
) -> Poll<Result<(usize, bool), io::Error>> {
    let mut inner: H3ConnLockGuard<'_> = cell.lock();
    read_chunks_with_fin_locked(&mut inner, id, cx, bufs)
}

/// Copies a received UDP datagram slice into a rotating ring of `BytesMut` slabs with zero heap churn.
///
/// Advances across [`H3_RECV_SLAB_COUNT`] 64 KiB slabs, probing the ring for a reclaimable slab
/// before allocating a fresh backing buffer so multi-core workers reclaim in place without mallocs.
///
/// # Arguments
///
/// - `&mut [BytesMut; H3_RECV_SLAB_COUNT]` - Ring of reusable receive slabs.
/// - `&mut usize` - Index of the currently active slab in `slabs`.
/// - `&[u8]` - Raw received datagram payload bytes.
///
/// # Returns
///
/// - `BytesMut` - Owned `BytesMut` slice backed by the active slab.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn copy_into_recv_slab_ring(
    slabs: &mut [BytesMut; H3_RECV_SLAB_COUNT],
    active_idx: &mut usize,
    src: &[u8],
) -> BytesMut {
    let need: usize = src.len();
    if slabs[*active_idx].capacity() < need {
        let cap: usize = H3_RECV_SLAB_CAPACITY.max(need);
        let mut found: Option<usize> = None;
        for step in 1..H3_RECV_SLAB_COUNT {
            let idx: usize = (*active_idx + step) % H3_RECV_SLAB_COUNT;
            if slabs[idx].try_reclaim(cap) || slabs[idx].capacity() >= need {
                found = Some(idx);
                break;
            }
        }
        if let Some(idx) = found {
            *active_idx = idx;
        } else {
            *active_idx = (*active_idx + 1) % H3_RECV_SLAB_COUNT;
            slabs[*active_idx] = BytesMut::with_capacity(cap);
        }
    }
    let slab: &mut BytesMut = &mut slabs[*active_idx];
    slab.clear();
    let dst: *mut u8 = slab.spare_capacity_mut().as_mut_ptr().cast::<u8>();
    // SAFETY: `slab` was cleared and guaranteed to have `capacity() >= need == src.len()`.
    unsafe {
        ptr::copy_nonoverlapping(src.as_ptr(), dst, need);
        slab.set_len(need);
    }
    slab.split()
}

/// Wakes `waker` only when it targets a different task than `current`, avoiding redundant self-polls.
///
/// # Arguments
///
/// - `Waker` - Parked waker to notify.
/// - `&Waker` - Waker of the currently executing task.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn wake_if_external(waker: Waker, current: &Waker) {
    if !waker.will_wake(current) {
        waker.wake();
    }
}

/// Wakes and removes a blocked stream waker when present, skipping the map lookup when empty.
///
/// # Arguments
///
/// - `&mut HashMap<StreamId, Waker>` - Blocked reader or writer waker table.
/// - `StreamId` - Stream identifier whose readiness event just fired.
/// - `&Waker` - Current driver task waker.
#[inline]
pub(crate) fn wake_blocked_stream(
    map: &mut HashMap<StreamId, Waker>,
    id: StreamId,
    cur_waker: &Waker,
) {
    if !map.is_empty()
        && let Some(waker) = map.remove(&id)
    {
        wake_if_external(waker, cur_waker);
    }
}

/// Wakes and clears a parked waker slot only when it targets a different task than `current`.
///
/// Retaining the stored waker when `will_wake(current)` holds avoids cloning the task waker
/// again on the next `Poll::Pending` of the same merged connection task.
///
/// # Arguments
///
/// - `&mut Option<Waker>` - Parked waker slot.
/// - `&Waker` - Waker of the currently executing task.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn wake_slot_if_external(slot: &mut Option<Waker>, current: &Waker) {
    let Some(existing) = slot.as_ref() else {
        return;
    };
    if !existing.will_wake(current) {
        existing.wake_by_ref();
        *slot = None;
    }
}

/// Flushes a staged batch of `ConnectionEvent`s into a connection's reusable inbox under one lock.
///
/// Swaps the backing vector in O(1) when the inbox queue is empty and notifies the persistent
/// task waker via `wake_by_ref` at most once per drain cycle without cloning or dropping `Waker`.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
/// - `&mut Vec<ConnectionEvent>` - Endpoint-private staged batch to transfer.
/// - `time::Instant` - Monotonic timestamp captured once per endpoint UDP receive batch.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn enqueue_conn_event_batch(
    inbox: &H3ConnInbox,
    staged: &mut Vec<ConnectionEvent>,
    now: time::Instant,
) {
    let mut guard: MutexGuard<'_, H3ConnInboxState> =
        inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.events.is_empty() {
        mem::swap(&mut guard.events, staged);
    } else {
        guard.events.append(staged);
    }
    guard.last_recv_time = Some(now);
    if !guard.notified {
        guard.notified = true;
        if let Some(waker) = guard.waker.as_ref() {
            waker.wake_by_ref();
        }
    }
}

/// Registers an endpoint routing slot at dense index `ch.0`.
///
/// # Arguments
///
/// - `&mut Vec<Option<H3EndpointConn>>` - Dense endpoint connection routing table.
/// - `ConnectionHandle` - Newly accepted connection handle.
/// - `Arc<H3ConnInbox>` - Connection inbox shared with the driver task.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn insert_endpoint_conn(
    connections: &mut Vec<Option<H3EndpointConn>>,
    ch: ConnectionHandle,
    inbox: Arc<H3ConnInbox>,
) {
    if ch.0 >= connections.len() {
        connections.resize_with(ch.0 + 1, || None);
    }
    connections[ch.0] = Some(H3EndpointConn {
        inbox,
        staged: Vec::with_capacity(16),
    });
}

/// Removes a drained endpoint routing slot at index `ch.0`.
///
/// # Arguments
///
/// - `&mut [Option<H3EndpointConn>]` - Dense endpoint connection routing table.
/// - `ConnectionHandle` - Drained connection handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn remove_endpoint_conn(
    connections: &mut [Option<H3EndpointConn>],
    ch: ConnectionHandle,
) {
    if let Some(slot) = connections.get_mut(ch.0) {
        *slot = None;
    }
}

/// Pushes one `ConnectionEvent` directly to the connection slot at `ch.0` and wakes it.
///
/// # Arguments
///
/// - `&[Option<H3EndpointConn>]` - Dense endpoint connection routing table.
/// - `ConnectionHandle` - Target connection handle.
/// - `ConnectionEvent` - Incoming protocol event.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn push_conn_event_by_handle(
    connections: &[Option<H3EndpointConn>],
    ch: ConnectionHandle,
    event: ConnectionEvent,
) {
    if let Some(slot) = connections.get(ch.0).and_then(Option::as_ref) {
        push_conn_event(&slot.inbox, event);
    }
}

/// Appends one incoming `ConnectionEvent` into the endpoint-private staging buffer for `ch`.
///
/// # Arguments
///
/// - `&mut [Option<H3EndpointConn>]` - Dense endpoint connection routing table.
/// - `&mut Vec<usize>` - Indices of connections with newly staged events in this receive batch.
/// - `ConnectionHandle` - Target connection handle.
/// - `ConnectionEvent` - Incoming protocol event.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn stage_conn_event(
    connections: &mut [Option<H3EndpointConn>],
    dirty: &mut Vec<usize>,
    ch: ConnectionHandle,
    event: ConnectionEvent,
) {
    if let Some(slot) = connections.get_mut(ch.0).and_then(Option::as_mut) {
        if slot.staged.is_empty() {
            dirty.push(ch.0);
        }
        slot.staged.push(event);
    }
}

/// Flushes all staged per-connection event batches from one UDP receive batch with one lock per connection.
///
/// # Arguments
///
/// - `&mut [Option<H3EndpointConn>]` - Dense endpoint connection routing table.
/// - `&mut Vec<usize>` - Indices of connections with staged events.
/// - `time::Instant` - Monotonic timestamp captured once per endpoint UDP receive batch.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn flush_staged_conn_events(
    connections: &mut [Option<H3EndpointConn>],
    dirty: &mut Vec<usize>,
    now: time::Instant,
) {
    for idx in dirty.drain(..) {
        if let Some(slot) = connections.get_mut(idx).and_then(Option::as_mut) {
            enqueue_conn_event_batch(&slot.inbox, &mut slot.staged, now);
        }
    }
}

/// Pushes one `ConnectionEvent` into a connection's reusable inbox and notifies its persistent waker.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
/// - `ConnectionEvent` - Incoming protocol event.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn push_conn_event(inbox: &H3ConnInbox, event: ConnectionEvent) {
    let mut guard: MutexGuard<'_, H3ConnInboxState> =
        inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.events.push(event);
    if !guard.notified {
        guard.notified = true;
        if let Some(waker) = guard.waker.as_ref() {
            waker.wake_by_ref();
        }
    }
}

/// Signals immediate graceful shutdown to a connection task and wakes it.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
#[cold]
#[inline(never)]
pub(super) fn signal_conn_close(inbox: &H3ConnInbox) {
    let mut guard: MutexGuard<'_, H3ConnInboxState> =
        inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.force_close = true;
    guard.notified = true;
    if let Some(waker) = guard.waker.as_ref() {
        waker.wake_by_ref();
    }
}

/// Forwards one `EndpointEvent` back to the endpoint demuxer and wakes it.
///
/// # Arguments
///
/// - `&H3EndpointInbox` - Shared endpoint event inbox.
/// - `ConnectionHandle` - Originating connection handle.
/// - `EndpointEvent` - Endpoint event to deliver.
#[cold]
#[inline(never)]
fn push_endpoint_event(ep_inbox: &H3EndpointInbox, handle: ConnectionHandle, event: EndpointEvent) {
    let waker: Option<Waker> = {
        let mut guard: MutexGuard<'_, H3EndpointInboxState> = ep_inbox
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.events.push((handle, event));
        ep_inbox
            .has_events
            .store(true, sync::atomic::Ordering::Release);
        guard.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Drains any UDP datagrams queued by sibling workers while this thread held the TX flusher role.
///
/// Swaps pre-allocated metadata and payload slabs in O(1) so steady-state flushing performs zero
/// heap allocations and keeps only one thread inside the kernel UDP transmit path at a time.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and flat-combining TX queue.
#[inline(never)]
pub(super) fn drain_tx_queue(udp: &H3SharedUdp) {
    let mut reclaimed_metas: Option<Vec<H3TxQueued>> = None;
    let mut reclaimed_payloads: Option<Vec<u8>> = None;
    loop {
        let (mut batch_metas, mut batch_payloads): (Vec<H3TxQueued>, Vec<u8>) = {
            let mut guard: MutexGuard<'_, H3TxQueueState> =
                udp.tx_queue.lock().unwrap_or_else(PoisonError::into_inner);
            if let (Some(prev_metas), Some(prev_payloads)) =
                (reclaimed_metas.take(), reclaimed_payloads.take())
            {
                guard.spare_metas = prev_metas;
                guard.spare_payloads = prev_payloads;
            }
            if guard.metas.is_empty() {
                guard.flushing = false;
                return;
            }
            let metas: Vec<H3TxQueued> = mem::take(&mut guard.metas);
            let payloads: Vec<u8> = mem::take(&mut guard.payloads);
            guard.metas = mem::take(&mut guard.spare_metas);
            guard.payloads = mem::take(&mut guard.spare_payloads);
            (metas, payloads)
        };
        let _: io::Result<()> = try_send_udp_batch(udp, &batch_metas, &batch_payloads);
        batch_metas.clear();
        batch_payloads.clear();
        reclaimed_metas = Some(batch_metas);
        reclaimed_payloads = Some(batch_payloads);
    }
}

/// Flushes queued `quinn-proto` transmits for one connection through the batched single-flusher TX path.
///
/// Fast-paths single-datagram turns directly out of `send_buf` with zero intermediate copy when
/// elected flusher, and batches multi-datagram bursts via `sendmsg_x` (macOS) / `sendmmsg` (Linux).
///
/// # Arguments
///
/// - `&mut Connection` - Active QUIC protocol connection.
/// - `time::Instant` - Current monotonic timestamp.
/// - `&H3SharedUdp` - Shared UDP socket and flat-combining TX queue.
/// - `&mut H3ConnTxScratch` - Reusable per-connection transmit scratch buffers.
#[inline(never)]
pub(super) fn flush_conn_transmits(
    proto: &mut Connection,
    now: time::Instant,
    udp: &H3SharedUdp,
    scratch: &mut H3ConnTxScratch,
) {
    let mtu: usize = usize::from(proto.current_mtu());
    scratch.send_buf.clear();
    scratch.send_buf.reserve(mtu);
    let Some(first_tx) = proto.poll_transmit(now, udp.max_gso, &mut scratch.send_buf) else {
        return;
    };
    let mut sent_datagrams: usize = transmit_datagram_count(&first_tx);
    scratch.second_buf.clear();
    scratch.second_buf.reserve(mtu);
    let second_tx: Option<Transmit> =
        proto.poll_transmit(now, udp.max_gso, &mut scratch.second_buf);
    let Some(second_tx) = second_tx else {
        let direct_tx: Option<Transmit> = {
            let mut guard: MutexGuard<'_, H3TxQueueState> =
                udp.tx_queue.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.flushing {
                guard.flushing = true;
                Some(first_tx)
            } else {
                if guard.metas.len() < H3_TX_QUEUE_MAX_PACKETS {
                    let offset: usize = guard.payloads.len();
                    guard
                        .payloads
                        .extend_from_slice(&scratch.send_buf[..first_tx.size]);
                    guard.metas.push(H3TxQueued {
                        transmit: first_tx,
                        offset,
                    });
                }
                None
            }
        };
        if let Some(tx) = direct_tx {
            let _: io::Result<()> = try_send_udp(udp, &tx, &scratch.send_buf[..tx.size]);
            drain_tx_queue(udp);
        }
        return;
    };
    scratch.metas.clear();
    scratch.payloads.clear();
    scratch
        .payloads
        .extend_from_slice(&scratch.send_buf[..first_tx.size]);
    scratch.metas.push(H3TxQueued {
        transmit: first_tx,
        offset: 0,
    });
    sent_datagrams += transmit_datagram_count(&second_tx);
    let second_offset: usize = scratch.payloads.len();
    scratch
        .payloads
        .extend_from_slice(&scratch.second_buf[..second_tx.size]);
    scratch.metas.push(H3TxQueued {
        transmit: second_tx,
        offset: second_offset,
    });
    while sent_datagrams < H3_MAX_TRANSMIT_DATAGRAMS {
        scratch.send_buf.clear();
        scratch.send_buf.reserve(usize::from(proto.current_mtu()));
        let Some(transmit) = proto.poll_transmit(now, udp.max_gso, &mut scratch.send_buf) else {
            break;
        };
        sent_datagrams += transmit_datagram_count(&transmit);
        let offset: usize = scratch.payloads.len();
        scratch
            .payloads
            .extend_from_slice(&scratch.send_buf[..transmit.size]);
        scratch.metas.push(H3TxQueued { transmit, offset });
    }
    let became_flusher: bool = {
        let mut guard: MutexGuard<'_, H3TxQueueState> =
            udp.tx_queue.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.flushing {
            guard.flushing = true;
            true
        } else {
            if guard.metas.len() + scratch.metas.len() <= H3_TX_QUEUE_MAX_PACKETS {
                let base_offset: usize = guard.payloads.len();
                guard.payloads.extend_from_slice(&scratch.payloads);
                for item in scratch.metas.drain(..) {
                    guard.metas.push(H3TxQueued {
                        transmit: item.transmit,
                        offset: base_offset + item.offset,
                    });
                }
            }
            false
        }
    };
    if became_flusher {
        let _: io::Result<()> = try_send_udp_batch(udp, &scratch.metas, &scratch.payloads);
        drain_tx_queue(udp);
    }
}

/// Closes a QUIC connection and wakes all blocked stream waiters outside the hot connection loop.
///
/// # Arguments
///
/// - `&mut H3ConnInner` - Mutable connection state.
/// - `time::Instant` - Current monotonic timestamp.
#[cold]
#[inline(never)]
fn close_h3_proto_conn(inner: &mut H3ConnInner, now: time::Instant) {
    inner.closed = true;
    inner.proto.close(
        now,
        VarInt::from_u32(QUIC_CLOSE_CODE),
        Bytes::from_static(QUIC_CLOSE_REASON),
    );
    inner.wake_all();
}

/// Allocates the per-connection HTTP/3 stream driver future once the QUIC handshake completes.
///
/// # Arguments
///
/// - `&ConnectionEnv` - Shared server state and compiled pipeline.
/// - `StreamPeers` - Connection socket addresses.
/// - `&Arc<H3ConnCell>` - Shared QUIC connection cell.
///
/// # Returns
///
/// - `Pin<Box<dyn Future<Output = ()> + Send>>` - Boxed HTTP/3 connection driver future.
#[cold]
#[inline(never)]
fn spawn_h3_conn_driver(
    env: &ConnectionEnv,
    peers: StreamPeers,
    cell: &Arc<H3ConnCell>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let conn_handle: H3QuicConn = H3QuicConn::from_cell(Arc::clone(cell));
    Box::pin(serve_h3_connection(env.clone(), peers, conn_handle))
}

/// Runs one merged per-connection `quinn-proto` + HTTP/3 task on any Tokio worker thread.
///
/// Executes QUIC AES-GCM decryption, HTTP/3 QPACK framing, Hyperlane route dispatch,
/// QUIC encryption, and direct UDP transmit in a single task with zero cross-task hops
/// and zero mutex locks on the HTTP/3 stream hot path.
///
/// # Arguments
///
/// - `H3ProtoConnSpawn` - Connection protocol state, shared UDP handle, and event inboxes.
async fn drive_h3_proto_connection(args: H3ProtoConnSpawn) {
    let H3ProtoConnSpawn {
        env,
        udp,
        handle,
        peers,
        proto,
        inbox,
        ep_inbox,
    } = args;
    let cell: Arc<H3ConnCell> = Arc::new(H3ConnCell::new(proto));
    let mut local_events: Vec<ConnectionEvent> = Vec::with_capacity(16);
    let mut tx_scratch: H3ConnTxScratch = H3ConnTxScratch {
        send_buf: Vec::with_capacity(4096),
        second_buf: Vec::with_capacity(4096),
        metas: Vec::with_capacity(16),
        payloads: Vec::with_capacity(16 * 1024),
    };
    let handshake_timeout_ms: u64 = env.shared.request_config.get_read_timeout_ms();
    let mut last_now: time::Instant = time::Instant::now();
    let mut handshake_deadline: Option<time::Instant> = if handshake_timeout_ms == NO_TIMEOUT_MS {
        None
    } else {
        Some(last_now + Duration::from_millis(handshake_timeout_ms))
    };
    let mut next_timeout: Option<time::Instant> = None;
    let mut armed_deadline: Option<time::Instant> = None;
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    let mut driver: Option<Pin<Box<dyn Future<Output = ()> + Send>>> = None;
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        let (close_requested, stamped_now): (bool, Option<time::Instant>) = {
            let mut guard: MutexGuard<'_, H3ConnInboxState> =
                inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
            mem::swap(&mut local_events, &mut guard.events);
            guard.notified = false;
            store_waker(&mut guard.waker, cx.waker());
            (guard.force_close, guard.last_recv_time.take())
        };
        let now: time::Instant = match stamped_now {
            Some(ts) => ts.max(last_now),
            None => time::Instant::now().max(last_now),
        };
        last_now = now;
        let mut owner: H3ConnOwnerGuard<'_> = cell.acquire_owner();
        let mut saw_driver_event: bool = close_requested || stamped_now.is_none();
        {
            let inner: &mut H3ConnInner = owner.get_mut();
            store_waker(&mut inner.endpoint_waker, cx.waker());
            if close_requested {
                handshake_deadline = None;
                if !inner.closed {
                    close_h3_proto_conn(inner, now);
                }
                driver = None;
            }
            for ev in local_events.drain(..) {
                inner.proto.handle_event(ev);
            }
            if let Some(hs_dl) = handshake_deadline
                && now >= hs_dl
            {
                handshake_deadline = None;
                close_h3_proto_conn(inner, now);
            }
            if let Some(t) = next_timeout
                && now >= t
            {
                inner.proto.handle_timeout(now);
            }
            let cur_waker: &Waker = cx.waker();
            while let Some(event) = inner.proto.poll() {
                match event {
                    Event::HandshakeDataReady => {
                        if !proto_alpn_is_h3(&inner.proto) {
                            handshake_deadline = None;
                            inner.closed = true;
                            inner.proto.close(
                                now,
                                VarInt::from_u32(QUIC_CLOSE_CODE),
                                Bytes::from_static(QUIC_CLOSE_REASON),
                            );
                            inner.dirty_transmit = true;
                        }
                    }
                    Event::Connected => {
                        handshake_deadline = None;
                        saw_driver_event = true;
                        driver = Some(spawn_h3_conn_driver(&env, peers, &cell));
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                        saw_driver_event = true;
                        wake_slot_if_external(&mut inner.accept_bi_waker, cur_waker);
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                        saw_driver_event = true;
                        cell.uni_ready.store(true, sync::atomic::Ordering::Relaxed);
                        wake_slot_if_external(&mut inner.accept_uni_waker, cur_waker);
                    }
                    Event::Stream(StreamEvent::Readable { id }) => {
                        saw_driver_event = true;
                        if id.dir() == Dir::Uni {
                            cell.uni_ready.store(true, sync::atomic::Ordering::Relaxed);
                        }
                        wake_blocked_stream(&mut inner.blocked_readers, id, cur_waker);
                    }
                    Event::Stream(StreamEvent::Writable { id })
                    | Event::Stream(StreamEvent::Stopped { id, .. }) => {
                        saw_driver_event = true;
                        wake_blocked_stream(&mut inner.blocked_writers, id, cur_waker);
                    }
                    Event::ConnectionLost { .. } => {
                        handshake_deadline = None;
                        saw_driver_event = true;
                        inner.closed = true;
                        inner.wake_all();
                    }
                    Event::Stream(StreamEvent::Available { .. })
                    | Event::Stream(StreamEvent::Finished { .. })
                    | Event::DatagramReceived
                    | Event::DatagramsUnblocked => {}
                }
            }
        }
        if (saw_driver_event || cell.driver_busy.load(sync::atomic::Ordering::Relaxed))
            && let Some(h3_driver) = driver.as_mut()
            && h3_driver.as_mut().poll(cx).is_ready()
        {
            driver = None;
        }
        let mut drained: bool = false;
        {
            let inner: &mut H3ConnInner = owner.get_mut();
            while let Some(ep_ev) = inner.proto.poll_endpoint_events() {
                if ep_ev.is_drained() {
                    drained = true;
                }
                push_endpoint_event(&ep_inbox, handle, ep_ev);
            }
            inner.dirty_transmit = false;
            flush_conn_transmits(&mut inner.proto, now, &udp, &mut tx_scratch);
            next_timeout = inner.proto.poll_timeout();
        }
        drop(owner);
        if drained || close_requested {
            return Poll::Ready(());
        }
        let earliest: Option<time::Instant> =
            select_next_deadline(next_timeout, handshake_deadline);
        arm_conn_timer(&mut timer, &mut armed_deadline, earliest, now, cx);
        Poll::Pending
    })
    .await;
}

/// Outlined cold path accepting a new QUIC connection and spawning its driver task.
///
/// # Arguments
///
/// - `&mut Endpoint` - Active `quinn-proto` endpoint.
/// - `Incoming` - Incoming QUIC handshake state.
/// - `time::Instant` - Current monotonic timestamp.
/// - `&mut Vec<u8>` - Reusable response buffer for immediate error/retry packets.
/// - `H3NewConnState<'_>` - Shared server env, UDP handle, endpoint inbox, and connection tables.
#[cold]
#[inline(never)]
fn handle_h3_new_connection(
    endpoint: &mut Endpoint,
    incoming: Incoming,
    now: time::Instant,
    response_buf: &mut Vec<u8>,
    state: H3NewConnState<'_>,
) {
    let (env, udp, ep_inbox, connections, conn_tasks): H3NewConnState<'_> = state;
    let remote: SocketAddr = incoming.remote_address();
    response_buf.clear();
    match endpoint.accept(incoming, now, response_buf, None) {
        Ok((ch, proto_conn)) => {
            let inbox: Arc<H3ConnInbox> = Arc::new(H3ConnInbox {
                state: Mutex::new(H3ConnInboxState {
                    events: Vec::with_capacity(16),
                    force_close: false,
                    notified: false,
                    waker: None,
                    last_recv_time: None,
                }),
            });
            insert_endpoint_conn(connections, ch, Arc::clone(&inbox));
            let spawn_args: H3ProtoConnSpawn = H3ProtoConnSpawn {
                env: env.clone(),
                udp: Arc::clone(udp),
                handle: ch,
                peers: StreamPeers {
                    local: udp.local_addr,
                    remote,
                },
                proto: proto_conn,
                inbox,
                ep_inbox: Arc::clone(ep_inbox),
            };
            conn_tasks.retain(|h: &JoinHandle<()>| !h.is_finished());
            conn_tasks.push(spawn(drive_h3_proto_connection(spawn_args)));
        }
        Err(err) => {
            send_optional_udp(udp, err.response.as_ref(), response_buf);
        }
    }
}

/// Extracts the next UDP datagram segment from `data`, taking ownership without atomic refcount
/// splitting when `stride >= data.len()`.
///
/// # Arguments
///
/// - `&mut BytesMut` - Coalesced UDP receive buffer.
/// - `usize` - Segment stride in bytes (at least 1).
///
/// # Returns
///
/// - `BytesMut` - Next datagram slice to feed into the QUIC endpoint.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_udp_datagram_chunk(data: &mut BytesMut, stride: usize) -> BytesMut {
    if stride >= data.len() {
        mem::take(data)
    } else {
        data.split_to(stride)
    }
}

/// Drives a direct `quinn-proto` + `quinn-udp` HTTP/3 endpoint demuxer until `shutdown_receiver` fires.
///
/// Receives batched UDP datagrams (via zero-`cmsg` `recvmsg_x` on macOS when bound to a specific IP)
/// into a rotating `BytesMut` slab ring and dispatches connection events directly to merged
/// per-connection HTTP/3 tasks executing in parallel across all Tokio worker threads.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server state, compiled pipeline, and request limits.
/// - `H3QuicEndpoint` - Bound exclusive UDP socket and `quinn-proto` endpoint.
/// - `Receiver<()>` - Graceful shutdown signal.
pub(crate) async fn drive_h3_proto_endpoint(
    env: ConnectionEnv,
    h3_endpoint: H3QuicEndpoint,
    mut shutdown_receiver: Receiver<()>,
) {
    let H3QuicEndpoint { udp, mut endpoint } = h3_endpoint;
    let gro_segments: usize = udp.udp_state.gro_segments().max(1);
    let max_udp: usize = usize::try_from(endpoint.config().get_max_udp_payload_size())
        .unwrap_or(H3_MAX_UDP_PAYLOAD_CAP);
    let slot_len: usize = max_udp.min(H3_MAX_UDP_PAYLOAD_CAP) * gro_segments;
    let mut recv_buf: Box<[u8]> = vec![0u8; slot_len * H3_UDP_BATCH_SIZE].into_boxed_slice();
    let mut recv_slabs: [BytesMut; H3_RECV_SLAB_COUNT] =
        array::from_fn(|_: usize| BytesMut::with_capacity(H3_RECV_SLAB_CAPACITY));
    let mut recv_slab_idx: usize = 0;
    let mut response_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut connections: Vec<Option<H3EndpointConn>> = Vec::with_capacity(64);
    let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
    let ep_inbox: Arc<H3EndpointInbox> = Arc::new(H3EndpointInbox {
        has_events: AtomicBool::new(false),
        state: Mutex::new(H3EndpointInboxState {
            events: Vec::with_capacity(16),
            waker: None,
        }),
    });
    let mut ep_waker_registered: bool = false;
    #[cfg(target_os = "macos")]
    let fast_macos_recv_ip: Option<IpAddr> =
        (!udp.local_addr.ip().is_unspecified()).then_some(udp.local_addr.ip());
    #[cfg(target_os = "macos")]
    let mut macos_recv_scratch: Option<H3MacosRecvScratch> =
        fast_macos_recv_ip.map(|_: IpAddr| init_macos_recv_scratch(&mut recv_buf, slot_len));
    let mut local_ep_events: Vec<(ConnectionHandle, EndpointEvent)> = Vec::with_capacity(16);
    let mut dirty_conns: Vec<usize> = Vec::with_capacity(H3_UDP_BATCH_SIZE);
    let mut shutdown_fut: Pin<&mut _> = pin!(shutdown_receiver.changed());
    let mut metas: [RecvMeta; H3_UDP_BATCH_SIZE] = [RecvMeta::default(); H3_UDP_BATCH_SIZE];
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        if shutdown_fut.as_mut().poll(cx).is_ready() {
            for entry in connections.iter().flatten() {
                signal_conn_close(&entry.inbox);
            }
            connections.clear();
            return Poll::Ready(());
        }
        if !ep_waker_registered || ep_inbox.has_events.load(sync::atomic::Ordering::Acquire) {
            ep_waker_registered = true;
            let mut guard: MutexGuard<'_, H3EndpointInboxState> = ep_inbox
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            mem::swap(&mut local_ep_events, &mut guard.events);
            ep_inbox
                .has_events
                .store(false, sync::atomic::Ordering::Release);
            store_waker(&mut guard.waker, cx.waker());
        }
        for (ch, ep_ev) in local_ep_events.drain(..) {
            if ep_ev.is_drained() {
                remove_endpoint_conn(&mut connections, ch);
                let _: Option<ConnectionEvent> = endpoint.handle_event(ch, ep_ev);
            } else if let Some(conn_ev) = endpoint.handle_event(ch, ep_ev) {
                push_conn_event_by_handle(&connections, ch, conn_ev);
            }
        }
        match udp.socket.poll_recv_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) | Poll::Pending => return Poll::Pending,
        }
        let now: time::Instant = time::Instant::now();
        let mut total_msgs: usize = 0;
        while total_msgs < H3_RECV_MAX_DATAGRAMS {
            if total_msgs > 0 {
                match udp.socket.poll_recv_ready(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(_)) | Poll::Pending => break,
                }
            }
            let recv_res: io::Result<usize> = udp.socket.try_io(Interest::READABLE, || {
                #[cfg(target_os = "macos")]
                if let (Some(local_ip), Some(scratch)) =
                    (fast_macos_recv_ip, macos_recv_scratch.as_mut())
                {
                    return try_recv_udp_batch_macos(
                        udp.socket.as_raw_fd(),
                        scratch,
                        local_ip,
                        &mut metas,
                    );
                }
                let mut chunks: slice::ChunksMut<'_, u8> = recv_buf.chunks_mut(slot_len);
                let mut iovs: [IoSliceMut<'_>; H3_UDP_BATCH_SIZE] =
                    array::from_fn(|_: usize| IoSliceMut::new(chunks.next().unwrap_or(&mut [])));
                udp.udp_state
                    .recv((&udp.socket).into(), &mut iovs, &mut metas)
            });
            let Ok(msgs) = recv_res else {
                total_msgs += 1;
                continue;
            };
            total_msgs += msgs;
            for (slot_idx, meta) in metas.iter().take(msgs).enumerate() {
                let start: usize = slot_idx * slot_len;
                let mut data: BytesMut = copy_into_recv_slab_ring(
                    &mut recv_slabs,
                    &mut recv_slab_idx,
                    &recv_buf[start..start + meta.len],
                );
                let stride: usize = meta.stride.max(1);
                while !data.is_empty() {
                    let pkt: BytesMut = take_udp_datagram_chunk(&mut data, stride);
                    response_buf.clear();
                    match endpoint.handle(
                        now,
                        meta.addr,
                        meta.dst_ip,
                        meta.ecn.map(proto_ecn),
                        pkt,
                        &mut response_buf,
                    ) {
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            handle_h3_new_connection(
                                &mut endpoint,
                                incoming,
                                now,
                                &mut response_buf,
                                (&env, &udp, &ep_inbox, &mut connections, &mut conn_tasks),
                            );
                        }
                        Some(DatagramEvent::ConnectionEvent(ch, conn_ev)) => {
                            stage_conn_event(&mut connections, &mut dirty_conns, ch, conn_ev);
                        }
                        Some(DatagramEvent::Response(tx)) => {
                            send_optional_udp(&udp, Some(&tx), &response_buf);
                        }
                        None => {}
                    }
                }
            }
            flush_staged_conn_events(&mut connections, &mut dirty_conns, now);
        }
        if total_msgs >= H3_RECV_MAX_DATAGRAMS {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await;
    for task in conn_tasks {
        let _: Result<(), JoinError> = task.await;
    }
}
