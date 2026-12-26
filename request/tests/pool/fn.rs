use super::*;

#[test]
fn test_pool_key_matching_with_proxies_and_all_mismatch_fields() {
    let pool: StripedH1Pool<usize> = StripedH1Pool::new();
    let http_proxy: Proxy = Proxy::http("proxy.test", 8080).auth("u1", "p1");
    let https_proxy: Proxy = Proxy::https("proxy.test", 8080).auth("u1", "p1");
    let socks_proxy: Proxy = Proxy::socks5("proxy.test", 8080).auth("u1", "p1");
    let diff_port_proxy: Proxy = Proxy::http("proxy.test", 8081).auth("u1", "p1");
    let diff_host_proxy: Proxy = Proxy::http("other.test", 8080).auth("u1", "p1");
    let diff_user_proxy: Proxy = Proxy::http("proxy.test", 8080).auth("u2", "p1");
    let diff_pass_proxy: Proxy = Proxy::http("proxy.test", 8080).auth("u1", "p2");
    let base: PoolLookup<'_> = PoolLookup {
        is_https: false,
        host: "api.test",
        port: 80,
        proxy: Some(&http_proxy),
        root_fp: 11,
        sync_timeout_ms: 500,
    };
    pool.put(base, 1);
    assert!(
        pool.take(PoolLookup {
            is_https: true,
            ..base
        })
        .is_none()
    );
    assert!(pool.take(PoolLookup { port: 81, ..base }).is_none());
    assert!(
        pool.take(PoolLookup {
            root_fp: 12,
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            sync_timeout_ms: 501,
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            host: "other.test",
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: None,
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&https_proxy),
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&socks_proxy),
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&diff_port_proxy),
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&diff_host_proxy),
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&diff_user_proxy),
            ..base
        })
        .is_none()
    );
    assert!(
        pool.take(PoolLookup {
            proxy: Some(&diff_pass_proxy),
            ..base
        })
        .is_none()
    );
    assert_eq!(pool.take(base), Some(1));
    let https_lookup: PoolLookup<'_> = PoolLookup {
        proxy: Some(&https_proxy),
        ..base
    };
    let socks_lookup: PoolLookup<'_> = PoolLookup {
        proxy: Some(&socks_proxy),
        ..base
    };
    let direct_lookup: PoolLookup<'_> = PoolLookup {
        proxy: None,
        ..base
    };
    pool.put(https_lookup, 2);
    pool.put(socks_lookup, 3);
    pool.put(direct_lookup, 4);
    assert_eq!(pool.take(https_lookup), Some(2));
    assert_eq!(pool.take(socks_lookup), Some(3));
    assert_eq!(pool.take(direct_lookup), Some(4));
}

#[test]
fn test_striped_h1_pool_caps_eviction_cross_stripe_and_contention() {
    let pool: StripedH1Pool<usize> = StripedH1Pool::new();
    let pref: usize = WORKER_H1_STRIPE.with(|idx: &usize| *idx);
    let base: PoolLookup<'_> = PoolLookup {
        is_https: false,
        host: "same.test",
        port: 9001,
        proxy: None,
        root_fp: 0,
        sync_timeout_ms: 0,
    };
    assert!(pool.take(base).is_none());
    pool.non_empty_mask
        .fetch_or(1u64 << pref, Ordering::Release);
    assert!(pool.take(base).is_none());
    assert_eq!(
        pool.non_empty_mask.load(Ordering::Acquire) & (1u64 << pref),
        0
    );
    pool.put(base, 10);
    pool.put(base, 20);
    assert!(pool.contains_port(9001));
    assert!(!pool.contains_port(9999));
    assert_eq!(pool.take(base), Some(20));
    assert_eq!(pool.take(base), Some(10));
    assert!(!pool.contains_port(9001));
    let other_idx: usize = (pref + 1) & (H1_POOL_STRIPES - 1);
    {
        let mut guard: MutexGuard<'_, H1PoolStripe<usize>> =
            pool.stripes[other_idx].lock.lock().unwrap();
        let mut q: VecDeque<PooledConn<usize>> = VecDeque::new();
        q.push_back(PooledConn {
            stream: 77,
            idle_since: Instant::now(),
        });
        guard.entries.push((
            make_pool_key(false, "other-stripe.test", 9002, None, 0, 0),
            q,
        ));
        guard.total = 1;
        pool.non_empty_mask
            .fetch_or(1u64 << other_idx, Ordering::Release);
    }
    assert!(pool.take(base).is_none());
    let other_lookup: PoolLookup<'_> = PoolLookup {
        host: "other-stripe.test",
        port: 9002,
        ..base
    };
    assert_eq!(pool.take(other_lookup), Some(77));
    let per_host_pool: StripedH1Pool<usize> = StripedH1Pool::new();
    let expired_time: Instant = Instant::now() - Duration::from_secs(POOL_IDLE_TTL_SECS + 10);
    {
        let mut guard: MutexGuard<'_, H1PoolStripe<usize>> =
            per_host_pool.stripes[pref].lock.lock().unwrap();
        let mut q: VecDeque<PooledConn<usize>> = VecDeque::new();
        q.push_back(PooledConn {
            stream: 0,
            idle_since: expired_time,
        });
        for idx in 1..POOL_MAX_IDLE_PER_STRIPE_HOST {
            q.push_back(PooledConn {
                stream: idx,
                idle_since: Instant::now(),
            });
        }
        guard
            .entries
            .push((make_pool_key(false, "same.test", 9001, None, 0, 0), q));
        guard.total = POOL_MAX_IDLE_PER_STRIPE_HOST;
        per_host_pool
            .non_empty_mask
            .fetch_or(1u64 << pref, Ordering::Release);
    }
    per_host_pool.put(base, 100);
    per_host_pool.put(base, 101);
    assert_eq!(per_host_pool.take(base), Some(100));
    let stripe_cap_pool: StripedH1Pool<usize> = StripedH1Pool::new();
    for host_idx in 0..4usize {
        let host: String = format!("cap-{host_idx}.test");
        for item_idx in 0..POOL_MAX_IDLE_PER_STRIPE_HOST {
            stripe_cap_pool.put(
                PoolLookup {
                    host: &host,
                    port: 9100 + (host_idx as u16),
                    ..base
                },
                item_idx,
            );
        }
    }
    stripe_cap_pool.put(
        PoolLookup {
            host: "overflow.test",
            port: 9199,
            ..base
        },
        999,
    );
    assert!(!stripe_cap_pool.contains_port(9199));
    let evict_pool: StripedH1Pool<usize> = StripedH1Pool::new();
    {
        let mut guard: MutexGuard<'_, H1PoolStripe<usize>> =
            evict_pool.stripes[pref].lock.lock().unwrap();
        let mut expired_q: VecDeque<PooledConn<usize>> = VecDeque::new();
        expired_q.push_back(PooledConn {
            stream: 0,
            idle_since: expired_time,
        });
        guard.entries.push((
            make_pool_key(false, "old.test", 9200, None, 0, 0),
            expired_q,
        ));
        let mut fresh_q: VecDeque<PooledConn<usize>> = VecDeque::new();
        for idx in 1..POOL_MAX_IDLE_PER_STRIPE {
            fresh_q.push_back(PooledConn {
                stream: idx,
                idle_since: Instant::now(),
            });
        }
        guard.entries.push((
            make_pool_key(false, "fresh.test", 9201, None, 0, 0),
            fresh_q,
        ));
        guard.total = POOL_MAX_IDLE_PER_STRIPE;
        evict_pool
            .non_empty_mask
            .fetch_or(1u64 << pref, Ordering::Release);
    }
    evict_pool.put(
        PoolLookup {
            host: "new.test",
            port: 9202,
            ..base
        },
        555,
    );
    assert!(!evict_pool.contains_port(9200));
    assert!(evict_pool.contains_port(9202));
    let contended: Arc<StripedH1Pool<usize>> = Arc::new(StripedH1Pool::new());
    let mut all_guards: Vec<MutexGuard<'_, H1PoolStripe<usize>>> =
        Vec::with_capacity(H1_POOL_STRIPES);
    for stripe in &contended.stripes {
        all_guards.push(stripe.lock.lock().unwrap());
    }
    let contended_worker: Arc<StripedH1Pool<usize>> = Arc::clone(&contended);
    let worker: thread::JoinHandle<()> = thread::spawn(move || {
        contended_worker.put(
            PoolLookup {
                is_https: false,
                host: "contended.test",
                port: 9300,
                proxy: None,
                root_fp: 0,
                sync_timeout_ms: 0,
            },
            888,
        );
    });
    thread::sleep(Duration::from_millis(15));
    drop(all_guards);
    worker.join().unwrap();
    assert_eq!(
        contended.take(PoolLookup {
            host: "contended.test",
            port: 9300,
            ..base
        }),
        Some(888)
    );
    let exp_take_pool: StripedH1Pool<usize> = StripedH1Pool::new();
    {
        let mut guard: MutexGuard<'_, H1PoolStripe<usize>> =
            exp_take_pool.stripes[pref].lock.lock().unwrap();
        let mut q: VecDeque<PooledConn<usize>> = VecDeque::new();
        q.push_back(PooledConn {
            stream: 501,
            idle_since: Instant::now(),
        });
        q.push_back(PooledConn {
            stream: 502,
            idle_since: expired_time,
        });
        guard
            .entries
            .push((make_pool_key(false, "exp-take.test", 9310, None, 0, 0), q));
        guard.total = 2;
        exp_take_pool
            .non_empty_mask
            .fetch_or(1u64 << pref, Ordering::Release);
    }
    assert_eq!(
        exp_take_pool.take(PoolLookup {
            host: "exp-take.test",
            port: 9310,
            ..base
        }),
        Some(501)
    );
    let contended_take: Arc<StripedH1Pool<usize>> = Arc::new(StripedH1Pool::new());
    let worker_pref: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(usize::MAX));
    let locks_held: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let ct_worker: Arc<StripedH1Pool<usize>> = Arc::clone(&contended_take);
    let wp_worker: Arc<AtomicUsize> = Arc::clone(&worker_pref);
    let lh_worker: Arc<AtomicUsize> = Arc::clone(&locks_held);
    let take_worker: thread::JoinHandle<(Option<usize>, Option<usize>)> =
        thread::spawn(move || {
            let wp: usize = WORKER_H1_STRIPE.with(|idx: &usize| *idx);
            let wo: usize = (wp + 1) & (H1_POOL_STRIPES - 1);
            {
                let mut g1: MutexGuard<'_, H1PoolStripe<usize>> =
                    ct_worker.stripes[wp].lock.lock().unwrap();
                let mut q1: VecDeque<PooledConn<usize>> = VecDeque::new();
                q1.push_back(PooledConn {
                    stream: 901,
                    idle_since: Instant::now(),
                });
                g1.entries
                    .push((make_pool_key(false, "busy-miss.test", 9302, None, 0, 0), q1));
                g1.total = 1;
                ct_worker
                    .non_empty_mask
                    .fetch_or(1u64 << wp, Ordering::Release);
            }
            {
                let mut g2: MutexGuard<'_, H1PoolStripe<usize>> =
                    ct_worker.stripes[wo].lock.lock().unwrap();
                let mut q2: VecDeque<PooledConn<usize>> = VecDeque::new();
                q2.push_back(PooledConn {
                    stream: 902,
                    idle_since: Instant::now(),
                });
                g2.entries
                    .push((make_pool_key(false, "busy-hit.test", 9301, None, 0, 0), q2));
                g2.total = 1;
                ct_worker
                    .non_empty_mask
                    .fetch_or(1u64 << wo, Ordering::Release);
            }
            wp_worker.store(wp, Ordering::Release);
            while lh_worker.load(Ordering::Acquire) == 0 {
                thread::yield_now();
            }
            let hit: Option<usize> = ct_worker.take(PoolLookup {
                is_https: false,
                host: "busy-hit.test",
                port: 9301,
                proxy: None,
                root_fp: 0,
                sync_timeout_ms: 0,
            });
            while lh_worker.load(Ordering::Acquire) == 1 {
                thread::yield_now();
            }
            let miss: Option<usize> = ct_worker.take(PoolLookup {
                is_https: false,
                host: "busy-none.test",
                port: 9399,
                proxy: None,
                root_fp: 0,
                sync_timeout_ms: 0,
            });
            (hit, miss)
        });
    while worker_pref.load(Ordering::Acquire) == usize::MAX {
        thread::yield_now();
    }
    let wp: usize = worker_pref.load(Ordering::Acquire);
    let wo: usize = (wp + 1) & (H1_POOL_STRIPES - 1);
    {
        let g1: MutexGuard<'_, H1PoolStripe<usize>> =
            contended_take.stripes[wp].lock.lock().unwrap();
        let g2: MutexGuard<'_, H1PoolStripe<usize>> =
            contended_take.stripes[wo].lock.lock().unwrap();
        locks_held.store(1, Ordering::Release);
        thread::sleep(Duration::from_millis(20));
        drop(g2);
        drop(g1);
    }
    thread::sleep(Duration::from_millis(10));
    {
        let g1: MutexGuard<'_, H1PoolStripe<usize>> =
            contended_take.stripes[wp].lock.lock().unwrap();
        locks_held.store(2, Ordering::Release);
        thread::sleep(Duration::from_millis(20));
        drop(g1);
    }
    assert_eq!(take_worker.join().unwrap(), (Some(902), None));
}

#[test]
fn test_client_buffer_pool_growth_and_capacity_bounds() {
    let mut drained: Vec<Vec<u8>> = Vec::new();
    for _ in 0..(CLIENT_MAX_POOLED_BUFFERS + 2) {
        drained.push(take_client_buffer(16));
    }
    drop(drained);
    return_client_buffer(Vec::new());
    return_client_buffer(Vec::with_capacity(CLIENT_MAX_POOLED_BUFFER_CAP + 1));
    return_client_buffer(Vec::with_capacity(16));
    let grown: Vec<u8> = take_client_buffer(512);
    assert!(grown.capacity() >= 512);
    for _ in 0..(CLIENT_MAX_POOLED_BUFFERS + 3) {
        return_client_buffer(Vec::with_capacity(64));
    }
    for _ in 0..CLIENT_MAX_POOLED_BUFFERS {
        let buf: Vec<u8> = take_client_buffer(64);
        assert!(buf.capacity() >= 64);
    }
}

#[tokio::test]
async fn test_h2_pool_replace_invalidation_local_cache_cap_and_eviction() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire_many(1024).await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut conn) = h2::server::handshake(tcp).await else {
            return;
        };
        while conn.accept().await.is_some() {}
    });
    let tcp: http_type::tokio::net::TcpStream = http_type::tokio::net::TcpStream::connect(addr)
        .await
        .unwrap();
    let (sender, conn): (SendRequest<Bytes>, _) = Builder::new().handshake(tcp).await.unwrap();
    let driver: JoinHandle<()> = spawn(async move {
        let _: Result<(), h2::Error> = conn.await;
    });
    let key1: PoolLookup<'_> = PoolLookup {
        is_https: false,
        host: "h2-pool-unit.invalid",
        port: 41_001,
        proxy: None,
        root_fp: 0,
        sync_timeout_ms: 0,
    };
    remove_h2_sender(key1);
    put_h2_sender(key1, sender.clone());
    assert!(get_h2_sender(key1).is_some());
    put_h2_sender(key1, sender.clone());
    assert!(get_h2_sender(key1).is_some());
    remove_h2_sender(key1);
    assert!(get_h2_sender(key1).is_none());
    let local_count: usize = H2_LOCAL_CACHE_MAX_ENTRIES + 2;
    for idx in 0..local_count {
        let lookup: PoolLookup<'_> = PoolLookup {
            is_https: false,
            host: "h2-local-cap.invalid",
            port: 42_000 + (idx as u16),
            proxy: None,
            root_fp: 0,
            sync_timeout_ms: 0,
        };
        put_h2_sender(lookup, sender.clone());
        assert!(get_h2_sender(lookup).is_some());
    }
    for idx in 0..local_count {
        let lookup: PoolLookup<'_> = PoolLookup {
            is_https: false,
            host: "h2-local-cap.invalid",
            port: 42_000 + (idx as u16),
            proxy: None,
            root_fp: 0,
            sync_timeout_ms: 0,
        };
        remove_h2_sender(lookup);
    }
    let total_count: usize = POOL_MAX_IDLE_TOTAL + 2;
    for idx in 0..total_count {
        let lookup: PoolLookup<'_> = PoolLookup {
            is_https: false,
            host: "h2-total-cap.invalid",
            port: 45_000 + ((idx % 10_000) as u16),
            proxy: None,
            root_fp: (idx as u64) + 1,
            sync_timeout_ms: 0,
        };
        put_h2_sender(lookup, sender.clone());
    }
    for idx in 0..total_count {
        let lookup: PoolLookup<'_> = PoolLookup {
            is_https: false,
            host: "h2-total-cap.invalid",
            port: 45_000 + ((idx % 10_000) as u16),
            proxy: None,
            root_fp: (idx as u64) + 1,
            sync_timeout_ms: 0,
        };
        remove_h2_sender(lookup);
    }
    drop(sender);
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn test_proxy_tunnel_and_transport_read_write_flush_shutdown() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        for _ in 0..3usize {
            let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
                listener.accept().await.unwrap();
            let mut buf: [u8; 32] = [0u8; 32];
            let n: usize = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            let _: Result<(), io::Error> = stream.shutdown().await;
        }
    });
    let tcp1: http_type::tokio::net::TcpStream = http_type::tokio::net::TcpStream::connect(addr)
        .await
        .unwrap();
    let mut async_tcp: AsyncClientTransport = AsyncClientTransport::Tcp(tcp1);
    async_tcp.write_all(b"ping").await.unwrap();
    async_tcp.flush().await.unwrap();
    async_tcp.shutdown().await.unwrap();
    let mut out1: [u8; 4] = [0u8; 4];
    async_tcp.read_exact(&mut out1).await.unwrap();
    assert_eq!(&out1, b"ping");
    let tcp2: http_type::tokio::net::TcpStream = http_type::tokio::net::TcpStream::connect(addr)
        .await
        .unwrap();
    let tunnel: ProxyTunnelStream = ProxyTunnelStream::new(Box::new(tcp2), b"pre-".to_vec());
    let mut async_proxy: AsyncClientTransport = AsyncClientTransport::Proxy(Box::new(tunnel));
    async_proxy.write_all(b"tail").await.unwrap();
    async_proxy.flush().await.unwrap();
    async_proxy.shutdown().await.unwrap();
    let mut p1: [u8; 2] = [0u8; 2];
    async_proxy.read_exact(&mut p1).await.unwrap();
    assert_eq!(&p1, b"pr");
    let mut p2: [u8; 2] = [0u8; 2];
    async_proxy.read_exact(&mut p2).await.unwrap();
    assert_eq!(&p2, b"e-");
    let mut p3: [u8; 4] = [0u8; 4];
    async_proxy.read_exact(&mut p3).await.unwrap();
    assert_eq!(&p3, b"tail");
    let sync_result: Vec<u8> = http_type::tokio::task::spawn_blocking(move || {
        let tcp3: TcpStream = TcpStream::connect(addr).unwrap();
        let sync_tunnel: SyncProxyTunnelStream =
            SyncProxyTunnelStream::new(Box::new(tcp3), b"hi-".to_vec());
        let mut sync_proxy: SyncClientTransport = SyncClientTransport::Proxy(Box::new(sync_tunnel));
        sync_proxy.set_read_timeout(Some(Duration::from_secs(1)));
        sync_proxy.write_all(b"sync").unwrap();
        sync_proxy.flush().unwrap();
        let mut collected: Vec<u8> = Vec::new();
        let mut small: [u8; 2] = [0u8; 2];
        let n1: usize = sync_proxy.read(&mut small).unwrap();
        collected.extend_from_slice(&small[..n1]);
        let n2: usize = sync_proxy.read(&mut small).unwrap();
        collected.extend_from_slice(&small[..n2]);
        let mut rest: [u8; 4] = [0u8; 4];
        sync_proxy.read_exact(&mut rest).unwrap();
        collected.extend_from_slice(&rest);
        collected
    })
    .await
    .unwrap();
    assert_eq!(sync_result, b"hi-sync");
    server.await.unwrap();
}

#[test]
fn test_simd_header_value_validation_and_h2_shard_hashing() {
    let shard_a: usize = h2_pool_shard_idx(true, "Api.Example.COM", 443);
    let shard_b: usize = h2_pool_shard_idx(true, "api.example.com", 443);
    assert_eq!(shard_a, shard_b);
    assert!(shard_a < H2_POOL_SHARDS);
    assert_eq!(
        validate_header_value_ascii(b"application/json; charset=utf-8; boundary=0123456789abcdef"),
        Some(true)
    );
    assert_eq!(
        validate_header_value_ascii(b"01234567\t89abcdef-tail"),
        Some(true)
    );
    assert_eq!(
        validate_header_value_ascii(b"0123456789abcde\xc3\xa9-tail"),
        Some(false)
    );
    assert_eq!(validate_header_value_ascii(b"0123456789abcdef\x00"), None);
    assert_eq!(validate_header_value_ascii(b"0123456\x0d89abcdef"), None);
    assert_eq!(validate_header_value_ascii(b"0123456\x7f89abcdef"), None);
    assert_eq!(validate_header_value_ascii(b"short\tval"), Some(true));
    assert_eq!(validate_header_value_ascii(b"short\xc3\xa9"), Some(false));
    assert_eq!(validate_header_value_ascii(b"bad\x0a"), None);
}
