use super::*;

#[tokio::test]
async fn test_mq_consumer_groups_ack_nack_dlq_and_backpressure() {
    let mut cfg: MqConfig = MqConfig::default();
    cfg.set_max_queue_len(2)
        .set_default_max_retries(2)
        .set_visibility_timeout_ms(50);
    let broker: InMemoryBroker = InMemoryBroker::new(cfg);
    broker.subscribe_group("orders", "billing").await.unwrap();
    broker.subscribe_group("orders", "analytics").await.unwrap();
    let msg1: MqMessage = MqMessage::new("orders", b"order-1".to_vec())
        .with_key("k1")
        .with_header("trace", "t1");
    let msg2: MqMessage = MqMessage::new("orders", b"order-2".to_vec());
    let msg3: MqMessage = MqMessage::new("orders", b"order-3".to_vec());
    let id1: u64 = broker.publish(msg1).await.unwrap();
    let id2: u64 = broker.publish(msg2).await.unwrap();
    assert_eq!(id2, id1 + 1);
    assert_eq!(broker.publish(msg3).await, Err(MqError::QueueFull));
    let d1: MqDelivery = broker.consume("orders", "billing").await.unwrap().unwrap();
    assert_eq!(d1.get_message().get_payload().as_slice(), b"order-1");
    assert_eq!(d1.get_message().get_attempts(), 1u32);
    broker.ack(d1.get_receipt_id()).await.unwrap();
    assert_eq!(
        broker.ack(d1.get_receipt_id()).await,
        Err(MqError::UnknownDelivery)
    );
    let d2: MqDelivery = broker.consume("orders", "billing").await.unwrap().unwrap();
    broker.nack(d2.get_receipt_id(), true).await.unwrap();
    let d2_retry: MqDelivery = broker.consume("orders", "billing").await.unwrap().unwrap();
    assert_eq!(d2_retry.get_message().get_attempts(), 2u32);
    broker.nack(d2_retry.get_receipt_id(), true).await.unwrap();
    let dlq: Vec<MqMessage> = broker.drain_dlq("orders");
    assert_eq!(dlq.len(), 1usize);
    assert_eq!(dlq[0].get_payload().as_slice(), b"order-2");
    let a1: MqDelivery = broker
        .consume("orders", "analytics")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a1.get_message().get_payload().as_slice(), b"order-1");
    tokio::time::sleep(Duration::from_millis(70)).await;
    let redelivered: MqDelivery = broker
        .consume("orders", "analytics")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        redelivered.get_message().get_payload().as_slice(),
        b"order-1"
    );
    assert_eq!(redelivered.get_message().get_attempts(), 2u32);
    broker.ack(redelivered.get_receipt_id()).await.unwrap();
    let stats: MqStats = broker.stats("orders", "billing").await.unwrap();
    assert_eq!(stats.get_published_total(), 2u64);
    assert_eq!(stats.get_acked_total(), 1u64);
}

#[tokio::test]
async fn test_mq_ttl_expiration_drops_stale_messages() {
    let broker: InMemoryBroker = InMemoryBroker::default();
    let mut expired: MqMessage = MqMessage::new("events", b"old".to_vec());
    expired.set_expires_at_ms(Some(1));
    assert_eq!(broker.publish(expired).await, Err(MqError::MessageExpired));
    let short_ttl: MqMessage = MqMessage::new("events", b"ephemeral".to_vec()).with_ttl_ms(20);
    let _: u64 = broker.publish(short_ttl).await.unwrap();
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(
        broker
            .consume("events", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_mq_head_of_line_pinned_receipt_compacts_deadlines_and_reclaims() {
    let mut cfg: MqConfig = MqConfig::default();
    cfg.set_max_queue_len(512).set_visibility_timeout_ms(60);
    let broker: InMemoryBroker = InMemoryBroker::new(cfg);
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"hold-fast".to_vec()))
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"hold-map".to_vec()))
        .await
        .unwrap();
    let big_payload: Vec<u8> = vec![b'B'; 64];
    let _: u64 = broker
        .publish(MqMessage::new("pinned", big_payload.clone()))
        .await
        .unwrap();
    let held_fast: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let held_map: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let big_deliv: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.nack(big_deliv.get_receipt_id(), true).await.unwrap();
    let big_requeued: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(big_requeued.get_message().get_payload(), &big_payload);
    broker.ack(big_requeued.get_receipt_id()).await.unwrap();
    for idx in 0..200usize {
        let _: u64 = broker
            .publish(MqMessage::new("pinned", format!("m-{idx}").into_bytes()))
            .await
            .unwrap();
        let delivery: MqDelivery = broker
            .consume("pinned", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        broker.ack(delivery.get_receipt_id()).await.unwrap();
    }
    let stats_mid: MqStats = broker.stats("pinned", DEFAULT_MQ_GROUP).await.unwrap();
    assert_eq!(stats_mid.get_in_flight(), 2usize);
    assert_eq!(stats_mid.get_acked_total(), 201u64);
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"stale-front".to_vec()))
        .await
        .unwrap();
    let stale_deliv: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.ack(stale_deliv.get_receipt_id()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let r1: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let r2: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let mut reclaimed_payloads: Vec<Vec<u8>> = vec![
        r1.get_message().get_payload().clone(),
        r2.get_message().get_payload().clone(),
    ];
    reclaimed_payloads.sort();
    assert_eq!(
        reclaimed_payloads,
        vec![b"hold-fast".to_vec(), b"hold-map".to_vec()]
    );
    assert_eq!(
        broker.ack(held_fast.get_receipt_id()).await,
        Err(MqError::UnknownDelivery)
    );
    assert_eq!(
        broker.ack(held_map.get_receipt_id()).await,
        Err(MqError::UnknownDelivery)
    );
    broker.ack(r1.get_receipt_id()).await.unwrap();
    broker.ack(r2.get_receipt_id()).await.unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"front-a".to_vec()))
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"front-b".to_vec()))
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("pinned", b"front-c".to_vec()))
        .await
        .unwrap();
    let d_fast: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let d_map1: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let d_map2: MqDelivery = broker
        .consume("pinned", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.ack(d_map1.get_receipt_id()).await.unwrap();
    broker.ack(d_map2.get_receipt_id()).await.unwrap();
    broker.ack(d_fast.get_receipt_id()).await.unwrap();
}

#[tokio::test]
async fn test_mq_config_errors_single_group_reclaim_dlq_overflow_and_trait() {
    let errors: [MqError; 5] = [
        MqError::QueueFull,
        MqError::UnknownDelivery,
        MqError::BrokerClosed,
        MqError::MessageExpired,
        MqError::Backend("disk".to_owned()),
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
    let cfg: MqConfig = MqConfig::default()
        .with_max_queue_len(2)
        .with_visibility_timeout_ms(30)
        .with_default_max_retries(1)
        .with_dlq_suffix(".dead");
    let broker: InMemoryBroker = InMemoryBroker::new(cfg.clone());
    assert_eq!(broker.get_config(), &cfg);
    assert_eq!(broker.dlq_name("jobs"), "jobs.dead");
    assert_eq!(broker.dlq_len("missing"), 0);
    assert!(broker.drain_dlq("missing").is_empty());
    assert!(broker.consume("missing", "g").await.unwrap().is_none());
    assert_eq!(
        broker.stats("missing", "g").await.unwrap(),
        MqStats::default()
    );
    let _: u64 = broker
        .publish(
            MqMessage::new("single_def", b"a".to_vec())
                .with_header("h", "v")
                .with_max_retries(2)
                .with_ttl_ms(60_000),
        )
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("single_def", b"b".to_vec()).with_max_retries(2))
        .await
        .unwrap();
    assert_eq!(
        broker
            .publish(MqMessage::new("single_def", b"c".to_vec()))
            .await,
        Err(MqError::QueueFull)
    );
    assert!(
        broker
            .consume("single_def", "unknown_g")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        broker
            .stats("single_def", "unknown_g")
            .await
            .unwrap()
            .get_queued(),
        0
    );
    let d_a: MqDelivery = broker
        .consume("single_def", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let d_b: MqDelivery = broker
        .consume("single_def", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.ack(d_a.get_receipt_id()).await.unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("single_def", b"c".to_vec()).with_max_retries(2))
        .await
        .unwrap();
    let d_c: MqDelivery = broker
        .consume("single_def", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.nack(d_b.get_receipt_id(), true).await.unwrap();
    broker.nack(d_c.get_receipt_id(), false).await.unwrap();
    assert_eq!(
        broker.nack(d_c.get_receipt_id(), true).await,
        Err(MqError::UnknownDelivery)
    );
    assert_eq!(broker.dlq_len("single_def"), 1);
    let _: Vec<MqMessage> = broker.drain_dlq("single_def");
    let d_b_again: MqDelivery = broker
        .consume("single_def", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    broker.ack(d_b_again.get_receipt_id()).await.unwrap();
    broker.subscribe_group("solo", "g1").await.unwrap();
    broker.subscribe_group("solo", "g1").await.unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"s1".to_vec()).with_header("k", "v"))
        .await
        .unwrap();
    let solo_d: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    assert!(
        broker
            .consume("solo", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .is_none()
    );
    tokio::time::sleep(Duration::from_millis(45)).await;
    let solo_stats: MqStats = broker.stats("solo", "g1").await.unwrap();
    assert_eq!(solo_stats.get_dead_lettered(), 1);
    assert_eq!(
        broker.ack(solo_d.get_receipt_id()).await,
        Err(MqError::UnknownDelivery)
    );
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"live_nack".to_vec()).with_ttl_ms(60_000))
        .await
        .unwrap();
    let live_nack_d: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    broker
        .nack(live_nack_d.get_receipt_id(), false)
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"exp_nack".to_vec()).with_ttl_ms(20))
        .await
        .unwrap();
    let exp_nack_d: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(35)).await;
    broker
        .nack(exp_nack_d.get_receipt_id(), true)
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"exp_reclaim".to_vec()).with_ttl_ms(15))
        .await
        .unwrap();
    let _: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(45)).await;
    assert!(broker.consume("solo", "g1").await.unwrap().is_none());
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"live_ttl".to_vec()).with_ttl_ms(60_000))
        .await
        .unwrap();
    let live_d: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(45)).await;
    let _: MqStats = broker.stats("solo", "g1").await.unwrap();
    assert_eq!(
        broker.nack(live_d.get_receipt_id(), false).await,
        Err(MqError::UnknownDelivery)
    );
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"m1".to_vec()))
        .await
        .unwrap();
    let m1: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(18)).await;
    let _: u64 = broker
        .publish(MqMessage::new("solo", b"m2".to_vec()))
        .await
        .unwrap();
    let m2: MqDelivery = broker.consume("solo", "g1").await.unwrap().unwrap();
    broker.ack(m2.get_receipt_id()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(16)).await;
    let _: MqStats = broker.stats("solo", "g1").await.unwrap();
    let _: MqStats = broker.stats("solo", "g1").await.unwrap();
    assert_eq!(
        broker.ack(m1.get_receipt_id()).await,
        Err(MqError::UnknownDelivery)
    );
    for g in 0..9usize {
        broker
            .subscribe_group("many_groups", &format!("grp-{g}"))
            .await
            .unwrap();
    }
    let _: u64 = broker
        .publish(MqMessage::new("many_groups", b"fan".to_vec()))
        .await
        .unwrap();
    let g8_d: MqDelivery = broker
        .consume("many_groups", "grp-8")
        .await
        .unwrap()
        .unwrap();
    broker.ack(g8_d.get_receipt_id()).await.unwrap();
    let dyn_broker: &dyn MessageBroker = &broker;
    dyn_broker.subscribe_group("trait_t", "tg").await.unwrap();
    let _: u64 = dyn_broker
        .publish(MqMessage::new("trait_t", b"tv".to_vec()))
        .await
        .unwrap();
    let td: MqDelivery = dyn_broker.consume("trait_t", "tg").await.unwrap().unwrap();
    dyn_broker.nack(td.get_receipt_id(), false).await.unwrap();
    let _: u64 = dyn_broker
        .publish(MqMessage::new("trait_t", b"tv2".to_vec()))
        .await
        .unwrap();
    let td2: MqDelivery = dyn_broker.consume("trait_t", "tg").await.unwrap().unwrap();
    dyn_broker.ack(td2.get_receipt_id()).await.unwrap();
    let _: MqStats = dyn_broker.stats("trait_t", "tg").await.unwrap();
    let fast_miss: u64 = encode_receipt_id(999, 1);
    assert_eq!(broker.ack(fast_miss).await, Err(MqError::UnknownDelivery));
    assert_eq!(
        broker.nack(fast_miss, true).await,
        Err(MqError::UnknownDelivery)
    );
    let overflow_miss: u64 = encode_receipt_id(2000, 1);
    assert_eq!(
        broker.ack(overflow_miss).await,
        Err(MqError::UnknownDelivery)
    );
    assert_eq!(
        broker.nack(overflow_miss, true).await,
        Err(MqError::UnknownDelivery)
    );
    let overflow_broker: InMemoryBroker = InMemoryBroker::default();
    overflow_broker
        .inner
        .next_topic_id
        .store((MQ_FAST_TOPIC_SLOTS + 1) as u32, Ordering::Relaxed);
    let _: u64 = overflow_broker
        .publish(MqMessage::new("ov_hi", b"hi".to_vec()))
        .await
        .unwrap();
    overflow_broker
        .inner
        .next_topic_id
        .store(MQ_FAST_TOPIC_SLOTS as u32, Ordering::Relaxed);
    let _: u64 = overflow_broker
        .publish(MqMessage::new("ov_lo", b"lo".to_vec()))
        .await
        .unwrap();
    let ov_d1: MqDelivery = overflow_broker
        .consume("ov_hi", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    overflow_broker.ack(ov_d1.get_receipt_id()).await.unwrap();
    let ov_d2: MqDelivery = overflow_broker
        .consume("ov_lo", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    overflow_broker
        .nack(ov_d2.get_receipt_id(), false)
        .await
        .unwrap();
    let ov_clone: InMemoryBroker = overflow_broker.clone();
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _w: RwLockWriteGuard<'_, Vec<Option<Arc<TopicBroker>>>> =
            ov_clone.inner.overflow_topics.write().unwrap();
        panic!("poison overflow topics");
    })
    .join();
    overflow_broker
        .inner
        .next_topic_id
        .store((MQ_FAST_TOPIC_SLOTS + 2) as u32, Ordering::Relaxed);
    let _: u64 = overflow_broker
        .publish(MqMessage::new("ov_poison", b"p".to_vec()))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_mq_plugin_singleton_and_poisoned_locks() {
    assert!(MqPlugin::get().is_none());
    let slot_a: OnceLock<MqPlugin> = OnceLock::new();
    let p_a: &MqPlugin = MqPlugin::init_in(&slot_a, MqConfig::default());
    assert!(p_a.get_custom_broker().is_none());
    let slot_b: OnceLock<MqPlugin> = OnceLock::new();
    let custom: Arc<dyn MessageBroker> = Arc::new(InMemoryBroker::default());
    let p_b: &MqPlugin = MqPlugin::init_with_broker_in(&slot_b, MqConfig::default(), custom);
    assert!(p_b.get_custom_broker().is_some());
    let global: &'static MqPlugin = MqPlugin::init(MqConfig::default());
    assert!(MqPlugin::get().is_some());
    assert_eq!(global.get_config(), &MqConfig::default());
    let _: &InMemoryBroker = global.get_broker();
    let _: &'static MqPlugin =
        MqPlugin::init_with_broker(MqConfig::default(), Arc::new(InMemoryBroker::default()));
    let broker: InMemoryBroker = InMemoryBroker::default();
    let _: u64 = broker
        .publish(MqMessage::new("primary", b"p".to_vec()))
        .await
        .unwrap();
    let _: u64 = broker
        .publish(MqMessage::new("poison_topic", b"x".to_vec()))
        .await
        .unwrap();
    let poison_tb: Arc<TopicBroker> = broker.inner.topic_shards
        [mq_topic_shard_index("poison_topic")]
    .map
    .read()
    .unwrap()
    .get("poison_topic")
    .cloned()
    .unwrap();
    let poison_rid: u64 = encode_receipt_id(poison_tb.topic_id, 1);
    let tb_clone: Arc<TopicBroker> = Arc::clone(&poison_tb);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _guard: MutexGuard<'_, TopicBrokerState> = tb_clone.state.lock().unwrap();
        panic!("poison topic state");
    })
    .join();
    assert_eq!(
        broker.subscribe_group("poison_topic", "g").await,
        Err(MqError::BrokerClosed)
    );
    assert_eq!(
        broker
            .publish(MqMessage::new("poison_topic", b"y".to_vec()))
            .await,
        Err(MqError::BrokerClosed)
    );
    assert_eq!(
        broker.consume("poison_topic", DEFAULT_MQ_GROUP).await,
        Err(MqError::BrokerClosed)
    );
    assert_eq!(broker.ack(poison_rid).await, Err(MqError::BrokerClosed));
    assert_eq!(
        broker.nack(poison_rid, true).await,
        Err(MqError::BrokerClosed)
    );
    assert_eq!(
        broker.stats("poison_topic", DEFAULT_MQ_GROUP).await,
        Err(MqError::BrokerClosed)
    );
    assert!(broker.drain_dlq("poison_topic").is_empty());
    let shard_broker: InMemoryBroker = InMemoryBroker::default();
    let _: u64 = shard_broker
        .publish(MqMessage::new("primary_s", b"p".to_vec()))
        .await
        .unwrap();
    let shard_idx: usize = mq_topic_shard_index("shard_poison");
    let sb_clone: InMemoryBroker = shard_broker.clone();
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _w: RwLockWriteGuard<'_, FnvHashMap<String, Arc<TopicBroker>>> =
            sb_clone.inner.topic_shards[shard_idx].map.write().unwrap();
        panic!("poison shard map");
    })
    .join();
    assert_eq!(
        shard_broker
            .publish(MqMessage::new("shard_poison", b"z".to_vec()))
            .await,
        Err(MqError::BrokerClosed)
    );
    assert_eq!(
        shard_broker.consume("shard_poison", DEFAULT_MQ_GROUP).await,
        Err(MqError::BrokerClosed)
    );
    let batch_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_max_queue_len(2));
    for idx in 0..3u8 {
        let _: u64 = batch_broker
            .publish(MqMessage::new("dlq_cap", vec![idx]))
            .await
            .unwrap();
        let d: MqDelivery = batch_broker
            .consume("dlq_cap", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        batch_broker.nack(d.get_receipt_id(), false).await.unwrap();
    }
    assert_eq!(batch_broker.dlq_len("dlq_cap"), 2);
    let dlq_items: Vec<MqMessage> = batch_broker.drain_dlq("dlq_cap");
    assert_eq!(dlq_items[0].get_payload(), &[1u8]);
    assert_eq!(dlq_items[1].get_payload(), &[2u8]);

    let multi_topic_broker: InMemoryBroker = InMemoryBroker::default();
    for idx in 0..6usize {
        let name: String = format!("tp{idx}");
        let _: u64 = multi_topic_broker
            .publish(MqMessage::new(name.as_str(), vec![idx as u8]))
            .await
            .unwrap();
        let _: u64 = multi_topic_broker
            .publish(MqMessage::new(name.as_str(), vec![idx as u8]))
            .await
            .unwrap();
        let st: MqStats = multi_topic_broker
            .stats(name.as_str(), DEFAULT_MQ_GROUP)
            .await
            .unwrap();
        assert_eq!(st.get_queued(), 2);
    }

    let overflow_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_visibility_timeout_ms(20));
    for idx in 0..86u8 {
        let _: u64 = overflow_broker
            .publish(MqMessage::new("ovf", vec![idx]))
            .await
            .unwrap();
    }
    let mut receipts: Vec<u64> = Vec::new();
    for _ in 0..86usize {
        let d: MqDelivery = overflow_broker
            .consume("ovf", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        receipts.push(d.get_receipt_id());
    }
    for &rid in &receipts[5..84] {
        overflow_broker.ack(rid).await.unwrap();
    }
    overflow_broker.ack(receipts[4]).await.unwrap();
    overflow_broker.ack(receipts[84]).await.unwrap();
    let _: Result<(), MqError> = overflow_broker.ack(receipts[84]).await;
    tokio::time::sleep(Duration::from_millis(35)).await;
    let st_after: MqStats = overflow_broker
        .stats("ovf", DEFAULT_MQ_GROUP)
        .await
        .unwrap();
    assert!(st_after.get_queued() >= 1);

    let expire_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_visibility_timeout_ms(25));
    for idx in 0..7u8 {
        let _: u64 = expire_broker
            .publish(MqMessage::new("exp", vec![idx]))
            .await
            .unwrap();
    }
    let mut exp_rids: Vec<u64> = Vec::new();
    for _ in 0..6usize {
        let d: MqDelivery = expire_broker
            .consume("exp", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        exp_rids.push(d.get_receipt_id());
    }
    expire_broker.ack(exp_rids[4]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(35)).await;
    let d_late: MqDelivery = expire_broker
        .consume("exp", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    let st_exp: MqStats = expire_broker.stats("exp", DEFAULT_MQ_GROUP).await.unwrap();
    assert!(st_exp.get_in_flight() >= 1);
    expire_broker.ack(d_late.get_receipt_id()).await.unwrap();
    let mut rest_rids: Vec<u64> = Vec::new();
    while let Some(d) = expire_broker
        .consume("exp", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
    {
        rest_rids.push(d.get_receipt_id());
    }
    for rid in rest_rids.into_iter().rev() {
        expire_broker.ack(rid).await.unwrap();
    }
    let cold_broker: InMemoryBroker = InMemoryBroker::default();
    for idx in 0..8usize {
        let name: String = format!("cold_tp_{idx}");
        let _: u64 = cold_broker
            .publish(MqMessage::new(name.as_str(), vec![idx as u8]))
            .await
            .unwrap();
    }
    assert_eq!(cold_broker.dlq_len("cold_tp_7"), 0);
    assert!(cold_broker.drain_dlq("cold_tp_7").is_empty());
    assert_eq!(cold_broker.dlq_len("missing_cold_tp"), 0);
    assert!(cold_broker.drain_dlq("missing_cold_tp").is_empty());
    let partial_exp_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_visibility_timeout_ms(40));
    for idx in 0..3u8 {
        let _: u64 = partial_exp_broker
            .publish(MqMessage::new("pexp", vec![idx]))
            .await
            .unwrap();
    }
    let _d1: MqDelivery = partial_exp_broker
        .consume("pexp", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let _d2: MqDelivery = partial_exp_broker
        .consume("pexp", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let _d3: MqDelivery = partial_exp_broker
        .consume("pexp", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(18)).await;
    let st_partial: MqStats = partial_exp_broker
        .stats("pexp", DEFAULT_MQ_GROUP)
        .await
        .unwrap();
    assert!(st_partial.get_in_flight() >= 1);
    drop(partial_exp_broker);
    let dl_only_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_visibility_timeout_ms(500));
    for idx in 0..5u8 {
        let _: u64 = dl_only_broker
            .publish(MqMessage::new("dlonly", vec![idx]))
            .await
            .unwrap();
    }
    let mut dl_rids: Vec<u64> = Vec::new();
    for _ in 0..5usize {
        let d: MqDelivery = dl_only_broker
            .consume("dlonly", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        dl_rids.push(d.get_receipt_id());
    }
    for &rid in &dl_rids[0..4] {
        dl_only_broker.ack(rid).await.unwrap();
    }
    let st_dl: MqStats = dl_only_broker
        .stats("dlonly", DEFAULT_MQ_GROUP)
        .await
        .unwrap();
    assert_eq!(st_dl.get_in_flight(), 1);
    dl_only_broker.ack(dl_rids[4]).await.unwrap();
    let mixed_ovf_broker: InMemoryBroker =
        InMemoryBroker::new(MqConfig::default().with_visibility_timeout_ms(35));
    for idx in 0..6u8 {
        let _: u64 = mixed_ovf_broker
            .publish(MqMessage::new("movf", vec![idx]))
            .await
            .unwrap();
    }
    let mut movf_rids: Vec<u64> = Vec::new();
    for _ in 0..5usize {
        let d: MqDelivery = mixed_ovf_broker
            .consume("movf", DEFAULT_MQ_GROUP)
            .await
            .unwrap()
            .unwrap();
        movf_rids.push(d.get_receipt_id());
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    let d6: MqDelivery = mixed_ovf_broker
        .consume("movf", DEFAULT_MQ_GROUP)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(16)).await;
    let st_movf: MqStats = mixed_ovf_broker
        .stats("movf", DEFAULT_MQ_GROUP)
        .await
        .unwrap();
    assert!(st_movf.get_in_flight() >= 1);
    mixed_ovf_broker.ack(d6.get_receipt_id()).await.unwrap();
    let _: usize = movf_rids.len();
}
