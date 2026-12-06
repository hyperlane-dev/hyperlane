use super::*;

#[tokio::test]
async fn task_clone() {
    let task1: Task = Task::default();
    let task2: Task = task1.clone();
    assert_eq!(task1.get_pool().len(), task2.get_pool().len());
    assert_eq!(
        task1.get_counter().load(atomic::Ordering::Relaxed),
        task2.get_counter().load(atomic::Ordering::Relaxed)
    );
    assert_eq!(
        task1.get_shutdown().load(atomic::Ordering::Relaxed),
        task2.get_shutdown().load(atomic::Ordering::Relaxed)
    );
}

#[tokio::test]
async fn task_default() {
    let task: Task = Task::default();
    let worker_count: usize = Handle::current().metrics().num_workers();
    if worker_count > 0 {
        assert_eq!(task.get_pool().len(), worker_count);
    }
    assert_eq!(task.get_counter().load(atomic::Ordering::Relaxed), 0);
    assert!(!task.get_shutdown().load(atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn task_try_spawn_local_with_index() {
    let task: Task = Task::default();
    if task.get_pool().is_empty() {
        return;
    }
    let result: bool = task.try_spawn_local(Some(0), async move {});
    assert!(result);
}

#[tokio::test]
async fn task_try_spawn_local_round_robin() {
    let task: Task = Task::default();
    if task.get_pool().is_empty() {
        return;
    }
    let result: bool = task.try_spawn_local(None, async move {});
    assert!(result);
}

#[tokio::test]
async fn task_try_spawn_local_empty_pool() {
    let task: Task = Task {
        pool: Vec::new(),
        counter: Arc::new(AtomicUsize::new(0)),
        shutdown: Arc::new(AtomicBool::new(false)),
        notifies: Vec::new(),
    };
    let result: bool = task.try_spawn_local(None, async move {});
    assert!(!result);
}

#[tokio::test]
async fn task_try_spawn_local_with_large_index() {
    let task: Task = Task::default();
    if task.get_pool().is_empty() {
        return;
    }
    let large_index: usize = task.get_pool().len() + 100;
    let result: bool = task.try_spawn_local(Some(large_index), async move {});
    assert!(result);
}

#[tokio::test]
async fn task_shutdown() {
    let task: Task = Task::default();
    assert!(!task.get_shutdown().load(atomic::Ordering::Relaxed));
    task.shutdown();
    assert!(task.get_shutdown().load(atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn task_executes_spawned_future_and_handles_missing_notify_and_closed_worker() {
    let mut task: Task = Task::new(1);
    let display_text: String = format!("{task}");
    let debug_text: String = format!("{task:?}");
    let pretty_text: String = format!("{task:#?}");
    assert!(!display_text.is_empty());
    assert!(!debug_text.is_empty());
    assert!(!pretty_text.is_empty());
    struct FailWriter(usize);
    impl fmt::Write for FailWriter {
        fn write_str(&mut self, _s: &str) -> fmt::Result {
            if self.0 == 0 {
                return Err(fmt::Error);
            }
            self.0 -= 1;
            Ok(())
        }
    }
    let mut limit: usize = 0;
    loop {
        let mut writer: FailWriter = FailWriter(limit);
        if fmt::write(&mut writer, format_args!("{task:?}")).is_ok() {
            break;
        }
        limit += 1;
    }
    let done: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let done_clone: Arc<AtomicBool> = done.clone();
    sleep(Duration::from_millis(10)).await;
    assert!(task.try_spawn_local(Some(0), async move {
        done_clone.store(true, atomic::Ordering::SeqCst);
    }));
    for _ in 0..100 {
        if done.load(atomic::Ordering::SeqCst) {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(done.load(atomic::Ordering::SeqCst));
    let saved_notifies: Vec<Arc<Notify>> = task.get_notifies().clone();
    task.set_notifies(Vec::new());
    assert!(task.try_spawn_local(Some(0), async {}));
    task.set_notifies(saved_notifies);
    task.shutdown();
    let mut send_failed: bool = false;
    for _ in 0..100 {
        if !task.try_spawn_local(Some(0), async {}) {
            send_failed = true;
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(send_failed);
}
