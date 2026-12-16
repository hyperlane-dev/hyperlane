use super::*;

#[tokio::test]
async fn test_arc_mutex_creation() {
    let mutex: Arc<Mutex<i32>> = ArcMutexFactory::arc_mutex(42);
    let guard: MutexGuard<'_, i32> = mutex.lock().await;
    assert_eq!(*guard, 42);
}

#[tokio::test]
async fn test_arc_mutex_with_string() {
    let mutex: Arc<Mutex<String>> = ArcMutexFactory::arc_mutex("hello".to_string());
    let guard: MutexGuard<'_, String> = mutex.lock().await;
    assert_eq!(*guard, "hello");
}

#[tokio::test]
async fn test_arc_mutex_mutation() {
    let mutex: Arc<Mutex<i32>> = ArcMutexFactory::arc_mutex(0);
    {
        let mut guard: MutexGuard<'_, i32> = mutex.lock().await;
        *guard = 100;
    }
    let guard: MutexGuard<'_, i32> = mutex.lock().await;
    assert_eq!(*guard, 100);
}

#[tokio::test]
async fn test_arc_mutex_clone_shares_data() {
    let mutex1: Arc<Mutex<i32>> = ArcMutexFactory::arc_mutex(42);
    let mutex2: Arc<Mutex<i32>> = Arc::clone(&mutex1);
    {
        let mut guard: MutexGuard<'_, i32> = mutex2.lock().await;
        *guard = 99;
    }
    let guard: MutexGuard<'_, i32> = mutex1.lock().await;
    assert_eq!(*guard, 99);
}

#[tokio::test]
async fn test_arc_mutex_with_vec() {
    let mutex: Arc<Mutex<Vec<i32>>> = ArcMutexFactory::arc_mutex(vec![1, 2, 3]);
    {
        let mut guard: MutexGuard<'_, Vec<i32>> = mutex.lock().await;
        guard.push(4);
    }
    let guard: MutexGuard<'_, Vec<i32>> = mutex.lock().await;
    assert_eq!(*guard, vec![1, 2, 3, 4]);
}

#[test]
fn test_arc_mutex_reference_count() {
    let mutex: Arc<Mutex<i32>> = ArcMutexFactory::arc_mutex(42);
    assert_eq!(Arc::strong_count(&mutex), 1);
    let mutex2: Arc<Mutex<i32>> = Arc::clone(&mutex);
    assert_eq!(Arc::strong_count(&mutex), 2);
    assert_eq!(Arc::strong_count(&mutex2), 2);
}
