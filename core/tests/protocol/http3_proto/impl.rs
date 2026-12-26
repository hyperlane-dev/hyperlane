use super::*;

impl task::Wake for ProtoTestWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, sync::atomic::Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, sync::atomic::Ordering::SeqCst);
    }
}
