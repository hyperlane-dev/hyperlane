use super::*;

/// Boxed `Send` future returned by async [`SessionStore`] trait methods.
pub type SessionFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Fast internal hash map backed by [`SessionFxBuildHasher`].
pub(crate) type SessionFxHashMap<K, V> = HashMap<K, V, SessionFxBuildHasher>;
