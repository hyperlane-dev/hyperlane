use super::*;

thread_local! {
    /// Thread-local Brotli workspace borrowed once per encode or decode call.
    pub(crate) static BROTLI_WORKSPACE: RefCell<BrotliWorkspace> = RefCell::new(BrotliWorkspace::default());
}
