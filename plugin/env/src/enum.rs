/// Error produced by `.env` parsing, typed key extraction, or [`ServerConfig`] construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvError {
    /// Required environment variable was not set.
    Missing(String),
    /// Environment variable value failed typed parsing.
    Parse {
        /// Variable key name.
        key: String,
        /// Failure detail.
        reason: String,
    },
    /// `.env` document contained invalid syntax.
    Syntax {
        /// 1-based line number.
        line: usize,
        /// Failure detail.
        reason: String,
    },
    /// Reading a `.env` file from disk failed.
    Io(String),
}
