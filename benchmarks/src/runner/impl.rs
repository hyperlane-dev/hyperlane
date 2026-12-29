use super::*;

/// Static methods for [`BenchmarkRunner`].
impl BenchmarkRunner {
    /// Runs the benchmark orchestrator, reporter or certificate generator.
    ///
    /// # Arguments
    ///
    /// - `&[String]` - The arguments without the program name.
    ///
    /// # Returns
    ///
    /// - `Result<(), String>` - Success, or a usage, configuration or operation error.
    pub fn run(args: &[String]) -> Result<(), String> {
        let config: Config = config_from_env()?;
        let result: Result<(), String> = dispatch(&config, args);
        cleanup();
        result
    }
}
