use super::*;

impl NewProjectConfig {
    /// Create a new project configuration with default template
    ///
    /// # Arguments
    ///
    /// - `String` - Name of the project
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration instance
    pub fn new(project_name: String) -> Self {
        Self {
            project_name,
            template_url: DEFAULT_TEMPLATE_URL.to_string(),
        }
    }

    /// Execute new command to create a project from template.
    ///
    /// # Arguments
    ///
    /// - `&str` - Name of the project to create.
    ///
    /// # Returns
    ///
    /// - `Result<(), NewError>` - Success or error.
    pub async fn execute_new(project_name: &str) -> Result<(), NewError> {
        validate_project_name(project_name)?;
        check_git_available().await?;
        let config: NewProjectConfig = NewProjectConfig::new(project_name.to_string());
        log::info!(
            "Creating new project '{}' from template...",
            config.project_name
        );
        git_clone(&config).await?;
        log::info!("Successfully created project '{}'", config.project_name);
        log::info!("  cd {}", config.project_name);
        log::info!("  cargo build");
        Ok(())
    }
}
