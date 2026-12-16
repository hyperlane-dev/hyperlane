use super::*;

impl FromStr for TemplateType {
    type Err = TemplateError;

    /// Parses a lowercase template type name.
    ///
    /// # Arguments
    ///
    /// - `&str` - The template type name to parse.
    ///
    /// # Returns
    ///
    /// - `Result<Self, Self::Err>` - The parsed template type or an error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            TEMPLATE_TYPE_CONTROLLER => Ok(Self::Controller),
            TEMPLATE_TYPE_DOMAIN => Ok(Self::Domain),
            TEMPLATE_TYPE_EXCEPTION => Ok(Self::Exception),
            TEMPLATE_TYPE_MAPPER => Ok(Self::Mapper),
            TEMPLATE_TYPE_MODEL => Ok(Self::Model),
            TEMPLATE_TYPE_REPOSITORY => Ok(Self::Repository),
            TEMPLATE_TYPE_SERVICE => Ok(Self::Service),
            TEMPLATE_TYPE_UTILS => Ok(Self::Utils),
            TEMPLATE_TYPE_VIEW => Ok(Self::View),
            _ => Err(TemplateError::InvalidTemplateType(s.to_string())),
        }
    }
}

impl TemplateConfig {
    /// Create a new template configuration
    ///
    /// # Arguments
    ///
    /// - `TemplateType` - Type of template component
    /// - `String` - Name of the component
    /// - `Option<ModelSubType>` - Optional model subtype for model components
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration instance
    pub fn new(
        template_type: TemplateType,
        component_name: String,
        model_sub_type: Option<ModelSubType>,
    ) -> Self {
        Self {
            template_type,
            component_name,
            model_sub_type,
            base_directory: TEMPLATE_CONFIG_BASE_DIRECTORY.to_string(),
        }
    }

    /// Execute template generation.
    ///
    /// # Arguments
    ///
    /// - `TemplateType` - Type of template component.
    /// - `&str` - Name of the component.
    /// - `Option<ModelSubType>` - Optional model subtype for model components.
    ///
    /// # Returns
    ///
    /// - `Result<(), TemplateError>` - Success or error.
    pub async fn execute_template(
        template_type: TemplateType,
        component_name: &str,
        model_sub_type: Option<ModelSubType>,
    ) -> Result<(), TemplateError> {
        validate_component_name(component_name)?;
        if template_type == TemplateType::Model && model_sub_type.is_none() {
            return Err(TemplateError::InvalidModelSubType(
                ERROR_MISSING_MODEL_SUB_TYPE.to_string(),
            ));
        }
        let config: TemplateConfig =
            TemplateConfig::new(template_type, component_name.to_string(), model_sub_type);
        let base_path: PathBuf = PathBuf::from(&config.base_directory);
        let dir_name: String = get_directory_name(&config.template_type);
        let type_dir: PathBuf = base_path.join(&dir_name);
        let target_dir: PathBuf = type_dir.join(&config.component_name);
        if target_dir.exists() {
            return Err(TemplateError::DirectoryExists(
                target_dir.to_string_lossy().to_string(),
            ));
        }
        ensure_directory(&type_dir).await?;
        let canonical_base: PathBuf = canonicalize(&base_path).await?;
        let canonical_type: PathBuf = canonicalize(&type_dir).await?;
        if !canonical_type.starts_with(&canonical_base) {
            return Err(TemplateError::IoError(io::Error::new(
                ErrorKind::PermissionDenied,
                ERROR_INVALID_COMPONENT_NAME,
            )));
        }
        match config.template_type {
            TemplateType::Controller => {
                create_controller_template(&target_dir, &config.component_name).await?
            }
            TemplateType::View => create_view_template(&target_dir, &config.component_name).await?,
            TemplateType::Service => {
                create_service_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Domain => {
                create_domain_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Mapper => {
                create_mapper_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Utils => {
                create_utils_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Exception => {
                create_exception_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Repository => {
                create_repository_template(&target_dir, &config.component_name).await?
            }
            TemplateType::Model => {
                let sub_type: ModelSubType =
                    config.model_sub_type.unwrap_or(ModelSubType::Application);
                create_model_template(&target_dir, &config.component_name, &sub_type).await?;
            }
        }
        let _: Result<(), io::Error> = format_generated_path(&target_dir).await;
        log::info!(
            "Created {dir_name} '{}' at {}",
            config.component_name,
            target_dir.display()
        );
        Ok(())
    }
}

impl FromStr for ModelSubType {
    type Err = TemplateError;

    /// Parses a lowercase model sub type name.
    ///
    /// # Arguments
    ///
    /// - `&str` - The model sub type name to parse.
    ///
    /// # Returns
    ///
    /// - `Result<Self, Self::Err>` - The parsed model sub type or an error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            MODEL_SUB_TYPE_APPLICATION => Ok(Self::Application),
            MODEL_SUB_TYPE_REQUEST => Ok(Self::Request),
            MODEL_SUB_TYPE_RESPONSE => Ok(Self::Response),
            _ => Err(TemplateError::InvalidModelSubType(s.to_string())),
        }
    }
}
