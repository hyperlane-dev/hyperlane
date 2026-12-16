use super::*;

/// Static methods for [`HyperlaneFormatter`].
impl HyperlaneFormatter {
    /// Executes unified `crate-cli` formatting first (Markdown, YAML, JSON/JSONC, TOML, plain text, derives, `cargo fmt`), then applies Hyperlane-specific attribute formatting.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Workspace root directory, `Cargo.toml` manifest path, or single file path.
    /// - `bool` - When `true`, verifies formatting without writing files.
    ///
    /// # Returns
    ///
    /// - `io::Result<HyperlaneFmtReport>` - Aggregated formatting report or error.
    pub async fn execute_fmt(target_root: &Path, check: bool) -> io::Result<HyperlaneFmtReport> {
        let is_non_manifest_file: bool = target_root.is_file()
            && target_root.file_name().and_then(OsStr::to_str) != Some(FMT_CARGO_TOML);
        let text_report: UnifiedFmtReport = if is_non_manifest_file {
            WorkspaceFormatter::format_workspace_text_files(target_root, check)?
        } else {
            WorkspaceFormatter::execute_unified_fmt(target_root, check).await?
        };
        let workspace_dir: PathBuf = if target_root.is_file() {
            target_root
                .parent()
                .filter(|parent: &&Path| !parent.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        } else {
            target_root.to_path_buf()
        };
        let has_manifest: bool = workspace_dir.join(FMT_CARGO_TOML).exists();
        if has_manifest && !is_non_manifest_file {
            run_workspace_cargo_fmt(&workspace_dir, check).await?;
        }
        let attr_root: &Path = if is_non_manifest_file {
            target_root
        } else {
            workspace_dir.as_path()
        };
        let (rust_scanned, rust_changed): (usize, Vec<String>) =
            Self::format_hyperlane_attributes_in_workspace(attr_root, check)?;
        let rust_formatted: usize = rust_changed.len();
        if !check && has_manifest && !is_non_manifest_file && rust_formatted > 0 {
            run_workspace_cargo_fmt(&workspace_dir, false).await?;
        }
        let mut changed_files: Vec<String> = text_report.get_changed_files().clone();
        changed_files.extend(rust_changed);
        Ok(HyperlaneFmtReport::new(
            text_report.get_files_scanned(),
            text_report.get_files_formatted(),
            rust_scanned,
            rust_formatted,
            check,
            changed_files,
        ))
    }

    /// Normalizes single-line Hyperlane attribute macros (`#[route(...)]`, `#[methods(...)]`, `#[hyperlane::...(...)]`, etc.) in a Rust source string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw Rust source code.
    ///
    /// # Returns
    ///
    /// - `(String, usize)` - Tuple of `(formatted_source, normalized_attribute_count)`.
    #[must_use]
    pub fn format_hyperlane_attributes_in_source(source: &str) -> (String, usize) {
        let mut scratch: String = String::new();
        format_hyperlane_attributes_with_scratch(source, &mut scratch)
    }

    /// Formats Hyperlane attributes across all `.rs` files under `root` (or a single `.rs` file).
    ///
    /// # Arguments
    ///
    /// - `&Path` - Root directory or individual `.rs` file path.
    /// - `bool` - When `true`, returns an error if any file needs formatting without modifying disk.
    ///
    /// # Returns
    ///
    /// - `io::Result<(usize, Vec<String>)>` - Tuple of `(scanned_count, changed_file_paths)`.
    pub fn format_hyperlane_attributes_in_workspace(
        root: &Path,
        check: bool,
    ) -> io::Result<(usize, Vec<String>)> {
        let mut files: Vec<PathBuf> = Vec::new();
        collect_rs_files(root, &mut files)?;
        files.sort();
        let scanned: usize = files.len();
        let mut changed: Vec<String> = Vec::new();
        let mut read_buf: String = String::new();
        let mut scratch: String = String::new();
        for file_path in files {
            read_buf.clear();
            let _: usize = File::open(&file_path)?.read_to_string(&mut read_buf)?;
            if check {
                if source_needs_hyperlane_attr_format(&read_buf, &mut scratch) {
                    changed.push(file_path.display().to_string());
                }
            } else if source_needs_hyperlane_attr_format(&read_buf, &mut scratch) {
                let (formatted, _): (String, usize) =
                    format_hyperlane_attributes_with_scratch(&read_buf, &mut scratch);
                changed.push(file_path.display().to_string());
                fs::write(&file_path, formatted)?;
            }
        }
        if check && !changed.is_empty() {
            return Err(io::Error::other(format!(
                "{ERR_HYPERLANE_ATTR_CHECK_FAILED}: {}",
                changed.join(", ")
            )));
        }
        Ok((scanned, changed))
    }
}
