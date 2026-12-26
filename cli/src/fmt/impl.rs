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
        let scanned: usize = files.len();
        let workers: usize = if scanned >= FMT_PARALLEL_MIN_FILES {
            available_parallelism()
                .map_or(1, NonZeroUsize::get)
                .min(scanned / 8)
                .clamp(1, FMT_MAX_WORKERS)
        } else {
            1
        };
        let mut changed: Vec<String> = if workers <= 1 {
            Self::process_attr_file_batch(&files, check)?
        } else {
            let next_idx: AtomicUsize = AtomicUsize::new(0);
            let files_ref: &[PathBuf] = files.as_slice();
            let mut slots: Vec<io::Result<Vec<String>>> = Vec::with_capacity(workers);
            for _ in 0..workers {
                slots.push(Ok(Vec::new()));
            }
            thread::scope(|scope: &thread::Scope<'_, '_>| {
                for slot in &mut slots {
                    let cursor: &AtomicUsize = &next_idx;
                    scope.spawn(move || {
                        *slot = Self::process_attr_work_stealing(files_ref, cursor, check);
                    });
                }
            });
            let mut merged: Vec<String> = Vec::new();
            for res in slots {
                merged.extend(res?);
            }
            merged
        };
        changed.sort();
        if check && !changed.is_empty() {
            return Err(io::Error::other(format!(
                "{ERR_HYPERLANE_ATTR_CHECK_FAILED}: {}",
                changed.join(", ")
            )));
        }
        Ok((scanned, changed))
    }

    /// Processes a single Rust source file reusing `raw_buf` and `scratch`, appending its path to `changed` when needed.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Source file path.
    /// - `bool` - When `true`, inspects without writing to disk.
    /// - `&mut Vec<u8>` - Reusable byte read buffer.
    /// - `&mut String` - Reusable attribute scratch buffer.
    /// - `&mut Vec<String>` - Output list of changed file paths.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - Processing result.
    fn process_attr_file_one(
        file_path: &Path,
        check: bool,
        raw_buf: &mut Vec<u8>,
        scratch: &mut String,
        changed: &mut Vec<String>,
    ) -> io::Result<()> {
        raw_buf.clear();
        let _: usize = File::open(file_path)?.read_to_end(raw_buf)?;
        let source: &str = if raw_buf.is_ascii() {
            // SAFETY: `is_ascii()` guarantees every byte is `< 0x80`, which is valid UTF-8.
            unsafe { from_utf8_unchecked(raw_buf) }
        } else {
            from_utf8(raw_buf)
                .map_err(|err: Utf8Error| io::Error::new(ErrorKind::InvalidData, err))?
        };
        if check {
            if source_needs_hyperlane_attr_format(source, scratch) {
                changed.push(file_path.display().to_string());
            }
        } else if let Some((formatted, _)) =
            try_format_hyperlane_attributes_with_scratch(source, scratch)
        {
            changed.push(file_path.display().to_string());
            fs::write(file_path, formatted)?;
        }
        Ok(())
    }

    /// Claims small batches of Rust source files dynamically via `cursor` to eliminate straggler thread tail latency.
    ///
    /// # Arguments
    ///
    /// - `&[PathBuf]` - Shared slice of workspace Rust source file paths.
    /// - `&AtomicUsize` - Shared atomic work cursor.
    /// - `bool` - When `true`, inspects files without writing back to disk.
    ///
    /// # Returns
    ///
    /// - `io::Result<Vec<String>>` - List of modified or non-compliant file paths processed by this worker.
    fn process_attr_work_stealing(
        files: &[PathBuf],
        cursor: &AtomicUsize,
        check: bool,
    ) -> io::Result<Vec<String>> {
        let mut changed: Vec<String> = Vec::new();
        let mut raw_buf: Vec<u8> = Vec::with_capacity(8192);
        let mut scratch: String = String::new();
        let total: usize = files.len();
        loop {
            let start: usize = cursor.fetch_add(FMT_WORK_STEAL_BATCH, Ordering::Relaxed);
            if start >= total {
                break;
            }
            let end: usize = (start + FMT_WORK_STEAL_BATCH).min(total);
            for file_path in &files[start..end] {
                Self::process_attr_file_one(
                    file_path,
                    check,
                    &mut raw_buf,
                    &mut scratch,
                    &mut changed,
                )?;
            }
        }
        Ok(changed)
    }

    /// Formats or checks a contiguous slice of Rust source files while reusing read and scratch buffers.
    ///
    /// # Arguments
    ///
    /// - `&[PathBuf]` - Slice of Rust source file paths to process.
    /// - `bool` - When `true`, inspects files without writing back to disk.
    ///
    /// # Returns
    ///
    /// - `io::Result<Vec<String>>` - List of modified or non-compliant file paths in input order.
    fn process_attr_file_batch(files: &[PathBuf], check: bool) -> io::Result<Vec<String>> {
        let mut changed: Vec<String> = Vec::new();
        let mut raw_buf: Vec<u8> = Vec::with_capacity(8192);
        let mut scratch: String = String::new();
        for file_path in files {
            Self::process_attr_file_one(
                file_path,
                check,
                &mut raw_buf,
                &mut scratch,
                &mut changed,
            )?;
        }
        Ok(changed)
    }
}
