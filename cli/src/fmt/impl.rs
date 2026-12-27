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
        let mut raw_buf: Vec<u8> = Vec::with_capacity(FMT_WORKER_READ_BUF_CAP);
        let mut scratch: String = String::new();
        let mut changed: Vec<String> = Vec::new();
        let mut scanned: usize = 0;
        if root.is_file() {
            if root.extension().and_then(OsStr::to_str) == Some(FMT_EXT_RS) {
                scanned = 1;
                Self::process_attr_file_one(root, check, &mut raw_buf, &mut scratch, &mut changed)?;
            }
        } else if root.is_dir() {
            let mut work_dirs: Vec<PathBuf> = Vec::new();
            let mut level1_dirs: Vec<PathBuf> = Vec::new();
            let mut level2_dirs: Vec<PathBuf> = Vec::new();
            Self::split_dir_entries(
                root,
                check,
                &mut raw_buf,
                &mut scratch,
                &mut scanned,
                &mut changed,
                &mut level1_dirs,
            )?;
            for dir in level1_dirs {
                Self::split_dir_entries(
                    &dir,
                    check,
                    &mut raw_buf,
                    &mut scratch,
                    &mut scanned,
                    &mut changed,
                    &mut level2_dirs,
                )?;
            }
            for dir in level2_dirs {
                let should_flatten: bool = dir
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name: &str| FMT_FLATTEN_SUBDIRS.contains(&name));
                if should_flatten {
                    Self::split_dir_entries(
                        &dir,
                        check,
                        &mut raw_buf,
                        &mut scratch,
                        &mut scanned,
                        &mut changed,
                        &mut work_dirs,
                    )?;
                } else {
                    work_dirs.push(dir);
                }
            }
            let workers: usize = if work_dirs.len() >= FMT_PARALLEL_MIN_DIRS {
                available_parallelism()
                    .map_or(1, NonZeroUsize::get)
                    .min(work_dirs.len())
                    .clamp(1, FMT_MAX_WORKERS)
            } else {
                1
            };
            if workers <= 1 {
                let mut dir_buf: PathBuf = PathBuf::new();
                for dir in &work_dirs {
                    dir_buf.clear();
                    dir_buf.push(dir);
                    Self::walk_and_process_attr_dir(
                        &mut dir_buf,
                        check,
                        &mut raw_buf,
                        &mut scratch,
                        &mut scanned,
                        &mut changed,
                    )?;
                }
            } else {
                let next_idx: AtomicUsize = AtomicUsize::new(0);
                let dirs_ref: &[PathBuf] = work_dirs.as_slice();
                let mut slots: Vec<io::Result<(usize, Vec<String>)>> = Vec::with_capacity(workers);
                for _ in 0..workers {
                    slots.push(Ok((0, Vec::new())));
                }
                thread::scope(|scope: &thread::Scope<'_, '_>| {
                    for slot in &mut slots {
                        let cursor: &AtomicUsize = &next_idx;
                        scope.spawn(move || {
                            *slot = Self::process_attr_dirs_work_stealing(dirs_ref, cursor, check);
                        });
                    }
                });
                for res in slots {
                    let (worker_scanned, worker_changed): (usize, Vec<String>) = res?;
                    scanned += worker_scanned;
                    changed.extend(worker_changed);
                }
            }
        }
        changed.sort();
        if check && !changed.is_empty() {
            return Err(io::Error::other(format!(
                "{ERR_HYPERLANE_ATTR_CHECK_FAILED}: {}",
                changed.join(", ")
            )));
        }
        Ok((scanned, changed))
    }

    /// Reads one directory level, processing immediate `.rs` files and collecting non-skipped subdirectories into `subdirs`.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Directory to inspect.
    /// - `bool` - When `true`, inspects files without writing to disk.
    /// - `&mut Vec<u8>` - Reusable byte read buffer.
    /// - `&mut String` - Reusable attribute scratch buffer.
    /// - `&mut usize` - Running count of scanned `.rs` files.
    /// - `&mut Vec<String>` - Output list of changed file paths.
    /// - `&mut Vec<PathBuf>` - Output list of non-skipped child directories.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - Directory inspection result.
    fn split_dir_entries(
        dir: &Path,
        check: bool,
        raw_buf: &mut Vec<u8>,
        scratch: &mut String,
        scanned: &mut usize,
        changed: &mut Vec<String>,
        subdirs: &mut Vec<PathBuf>,
    ) -> io::Result<()> {
        let mut path_buf: PathBuf = dir.to_path_buf();
        for entry_res in fs::read_dir(dir)? {
            let entry: DirEntry = entry_res?;
            let file_type: FileType = entry.file_type()?;
            let name: OsString = entry.file_name();
            path_buf.push(&name);
            let is_dir: bool = if file_type.is_symlink() {
                path_buf.is_dir()
            } else {
                file_type.is_dir()
            };
            if is_dir {
                if !name
                    .to_str()
                    .is_some_and(|dir_name: &str| FMT_SKIP_DIRS.contains(&dir_name))
                {
                    subdirs.push(path_buf.clone());
                }
            } else if name.as_encoded_bytes().ends_with(FMT_EXT_RS_SUFFIX) {
                *scanned += 1;
                Self::process_attr_file_one(&path_buf, check, raw_buf, scratch, changed)?;
            }
            path_buf.pop();
        }
        Ok(())
    }

    /// Recursively walks `dir_buf` and formats or checks every `.rs` file directly in place reusing one path buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut PathBuf` - Reusable mutable subtree path buffer.
    /// - `bool` - When `true`, inspects files without writing to disk.
    /// - `&mut Vec<u8>` - Reusable byte read buffer.
    /// - `&mut String` - Reusable attribute scratch buffer.
    /// - `&mut usize` - Running count of scanned `.rs` files.
    /// - `&mut Vec<String>` - Output list of changed file paths.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - Traversal and processing result.
    fn walk_and_process_attr_dir(
        dir_buf: &mut PathBuf,
        check: bool,
        raw_buf: &mut Vec<u8>,
        scratch: &mut String,
        scanned: &mut usize,
        changed: &mut Vec<String>,
    ) -> io::Result<()> {
        for entry_res in fs::read_dir(dir_buf.as_path())? {
            let entry: DirEntry = entry_res?;
            let file_type: FileType = entry.file_type()?;
            let name: OsString = entry.file_name();
            dir_buf.push(&name);
            let is_dir: bool = if file_type.is_symlink() {
                dir_buf.is_dir()
            } else {
                file_type.is_dir()
            };
            if is_dir {
                if !name
                    .to_str()
                    .is_some_and(|dir_name: &str| FMT_SKIP_DIRS.contains(&dir_name))
                {
                    Self::walk_and_process_attr_dir(
                        dir_buf, check, raw_buf, scratch, scanned, changed,
                    )?;
                }
            } else if name.as_encoded_bytes().ends_with(FMT_EXT_RS_SUFFIX) {
                *scanned += 1;
                Self::process_attr_file_one(dir_buf, check, raw_buf, scratch, changed)?;
            }
            dir_buf.pop();
        }
        Ok(())
    }

    /// Claims flattened workspace subdirectories dynamically via `cursor`, walking and formatting each subtree on worker threads.
    ///
    /// # Arguments
    ///
    /// - `&[PathBuf]` - Shared slice of flattened workspace subdirectories.
    /// - `&AtomicUsize` - Shared atomic work cursor.
    /// - `bool` - When `true`, inspects files without writing back to disk.
    ///
    /// # Returns
    ///
    /// - `io::Result<(usize, Vec<String>)>` - Tuple of `(scanned_count, changed_file_paths)` processed by this worker.
    fn process_attr_dirs_work_stealing(
        dirs: &[PathBuf],
        cursor: &AtomicUsize,
        check: bool,
    ) -> io::Result<(usize, Vec<String>)> {
        let mut changed: Vec<String> = Vec::new();
        let mut scanned: usize = 0;
        let mut raw_buf: Vec<u8> = Vec::with_capacity(FMT_WORKER_READ_BUF_CAP);
        let mut scratch: String = String::new();
        let mut dir_buf: PathBuf = PathBuf::with_capacity(256);
        let total: usize = dirs.len();
        loop {
            let idx: usize = cursor.fetch_add(1, Ordering::Relaxed);
            if idx >= total {
                break;
            }
            dir_buf.clear();
            dir_buf.push(&dirs[idx]);
            Self::walk_and_process_attr_dir(
                &mut dir_buf,
                check,
                &mut raw_buf,
                &mut scratch,
                &mut scanned,
                &mut changed,
            )?;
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
        let (first_hit, saw_non_ascii): (Option<usize>, bool) = scan_hash_cr_and_ascii(raw_buf);
        let Some(hit_pos) = first_hit else {
            if saw_non_ascii {
                let _: &str = from_utf8(raw_buf)
                    .map_err(|err: Utf8Error| io::Error::new(ErrorKind::InvalidData, err))?;
            }
            return Ok(());
        };
        let source: &str = if !saw_non_ascii && raw_buf[hit_pos..].is_ascii() {
            // SAFETY: Bytes before `hit_pos` and from `hit_pos..` are pure ASCII (`< 0x80`).
            unsafe { from_utf8_unchecked(raw_buf) }
        } else {
            from_utf8(raw_buf)
                .map_err(|err: Utf8Error| io::Error::new(ErrorKind::InvalidData, err))?
        };
        if check {
            if source_needs_hyperlane_attr_format_from(source, hit_pos, scratch) {
                changed.push(file_path.display().to_string());
            }
        } else if let Some((formatted, _)) =
            try_format_hyperlane_attributes_from(source, hit_pos, scratch)
        {
            changed.push(file_path.display().to_string());
            fs::write(file_path, formatted)?;
        }
        Ok(())
    }
}
