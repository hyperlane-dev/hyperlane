use super::*;

/// Static methods for [`BenchmarkReport`].
impl BenchmarkReport {
    /// Renders a raw JSON Lines measurement file as a performance report.
    ///
    /// # Arguments
    ///
    /// - `&Path` - The raw measurement file.
    ///
    /// # Returns
    ///
    /// - `Result<String, String>` - The complete report, or a broken measurement error.
    pub fn render_report(path: &Path) -> Result<String, String> {
        let rows: Vec<MeasurementRow> = load_rows(path)?;
        if rows.is_empty() {
            return Err(NO_MEASUREMENTS_ERROR.to_owned());
        }
        let grouped: Cells = group_rows(rows);
        let empty: BTreeMap<u32, MeasurementResult> = BTreeMap::new();
        let mut report: String = String::new();
        report.push_str(REPORT_HEADER);
        for (cell, variants) in grouped {
            report.push_str(&format!(
                "\n{} / {} / concurrency {}\n",
                cell.protocol, cell.mode, cell.connections
            ));
            for variant in [BASELINE_VARIANT, CANDIDATE_VARIANT, CONTROL_VARIANT] {
                if let Some(results) = variants.get(variant) {
                    report.push_str(&describe(variant, results));
                }
            }
            let baseline: &BTreeMap<u32, MeasurementResult> =
                variants.get(BASELINE_VARIANT).unwrap_or(&empty);
            let candidate: &BTreeMap<u32, MeasurementResult> =
                variants.get(CANDIDATE_VARIANT).unwrap_or(&empty);
            let control: &BTreeMap<u32, MeasurementResult> =
                variants.get(CONTROL_VARIANT).unwrap_or(&empty);
            if baseline.is_empty() || candidate.is_empty() {
                report.push_str(&format!("  incomplete: {NOT_PAIRED_REASON}\n"));
                continue;
            }
            let (verdict, reason) = verdict_for(baseline, candidate, control);
            report.push_str(&format!("  => {verdict}: {reason}\n"));
        }
        report.push_str(REPORT_FOOTER);
        Ok(report)
    }
}
