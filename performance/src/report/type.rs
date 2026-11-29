use super::*;

/// Variant and repeat measurement maps keyed by workload cell.
pub(crate) type Cells = BTreeMap<Cell, BTreeMap<String, BTreeMap<u32, MeasurementResult>>>;
