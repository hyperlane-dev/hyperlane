use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [CostAttributionTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Fixed-size array of 64 cache-line-aligned per-tenant ledger shards.
pub(crate) type LedgerShardArray = [TenantLedgerShard; LEDGER_SHARD_COUNT];

/// Fixed-size array of 16 lock-free tenant ledger slots inside one shard.
pub(crate) type LedgerSlotArray = [TenantLedgerSlot; LEDGER_SLOTS_PER_SHARD];

/// Fixed-size atomic byte storage holding one validated tenant identifier (`<= 64` bytes).
pub(crate) type TenantNameBytes = [AtomicU8; MAX_TENANT_ID_LEN];

/// Stack buffer used to format decimal `u64` numbers without heap allocation.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Resolved active cost rates `(tier_index, multiplier_bps, base_units, ingress_per_kib, egress_per_kib, compute_per_ms)`.
pub(crate) type ResolvedCostRates = (Option<usize>, u64, u64, u64, u64, u64);

/// Resolved tenant budget thresholds `(soft_budget_units, hard_budget_units)`.
pub(crate) type ResolvedTenantBudget = (Option<u64>, Option<u64>);
