//! The statistical primitives of the hunt: tail probabilities against the
//! values the same statistic took on reference rows, and the correction that
//! keeps the rate of false discoveries at alpha across rows. They are the
//! huntscale crate's, the ones masstin's graph-hunt and the other tools use.
//!
//! No tuning constants live here. The only externally chosen number in the
//! whole hunt is alpha (`--alpha`, default 0.05).

pub use huntscale::stats::{benjamini_hochberg, empirical_p, share, upper_tail};
