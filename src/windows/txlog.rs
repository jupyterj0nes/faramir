//! Transaction logs.
//!
//! Finding the `.LOG1` / `.LOG2` of a dirty hive wherever the collector left
//! them, checking that they are its own, validating every entry and replaying
//! them is the [`dirtyhive`] crate (`dirtyhive::txlog`; the replay engine is
//! `blockcarve::hive_logs`). [`super::hives::open_hive`] reads a hive through
//! it and says what happened under faramir's codes.

/// Forgets the index of log files kept for an evidence root (the search walks
/// a root once and keeps what it found): for a run that changes the files of a
/// root it has already searched, as the tests do.
pub use dirtyhive::txlog::clear_log_index;
