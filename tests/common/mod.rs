//! Shared test support.
//!
//! The synthetic hives and transaction logs the tests build (`HiveBuilder`,
//! `build_log`, `build_dirty`, `TempDir`…) are the dirtyhive crate's own
//! testing module: the hives faramir is tested on are the ones the crate that
//! reads them is tested on. What is here is only what is faramir's.
#![allow(dead_code, unused_imports)]

use std::path::PathBuf;

pub use dirtyhive::testing::*;

pub mod evtx_fixture;

/// Repo-relative fixture path.
pub fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(rel)
}

/// Collision-free suffix for temp file names: nanoseconds plus a process-wide
/// counter (Windows clocks tick every 100 ns and tests run in parallel).
pub fn unique_suffix() -> String {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    format!("{}_{n}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0))
}
