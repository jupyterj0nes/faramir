pub mod errors;
pub mod event;
pub mod csv_out;
pub mod parsers;
pub mod ingest;
#[macro_use]
pub mod windows;
pub mod browser_ext;
pub mod carve;
pub mod hunt;
pub mod jobs;
/// Where what faramir keeps of a case or of a timeline is written: one file.
pub mod statefile;
pub mod case;
pub mod resources;
pub mod progress;
pub mod teach;
pub mod live;
pub mod remove;
/// The rows of a timeline, what narrows them and what is counted of them: the
/// window and the command line read a case through it.
#[path = "ui/data.rs"]
pub mod rows;
#[cfg_attr(not(feature = "ui"), allow(dead_code))]
pub mod agentlink;
pub mod casework;
#[cfg(feature = "ui")]
pub mod ui;
