//! The tests write under the temporary folder and nowhere else.
//!
//! A test that runs the binary runs it in the folder cargo runs the tests in,
//! the root of the repository: one that gives no `-o` leaves the timeline of
//! the default name there, and one whose temporary disk is short leaves a
//! `faramir-temp` folder beside it. This file is named to be the last one
//! cargo runs (it runs them by name), so that it sees what the others left.

use std::path::Path;

#[test]
fn nothing_faramir_writes_by_default_is_left_in_the_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let left: Vec<String> = ["faramir.output.csv", "faramir.output.faramir", "faramir-temp"].iter().filter(|name| root.join(name).exists()).map(|name| name.to_string()).collect();
    assert!(
        left.is_empty(),
        "{left:?} in {}: a test ran faramir there with no -o (or it was run there by hand). Delete it, and give the test a folder of its own to run in",
        root.display()
    );
}
