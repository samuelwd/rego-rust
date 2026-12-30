//! Requests to a policy server with OPA's REST API, and the answers that OPA
//! 1.22.2 gave to them.
//!
//! The cases are the files in `cases/`. [`run::run`] sends them to any server
//! that has the policies and data of `folders/`, and compares the status, the
//! headers in [`case::HEADERS`], and the body. The README describes the format
//! and the program.

pub mod case;
pub mod compare;
pub mod gzip;
pub mod http;
pub mod opa;
pub mod run;

use std::path::PathBuf;

/// Returns the folder of the cases in this repository.
#[must_use]
pub fn cases() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "cases"].iter().collect()
}

/// Returns the folder with the policies, data, and settings that the cases
/// expect.
#[must_use]
pub fn folders() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "folders"].iter().collect()
}
