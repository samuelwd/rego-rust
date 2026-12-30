#![no_main]
//! Tests the settings file, the command line, the environment variables, and
//! the file of tokens. No error may quote a token.

include!("server.rs");

use std::ffi::OsString;
use std::path::Path;

use libfuzzer_sys::fuzz_target;

use crate::auth::Tokens;
use crate::settings::Given;

fuzz_target!(|text: &str| {
    let _ = Given::from_file(text);
    let lines = || text.lines().filter(|line| !line.contains("config"));
    let _ = config::read(lines().map(OsString::from), std::iter::empty());
    let variables = lines().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        let name = settings::variable(name.trim_start_matches("--"));
        Some((name.into(), value.into()))
    });
    let _ = config::read(std::iter::empty(), variables);
    if let Err(failure) = Tokens::of(text, Path::new("tokens")) {
        let quoted = text
            .split_whitespace()
            .find(|word| word.len() >= 32 && failure.0.contains(word));
        assert_eq!(quoted, None);
    }
});
