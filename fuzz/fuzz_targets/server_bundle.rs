#![no_main]
//! A bundle: all of it within its roots, or an error. The first byte says whether
//! the rest is a compressed archive, an archive, or files to make one of.

include!("server.rs");

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use libfuzzer_sys::fuzz_target;

const MOST: usize = 1 << 20;
const RULES: bundle::Rules<'static> = bundle::Rules {
    most: MOST,
    policies: 1 << 20,
    keys: None,
};

fn compressed(bytes: &[u8]) -> Vec<u8> {
    let mut to = GzEncoder::new(Vec::new(), Compression::none());
    to.write_all(bytes).expect("a Vec takes all");
    to.finish().expect("a Vec takes all")
}

/// Files with a name to the end of the line, and a text to the next line of `--`.
fn archive(text: &str) -> Vec<u8> {
    let mut to = tar::Builder::new(Vec::new());
    for file in text.split("\n--\n") {
        let (name, text) = file.split_once('\n').unwrap_or((file, ""));
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        // A name that can't be in an archive makes no file of it.
        let _ = to.append_data(&mut header, name, text.as_bytes());
    }
    to.into_inner().expect("a Vec takes all")
}

fuzz_target!(|bytes: &[u8]| {
    let Some((kind, bytes)) = bytes.split_first() else {
        return;
    };
    let bytes = match (kind % 4, std::str::from_utf8(bytes)) {
        (0, _) => bytes.to_vec(),
        (1, _) | (_, Err(_)) => compressed(bytes),
        (_, Ok(text)) => compressed(&archive(text)),
    };
    let Ok(contents) = bundle::of_archive(&bytes[..], "fuzz".into(), RULES) else {
        return;
    };
    let roots = &contents.bundle.roots;
    for (at, value, size) in &contents.data {
        assert!(*size <= MOST);
        let is_inside = roots.have(at) || roots.are_below(at) && value.entries().is_some();
        assert!(is_inside, "{at:?} {roots:?}");
    }
    for module in &contents.modules {
        let package = module.package.as_ref();
        assert!(package.is_none_or(|package| roots.have(package)));
    }
});
