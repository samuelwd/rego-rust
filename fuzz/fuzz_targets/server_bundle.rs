#![no_main]
//! Tests a bundle. Its data, and each policy whose package is known, must be
//! within its roots, or loading it must return an error. Data above a root must
//! be an object. The first byte selects whether the rest is a compressed
//! archive, an archive, or text from which an archive is made.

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

/// Makes an archive from a text. Each file has its name on the first line, and
/// its contents up to the next line with only `--`.
fn archive(text: &str) -> Vec<u8> {
    let mut to = tar::Builder::new(Vec::new());
    for file in text.split("\n--\n") {
        let (name, text) = file.split_once('\n').unwrap_or((file, ""));
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        // A file whose name isn't allowed in an archive is left out.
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
