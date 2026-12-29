//! Reads files that the settings name one by one.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use crate::load::Failure;
use crate::texts::too_long;

/// The largest file with certificates or a key.
pub(crate) const LARGEST_PEM: usize = 4 << 20;

/// Reads a file with text, and no more of it than the limit and one byte.
pub(crate) fn read(path: &Path, most: usize) -> Result<String, Failure> {
    text(path, read_bytes(path, most)?)
}

pub(crate) fn text(path: &Path, bytes: Vec<u8>) -> Result<String, Failure> {
    String::from_utf8(bytes).map_err(|_| Failure::of(path, "not valid UTF-8"))
}

/// Reads a file whose name in the settings can be the secret itself, if somebody has mistaken
/// one for the other. So the name isn't told until there's such a file.
pub(crate) fn read_secret(setting: &str, path: &Path, most: usize) -> Result<String, Failure> {
    check_secret(path).map_err(|error| Failure(format!("{setting}: {error}")))?;
    read(path, most)
}

/// The same check alone.
pub(crate) fn check_secret(path: &Path) -> Result<(), String> {
    let found = std::fs::metadata(path).map(drop);
    found.map_err(|error| {
        format!(
            "{error}. It must be the name of a file, which isn't shown as it could be the secret"
        )
    })
}

/// Reads a policy, of which there can be `left` bytes more of the `most` of all.
pub(crate) fn read_policy(path: &Path, left: usize, most: usize) -> Result<Vec<u8>, Failure> {
    let size = std::fs::metadata(path).map_err(|error| Failure::of(path, error))?;
    if size.len() > left as u64 {
        return Err(Failure::of(path, too_long(most)));
    }
    read_bytes(path, left)
}

/// Reads a file, and no more of it than the limit and one byte.
pub(crate) fn read_bytes(path: &Path, most: usize) -> Result<Vec<u8>, Failure> {
    // To open a pipe would wait for its writer.
    let is_file = std::fs::metadata(path)
        .map_err(|error| Failure::of(path, error))?
        .is_file();
    if !is_file {
        return Err(Failure::of(path, "not a file"));
    }
    let file = File::open(path).map_err(|error| Failure::of(path, error))?;
    let mut bytes = Vec::new();
    file.take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::of(path, error))?;
    if bytes.len() > most {
        return Err(Failure::of(
            path,
            format_args!("over the limit of {most} bytes"),
        ));
    }
    Ok(bytes)
}
