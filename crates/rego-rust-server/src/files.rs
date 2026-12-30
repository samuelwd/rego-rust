//! Reads single files that the settings name.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use crate::load::Failure;
use crate::texts::too_long;

/// The maximum bytes of a file with certificates or a key.
pub(crate) const LARGEST_PEM: usize = 4 << 20;

/// Reads a text file of at most `most` bytes. Of a longer file, only one more byte is
/// read.
pub(crate) fn read(path: &Path, most: usize) -> Result<String, Failure> {
    text(path, read_bytes(path, most)?)
}

pub(crate) fn text(path: &Path, bytes: Vec<u8>) -> Result<String, Failure> {
    String::from_utf8(bytes).map_err(|_| Failure::of(path, "not valid UTF-8"))
}

/// Reads a file with a secret. Somebody may have set the secret itself instead of a file
/// name, so errors only show the name if there is such a file.
pub(crate) fn read_secret(setting: &str, path: &Path, most: usize) -> Result<String, Failure> {
    check_secret(path).map_err(|error| Failure(format!("{setting}: {error}")))?;
    read(path, most)
}

/// Checks only that the path exists. The error doesn't show the path, because it could be
/// the secret itself.
pub(crate) fn check_secret(path: &Path) -> Result<(), String> {
    let found = std::fs::metadata(path).map(drop);
    found.map_err(|error| {
        format!(
            "{error}. It must be the name of a file, which isn't shown as it could be the secret"
        )
    })
}

/// Reads a policy of at most `left` bytes. `most` is the limit for all policies together,
/// which the error names.
pub(crate) fn read_policy(path: &Path, left: usize, most: usize) -> Result<Vec<u8>, Failure> {
    let size = std::fs::metadata(path).map_err(|error| Failure::of(path, error))?;
    if size.len() > left as u64 {
        return Err(Failure::of(path, too_long(most)));
    }
    read_bytes(path, left)
}

/// Reads a file of at most `most` bytes. Of a longer file, only one more byte is read.
pub(crate) fn read_bytes(path: &Path, most: usize) -> Result<Vec<u8>, Failure> {
    read_shared(path, most, most)
}

/// Reads a file of at most `left` bytes. `most` is the limit that the file shares with
/// others, which the error names.
pub(crate) fn read_shared(path: &Path, left: usize, most: usize) -> Result<Vec<u8>, Failure> {
    // Opening a pipe would wait until something opens it for writing.
    let is_file = std::fs::metadata(path)
        .map_err(|error| Failure::of(path, error))?
        .is_file();
    if !is_file {
        return Err(Failure::of(path, "not a file"));
    }
    let file = File::open(path).map_err(|error| Failure::of(path, error))?;
    let mut bytes = Vec::new();
    file.take(left as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::of(path, error))?;
    if bytes.len() > left {
        let others = if left < most {
            " with the files before it"
        } else {
            ""
        };
        return Err(Failure::of(
            path,
            format_args!("over the limit of {most} bytes{others}"),
        ));
    }
    Ok(bytes)
}
