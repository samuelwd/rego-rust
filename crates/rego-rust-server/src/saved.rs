//! Saves a copy of each downloaded bundle in a folder named in the settings. A server that
//! starts while the bundle service is unavailable can use the copies. A copy has the bytes that
//! the service sent, and is checked like a download when it's read.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use tokio::task::spawn_blocking;
use tokio::time::sleep;

use crate::download::SHORTEST_WAIT;
use crate::events::{Event, random, shown};
use crate::server::Server;

/// A saved bundle as the service sent it, and the time when it was written, in seconds since
/// 1970.
pub(crate) struct Copy {
    pub bytes: Vec<u8>,
    pub at: u64,
}

/// The bundles that are still to be written. Only the newest version of each is kept.
#[derive(Default)]
pub(crate) struct ToSave {
    bundles: Mutex<BTreeMap<String, Arc<Vec<u8>>>>,
    more: Notify,
}

impl ToSave {
    fn bundles(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Vec<u8>>>> {
        self.bundles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, name: &str, bytes: Arc<Vec<u8>>) {
        self.bundles().insert(name.into(), bytes);
        self.more.notify_one();
    }
}

/// Writes the copies until the process ends. Decisions and downloads don't wait for the writes,
/// so a disk that doesn't respond delays only the copies.
pub(crate) async fn watch(server: Arc<Server>) {
    let Some((folder, longest)) = (server.config.service.as_ref())
        .and_then(|service| Some((service.persist.clone()?, service.interval)))
    else {
        return;
    };
    let looked = folder.clone();
    let shared = spawn_blocking(move || is_shared(&looked));
    if let Ok(Ok(true)) = shared.await {
        let folder = &folder.display().to_string();
        server.events.report(&Event::SharedFolder(folder));
    }
    let mut wait = SHORTEST_WAIT;
    let mut failures = BTreeMap::new();
    loop {
        let waiting = server.downloads.to_save.bundles().clone();
        if waiting.is_empty() {
            server.downloads.to_save.more.notified().await;
            continue;
        }
        let mut has_failed = false;
        for (name, bytes) in waiting {
            let (folder, own, copy) = (folder.clone(), name.clone(), Arc::clone(&bytes));
            let written = spawn_blocking(move || write(&folder, &own, &copy)).await;
            let result = written.unwrap_or_else(|_| Err("internal error".into()));
            let failure = result.err().map(|reason| shown(&reason));
            server.downloads.saved(&name, failure.is_none());
            match &failure {
                Some(reason) => {
                    has_failed = true;
                    if failures.get(&name) != Some(reason) {
                        server.events.report(&Event::SaveFailed {
                            bundle: &name,
                            reason,
                        });
                    }
                }
                None => {
                    // A newer version may have been added during the write. That version stays
                    // in the list.
                    let mut bundles = server.downloads.to_save.bundles();
                    if bundles
                        .get(&name)
                        .is_some_and(|now| Arc::ptr_eq(now, &bytes))
                    {
                        bundles.remove(&name);
                    }
                    drop(bundles);
                    if failures.contains_key(&name) {
                        server.events.report(&Event::SavedAgain(&name));
                    }
                }
            }
            match failure {
                Some(reason) => failures.insert(name, reason),
                None => failures.remove(&name),
            };
        }
        if has_failed {
            sleep(wait).await;
            wait = (wait * 2).min(longest).max(SHORTEST_WAIT);
        } else {
            wait = SHORTEST_WAIT;
        }
    }
}

fn path(folder: &Path, name: &str) -> PathBuf {
    folder.join(format!("{name}.tar.gz"))
}

/// Writes a copy under a temporary name and then renames it, so that readers never find an
/// incomplete file.
fn write(folder: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = path(folder, name);
    let of_path = |error: io::Error| format!("{path:?}: {error}");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
        .map_err(of_path)?;
    is_shared(folder)?;
    remove_unfinished(folder, name).map_err(of_path)?;
    // The name is random, so two servers that share the folder never write to the same file.
    let number = random().ok_or("internal error")?;
    let new = folder.join(format!("{name}.tar.gz.{number:032x}.new"));
    let write = || {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&new, &path)
    };
    if let Err(error) = write() {
        let _ = fs::remove_file(&new);
        return Err(of_path(error));
    }
    match File::open(folder).and_then(|folder| folder.sync_all()) {
        // Some network file systems don't support syncing a folder.
        Err(error)
            if !matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::Unsupported
            ) =>
        {
            Err(of_path(error))
        }
        _ => Ok(()),
    }
}

/// Removes temporary files left by a server that ended during a write. If another server is
/// still writing the file, its rename fails and it tries again.
fn remove_unfinished(folder: &Path, name: &str) -> io::Result<()> {
    let beginning = format!("{name}.tar.gz.");
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let file = entry.file_name();
        let number = (file.to_str())
            .and_then(|file| file.strip_prefix(&beginning))
            .and_then(|rest| rest.strip_suffix(".new"));
        if number.is_some_and(|number| {
            number.len() == 32 && number.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            match fs::remove_file(entry.path()) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Checks who can write to a folder, and returns whether its group can replace the files in it.
/// Anyone who can write to a folder can rename its files, and so bring back an old copy that
/// the server wrote. If the folder is sticky, users can rename only their own files. A folder
/// that everyone can write to is therefore refused unless it's sticky. Group access is allowed,
/// because a mounted volume may grant it although the files belong to the server alone.
fn is_shared(folder: &Path) -> Result<bool, String> {
    let refused = |reason: &str| Err(format!("{folder:?}: {reason}"));
    let found = fs::metadata(folder).map_err(|error| format!("{folder:?}: {error}"))?;
    if own_user().is_some_and(|own| found.uid() != own && found.uid() != 0) {
        return refused("the folder belongs to another user");
    }
    let is_sticky = found.mode() & 0o1000 != 0;
    if found.mode() & 0o002 != 0 && !is_sticky {
        return refused("others can write to the folder");
    }
    Ok(found.mode() & 0o020 != 0 && !is_sticky)
}

/// Returns the user ID that the process uses for file access.
fn own_user() -> Option<u32> {
    // The owner of `/proc/self` isn't used: if the program file has capabilities, that folder
    // belongs to root.
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    line.split_ascii_whitespace().nth(3)?.parse().ok()
}

/// Reads a copy, or returns `None` if there is none. A copy that another user could have
/// changed is refused, and so is one of more than `most` bytes. The owner of the copy is
/// checked only if the process's own user ID can be read.
pub(crate) fn read(folder: &Path, name: &str, most: usize) -> Result<Option<Copy>, String> {
    let path = path(folder, name);
    let of_path = |error: io::Error| format!("{path:?}: {error}");
    let refused = |reason: &str| Err(format!("{path:?}: {reason}"));
    let named = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        named => named.map_err(of_path)?,
    };
    is_shared(folder)?;
    // Opening a named pipe would block until something opens it for writing.
    if !named.is_file() {
        return refused("it isn't a regular file");
    }
    let file = File::open(&path).map_err(of_path)?;
    let found = file.metadata().map_err(of_path)?;
    if (found.dev(), found.ino()) != (named.dev(), named.ino()) {
        return refused("it was replaced while it was opened");
    }
    if own_user().is_some_and(|own| own != found.uid()) {
        return refused("it belongs to another user");
    }
    if found.nlink() > 1 {
        return refused("it has another hard link");
    }
    if found.mode() & 0o022 != 0 {
        return refused("its group or others can write it");
    }
    let mut bytes = Vec::new();
    file.take((most as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(of_path)?;
    if bytes.len() > most {
        return refused(&format!("over the limit of {most} bytes"));
    }
    Ok(Some(Copy {
        bytes,
        at: u64::try_from(found.mtime()).unwrap_or(0),
    }))
}
