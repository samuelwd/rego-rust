//! Notices changes of files by checking them at regular intervals. This also
//! works for network folders and for the links in a Kubernetes volume.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::{sleep, timeout};

use crate::bundle::is_kept;
use crate::config::Config;
use crate::events::Event;
use crate::loads::LONGEST_LOAD;
use crate::server::Server;
use crate::sources::files_of;

/// The real path of a file, its length, and its time, or `None` if the file
/// can't be found. For a folder, only the path counts, because its time also
/// changes with files that the server doesn't read.
type Stamp = Option<(PathBuf, Option<(u64, Option<SystemTime>)>)>;

/// The state of the policy, data, credential, and runtime files watched for
/// automatic reloads.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Seen(Vec<(PathBuf, Stamp)>);

impl Seen {
    pub fn now(config: &Config) -> Self {
        let mut paths = Vec::new();
        if let Some(folder) = &config.folder {
            paths.push(folder.clone());
            paths.extend(below(folder, |_| false));
        }
        for bundle in &config.bundles {
            paths.push(bundle.clone());
            if bundle.is_dir() {
                let is_signed = !config.verify_keys.is_empty();
                paths.extend(below(bundle, |name| is_kept(name, is_signed)));
            }
        }
        paths.extend(
            config
                .files
                .iter()
                .chain(&config.tokens)
                .chain(&config.runtime)
                .chain(config.verify_keys.iter().map(|(_, path)| path))
                .cloned(),
        );
        paths.extend(
            config
                .network
                .iter()
                .flat_map(|network| &network.authorities)
                .cloned(),
        );
        if let Some(tls) = &config.tls {
            paths.extend(
                [&tls.certificate, &tls.key]
                    .into_iter()
                    .chain(&tls.client_ca)
                    .cloned(),
            );
        }
        Seen(
            paths
                .into_iter()
                .map(|path| (path.clone(), stamp(&path)))
                .collect(),
        )
    }
}

/// Returns the files in a folder that a load reads. If the folder can't be
/// read, the list is empty, which is a change too unless it was empty before.
fn below(folder: &Path, keeps: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    files_of(folder, keeps)
        .into_iter()
        .flatten()
        .map(|file| file.path)
        .collect()
}

fn stamp(path: &Path) -> Stamp {
    // A Kubernetes volume is replaced as a whole, and its links then lead to
    // another place.
    let real = path.canonicalize().ok()?;
    let data = real.metadata().ok()?;
    let of_file = (!data.is_dir()).then(|| (data.len(), data.modified().ok()));
    Some((real, of_file))
}

/// After this many checks in a row that each found a new change, the files are
/// loaded as they are. Otherwise, somebody who keeps changing one file could
/// prevent a new policy that denies access from being loaded.
const MOST_RESTLESS: u32 = 5;
/// The maximum number of checks between two tries of a load that fails.
const LONGEST_WAIT: u32 = 60;

/// Why the files are loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    Changed,
    /// The files changed, and each check found another change.
    Restless,
    /// The last load failed, but the reason may be gone.
    Failed,
}

/// Decides after each check whether to load the files.
struct Watch<S> {
    /// The state at the last load, and the state at the last check.
    loaded: S,
    last: S,
    /// The number of checks in a row that found another state than `loaded`.
    changed: u32,
    /// The number of checks since a load that failed, and the number after
    /// which the next try follows.
    waited: u32,
    wait: u32,
}

impl<S: Clone + PartialEq> Watch<S> {
    fn new(loaded: S) -> Self {
        Watch {
            last: loaded.clone(),
            loaded,
            changed: 0,
            waited: 0,
            wait: 1,
        }
    }

    /// Two checks in a row must find the same state, so that files that are
    /// still being written aren't loaded. After [`MOST_RESTLESS`] checks that
    /// each found a new change, the files are loaded anyway. A load that failed
    /// is tried again.
    fn look(&mut self, now: S, has_failed: bool) -> Option<Reason> {
        let reason = if now != self.loaded {
            self.changed += 1;
            match now == self.last {
                true => Some(Reason::Changed),
                false if self.changed >= MOST_RESTLESS => Some(Reason::Restless),
                false => None,
            }
        } else {
            self.changed = 0;
            self.waited += 1;
            (has_failed && self.waited >= self.wait).then_some(Reason::Failed)
        };
        if let Some(reason) = reason {
            self.wait = if reason == Reason::Failed {
                (self.wait * 2).min(LONGEST_WAIT)
            } else {
                1
            };
            (self.changed, self.waited) = (0, 0);
            self.loaded = now.clone();
        }
        self.last = now;
        reason
    }
}

/// Reloads after each change since `loaded`, and after a load that failed.
pub(crate) async fn watch(server: Arc<Server>, loaded: Seen, every: Duration) {
    let mut watch = Watch::new(loaded);
    loop {
        sleep(every).await;
        let looking = Arc::clone(&server);
        let mut look = tokio::task::spawn_blocking(move || Seen::now(&looking.config));
        let seen = loop {
            match timeout(LONGEST_LOAD, &mut look).await {
                Ok(seen) => break seen,
                // The check of a file hangs. The reload reports which part has
                // that file, and loads the changes of the other parts.
                Err(_) => drop(Arc::clone(&server).reload().await),
            }
        };
        let Ok(now) = seen else {
            continue;
        };
        let Some(reason) = watch.look(now, !server.failed_loads().is_empty()) else {
            continue;
        };
        if reason == Reason::Restless {
            server.events.report(&Event::Restless);
        }
        // `reload` reports its failures itself.
        Arc::clone(&server).reload().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Command, read};

    /// If a file weren't watched, a removed token or CA would stay in use.
    #[test]
    fn every_file_of_the_settings_is_watched() {
        let folder = std::env::temp_dir().join(format!("rego-watched-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("below")).unwrap();
        let settings = [
            ("policy", ""),
            ("policies", ""),
            ("bundle", ""),
            ("tokens", ""),
            ("tls-cert", ""),
            ("tls-key", ""),
            ("client-ca", ""),
            ("runtime", ""),
            ("network-host", "example.com"),
            ("network-ca", ""),
            ("bundle-verify-key", "id="),
        ];
        let mut arguments = Vec::new();
        let mut files = Vec::new();
        for (setting, value) in settings {
            let file = match setting {
                "policies" => folder.join("below/a.rego"),
                "network-host" => {
                    arguments.push(format!("--{setting}={value}").into());
                    continue;
                }
                _ => folder.join(setting).with_extension("json"),
            };
            std::fs::write(&file, "1").unwrap();
            let named = match setting {
                "policies" => folder.join("below"),
                _ => file.clone(),
            };
            arguments.push(format!("--{setting}={value}{}", named.display()).into());
            files.push(file);
        }
        let config = match read(arguments.into_iter(), std::iter::empty()).unwrap() {
            Command::Run(config) => config,
            other => panic!("{other:?}"),
        };
        let mut before = Seen::now(&config);
        assert!(before == Seen::now(&config));
        for file in files {
            std::fs::write(&file, "22").unwrap();
            let now = Seen::now(&config);
            assert!(now != before, "{file:?}");
            // Replaces the file with a link to another file that has the same
            // length and time.
            let other = folder.join("other");
            std::fs::write(&other, "33").unwrap();
            let time = file.metadata().unwrap().modified().unwrap();
            std::fs::File::options()
                .write(true)
                .open(&other)
                .unwrap()
                .set_modified(time)
                .unwrap();
            std::fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(&other, &file).unwrap();
            before = Seen::now(&config);
            assert!(now != before, "{file:?}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Returns the checks after which the files are loaded.
    fn loads(looks: impl IntoIterator<Item = (u32, bool)>) -> Vec<(u32, Reason)> {
        let mut watch = Watch::new(0);
        let looks = (1..).zip(looks);
        looks
            .filter_map(|(at, (now, has_failed))| Some((at, watch.look(now, has_failed)?)))
            .collect()
    }

    #[test]
    fn a_change_is_loaded_when_it_rests() {
        assert_eq!(
            loads([0, 1, 1, 1, 1].map(|now| (now, false))),
            [(3, Reason::Changed)]
        );
        assert_eq!(
            loads([1, 2, 3, 3, 4, 0, 0].map(|now| (now, false))),
            [(4, Reason::Changed), (7, Reason::Changed)]
        );
        // A change that was undone doesn't count.
        assert_eq!(loads([1, 0, 1, 0].map(|now| (now, false))), []);
    }

    #[test]
    fn what_never_rests_is_loaded_too() {
        assert_eq!(
            loads((1..=11).map(|now| (now, false))),
            [(5, Reason::Restless), (10, Reason::Restless)]
        );
    }

    #[test]
    fn a_failed_load_is_tried_again() {
        let at: Vec<u32> = loads((0..300).map(|_| (0, true)))
            .into_iter()
            .map(|(at, _)| at)
            .collect();
        assert_eq!(at, [1, 3, 7, 15, 31, 63, 123, 183, 243]);
        // A change is loaded once two checks have found it, without waiting for
        // the next try, and the waiting time starts again.
        let looks = [
            (0, true),
            (0, true),
            (0, true),
            (1, true),
            (1, true),
            (1, true),
            (1, false),
            (1, false),
        ];
        let failed = Reason::Failed;
        assert_eq!(
            loads(looks),
            [(1, failed), (3, failed), (5, Reason::Changed), (6, failed)]
        );
    }
}
