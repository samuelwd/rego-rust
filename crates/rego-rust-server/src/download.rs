//! Downloads bundles from the service of the settings, and looks for new ones from
//! time to time. What fails leaves the bundle in use as it is.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use http_body_util::Full;
use hyper::header::{ETAG, HeaderValue, IF_NONE_MATCH};
use hyper::{Request, StatusCode};
use tokio::sync::Notify;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep_until, timeout};

use crate::auth::seconds;
use crate::bundle::{Rules, of_archive};
use crate::client::{Access, refused};
use crate::events::{Event, random, shown};
use crate::saved::{self, ToSave};
use crate::server::Server;
use crate::service::Service;
use crate::signature::Keys;

/// The first wait after a failure. Each further one is twice as long.
pub(crate) const SHORTEST_WAIT: Duration = Duration::from_secs(1);
/// The longest ETag that is sent back.
const LONGEST_TAG: usize = 1024;

/// What is known of the downloads of a bundle. Times are in seconds since 1970.
#[derive(Debug, Clone, Default)]
pub(crate) struct State {
    /// The last request, and the last one with a good answer.
    pub requested_at: Option<u64>,
    pub answered_at: Option<u64>,
    /// The last answer with a bundle, and the last time that one was put in use.
    pub downloaded_at: Option<u64>,
    pub activated_at: Option<u64>,
    /// Of the bundle in use.
    pub revision: Option<String>,
    /// Why the last try failed.
    pub failure: Option<String>,
    /// The last time that the service gave a good bundle, or said that the one in use is
    /// the newest.
    checked_at: Option<u64>,
    /// The last try, if it failed.
    failed_at: Option<u64>,
    failures: u64,
    is_active: bool,
    /// When the copy was written that is in use, as the service hasn't given a bundle yet.
    pub copy_at: Option<u64>,
    /// The last copy couldn't be written.
    is_unsaved: bool,
}

/// The state of all bundles that are downloaded.
#[derive(Default)]
pub(crate) struct Downloads {
    states: Mutex<BTreeMap<String, State>>,
    /// Has all bundles looked for at once.
    pub wake: Notify,
    /// Something is worth telling the service.
    pub change: Notify,
    pub to_save: ToSave,
    is_saving: bool,
    /// The last status couldn't be sent. `None` if none is.
    is_untold: Option<AtomicBool>,
}

impl Downloads {
    pub fn new(service: Option<&Service>) -> Self {
        let bundles = service.into_iter().flat_map(|service| &service.bundles);
        let states = bundles.map(|(name, _)| (name.clone(), State::default()));
        Downloads {
            states: Mutex::new(states.collect()),
            wake: Notify::new(),
            change: Notify::new(),
            to_save: ToSave::default(),
            is_saving: service.is_some_and(|service| service.persist.is_some()),
            is_untold: service
                .is_some_and(|service| service.status.is_some())
                .then(AtomicBool::default),
        }
    }

    fn states(&self) -> MutexGuard<'_, BTreeMap<String, State>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state of each bundle now.
    pub fn now(&self) -> BTreeMap<String, State> {
        self.states().clone()
    }

    pub fn told(&self, is_good: bool) {
        if let Some(is_untold) = &self.is_untold {
            is_untold.store(!is_good, Relaxed);
        }
    }

    pub fn saved(&self, name: &str, is_good: bool) {
        self.change(name, |state| state.is_unsaved = !is_good);
    }

    fn change(&self, name: &str, change: impl FnOnce(&mut State)) {
        change(self.states().entry(name.into()).or_default());
    }

    fn record(&self, name: &str, is_good: bool) {
        let mut states = self.states();
        let state = states.entry(name.into()).or_default();
        if is_good {
            state.checked_at = seconds();
            state.failed_at = None;
            state.is_active = true;
        } else {
            state.failed_at = seconds();
            state.failures += 1;
        }
    }

    /// The states as a JSON object, or `None` if nothing is downloaded.
    pub fn json(&self) -> Option<String> {
        let states = self.states();
        let members = states.iter().map(|(name, state)| {
            let last = match (state.failed_at, state.checked_at) {
                (Some(_), _) => "failed",
                (None, Some(_)) => "ok",
                (None, None) => "none",
            };
            // The name needs no escapes: the settings allow only plain ones.
            let mut text = format!(
                "\"{name}\":{{\"active\":{},\"last_download\":\"{last}\"",
                state.is_active
            );
            for (name, time) in [
                ("checked_at", state.checked_at),
                ("last_download_failed_at", state.failed_at),
                ("saved_copy_at", state.copy_at),
            ] {
                if let Some(time) = time {
                    let _ = write!(text, ",\"{name}\":{time}");
                }
            }
            text + "}"
        });
        let members: Vec<String> = members.collect();
        (!members.is_empty()).then(|| format!("{{{}}}", members.join(",")))
    }

    /// Adds what `/metrics` has of them.
    pub fn metrics(&self, text: &mut String) {
        let states = self.states();
        type Number = fn(&State) -> u64;
        let all: [(&str, &str, Number); 7] = [
            ("rego_bundle_active", "gauge", |state| {
                state.is_active.into()
            }),
            ("rego_bundle_failed_downloads_total", "counter", |state| {
                state.failures
            }),
            ("rego_bundle_last_download_failed", "gauge", |state| {
                state.failed_at.is_some().into()
            }),
            (
                "rego_bundle_last_check_timestamp_seconds",
                "gauge",
                |state| state.checked_at.unwrap_or(0),
            ),
            ("rego_bundle_saved_copy_in_use", "gauge", |state| {
                state.copy_at.is_some().into()
            }),
            (
                "rego_bundle_saved_copy_timestamp_seconds",
                "gauge",
                |state| state.copy_at.unwrap_or(0),
            ),
            ("rego_bundle_last_save_failed", "gauge", |state| {
                state.is_unsaved.into()
            }),
        ];
        let count = if self.is_saving { all.len() } else { 4 };
        for (metric, kind, number) in &all[..count] {
            if !states.is_empty() {
                let _ = writeln!(text, "# TYPE {metric} {kind}");
            }
            for (name, state) in states.iter() {
                let _ = writeln!(text, "{metric}{{bundle=\"{name}\"}} {}", number(state));
            }
        }
        if let Some(is_untold) = &self.is_untold {
            let _ = writeln!(
                text,
                "# TYPE rego_bundle_last_status_failed gauge\n\
                 rego_bundle_last_status_failed {}",
                u8::from(is_untold.load(Relaxed))
            );
        }
    }
}

/// What the service gave.
enum Given {
    /// The bundle is still the one whose tag was sent.
    Same,
    New {
        bytes: Vec<u8>,
        tag: Option<HeaderValue>,
    },
}

/// The tag of the bundle in use, and the keys that it was checked with.
struct Tag {
    text: HeaderValue,
    keys: Option<Arc<Keys>>,
}

/// A bundle, and when to look for it.
struct Watched {
    name: String,
    path: String,
    next: Instant,
    /// The wait after the next failure.
    wait: Duration,
    tag: Option<Tag>,
    /// The last failure, which the log has once.
    failure: Option<String>,
    /// There can be a copy, which wasn't needed yet.
    has_copy: bool,
    /// The hash of what was saved last.
    saved: Option<Vec<u8>>,
}

/// The time to the next look, so that the servers of a fleet don't come together.
fn pause(interval: Duration) -> Duration {
    let half = interval.as_millis() / 2;
    let more = random().map_or(0, |random| random % (half + 1));
    interval + Duration::from_millis(u64::try_from(more).unwrap_or(0))
}

/// Looks for all bundles, one after the other, until the process ends.
pub(crate) async fn watch(server: Arc<Server>) {
    let Some(service) = &server.config.service else {
        return;
    };
    let now = Instant::now();
    let watched = service.bundles.iter().map(|(name, path)| Watched {
        name: name.clone(),
        path: path.clone(),
        next: now,
        wait: SHORTEST_WAIT,
        tag: None,
        failure: None,
        has_copy: service.persist.is_some(),
        saved: None,
    });
    let mut watched: Vec<Watched> = watched.collect();
    let mut disk_responds = true;
    loop {
        let Some(at) = watched.iter().map(|bundle| bundle.next).min() else {
            return;
        };
        tokio::select! {
            () = sleep_until(at) => {}
            () = server.downloads.wake.notified() => {
                let now = Instant::now();
                watched.iter_mut().for_each(|bundle| bundle.next = now);
            }
        }
        let now = Instant::now();
        for bundle in watched.iter_mut().filter(|bundle| bundle.next <= now) {
            let before = server.downloads.now().remove(&bundle.name);
            let before = before.unwrap_or_default();
            // It can quote a name in the bundle, and the status has it too.
            let result = look(&server, service, bundle).await;
            let result = result.map_err(|reason| shown(&reason));
            let is_good = result.is_ok();
            server.downloads.record(&bundle.name, is_good);
            server.downloads.change(&bundle.name, |state| {
                state.failure = result.as_ref().err().cloned();
                if state.failure != before.failure || state.activated_at != before.activated_at {
                    server.downloads.change.notify_one();
                }
            });
            let wait = if is_good {
                bundle.wait = SHORTEST_WAIT;
                pause(service.interval)
            } else {
                let wait = bundle.wait.min(service.interval);
                bundle.wait = (wait * 2).min(service.interval);
                wait
            };
            bundle.next = Instant::now() + wait;
            let failure = result.err();
            if let Some(reason) = &failure
                && bundle.failure != failure
            {
                server.events.report(&Event::DownloadFailed {
                    bundle: &bundle.name,
                    reason,
                });
            }
            if failure.is_none() && bundle.failure.is_some() {
                server.events.report(&Event::DownloadsAgain(&bundle.name));
            }
            if std::mem::take(&mut bundle.has_copy) && failure.is_some() && disk_responds {
                disk_responds = use_copy(&server, service, bundle).await;
            }
            bundle.failure = failure;
        }
    }
}

/// Downloads a bundle if it's a new one, checks it, and puts it in use.
async fn look(server: &Arc<Server>, service: &Service, bundle: &mut Watched) -> Result<(), String> {
    let own = Arc::clone(server);
    // The keys too: a load can hold them for long.
    let read = spawn_blocking(move || {
        let access = own.config.service.as_ref().map(Access::read);
        (own.files.keys(), access)
    });
    let (keys, access) = read.await.map_err(|_| "internal error")?;
    let access = access.ok_or("there's no service")?;
    let access = access.map_err(|failure| failure.to_string())?;
    // After a change of the keys, a bundle has to be checked again.
    let tag = bundle.tag.as_ref().filter(|tag| match (&tag.keys, &keys) {
        (None, None) => true,
        (Some(old), Some(new)) => Arc::ptr_eq(old, new),
        _ => false,
    });
    let tag = tag.map(|tag| tag.text.clone());
    let downloads = &server.downloads;
    downloads.change(&bundle.name, |state| state.requested_at = seconds());
    let fetched = timeout(service.time, fetch(service, access, &bundle.path, tag));
    let given = fetched
        .await
        .map_err(|_| format!("no answer within {} seconds", service.time.as_secs()))??;
    downloads.change(&bundle.name, |state| {
        state.answered_at = seconds();
        if matches!(given, Given::New { .. }) {
            state.downloaded_at = state.answered_at;
        }
    });
    let Given::New { bytes, tag } = given else {
        return Ok(());
    };
    let bytes = Arc::new(bytes);
    let hash = match service.persist {
        None => None,
        Some(_) => {
            let bytes = Arc::clone(&bytes);
            let hash = spawn_blocking(move || digest(&SHA256, &bytes).as_ref().to_vec());
            Some(hash.await.map_err(|_| "internal error")?)
        }
    };
    // Kept until it's written. One without a change was written before.
    let to_save = (hash.is_some() && hash != bundle.saved).then(|| Arc::clone(&bytes));
    let checked_with = keys.clone();
    put_in_use(server, &bundle.name, bytes, keys, None).await?;
    if let Some(bytes) = to_save {
        downloads.to_save.add(&bundle.name, bytes);
        bundle.saved = hash;
    }
    bundle.tag = tag.map(|text| Tag {
        text,
        keys: checked_with,
    });
    Ok(())
}

/// Checks a bundle and puts it in use: one that was downloaded, or a copy, with the time that it
/// was written.
async fn put_in_use(
    server: &Arc<Server>,
    name: &str,
    bytes: Arc<Vec<u8>>,
    keys: Option<Arc<Keys>>,
    copy_at: Option<u64>,
) -> Result<(), String> {
    let (own, bundle) = (Arc::clone(server), name.to_owned());
    let load = spawn_blocking(move || {
        let rules = Rules {
            most: own.config.data_bytes,
            policies: own.config.policy_bytes,
            keys: keys.as_deref(),
        };
        let contents = of_archive(&bytes[..], bundle.clone(), rules)?;
        drop(bytes);
        let revision = contents.bundle.revision.clone();
        let changed = own
            .files
            .activate(contents, &own.config)
            .map_err(|failure| failure.to_string())?;
        if let Some(dropped_uploads) = changed {
            let (bundle, revision) = (&*bundle, revision.as_deref());
            own.events.report(&match copy_at {
                None => Event::BundleActive {
                    bundle,
                    revision,
                    dropped_uploads,
                },
                Some(saved_at) => Event::CopyActive {
                    bundle,
                    revision,
                    saved_at,
                    dropped_uploads,
                },
            });
        }
        Ok::<_, String>((changed.is_some(), revision))
    });
    let (is_new, revision) = load.await.map_err(|_| "internal error")??;
    server.downloads.change(name, |state| {
        (state.activated_at, state.revision) = (seconds(), revision);
        (state.copy_at, state.is_active) = (copy_at, true);
    });
    if is_new {
        server.look_for_rules();
    }
    Ok(())
}

/// Puts the copy of a bundle in use, if there is one. The server has none yet. `false` if the
/// disk doesn't respond: the thread that reads can wait for good, so no other one should.
async fn use_copy(server: &Arc<Server>, service: &Service, bundle: &Watched) -> bool {
    let Some(folder) = service.persist.clone() else {
        return true;
    };
    let (own, name, most) = (Arc::clone(server), bundle.name.clone(), service.most);
    let read = spawn_blocking(move || Ok((saved::read(&folder, &name, most)?, own.files.keys())));
    // What the disk gives later isn't used, as the service can have given a bundle by then.
    let read = timeout(service.time, read).await;
    let disk_responds = read.is_ok();
    let read: Result<_, String> = match read {
        Ok(read) => read.unwrap_or_else(|_| Err("internal error".into())),
        Err(_) => Err(format!(
            "the disk doesn't respond within {} seconds",
            service.time.as_secs()
        )),
    };
    let result = match read {
        Ok((None, _)) => return true,
        Ok((Some(copy), keys)) => {
            let bytes = Arc::new(copy.bytes);
            put_in_use(server, &bundle.name, bytes, keys, Some(copy.at)).await
        }
        Err(reason) => Err(reason),
    };
    match result {
        Ok(()) => server.downloads.change.notify_one(),
        Err(reason) => server.events.report(&Event::CopyRefused {
            bundle: &bundle.name,
            reason: &shown(&reason),
        }),
    }
    disk_responds
}

/// Asks the service for a bundle. The caller sets the time for it.
async fn fetch(
    service: &Service,
    access: Access,
    path: &str,
    tag: Option<HeaderValue>,
) -> Result<Given, String> {
    let mut request = Request::builder()
        .uri(path)
        .body(Full::default())
        .map_err(|_| "the request can't be made")?;
    let has_tag = tag.is_some();
    if let Some(tag) = tag {
        request.headers_mut().insert(IF_NONE_MATCH, tag);
    }
    let reply = access.send(service, request, service.most).await?;
    match reply.status {
        StatusCode::OK => {}
        StatusCode::NOT_MODIFIED if has_tag => return Ok(Given::Same),
        status => return Err(refused(status)),
    }
    let tag = reply.headers.get(ETAG);
    Ok(Given::New {
        tag: tag.filter(|tag| tag.len() <= LONGEST_TAG).cloned(),
        bytes: reply.body,
    })
}
