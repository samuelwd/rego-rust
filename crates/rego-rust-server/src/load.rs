//! Loads everything that the server reads from files: the policies, the certificates, and
//! the tokens. Each part is loaded separately, and a load that fails changes nothing.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, TryLockError};

use rustls::ServerConfig;
use rustls::sign::CertifiedKey;

use crate::answer::Refused;
use crate::auth::Tokens;
use crate::bundle::Contents;
use crate::config::Config;
use crate::layers::{Disk, Layers, Wrong, checked, replaced};
use crate::signature::Keys;
use crate::texts::{Module, too_long};
use crate::tls::{self, ClientCa};
use crate::world::{Counts, Current, Policies, World};

/// A part of the settings that is loaded separately, so that an error in one part doesn't
/// prevent the others from being loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    Tokens,
    ServerCertificate,
    ClientCa,
    Policies,
}

impl Part {
    /// All parts, in the order in which a reload starts them. The parts are then loaded
    /// concurrently. Tokens and certificates, which decide who has access, come first
    /// because the policies can take a while.
    pub const ALL: [Part; 4] = [
        Part::Tokens,
        Part::ServerCertificate,
        Part::ClientCa,
        Part::Policies,
    ];

    /// The name of the part in logs, metrics, and responses.
    pub fn name(self) -> &'static str {
        match self {
            Part::Tokens => "tokens",
            Part::ServerCertificate => "server_certificate",
            Part::ClientCa => "client_ca",
            Part::Policies => "policies",
        }
    }

    /// Returns the parts that the settings use.
    pub fn of(config: &Config) -> impl Iterator<Item = Part> {
        let (has_tokens, tls) = (config.tokens.is_some(), config.tls.as_ref());
        let (has_tls, has_ca) = (
            tls.is_some(),
            tls.is_some_and(|files| files.client_ca.is_some()),
        );
        Part::ALL.into_iter().filter(move |part| match part {
            Part::Tokens => has_tokens,
            Part::ServerCertificate => has_tls,
            Part::ClientCa => has_ca,
            Part::Policies => true,
        })
    }
}

/// The result of a successful load.
#[derive(Clone)]
pub(crate) enum Loaded {
    Tokens(usize),
    ServerCertificate,
    ClientCa(usize),
    /// Policies and data. If a load finds changed files, the changes that clients made to
    /// the data are lost.
    Policies {
        counts: Counts,
        has_lost_changes: bool,
        /// The number of uploaded policies that were dropped because a file or bundle now
        /// has a policy with their name, or because their package now belongs to a bundle.
        dropped_uploads: usize,
        /// Identifies the policies that are in use after the load.
        revision: Arc<str>,
    },
}

impl Loaded {
    pub fn part(&self) -> Part {
        match self {
            Loaded::Tokens(_) => Part::Tokens,
            Loaded::ServerCertificate => Part::ServerCertificate,
            Loaded::ClientCa(_) => Part::ClientCa,
            Loaded::Policies { .. } => Part::Policies,
        }
    }
}

impl fmt::Display for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Loaded::Tokens(count) | Loaded::ClientCa(count) => write!(f, "loaded {count}"),
            Loaded::ServerCertificate => f.write_str("loaded"),
            Loaded::Policies {
                counts:
                    Counts {
                        policies,
                        data_files,
                        bundles,
                    },
                ..
            } => {
                write!(
                    f,
                    "loaded policies={policies} data_files={data_files} bundles={bundles}"
                )
            }
        }
    }
}

/// How clients connect and authenticate.
#[derive(Clone, Default)]
pub(crate) struct Access {
    pub tls: Option<Arc<ServerConfig>>,
    /// `None` if a client needs no token.
    pub tokens: Option<Arc<Tokens>>,
    /// Increases when the certificates of the client CA change, so that connections
    /// checked with the previous CA can be recognized.
    pub authority: u64,
}

/// The parts that [`Access::tls`] is made of.
#[derive(Default)]
struct Tls {
    certificate: Option<Arc<CertifiedKey>>,
    ca: Option<ClientCa>,
}

/// The reason why a load failed. If a file caused the failure, the message names the file.
/// The message includes the text of a policy error only if the settings ask for it.
#[derive(Debug)]
pub(crate) struct Failure(pub String);

impl Failure {
    pub fn of(path: &Path, what: impl fmt::Display) -> Self {
        Failure(format!("{path:?}: {what}"))
    }

    /// Returns the failure of a load that panicked.
    pub fn internal() -> Self {
        Failure("internal error".into())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Everything that is loaded at the start and can be loaded again.
pub(crate) struct Files {
    pub current: Current,
    /// The sources of the policies and data in use. The lock is held while new ones are
    /// made, so only one change happens at a time.
    layers: Mutex<Layers>,
    access: RwLock<Access>,
    tls: Mutex<Tls>,
}

impl Files {
    /// Loads everything for the first time. An error includes the part that failed.
    pub fn load(config: &Config) -> Result<Self, (Part, Failure)> {
        let of_policies = |failure| (Part::Policies, failure);
        let read = || {
            let layers = Layers::new(Disk::read(config)?, config)?;
            let world = layers.world(config).map_err(|wrong| wrong.failure(config));
            Ok((world?, layers))
        };
        let (world, layers) = read().map_err(of_policies)?;
        let files = Files {
            current: Current::new(world),
            layers: Mutex::new(layers),
            access: RwLock::default(),
            tls: Mutex::default(),
        };
        for part in Part::of(config).filter(|part| *part != Part::Policies) {
            files
                .reload(part, config)
                .map_err(|failure| (part, failure))?;
        }
        Ok(files)
    }

    fn layers(&self) -> MutexGuard<'_, Layers> {
        self.layers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the keys that bundles must currently be signed with, or `None` if
    /// signatures aren't required.
    pub fn keys(&self) -> Option<Arc<Keys>> {
        self.layers().disk.keys.clone()
    }

    /// Puts a downloaded bundle in use, in place of the bundle with the same name. Changes
    /// that clients made to other data stay. Returns the number of uploaded policies that
    /// the bundle replaced, or `None` if the content of the bundle hasn't changed.
    pub fn activate(&self, contents: Contents, config: &Config) -> Result<Option<usize>, Failure> {
        let mut layers = self.layers();
        let name = contents.bundle.name.clone();
        let old = layers.downloads.get(&name).cloned();
        if old
            .as_ref()
            .is_some_and(|old| old.digest.as_ref() == contents.digest.as_ref())
        {
            return Ok(None);
        }
        let contents = Arc::new(contents);
        let mut new = layers.clone();
        new.downloads.insert(name, Arc::clone(&contents));
        let dropped_uploads = new.drop_replaced();
        let put = || {
            let world = new.world(config)?;
            self.current.update(|now| {
                let (data, bytes) = replaced(now, old.as_deref(), &contents, config.data_bytes)?;
                checked(&world.policies, &data)?;
                Ok::<_, Wrong>(World {
                    policies: Arc::clone(&world.policies),
                    data,
                    bytes,
                })
            })
        };
        put().map_err(|wrong| wrong.failure(config))?;
        *layers = new;
        Ok(Some(dropped_uploads))
    }

    /// Puts a client's policy in place of the one with the same ID, or deletes that policy
    /// if `text` is `None`. `check` decides whether the client may make the change.
    /// `before` is called with the new policies right before they are put in use, and an
    /// error from it cancels the change. The data stays the same. Returns `false` if the
    /// same policy was already in use.
    pub fn upload(
        &self,
        id: &str,
        text: Option<&str>,
        config: &Config,
        check: impl FnOnce(&Layers, &Policies, Option<&Module>) -> Result<(), Refused>,
        before: impl FnOnce(&Policies) -> Result<(), Refused>,
    ) -> Result<bool, Wrong> {
        // Fails instead of waiting for the lock. Compiling can take long, and waiting
        // requests could occupy all threads.
        let mut layers = match self.layers.try_lock() {
            Ok(layers) => layers,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let refused = Refused::busy("Other policies are being loaded. Try again");
                return Err(Wrong::Refused(refused));
            }
        };
        let now = Arc::clone(&self.current.world().policies);
        if let Some(text) = text {
            // The size is checked before the policy is parsed.
            let others = now.texts.modules.iter().filter(|module| module.name != id);
            let others: usize = others.map(|module| module.text.len()).sum();
            if text.len() > config.policy_bytes.saturating_sub(others) {
                return Err(Wrong::Refused(Refused::invalid(too_long(
                    config.policy_bytes,
                ))));
            }
        }
        let module = text.map(|text| Module::new(id, text));
        check(&layers, &now, module.as_ref()).map_err(Wrong::Refused)?;
        let mut new = layers.clone();
        match module {
            Some(module) if new.uploads.get(id).is_some_and(|old| **old == module) => {
                return Ok(false);
            }
            Some(module) => drop(new.uploads.insert(id.into(), Arc::new(module))),
            None => drop(new.uploads.remove(id)),
        }
        let world = new.world(config)?;
        self.current.update(|now| {
            checked(&world.policies, &now.data)?;
            before(&world.policies).map_err(Wrong::Refused)?;
            Ok::<_, Wrong>(World {
                policies: Arc::clone(&world.policies),
                data: now.data.clone(),
                bytes: now.bytes,
            })
        })?;
        *layers = new;
        Ok(true)
    }

    /// Loads one part again. After an error, what was in use stays in use.
    pub fn reload(&self, part: Part, config: &Config) -> Result<Loaded, Failure> {
        let missing = || Failure("the settings don't have it".into());
        match part {
            Part::Tokens => {
                let tokens = Tokens::read(config.tokens.as_deref().ok_or_else(missing)?)?;
                self.change(|access| access.tokens = Some(Arc::new(tokens)));
            }
            Part::ServerCertificate => {
                let certificate =
                    tls::server_certificate(config.tls.as_ref().ok_or_else(missing)?)?;
                self.change_tls(|now| Tls {
                    certificate: Some(certificate),
                    ca: now.ca.clone(),
                })?;
            }
            Part::ClientCa => {
                let path = config
                    .tls
                    .as_ref()
                    .and_then(|files| files.client_ca.as_deref())
                    .ok_or_else(missing)?;
                let ca = ClientCa::read(path, config.tokens.is_some())?;
                self.change_tls(|now| Tls {
                    certificate: now.certificate.clone(),
                    ca: Some(ca),
                })?;
            }
            Part::Policies => return self.reload_policies(config),
        }
        Ok(self.loaded(part))
    }

    /// Loads the policies and data again. If the files haven't changed, everything stays
    /// in use, including the changes that clients made to the data.
    fn reload_policies(&self, config: &Config) -> Result<Loaded, Failure> {
        let disk = Disk::read(config)?;
        let mut layers = self.layers();
        let (mut has_lost_changes, mut dropped_uploads) = (false, 0);
        if layers.disk.digest.as_ref() != disk.digest.as_ref() {
            let mut new = Layers {
                disk: Arc::new(disk),
                ..layers.clone()
            };
            dropped_uploads = new.drop_replaced();
            let world = new.world(config).map_err(|wrong| wrong.failure(config))?;
            has_lost_changes = self.current.replace(world);
            *layers = new;
        }
        let policies = &self.current.world().policies;
        Ok(Loaded::Policies {
            counts: policies.counts,
            has_lost_changes,
            dropped_uploads,
            revision: Arc::clone(&policies.revision),
        })
    }

    fn change(&self, change: impl FnOnce(&mut Access)) {
        change(&mut self.access.write().unwrap_or_else(PoisonError::into_inner));
    }
    /// Replaces the server certificate or the client CA, and builds the TLS settings from
    /// both. After an error, the previous ones stay in use.
    fn change_tls(&self, change: impl FnOnce(&Tls) -> Tls) -> Result<(), Failure> {
        let mut now = self.tls();
        let new = change(&now);
        let config = new
            .certificate
            .as_ref()
            .map(|certificate| tls::config(certificate, new.ca.as_ref()))
            .transpose()?;
        // The order of the certificates doesn't matter: the same certificates in another
        // order are the same CA.
        let certificates = |tls: &Tls| -> Option<HashSet<_>> {
            let ca = tls.ca.as_ref()?;
            Some(ca.certificates.iter().cloned().collect())
        };
        let has_new_ca = certificates(&now) != certificates(&new);
        *now = new;
        // Both are changed under one lock, so a handshake that was checked with the
        // previous CA is recorded with the previous number.
        self.change(|access| {
            access.tls = config;
            access.authority += u64::from(has_new_ca);
        });
        Ok(())
    }

    fn tls(&self) -> MutexGuard<'_, Tls> {
        self.tls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the state of a part that is in use.
    pub fn loaded(&self, part: Part) -> Loaded {
        match part {
            Part::Tokens => Loaded::Tokens(self.access().tokens.map_or(0, |tokens| tokens.len())),
            Part::ServerCertificate => Loaded::ServerCertificate,
            Part::ClientCa => {
                Loaded::ClientCa(self.tls().ca.as_ref().map_or(0, |ca| ca.certificates.len()))
            }
            Part::Policies => {
                let policies = &self.current.world().policies;
                Loaded::Policies {
                    counts: policies.counts,
                    has_lost_changes: false,
                    dropped_uploads: 0,
                    revision: Arc::clone(&policies.revision),
                }
            }
        }
    }

    pub fn access(&self) -> Access {
        self.access
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
