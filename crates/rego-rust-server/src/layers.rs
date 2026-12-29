//! What the policies and the data are put together from: the files of the settings,
//! and the bundles that were downloaded, and the policies that clients have uploaded.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::digest::{Context, Digest, SHA256};
use rego_rust::{Engine, Host, LoadError, Location, Network, Value, json};

use crate::answer::Refused;
use crate::bundle::{Bundle, Contents, add_text};
use crate::config::Config;
use crate::events::shown;
use crate::files;
use crate::load::Failure;
use crate::signature::Keys;
use crate::sources::{Sources, Tree};
use crate::texts::{Module, Texts, too_long};
use crate::weight;
use crate::world::{Counts, Policies, World};

/// The largest file of those that the settings name one by one.
const LARGEST_FILE: usize = 4 << 20;

/// All that is read from files.
pub(crate) struct Disk {
    sources: Sources,
    host: Host,
    pub keys: Option<Arc<Keys>>,
    /// Tells whether two loads have read the same.
    pub digest: Digest,
}

impl Disk {
    pub fn read(config: &Config) -> Result<Self, Failure> {
        let mut hash = Context::new(&SHA256);
        let keys = Keys::read(config, &mut hash)?;
        let sources = Sources::read(config, keys.as_ref())?;
        hash.update(sources.digest().as_ref());
        let mut host = Host::default();
        if let Some(path) = &config.runtime {
            let text = files::read(path, LARGEST_FILE)?;
            let runtime = json::parse(&text).map_err(|_| Failure::of(path, "not valid JSON"))?;
            if runtime.entries().is_none() {
                return Err(Failure::of(path, "not an object"));
            }
            add_text(&mut hash, &text);
            host = host.with_runtime(runtime);
        }
        if let Some(settings) = &config.network {
            let mut network = Network::to(settings.hosts.iter().cloned())
                .with_private(settings.private.iter().copied());
            // An evaluation has no more time than that for all it does.
            network = network.with_time(config.decision_timeout);
            if let Some(path) = &settings.authorities {
                let text = files::read(path, LARGEST_FILE)?;
                add_text(&mut hash, &text);
                network = network.with_authorities(text);
            }
            host = host.with_network(network);
        }
        Ok(Disk {
            sources,
            host,
            keys: keys.map(Arc::new),
            digest: hash.finish(),
        })
    }
}

/// Everything that a world is made of. A copy shares the contents.
#[derive(Clone)]
pub(crate) struct Layers {
    pub disk: Arc<Disk>,
    /// By the names of the settings.
    pub downloads: BTreeMap<String, Arc<Contents>>,
    /// The policies that clients have uploaded, by their IDs.
    pub uploads: BTreeMap<String, Arc<Module>>,
}

/// Why there's no world of some layers.
pub(crate) enum Wrong {
    /// A client can't do that.
    Refused(Refused),
    /// An error of a policy, and where it is.
    Policy(LoadError, Location),
    /// The data and the rules don't go together.
    Data(String),
    Failure(Failure),
}

impl From<Failure> for Wrong {
    fn from(failure: Failure) -> Self {
        Wrong::Failure(failure)
    }
}

impl Wrong {
    /// The failure of a load. The message of a policy error can quote the policy.
    pub fn failure(self, config: &Config) -> Failure {
        match self {
            Wrong::Refused(refused) => Failure(refused.message),
            Wrong::Data(message) => Failure(format!("the data: {message}")),
            Wrong::Failure(failure) => failure,
            Wrong::Policy(error, place) => {
                let place = match place.row {
                    0 => String::new(),
                    _ => format!("{place}: "),
                };
                let more = match config.log_policy_errors {
                    true => format!(": {}", error.message),
                    false => " (--log-policy-errors logs the details)".into(),
                };
                Failure(format!("{place}{}{more}", error.code.as_str()))
            }
        }
    }
}

impl Layers {
    pub fn new(disk: Disk, config: &Config) -> Result<Self, Failure> {
        let service = config.service.iter();
        for (name, _) in service.flat_map(|service| &service.bundles) {
            if disk.sources.bundles.iter().any(|own| own.name == *name) {
                let text = format!("a bundle-download has the name of a bundle: {name}");
                return Err(Failure(text));
            }
        }
        Ok(Layers {
            disk: Arc::new(disk),
            downloads: BTreeMap::new(),
            uploads: BTreeMap::new(),
        })
    }

    /// Drops the uploaded policies that have the name of a file, or a package that is now
    /// a bundle's. Gives how many these are.
    pub fn drop_replaced(&mut self) -> usize {
        let before = self.uploads.len();
        if before == 0 {
            return 0;
        }
        let disk = &self.disk.sources;
        let downloads = || self.downloads.values();
        let modules = downloads().flat_map(|contents| &contents.modules);
        let names: HashSet<&str> = modules
            .chain(&disk.modules)
            .map(|module| module.name.as_str())
            .collect();
        let bundles = disk
            .bundles
            .iter()
            .chain(downloads().map(|contents| &contents.bundle));
        let bundles: Vec<&Bundle> = bundles.collect();
        self.uploads.retain(|id, module| {
            let is_owned = |package: &Vec<String>| bundles.iter().any(|one| one.owns(package));
            !names.contains(id.as_str()) && !module.package.as_ref().is_some_and(is_owned)
        });
        before - self.uploads.len()
    }

    /// Compiles the policies, and checks the data against them.
    pub fn world(&self, config: &Config) -> Result<World, Wrong> {
        let mut sources = self.disk.sources.clone();
        for (name, contents) in &self.downloads {
            sources.add_bundle(Path::new(name), contents)?;
        }
        let uploads = self.uploads.values();
        sources
            .modules
            .extend(uploads.map(|module| Module::clone(module)));
        let sizes = sources.modules.iter().map(|module| module.text.len());
        if sizes.sum::<usize>() > config.policy_bytes {
            return Err(Failure(too_long(config.policy_bytes)).into());
        }
        let texts = Arc::new(Texts::new(sources.modules));
        let counts = Counts {
            policies: texts.modules.len(),
            data_files: sources.data_files,
            bundles: sources.bundles.len(),
        };
        let mut host = self.disk.host.clone();
        if config.log_print {
            let texts = Arc::clone(&texts);
            host = host.with_print(move |location, message| {
                let location = shown(&texts.place(location, "").to_string());
                // A field with the name `message` is written as it is.
                tracing::info!(location, text = message, "print");
            });
        }
        let describe = |error: LoadError| {
            let place = texts.place(&error.location, "");
            Wrong::Policy(error, place)
        };
        let modules: Vec<(&str, &str)> = texts
            .modules
            .iter()
            .map(|module| (&*module.name, &*module.text))
            .collect();
        let engine = Engine::load_with_host(&modules, host).map_err(describe)?;
        // Nobody has checked such a policy against the roots of the bundles.
        let mut all = texts.modules.iter();
        if let Some(module) = all.find(|module| module.package.is_none()) {
            let text = format!("{}: the package can't be told", module.name);
            return Err(Failure(text).into());
        }
        let service = config.service.iter();
        let is_missing = service
            .flat_map(|service| &service.bundles)
            .any(|(name, _)| !self.downloads.contains_key(name));
        let mut policies =
            Policies::new(engine, Arc::clone(&texts), sources.bundles, counts).map_err(describe)?;
        policies.are_complete = !is_missing;
        let data = sources.data.value();
        checked(&policies, &data)?;
        Ok(World {
            policies: Arc::new(policies),
            data,
            bytes: sources.data_bytes,
        })
    }
}

/// Checks the data against the rules.
pub(crate) fn checked(policies: &Policies, data: &Value) -> Result<(), Wrong> {
    let result = policies.check(data);
    result.map_err(|error| Wrong::Data(error.message))
}

/// The data in use with that of a new bundle in the place of the old one, and its size
/// at most.
pub(crate) fn replaced(
    now: &World,
    old: Option<&Contents>,
    new: &Contents,
    most: usize,
) -> Result<(Value, usize), Failure> {
    let mut data = now.data.clone();
    let old = old.into_iter().flat_map(|old| old.bundle.roots.iter());
    for root in old.chain(new.bundle.roots.iter()) {
        if root.is_empty() {
            data = Value::object(Vec::new());
        } else {
            // An error is that there's nothing.
            let _ = data.remove_path(root.iter().map(String::as_str));
        }
    }
    let mut tree = Tree::from(data);
    let mut bytes = now.bytes;
    for (at, value, size) in &new.data {
        tree.add(at, value.clone())
            .map_err(|at| Failure(format!("a client has put other data at {at}")))?;
        bytes = bytes.saturating_add(weight::at(at, *size));
    }
    let data = tree.value();
    let bytes = within(&data, bytes, most).ok_or_else(|| {
        Failure(format!(
            "the data would take more than {most} bytes of memory"
        ))
    })?;
    Ok((data, bytes))
}

/// Checks the memory of data. An upper bound counts what was removed too, so it's only
/// above the limit that the data is weighed.
pub(crate) fn within(data: &Value, bound: usize, most: usize) -> Option<usize> {
    if bound <= most {
        return Some(bound);
    }
    Some(weight::of(data)).filter(|weight| *weight <= most)
}
