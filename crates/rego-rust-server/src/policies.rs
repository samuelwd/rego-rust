//! OPA's Policy API: `GET`, `PUT`, and `DELETE` on `/v1/policies`. Uploaded policies
//! are kept in memory. Clients can read the policies of files and bundles, but can't
//! change them.

use hyper::{Method, StatusCode};
use rego_rust::Value;

use crate::answer::{OWN_PACKAGE, Refused};
use crate::api::Ask;
use crate::events::Event;
use crate::layers::{Layers, Wrong};
use crate::server::Server;
use crate::texts::Module;
use crate::world::{Policies, World};

/// The largest number of uploaded policies, and the longest ID in bytes.
const MOST_UPLOADS: usize = 10_000;
const LONGEST_ID: usize = 1024;

fn unknown(id: &str) -> Refused {
    let message = format!("storage_not_found_error: policy id {id:?}");
    Refused::new(StatusCode::NOT_FOUND, "resource_not_found", message)
}

/// Returns the policy with an ID, or all policies if `id` is `None`.
pub(crate) fn read(policies: &Policies, id: Option<&str>) -> Result<Value, Refused> {
    let value = |module: &Module| {
        Value::object(vec![
            ("id".into(), module.name.as_str().into()),
            ("raw".into(), module.text.as_str().into()),
        ])
    };
    let modules = &policies.texts.modules;
    match id {
        None => Ok(Value::array(modules.iter().map(value).collect())),
        Some(id) => {
            let own = modules.iter().find(|module| module.name == id);
            own.map(value).ok_or_else(|| unknown(id))
        }
    }
}

/// Uploads or deletes a policy. The change is refused if the remaining policies
/// don't compile, or conflict with the data.
pub(crate) fn write(
    server: &Server,
    ask: &Ask,
    id: &str,
    is_allowed: impl FnOnce(&World) -> Result<(), Refused>,
) -> Result<(), Refused> {
    let new = if ask.method == Method::PUT {
        if id.len() > LONGEST_ID {
            let message = format!("the ID is longer than {LONGEST_ID} bytes");
            return Err(Refused::invalid(message));
        }
        let text = std::str::from_utf8(&ask.body)
            .map_err(|_| Refused::invalid(format!("{id}: rego_parse_error: not valid UTF-8")))?;
        if text.trim().is_empty() {
            let message = format!("{id}:0: rego_parse_error: empty module");
            return Err(Refused::invalid(message));
        }
        Some(text)
    } else {
        None
    };
    let checked = |layers: &Layers, policies: &Policies, module: Option<&Module>| {
        is_allowed(&server.files.current.world())?;
        check(layers, policies, id, module)
    };
    let before = |policies: &Policies| match &server.events.audit {
        None => Ok(()),
        Some(audit) => audit
            .policy_changes(ask.caller(), new.is_none(), id, &policies.revision)
            .map_err(|refused| server.events.not_recorded(refused, "change")),
    };
    let is_new = server
        .files
        .upload(id, new, &server.config, checked, before)
        .map_err(|wrong| match wrong {
            Wrong::Refused(refused) => refused,
            Wrong::Policy(error, place) => Refused::of_policy(&error, &place, id, new),
            Wrong::Data(message) => Refused::of_conflict(&message),
            Wrong::Failure(failure) => Refused::invalid(failure.0),
        })?;
    if !is_new {
        return Ok(());
    }
    server.events.report(&Event::PolicyChanged {
        client: ask.client.as_ref(),
        address: &ask.peer.address,
        method: ask.method.as_str(),
        id,
    });
    Ok(())
}

/// Checks whether a client may upload a policy with this ID, or delete the one that
/// has it.
fn check(
    layers: &Layers,
    policies: &Policies,
    id: &str,
    new: Option<&Module>,
) -> Result<(), Refused> {
    let old = layers.uploads.get(id).map(|module| &**module);
    if old.is_none() {
        let mut modules = policies.texts.modules.iter();
        if modules.any(|module| module.name == id) {
            let message =
                format!("the policy {id:?} is from a file or a bundle, so it can't be changed");
            return Err(Refused::invalid(message));
        }
        if new.is_none() {
            return Err(unknown(id));
        }
        if layers.uploads.len() >= MOST_UPLOADS {
            let message = format!("there are {MOST_UPLOADS} uploaded policies already");
            return Err(Refused::invalid(message));
        }
    }
    // A policy without a package is refused later, when it's loaded.
    let packages = [old, new].into_iter().flatten();
    for package in packages.filter_map(|module| module.package.as_ref()) {
        if package.first().is_some_and(|name| name == OWN_PACKAGE) {
            return Err(Refused::own());
        }
        if let Some(bundle) = policies.bundles.iter().find(|bundle| bundle.owns(package)) {
            let message = format!(
                "path {} is owned by bundle {:?}",
                package.join("/"),
                bundle.name
            );
            return Err(Refused::invalid(message));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::config::{Command, read};
    use crate::load::Files;

    #[test]
    fn uploads_have_a_number_that_they_cannot_pass() {
        let folder = std::env::temp_dir().join(format!("rego-uploads-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let named = ["--policies".into(), folder.into_os_string()];
        let config = match read(named.into_iter(), std::iter::empty()).unwrap() {
            Command::Run(config) => config,
            other => panic!("{other:?}"),
        };
        let files = Files::load(&config).unwrap_or_else(|(_, failure)| panic!("{}", failure.0));
        let checks = |layers: &Layers, policies: &Policies, new: Option<&Module>| {
            let mut layers = layers.clone();
            let module = Arc::new(Module::new("a", "package a"));
            let mut add = |id: usize| layers.uploads.insert(id.to_string(), Arc::clone(&module));
            (1..MOST_UPLOADS).for_each(|id| drop(add(id)));
            check(&layers, policies, "new", new)?;
            layers.uploads.insert("0".into(), module);
            let refused = check(&layers, policies, "new", new).unwrap_err();
            assert_eq!(refused.status, StatusCode::BAD_REQUEST);
            assert!(refused.message.contains("10000 uploaded policies"));
            // At the limit, uploaded policies can still be replaced and deleted.
            check(&layers, policies, "1", new)?;
            check(&layers, policies, "1", None)
        };
        let is_new = files.upload("new", Some("package b"), &config, checks, |_| Ok(()));
        assert!(matches!(is_new, Ok(true)));
    }
}
