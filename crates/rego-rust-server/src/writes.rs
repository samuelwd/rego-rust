//! Changes of the data by clients: `PUT`, `PATCH`, and `DELETE` on `/v1/data`.
//! They hold until the files are loaded again with other contents.

use std::sync::Arc;

use hyper::header::IF_NONE_MATCH;
use hyper::{Method, StatusCode};
use rego_rust::{ChangeCode, ChangeError, Value};

use crate::answer::{Answer, INVALID, OWN_PACKAGE, Refused, empty};
use crate::api::Ask;
use crate::body;
use crate::events::Event;
use crate::layers::within;
use crate::server::Server;
use crate::target::place;
use crate::weight;
use crate::world::{World, misreads};

/// Why there's no change, if it isn't an error.
enum Stopped {
    Refused(Refused),
    /// `If-None-Match: *` and there is a document.
    Present,
}

impl From<Refused> for Stopped {
    fn from(refused: Refused) -> Self {
        Stopped::Refused(refused)
    }
}

/// OPA's, which clients may look for.
const NOT_FOUND: &str = "storage_not_found_error: document does not exist";

fn of_change(error: &ChangeError) -> Refused {
    let (status, code) = match error.code {
        ChangeCode::NotFound => (StatusCode::NOT_FOUND, "resource_not_found"),
        ChangeCode::Conflict => (StatusCode::NOT_FOUND, "resource_conflict"),
        _ => (StatusCode::BAD_REQUEST, INVALID),
    };
    let message = match error.code {
        ChangeCode::NotFound => NOT_FOUND,
        _ => &error.message,
    };
    Refused::new(status, code, message)
}

/// Whether the data has a value at a path. Rules don't count.
fn has(data: &Value, path: &[String]) -> bool {
    let member = |value: &Value, name: &String| match value.items() {
        Some(items) => items.get(place(name)?).cloned(),
        None => value.get_str(name).cloned(),
    };
    path.iter()
        .try_fold(data.clone(), |value, name| member(&value, name))
        .is_some()
}

/// A path as a JSON Pointer.
fn pointer(path: &[String]) -> String {
    let escape = |name: &String| format!("/{}", name.replace('~', "~0").replace('/', "~1"));
    path.iter().map(escape).collect()
}

/// The answer if a path leads to an item by a name that isn't an integer as we take it.
fn check_items(data: &Value, path: &str) -> Result<(), Refused> {
    let names = path
        .split('/')
        .skip(1)
        .map(|name| name.replace("~1", "/").replace("~0", "~"))
        // It's the place after the last item.
        .take_while(|name| name != "-");
    if misreads(data, names) {
        return Err(Refused::new(
            StatusCode::NOT_FOUND,
            "resource_not_found",
            NOT_FOUND,
        ));
    }
    Ok(())
}

/// The operations of a patch, with the document's own path before theirs.
fn placed(data: &Value, patch: &Value, path: &[String]) -> Result<Value, Refused> {
    let before = pointer(path);
    let operations = patch
        .items()
        .ok_or_else(|| Refused::invalid("a patch must be an array"))?;
    let place = |operation: &Value| {
        let own = operation.get_str("path").and_then(Value::as_str);
        let own = own.filter(|own| own.is_empty() || own.starts_with('/'));
        let own = own.ok_or_else(|| {
            Refused::invalid("the path of each operation must be a JSON Pointer, such as /a/b")
        })?;
        let whole = format!("{before}{own}");
        check_items(data, &whole)?;
        let mut operation = operation.clone();
        let set = operation.set_path(["path"], whole.into());
        set.map_err(|error| of_change(&error))?;
        Ok(operation)
    };
    Ok(Value::array(
        operations
            .iter()
            .map(place)
            .collect::<Result<_, Refused>>()?,
    ))
}

/// Makes the changed data of a request.
fn changed(
    world: &World,
    ask: &Ask,
    path: &[String],
    body: Option<&Value>,
) -> Result<Option<Value>, Stopped> {
    // The members of the old data are shared, and stay as they are.
    let mut data = world.data.clone();
    let missing = || Refused::invalid("the request has no body");
    check_items(&data, &pointer(path))?;
    let result = if ask.method == Method::PUT {
        let value = body.ok_or_else(missing)?;
        let is_any = ask
            .headers
            .get(IF_NONE_MATCH)
            .is_some_and(|value| value.as_bytes() == b"*");
        if is_any && has(&world.data, path) {
            return Err(Stopped::Present);
        }
        data.set_path(path.iter().map(String::as_str), value.clone())
    } else if ask.method == Method::PATCH {
        let patch = placed(&data, body.ok_or_else(missing)?, path)?;
        if patch.items().is_some_and(<[Value]>::is_empty) {
            return Ok(None);
        }
        data.apply_patch(&patch)
    } else {
        data.remove_path(path.iter().map(String::as_str))
    };
    result.map_err(|error| of_change(&error))?;
    Ok(Some(data))
}

/// What the data has for the package `system`: with it the server decides who may ask
/// for what, and what the decision log has. In data it's for the files alone.
fn own(data: &Value) -> Option<&Value> {
    data.get_str(OWN_PACKAGE)
}

/// Changes the data, if the policies and the limits allow the result.
pub(crate) fn write(
    server: &Server,
    ask: &Ask,
    path: &[String],
    body: Option<&Value>,
    is_allowed: impl FnOnce(&World) -> Result<(), Refused>,
) -> Result<Answer, Refused> {
    let most = server.config.data_bytes;
    let body = body.map(weight::packed);
    let body = body.as_ref();
    let more = weight::at(path, body.map_or(0, weight::of));
    let mut is_changed = false;
    let result = server.files.current.change(|now| {
        is_allowed(now)?;
        if let Some(bundle) = now.policies.bundles.iter().find(|bundle| bundle.owns(path)) {
            let message = format!(
                "path {} is owned by bundle {:?}",
                path.join("/"),
                bundle.name
            );
            return Err(Refused::invalid(message).into());
        }
        let is_own = path.first().is_some_and(|name| name == OWN_PACKAGE);
        let data = match is_own {
            true => return Err(Refused::own().into()),
            false => changed(now, ask, path, body)?,
        };
        let Some(data) = data else {
            return Ok(None);
        };
        // The change can be of the root.
        if path.is_empty() && own(&data) != own(&now.data) {
            return Err(Refused::own().into());
        }
        now.policies
            .check(&data)
            .map_err(|error| Refused::invalid(error.message))?;
        let bound = now.bytes.saturating_add(more);
        let bytes = within(&data, bound, most).ok_or_else(|| {
            Refused::invalid(format!(
                "the data would take more than {most} bytes of memory"
            ))
        })?;
        if let Some(audit) = &server.events.audit {
            let method = ask.method.as_str();
            audit
                .data_changes(ask.caller(), method, &path.join("/"))
                .map_err(|refused| server.events.not_recorded(refused, "change"))?;
        }
        is_changed = true;
        Ok(Some(World {
            policies: Arc::clone(&now.policies),
            data,
            bytes,
        }))
    });
    match result {
        // A patch without an operation.
        Ok(()) if !is_changed => Ok(empty(StatusCode::NO_CONTENT)),
        Ok(()) => {
            server.events.report(&Event::DataChanged {
                client: ask.client.as_ref(),
                address: &ask.peer.address,
                method: ask.method.as_str(),
                path: &path.join("/"),
            });
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Err(Stopped::Present) => Ok(empty(StatusCode::NOT_MODIFIED)),
        Err(Stopped::Refused(refused)) => Err(refused),
    }
}

/// Reads the body of a change, which is JSON whatever its type says.
pub(crate) fn document(ask: &mut Ask, most: usize) -> Result<Option<Value>, Refused> {
    if ask.method == Method::DELETE {
        return Ok(None);
    }
    body::json_of(std::mem::take(&mut ask.body), most).map_err(Refused::invalid)
}

#[cfg(test)]
mod tests {
    use rego_rust::json;

    use super::*;

    #[test]
    fn a_patch_is_placed_below_its_document() {
        let data = Value::null();
        let patch = |text: &str| {
            placed(
                &data,
                &json::parse(text).unwrap(),
                &["a/b".into(), "~".into()],
            )
        };
        let placed =
            patch(r#"[{"op":"add","path":"/x/-","value":1},{"op":"remove","path":""}]"#).unwrap();
        let want =
            r#"[{"op":"add","path":"/a~1b/~0/x/-","value":1},{"op":"remove","path":"/a~1b/~0"}]"#;
        assert_eq!(json::to_json(&placed), want);
        for bad in [
            "{}",
            "1",
            "[1]",
            r#"[{"op":"add"}]"#,
            r#"[{"op":"add","path":"x"}]"#,
            r#"[{"op":"add","path":1}]"#,
        ] {
            assert_eq!(patch(bad).unwrap_err().status, 400, "{bad}");
        }
    }

    #[test]
    fn an_item_has_one_spelling() {
        let data = json::parse(r#"{"l":[1,{"01":[2]}],"01":1}"#).unwrap();
        for (path, want) in [
            ("/l/01", false),
            ("/l/+1/x", false),
            ("/l/1.0", false),
            ("/l/x", false),
            ("/l/1/01/00", false),
            ("/l/1/01/0", true),
            ("/l/1", true),
            ("/l/-", true),
            ("/01", true),
            ("/x/01", true),
            ("", true),
        ] {
            assert_eq!(check_items(&data, path).is_ok(), want, "{path}");
        }
        assert!(
            placed(
                &data,
                &json::parse(r#"[{"op":"remove","path":"/01"}]"#).unwrap(),
                &["l".into()]
            )
            .is_err()
        );
    }

    #[test]
    fn a_document_is_found() {
        let data = json::parse(r#"{"a":{"l":[1,null]},"n":null}"#).unwrap();
        for (path, want) in [
            ("a", true),
            ("a/l/1", true),
            ("a/l/2", false),
            ("n", true),
            ("n/x", false),
            ("x", false),
        ] {
            let path: Vec<String> = path.split('/').map(str::to_owned).collect();
            assert_eq!(has(&data, &path), want, "{path:?}");
        }
        assert!(has(&data, &[]));
    }
}
