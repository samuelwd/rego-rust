//! JSON and YAML, and changes at paths into a document.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/object>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/encoding>

use super::{Context, Failure, Out, array, failed, list, object, text, wrong};
use crate::error::{EvalCode, Fault};
use crate::eval::MAX_VALUE_DEPTH;
use crate::json::{self, Layout, Numbers, Refused};
use crate::stack::with_room;
use crate::value::{Repr, Value};
use crate::yaml;

pub fn marshal(context: &mut Context, args: &[Value]) -> Out {
    written(context, &args[0], &Layout::default())
}

/// Counts all that is written before it is: shared parts are written as often
/// as they are held.
fn charge(context: &mut Context, value: &Value) -> Result<(), Failure> {
    context.tick(1 + value.size() / 16)?;
    Ok(())
}

fn written(context: &mut Context, value: &Value, layout: &Layout) -> Out {
    charge(context, value)?;
    let text = json::write(value, layout, context.buffer())?;
    // Where the keys of objects hold objects, each level doubles the escapes,
    // and the text is far longer than what is written.
    let longer = (text.len() as u64).saturating_sub(value.size());
    context.tick(longer / 16)?;
    Ok(text.into())
}

pub fn marshal_with_options(context: &mut Context, args: &[Value]) -> Out {
    let options = object(args, 1)?;
    let mut layout = Layout {
        pretty: !options.is_empty(),
        prefix: String::new(),
        indent: "\t".into(),
    };
    context.within(&args[1..])?;
    for (key, value) in options {
        match (key.as_str(), value) {
            (Some("pretty"), Value(Repr::Bool(on))) => layout.pretty = *on,
            (Some("prefix"), Value(Repr::String(text, _))) => layout.prefix = text.to_string(),
            (Some("indent"), Value(Repr::String(text, _))) => layout.indent = text.to_string(),
            (Some("pretty" | "prefix" | "indent"), other) => {
                return Err(wrong(1, "an object of options", other));
            }
            _ => {
                let mut why = context.buffer();
                why.push_str("object contained unknown key ")?;
                key.write_term(&mut why)?;
                return Err(Failure::Type(why.done()));
            }
        }
    }
    written(context, &args[0], &layout)
}

/// The value read from a text and what it takes, or why the text has none.
type Read = Result<Result<(Value, u64), String>, Failure>;

/// A limit of this engine's own ends the evaluation: the text may be right.
fn limited(read: Result<(Value, u64), Refused>) -> Read {
    match read {
        Ok(read) => Ok(Ok(read)),
        Err(Refused::Invalid(why) | Refused::Range(why)) => Ok(Err(why)),
        Err(Refused::Limit(error)) => Err(error.into()),
    }
}

/// The most that is taken for each byte of a text that is read, by a measurement in
/// `tests/bounds`: `[],` takes 35 in JSON, and `[a: a, ...]` takes 101 in YAML, beside
/// what [`yaml::held`] tells of.
const JSON: u64 = 48;
const YAML: u64 = 112;

/// Reads a text with what stops for nothing, for which so many steps were counted, and
/// which makes values of about so many bytes at most.
fn whole<T: Send + 'static>(
    context: &Context,
    steps: usize,
    text: &str,
    made: u64,
    read: impl FnOnce(&str) -> T + Send + 'static,
) -> Result<T, Fault> {
    if !context.is_apart(steps as u64) {
        return Ok(read(text));
    }
    context.room(text.len())?;
    let bytes = made.saturating_add(text.len() as u64);
    let text = text.to_owned();
    context.apart(bytes, move || read(&text))
}

/// The JSON that a text holds. A step for each of its bytes is far more than one
/// takes.
fn json(context: &mut Context, text: &str, numbers: Numbers) -> Read {
    context.tick(text.len() as u64)?;
    let size = context.size;
    let read = move |text: &str| json::read(text, size, numbers);
    let made = context.made_from(text.len(), JSON);
    limited(whole(context, text.len() / 8, text, made, read)?)
}

/// Reads JSON. The text's length is counted before it is read, and its values
/// may take what is left.
fn read(context: &mut Context, text: &str) -> Read {
    json(context, text, Numbers::Held)
}

/// Whether the text is JSON, whatever its numbers are. One that nests past
/// this engine's limit ends the evaluation.
pub fn is_json(context: &mut Context, text: &str) -> Result<bool, Failure> {
    Ok(json(context, text, Numbers::Skipped)?.is_ok())
}

/// The same for YAML, which takes longer. What its reader holds of a list in brackets
/// counts half, as a value may take twice its size.
fn read_yaml(context: &mut Context, text: &str) -> Read {
    context.tick(4 * text.len() as u64)?;
    let held = yaml::held(text);
    context.room(held / 2)?;
    let size = context.size - held as u64 / 2;
    let read = move |text: &str| yaml::read(text, size);
    // A map that is merged into others is there once for each, however short the text is.
    // Only the limit on size bounds that. What another alias stands for is shared.
    let is_merged = text.contains("<<") && text.contains('*');
    let each = if is_merged { u64::MAX } else { YAML };
    let made = context.made_from(text.len(), each);
    let made = made
        .saturating_add(held as u64)
        .min(context.size.saturating_mul(2));
    limited(whole(context, 4 * text.len(), text, made, read)?)
}

/// Counts what a value takes that was read.
fn counted(context: &mut Context, read: Result<(Value, u64), String>) -> Out {
    let (value, taken) = read.map_err(Failure::Failed)?;
    context.grow(taken)?;
    Ok(value)
}

/// The value of a JSON text with any number, for a schema alone: a value of a
/// policy holds none past OPA's range.
#[cfg(feature = "json-schema")]
pub fn read_document(context: &mut Context, text: &str) -> Result<Result<Value, String>, Failure> {
    match json(context, text, Numbers::Any)? {
        Ok(read) => counted(context, Ok(read)).map(Ok),
        Err(why) => Ok(Err(why)),
    }
}

/// The value of a JSON text, or why it has none.
#[cfg(any(feature = "crypto", feature = "fips"))]
pub fn read_json(context: &mut Context, text: &str) -> Result<Result<Value, String>, Failure> {
    match read(context, text)? {
        Ok(read) => counted(context, Ok(read)).map(Ok),
        Err(why) => Ok(Err(why)),
    }
}

/// The JSON value that a response begins with, or none. The call fails for a
/// number that OPA refuses.
#[cfg(feature = "network")]
pub fn body(context: &mut Context, text: &str) -> Result<Option<Value>, Failure> {
    context.tick(text.len() as u64)?;
    responded(context, json::read_first(text, context.size))
}

#[cfg(feature = "network")]
fn responded(
    context: &mut Context,
    read: Result<(Value, u64), Refused>,
) -> Result<Option<Value>, Failure> {
    if let Err(Refused::Range(why)) = read {
        return Err(Failure::Failed(why));
    }
    let read = limited(read)?;
    read.is_ok().then(|| counted(context, read)).transpose()
}

/// The YAML value of a response, which may be JSON, or none.
#[cfg(feature = "network")]
pub fn yaml_body(context: &mut Context, text: &str) -> Result<Option<Value>, Failure> {
    context.tick(text.len() as u64)?;
    let read = json::read(text, context.size, Numbers::Held);
    if let Some(value) = responded(context, read)? {
        return Ok(Some(value));
    }
    let read = read_yaml(context, text)?;
    read.is_ok().then(|| counted(context, read)).transpose()
}

pub fn unmarshal(context: &mut Context, args: &[Value]) -> Out {
    let read = read(context, text(args, 0)?)?;
    counted(context, read)
}

pub fn is_valid(context: &mut Context, args: &[Value]) -> Out {
    let Some(text) = args[0].as_str() else {
        return Ok(false.into());
    };
    // A number out of range is valid, though it has no value.
    Ok(is_json(context, text)?.into())
}

pub fn yaml_marshal(context: &mut Context, args: &[Value]) -> Out {
    charge(context, &args[0])?;
    if !yaml::can_write(&args[0]) {
        return failed("yaml: a text holds what YAML cannot");
    }
    let text = yaml::write(&args[0], context.buffer(), &mut |steps| context.tick(steps))?;
    Ok(text.into())
}

pub fn yaml_unmarshal(context: &mut Context, args: &[Value]) -> Out {
    let read = read_yaml(context, text(args, 0)?)?;
    counted(context, read)
}

pub fn yaml_is_valid(context: &mut Context, args: &[Value]) -> Out {
    let Some(text) = args[0].as_str() else {
        return Ok(false.into());
    };
    Ok(read_yaml(context, text)?.is_ok().into())
}

/// What a path takes that is read from a text, and each of its keys, beside the text.
const PATH: usize = 96;
const PATH_KEY: usize = 64;

/// A path's first keys, as an array: `"a/0/b"`, or an array of any values. No
/// document is so deep that a key past the `most` first counts.
fn path(context: &mut Context, value: &Value, most: usize) -> Out {
    match value {
        Value(Repr::String(text, _)) if text.is_empty() => Ok(Value::array(Vec::new())),
        Value(Repr::String(text, _)) => {
            context.tick(value.reading())?;
            let parts = || text.trim_start_matches('/').split('/').take(most);
            let count = parts().count();
            context.tick(count as u64)?;
            context.grow((PATH + PATH_KEY * count + text.len()) as u64)?;
            let keys = parts().map(|part| part.replace("~1", "/").replace("~0", "~").into());
            Ok(Value::array(keys.collect()))
        }
        Value(Repr::Bytes(bytes)) => {
            context.tick(value.reading())?;
            let start = bytes.iter().position(|b| *b != b'/').unwrap_or(bytes.len());
            let parts = || bytes[start..].split(|b| *b == b'/').take(most);
            let count = parts().count();
            context.tick(count as u64)?;
            context.grow((PATH + PATH_KEY * count + bytes.len()) as u64)?;
            Ok(Value::array(parts().map(unescaped).collect()))
        }
        Value(Repr::Array(_)) => {
            let keys = value.items().unwrap_or_default();
            if keys.len() <= most {
                return Ok(value.clone());
            }
            context.tick(most as u64)?;
            Ok(Value::array(keys[..most].to_vec()))
        }
        other => {
            let got = other.type_name();
            let message = format!(
                "operand 2 must be one of {{set, array}} containing string paths or array of path \
                 segments but got {got}"
            );
            Err(Failure::Type(message))
        }
    }
}

/// A key of a path that is not UTF-8, with `~1` as `/` and then `~0` as `~`.
fn unescaped(part: &[u8]) -> Value {
    let mut out = Vec::with_capacity(part.len());
    let mut rest = part;
    while let [first, after @ ..] = rest {
        rest = after;
        match (first, after) {
            (b'~', [b'1', after @ ..]) => {
                out.push(b'/');
                rest = after;
            }
            (b'~', [b'0', after @ ..]) => {
                out.push(b'~');
                rest = after;
            }
            _ => out.push(*first),
        }
    }
    Value::from_bytes(out)
}

/// A path's keys.
fn keys(path: &Value) -> &[Value] {
    path.items().unwrap_or_default()
}

/// The paths as one object, each path's end `null`. A path below another is
/// covered by it.
fn tree(context: &mut Context, args: &[Value]) -> Out {
    // One key more than the document has levels tells a path that ends there
    // from one that goes on.
    let most = usize::from(args[0].depth()) + 1;
    let mut paths = Vec::new();
    for item in list(args, 1)? {
        context.tick(1)?;
        let path = path(context, item, most)?;
        // An empty path names nothing.
        if !keys(&path).is_empty() {
            // Each key can have its own object in the tree.
            context.grow(96 * keys(&path).len() as u64)?;
            context.tick(keys(&path).len() as u64)?;
            paths.push(path);
        }
    }
    context.tick(Value::sorting(paths.iter()))?;
    paths.sort_unstable();
    paths.dedup_by(|longer, shorter| keys(longer).starts_with(keys(shorter)));
    Ok(branch(&paths, 0))
}

/// The tree of sorted paths that agree up to `depth`.
fn branch(paths: &[Value], depth: usize) -> Value {
    let mut out = Vec::new();
    for group in paths.chunk_by(|a, b| keys(a).get(depth) == keys(b).get(depth)) {
        let Some(key) = keys(&group[0]).get(depth) else {
            continue;
        };
        let below = if keys(&group[0]).len() == depth + 1 {
            Value(Repr::Null)
        } else {
            with_room(|| branch(group, depth + 1))
        };
        out.push((key.clone(), below));
    }
    Value::object(out)
}

fn index_text(at: usize) -> Value {
    at.to_string().into()
}

pub fn filter(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let tree = tree(context, args)?;
    let kept = pruned(context, &args[0], Some(&tree), true)?;
    Ok(kept.unwrap_or(Value(Repr::Null)))
}

pub fn remove(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let tree = tree(context, args)?;
    let kept = pruned(context, &args[0], Some(&tree), false)?;
    Ok(kept.unwrap_or(Value(Repr::Null)))
}

/// The value with only what the paths of `tree` name, or with all but that.
fn pruned(
    context: &mut Context,
    value: &Value,
    tree: Option<&Value>,
    named: bool,
) -> Result<Option<Value>, Failure> {
    let tree = match tree {
        None => return Ok((!named).then(|| value.clone())),
        Some(Value(Repr::Null)) => return Ok(named.then(|| value.clone())),
        Some(tree) => tree,
    };
    let among = tree.pairs().map_or(0, <[_]>::len);
    if let Some(entries) = value.pairs() {
        let mut out = Vec::new();
        for (key, item) in entries {
            context.tick(1 + key.finding(among))?;
            let below = context.find(tree, key)?;
            let kept = with_room(|| pruned(context, item, below, named))?;
            out.extend(kept.map(|item| (key.clone(), item)));
        }
        context.grow(48 * out.len() as u64)?;
        return Ok(Some(Value::object(out)));
    }
    let Some(items) = value.items() else {
        return Ok(Some(value.clone()));
    };
    let set = matches!(value, Value(Repr::Set(_)));
    let mut out = Vec::new();
    for (at, item) in items.iter().enumerate() {
        context.tick(1)?;
        let below = if set {
            context.tick(item.finding(among))?;
            context.find(tree, item)?
        } else {
            tree.get(&index_text(at))
        };
        out.extend(with_room(|| pruned(context, item, below, named))?);
    }
    context.grow(24 * out.len() as u64)?;
    if !set {
        return Ok(Some(Value::array(out)));
    }
    context.tick(Value::sorting(out.iter()))?;
    Ok(Some(context.set(out)?))
}

/// RFC 6902, with sets too: a member's key is the member itself.
pub fn patch(context: &mut Context, args: &[Value]) -> Out {
    let mut target = args[0].clone();
    // What the lists made on the way take, of which the last ones stay.
    let mut taken = 0;
    // Whether the whole document was removed, after which one can be added.
    let mut gone = false;
    for operation in array(args, 1)? {
        let Some(fields) = operation.pairs() else {
            let one = operation.type_name();
            let message =
                format!("operand 2 must be array of objects but got array containing {one}");
            return Err(Failure::Type(message));
        };
        context.tick(1 + fields.len() as u64)?;
        let field = |name: &str| {
            operation
                .get_str(name)
                .ok_or_else(|| Failure::Failed(format!("missing '{name}' attribute")))
        };
        let most = usize::from(target.depth()) + 1;
        let to = patch_path(context, field("path")?, most)?;
        let to = keys(&to);
        let mut change = |context: &mut Context, target: &Value, at: &[Value], with: Change| {
            apply(context, &mut taken, target, at, with)
        };
        let op = field("op")?.as_str();
        if gone && !(to.is_empty() && op == Some("add")) {
            return failed("the document was removed");
        }
        gone = to.is_empty() && op == Some("remove");
        target = match op {
            Some("remove") if gone => target,
            Some("add") => change(context, &target, to, Change::Add(field("value")?))?,
            Some("replace") => change(context, &target, to, Change::Replace(field("value")?))?,
            Some("remove") => change(context, &target, to, Change::Remove)?,
            Some("move") => {
                let from = patch_path(context, field("from")?, most)?;
                let from = keys(&from);
                context.tick(field("from")?.reading())?;
                if to.len() > from.len() && to.starts_with(from) {
                    // RFC 6902 forbids it. From an object there is nothing left to
                    // move it to, and from an array OPA can find the next item.
                    let around = at(context, &target, &from[..from.len().saturating_sub(1)])?;
                    let why = "cannot move a value below itself";
                    return match from.is_empty() || around.pairs().is_some() {
                        true => failed(why),
                        false => Err(Fault::new(EvalCode::Internal, why).into()),
                    };
                }
                let value = at(context, &target, from)?.clone();
                let rest = match from.is_empty() {
                    true => value.clone(),
                    false => change(context, &target, from, Change::Remove)?,
                };
                change(context, &rest, to, Change::Add(&value))?
            }
            Some("copy") => {
                let from = patch_path(context, field("from")?, most)?;
                let value = at(context, &target, keys(&from))?.clone();
                change(context, &target, to, Change::Add(&value))?
            }
            Some("test") => {
                let (found, wanted) = (at(context, &target, to)?, field("value")?);
                context.tick(found.equating(wanted))?;
                if found != wanted {
                    return failed("value from JSON patch test does not match");
                }
                target
            }
            other => return failed(format!("bad op {}", other.unwrap_or("that is no string"))),
        };
        // Each copy of the whole into itself doubles it, and nests it deeper.
        if target.depth() > MAX_VALUE_DEPTH {
            let message = "a patched document nests too deep";
            return Err(Fault::new(EvalCode::Depth, message).into());
        }
        let more = target.size().saturating_sub(args[0].size());
        context.room(usize::try_from(more).unwrap_or(usize::MAX))?;
    }
    if gone {
        return failed("the document was removed");
    }
    context.grow(taken.min(target.size()))?;
    Ok(target)
}

fn patch_path(context: &mut Context, value: &Value, most: usize) -> Out {
    match value {
        Value(Repr::String(..)) | Value(Repr::Bytes(_)) | Value(Repr::Array(_)) => {
            path(context, value, most)
        }
        _ => failed("a path must be a string or an array"),
    }
}

/// The key as an array's index: `1` or `"1"`. A text is read as OPA's
/// `util.Atoi64` (v1/util/performance.go) reads one: with a sign, and with a
/// point that only zeros follow. A `0` before more of it is refused.
fn index(key: &Value) -> Option<usize> {
    match key {
        Value(Repr::Number(n)) => match n.to_i64()? {
            // OPA reads a number's own text, so `1.0` is an index and `1e0` is none.
            at if n.weight() > 0 => position(&n.to_string()).filter(|_| at >= 0),
            at => usize::try_from(at).ok(),
        },
        Value(Repr::String(text, _)) if text.starts_with('0') && text.len() > 1 => None,
        Value(Repr::String(text, _)) => position(text),
        _ => None,
    }
}

fn position(text: &str) -> Option<usize> {
    let bare = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (whole, zeros) = bare.split_once('.').unwrap_or((bare, ""));
    if !(1..=19).contains(&bare.len())
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !zeros.bytes().all(|b| b == b'0')
    {
        return None;
    }
    let at = match whole {
        "" => 0,
        _ => whole.parse().ok()?,
    };
    (at == 0 || !text.starts_with('-')).then_some(at)
}

fn step<'v>(value: &'v Value, key: &Value) -> Option<&'v Value> {
    match value {
        Value(Repr::Array(_)) => value.items()?.get(index(key)?),
        _ => value.get(key),
    }
}

fn no_path<T>() -> Result<T, Failure> {
    failed("the path is not in the document")
}

fn at<'v>(context: &mut Context, target: &'v Value, path: &[Value]) -> Result<&'v Value, Failure> {
    let mut value = target;
    for key in path {
        context.tick(1 + key.finding(members(value)))?;
        value = step(value, key).map_or_else(no_path, Ok)?;
    }
    Ok(value)
}

/// How many members or entries a value has.
fn members(value: &Value) -> usize {
    value.items().map_or(0, <[_]>::len) + value.pairs().map_or(0, <[_]>::len)
}

#[derive(Clone, Copy)]
enum Change<'v> {
    Add(&'v Value),
    Replace(&'v Value),
    Remove,
}

/// The document with one change at a path.
fn apply(
    context: &mut Context,
    taken: &mut u64,
    target: &Value,
    path: &[Value],
    change: Change,
) -> Out {
    let Some((key, rest)) = path.split_first() else {
        return match change {
            Change::Add(value) | Change::Replace(value) => Ok(value.clone()),
            Change::Remove => failed("cannot remove the whole document"),
        };
    };
    let size = members(target);
    context.tick(1 + size as u64 + key.finding(size))?;
    // What is compared to put a set or an object together again.
    context.tick(match target {
        Value(Repr::Set(_)) => target.reading(),
        Value(Repr::Object(_)) => {
            let keys = target.pairs().unwrap_or_default().iter();
            keys.map(|(key, _)| 1 + key.reading()).sum()
        }
        _ => 0,
    })?;
    context.room(48 * (size + 1))?;
    *taken += 48 * (size as u64 + 1);
    // Everything but adding needs the key to be there.
    let there = step(target, key);
    if !rest.is_empty() {
        let Some(below) = there else {
            return no_path();
        };
        // As in OPA: a member of a set has no place to replace something in.
        if matches!((target, change), (Value(Repr::Set(_)), Change::Replace(_))) {
            return no_path();
        }
        let new = with_room(|| apply(context, taken, below, rest, change))?;
        return Ok(match target {
            Value(Repr::Set(_)) => {
                let others = target
                    .items()
                    .unwrap_or_default()
                    .iter()
                    .filter(|i| *i != below);
                Value::set(others.cloned().chain([new]).collect())
            }
            Value(Repr::Array(_)) => {
                let mut items = target.items().unwrap_or_default().to_vec();
                items[index(key).unwrap_or(0)] = new;
                Value::array(items)
            }
            _ => with_entry(target, key, Some(new)),
        });
    }
    if there.is_none() && !matches!(change, Change::Add(_)) {
        return no_path();
    }
    apply_here(target, key, change)
}

/// The same for a member of the document itself, which is there unless it is
/// added.
fn apply_here(target: &Value, key: &Value, change: Change) -> Out {
    match target {
        Value(Repr::Object(_)) => Ok(match change {
            Change::Add(value) | Change::Replace(value) => {
                with_entry(target, key, Some(value.clone()))
            }
            Change::Remove => with_entry(target, key, None),
        }),
        Value(Repr::Array(_)) => {
            let mut items = target.items().unwrap_or_default().to_vec();
            let end = key.as_str() == Some("-");
            let place = if end { Some(items.len()) } else { index(key) };
            let Some(place) = place.filter(|p| *p <= items.len()) else {
                return no_path();
            };
            match change {
                Change::Add(value) => items.insert(place, value.clone()),
                Change::Replace(value) => items[place] = value.clone(),
                Change::Remove => {
                    items.remove(place);
                }
            }
            Ok(Value::array(items))
        }
        Value(Repr::Set(_)) => {
            let items = target.items().unwrap_or_default();
            match change {
                Change::Add(value) | Change::Replace(value) if value != key => {
                    failed("a set member's key must be the member")
                }
                Change::Add(value) | Change::Replace(value) => {
                    // Of two equal numbers the first stays.
                    Ok(Value::set(
                        [value].into_iter().chain(items).cloned().collect(),
                    ))
                }
                Change::Remove => Ok(Value::set(
                    items.iter().filter(|i| *i != key).cloned().collect(),
                )),
            }
        }
        _ => no_path(),
    }
}

/// The object with one entry set, or taken away.
fn with_entry(target: &Value, key: &Value, value: Option<Value>) -> Value {
    let mut entries = target.pairs().unwrap_or_default().to_vec();
    match (entries.binary_search_by(|(k, _)| k.cmp(key)), value) {
        // Of two equal numbers the path's becomes the key.
        (Ok(at), Some(value)) => entries[at] = (key.clone(), value),
        (Ok(at), None) => {
            entries.remove(at);
        }
        (Err(at), Some(value)) => entries.insert(at, (key.clone(), value)),
        (Err(_), None) => {}
    }
    Value::object(entries)
}
