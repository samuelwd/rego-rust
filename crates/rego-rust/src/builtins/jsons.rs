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

/// Counts steps for everything that will be written. A value that occurs
/// several times counts each time.
fn charge(context: &mut Context, value: &Value) -> Result<(), Failure> {
    context.tick(1 + value.size() / 16)?;
    Ok(())
}

fn written(context: &mut Context, value: &Value, layout: &Layout) -> Out {
    charge(context, value)?;
    let text = json::write(value, layout, context.buffer())?;
    // If the keys of objects contain objects, each level doubles the escapes,
    // and the text is far longer than the value's size.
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

/// The inner result holds the value and its size, or a syntax or number
/// range error. The outer error ends the evaluation.
type Read = Result<Result<(Value, u64), String>, Failure>;

/// Turns syntax and number range errors into the inner error. An engine
/// limit ends the evaluation because the text may be valid.
fn limited(read: Result<(Value, u64), Refused>) -> Read {
    match read {
        Ok(read) => Ok(Ok(read)),
        Err(Refused::Invalid(why) | Refused::Range(why)) => Ok(Err(why)),
        Err(Refused::Limit(error)) => Err(error.into()),
    }
}

/// The bytes of memory to allow for each byte of a text that is read. In the measurements
/// in `tests/bounds`, JSON takes up to 35 bytes (`[],`) and YAML up to 101 (`[a: a,
/// ...]`), in addition to [`yaml::held`].
const JSON: u64 = 48;
const YAML: u64 = 112;

/// Reads text with a function that can't be interrupted. Long reads run on a separate
/// thread if the evaluation has a deadline or can be canceled. `made` estimates the
/// maximum memory that the resulting values take, in bytes.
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

/// Reads JSON and charges one step per byte. That overestimates the parsing time, so
/// the decision to use a separate thread uses one eighth of the byte count.
fn json(context: &mut Context, text: &str, numbers: Numbers) -> Read {
    context.tick(text.len() as u64)?;
    let size = context.size;
    let read = move |text: &str| json::read(text, size, numbers);
    let made = context.made_from(text.len(), JSON);
    limited(whole(context, text.len() / 8, text, made, read)?)
}

/// Reads JSON. The steps are counted before the text is read, and the values
/// may take all the size that is left.
fn read(context: &mut Context, text: &str) -> Read {
    json(context, text, Numbers::Held)
}

/// Returns whether the text is JSON, including numbers outside OPA's range.
/// JSON that nests past this engine's limit ends the evaluation.
pub fn is_json(context: &mut Context, text: &str) -> Result<bool, Failure> {
    Ok(json(context, text, Numbers::Skipped)?.is_ok())
}

/// Reads YAML, which takes longer than JSON. Half of the memory that the YAML reader
/// holds for bracketed lists counts toward the size limit, because a value may take twice
/// its counted size.
fn read_yaml(context: &mut Context, text: &str) -> Read {
    context.tick(4 * text.len() as u64)?;
    let held = yaml::held(text);
    context.room(held / 2)?;
    let size = context.size - held as u64 / 2;
    let read = move |text: &str| yaml::read(text, size);
    // A map that is merged into others with `<<` is copied into each, so even a short
    // text can make large values. Only the limit on size bounds them. All other aliases
    // share one value.
    let is_merged = text.contains("<<") && text.contains('*');
    let each = if is_merged { u64::MAX } else { YAML };
    let made = context.made_from(text.len(), each);
    let made = made
        .saturating_add(held as u64)
        .min(context.size.saturating_mul(2));
    limited(whole(context, 4 * text.len(), text, made, read)?)
}

/// Counts the size of a value that was read.
fn counted(context: &mut Context, read: Result<(Value, u64), String>) -> Out {
    let (value, taken) = read.map_err(Failure::Failed)?;
    context.grow(taken)?;
    Ok(value)
}

/// Returns the value of a JSON text with numbers of any size, for JSON schemas
/// only. A policy's own values have no numbers outside OPA's range.
#[cfg(feature = "json-schema")]
pub fn read_document(context: &mut Context, text: &str) -> Result<Result<Value, String>, Failure> {
    match json(context, text, Numbers::Any)? {
        Ok(read) => counted(context, Ok(read)).map(Ok),
        Err(why) => Ok(Err(why)),
    }
}

/// Returns the JSON value or a syntax or number range error. An engine
/// limit ends the evaluation.
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
pub fn read_json(context: &mut Context, text: &str) -> Result<Result<Value, String>, Failure> {
    match read(context, text)? {
        Ok(read) => counted(context, Ok(read)).map(Ok),
        Err(why) => Ok(Err(why)),
    }
}

/// Returns the JSON value at the start of a response, or `None`. The call fails
/// for a number that OPA refuses.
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

/// Returns the value of a YAML response, which may also be JSON, or `None`.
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
    // A number outside OPA's range is valid JSON, although OPA can't read its
    // value.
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

/// The sizes in bytes of a path read from a text and of each of its keys, not counting
/// the text itself.
const PATH: usize = 96;
const PATH_KEY: usize = 64;

/// Returns the first `most` keys of a path as an array. The path is a text such
/// as `"a/0/b"`, or an array of any values. Callers choose `most` greater than
/// the document's depth, so further keys can't match anything.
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

/// Decodes a key of a path that isn't UTF-8: `~1` becomes `/`, and `~0` becomes
/// `~`.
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

/// Returns the keys of a path.
fn keys(path: &Value) -> &[Value] {
    path.items().unwrap_or_default()
}

/// Returns the paths as nested objects, with `null` at the end of each path. If
/// one path starts with another, only the shorter one is kept.
fn tree(context: &mut Context, args: &[Value]) -> Out {
    // One key more than the document's depth is enough to distinguish a path
    // that ends at the deepest value from a longer one.
    let most = usize::from(args[0].depth()) + 1;
    let mut paths = Vec::new();
    for item in list(args, 1)? {
        context.tick(1)?;
        let path = path(context, item, most)?;
        // An empty path has no effect.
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

/// Returns the tree of sorted paths whose first `depth` keys are equal.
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

/// Returns the value with only the paths in `tree` if `named` is true, or else
/// without them. Returns `None` if the value itself is left out. A collection
/// that loses all its members stays, and is empty.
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

/// Applies an RFC 6902 patch. As in OPA, a path can also go through a set,
/// where the key of a member is the member itself.
pub fn patch(context: &mut Context, args: &[Value]) -> Out {
    let mut target = args[0].clone();
    // The estimated bytes of the lists that all changes made. At most the size of
    // the final document is counted, because the other lists may already be freed.
    let mut taken = 0;
    // Whether the whole document was removed. After that, only a new whole
    // document can be added.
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
                    // RFC 6902 forbids moving a value into itself. If the value is in an
                    // object, its path no longer exists after the removal, and the call
                    // fails. If the value is in an array, the next item takes its index,
                    // and OPA can add the value there. This engine doesn't, and ends the
                    // evaluation with an error.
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
        // Repeatedly copying the whole document into a child can double its
        // size at each step and increase its depth.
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

/// Returns the key as an array index, from `1` or `"1"`. Text is parsed as
/// OPA's `util.Atoi64` (v1/util/performance.go) does: a sign is accepted, and
/// so is a decimal point with only zeros after it. As in OPA, longer text that
/// starts with `0` is refused.
fn index(key: &Value) -> Option<usize> {
    match key {
        Value(Repr::Number(n)) => match n.to_i64()? {
            // OPA parses the number as it is written, so `1.0` is an index and `1e0`
            // isn't.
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

/// Returns the number of members or entries of a value.
fn members(value: &Value) -> usize {
    value.items().map_or(0, <[_]>::len) + value.pairs().map_or(0, <[_]>::len)
}

#[derive(Clone, Copy)]
enum Change<'v> {
    Add(&'v Value),
    Replace(&'v Value),
    Remove,
}

/// Returns the document with one change at a path. Adds the size of the new
/// lists to `taken`.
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
    // Estimates the work of rebuilding a changed set or object from the size of
    // its members or keys.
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
    // Every change except an addition needs an existing key.
    let there = step(target, key);
    if !rest.is_empty() {
        let Some(below) = there else {
            return no_path();
        };
        // As in OPA, `replace` can't change a value inside a member of a set.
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

/// Applies a change to a direct member of `target`. The caller has checked that
/// the member exists, unless the change adds it.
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
                    // If the two are equal numbers in different notations, the
                    // added one is kept.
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

/// Returns the object with the entry for `key` replaced, added, or, if `value`
/// is `None`, removed.
fn with_entry(target: &Value, key: &Value, value: Option<Value>) -> Value {
    let mut entries = target.pairs().unwrap_or_default().to_vec();
    match (entries.binary_search_by(|(k, _)| k.cmp(key)), value) {
        // If the two keys are equal numbers in different notations, the path's
        // key is kept.
        (Ok(at), Some(value)) => entries[at] = (key.clone(), value),
        (Ok(at), None) => {
            entries.remove(at);
        }
        (Err(at), Some(value)) => entries.insert(at, (key.clone(), value)),
        (Err(_), None) => {}
    }
    Value::object(entries)
}
