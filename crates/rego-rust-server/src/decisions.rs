//! The record of a decision: masked by the policy as OPA does it
//! (<https://www.openpolicyagent.org/docs/management-decision-logs>), and then an event
//! for the audit log.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use audit_log::{Document, Effect, Event, Party, RecordId, Refused};
use rego_rust::{Options, Value, json};
use serde_json::Value as Json;

use crate::audit::{Audit, Caller, beginning, trace};
use crate::buffers::{Buffers, Held, Payer};
use crate::weight;
use crate::world::World;

/// What is asked for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asked<'t> {
    /// The names of a path in the data.
    Path(&'t [String]),
    Query(&'t str),
}

/// What an AuthZEN client is told.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Told {
    /// `None` if it gets an error.
    pub answer: Option<bool>,
    /// The place in a batch.
    pub index: Option<usize>,
}

/// The facts of one decision, before it's recorded.
#[derive(Clone)]
pub(crate) struct Decision<'t> {
    /// What the client knows the decision by, or the batch that it's in.
    pub id: RecordId,
    pub caller: Caller<'t>,
    /// Whose memory the input and the result take until the record is written.
    pub payer: Payer,
    /// Counts the requests of this process.
    pub request: u64,
    pub asked: Asked<'t>,
    /// For AuthZEN, whose input has a subject, an action, and a resource.
    pub told: Option<Told>,
    pub input: Option<Value>,
    /// `None` if it's undefined, or if there's an error.
    pub result: Option<Value>,
    /// With a `code` and a `message`, and the `location` in the policy.
    pub error: Option<Value>,
    /// The name and revision of each bundle.
    pub bundles: Vec<(&'t str, Option<&'t str>)>,
    /// Times in nanoseconds and counts, by OPA's names.
    pub metrics: Vec<(&'static str, u64)>,
    pub at: SystemTime,
    /// The paths that the policy has taken out, and those that it has changed.
    pub erased: Vec<String>,
    pub masked: Vec<String>,
}

/// Why a decision wasn't recorded. The request then has an error and no decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotLogged {
    /// Too many records wait.
    Full,
    /// They can't be written.
    Unwritable,
}

impl From<Refused> for NotLogged {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Full => NotLogged::Full,
            _ => NotLogged::Unwritable,
        }
    }
}

/// What marks a record that the policy couldn't mask.
const ALL: [&str; 2] = ["/input", "/result"];

impl Decision<'_> {
    /// The record in the form of OPA's events.
    pub fn event(&self, labels: &Value) -> Value {
        let text = |text: &str| Value::from(text);
        let mut members: Vec<(Value, Value)> = vec![
            (text("decision_id"), self.id.to_string().into()),
            (text("labels"), labels.clone()),
            (text("req_id"), number(self.request)),
            (text("requested_by"), text(&self.caller.peer.address)),
            (text("timestamp"), timestamp(self.at).into()),
        ];
        let mut add = |name: &str, value: Option<Value>| {
            members.extend(value.map(|value| (text(name), value)))
        };
        match self.asked {
            Asked::Path(path) => add("path", Some(path.join("/").into())),
            Asked::Query(query) => add("query", Some(text(query))),
        }
        add("input", self.input.clone());
        add("result", self.result.clone());
        add("error", self.error.clone());
        add(
            "client",
            self.caller.client.map(|client| client.name().into()),
        );
        let trace = self.caller.headers.and_then(trace);
        add("trace_id", trace.map(|trace| trace.trace_id().into()));
        let list = |paths: &[String]| {
            (!paths.is_empty()).then(|| Value::array(paths.iter().map(|path| text(path)).collect()))
        };
        add("erased", list(&self.erased));
        add("masked", list(&self.masked));
        let metrics = self
            .metrics
            .iter()
            .map(|(name, value)| (text(name), number(*value)));
        add("metrics", Some(Value::object(metrics.collect())));
        let bundles = self.bundles.iter().map(|(name, revision)| {
            let revision = revision.map(|revision| (text("revision"), text(revision)));
            (text(name), Value::object(revision.into_iter().collect()))
        });
        add(
            "bundles",
            (!self.bundles.is_empty()).then(|| Value::object(bundles.collect())),
        );
        Value::object(members)
    }

    /// Takes out all that can have a value of the request.
    fn erase_all(&mut self) {
        (self.input, self.result) = (None, None);
        // The message can have values of the input.
        if let Some(error) = &mut self.error {
            let code = error.get_str("code").cloned().unwrap_or_else(Value::null);
            *error = Value::object(vec![("code".into(), code)]);
        }
        if let Asked::Query(query) = &mut self.asked {
            *query = "";
        }
        (self.erased, self.masked) = (ALL.map(str::to_owned).into(), Vec::new());
    }

    /// Takes out the message of an error. It can quote a value that a mask has taken out
    /// elsewhere.
    fn erase_message(&mut self) {
        if let Some(error) = &mut self.error {
            let _ = error.remove_path(["message"]);
        }
    }

    /// Asks the policy what to leave out. Gives `false` for a decision that it wants no
    /// record of. `is_shown` says whether the record can have a value of the request at all:
    /// without one there's nothing to mask. If the policy fails, all of these are left out,
    /// as they may have what it would have taken out.
    pub fn mask(
        &mut self,
        world: &World,
        labels: &Value,
        options: &Options,
        is_shown: bool,
    ) -> bool {
        let policies = &world.policies;
        let (has_mask, has_drop) = (
            is_shown && world.has_log_rule("mask"),
            world.has_log_rule("drop"),
        );
        if !has_mask && !has_drop {
            return true;
        }
        // The records of a batch after a slow mask: there's no time to begin with theirs.
        if options.deadline.is_some_and(|end| Instant::now() >= end) {
            self.erase_all();
            return true;
        }
        let event = self.event(labels);
        if has_drop {
            match world.value(&policies.drop, Some(&event), options) {
                Ok(None) => {}
                Ok(Some(drop)) if drop.as_bool() == Some(true) => return false,
                Ok(Some(drop)) if drop.as_bool() == Some(false) => {}
                Ok(Some(_)) | Err(_) => {
                    self.erase_all();
                    return true;
                }
            }
        }
        if !has_mask {
            return true;
        }
        match world.value(&policies.mask, Some(&event), options) {
            Ok(None) => {}
            Ok(Some(masks)) => {
                let done = masks
                    .items()
                    .ok_or(())
                    .and_then(|masks| masks.iter().try_for_each(|mask| self.apply(mask)));
                if done.is_err() {
                    self.erase_all();
                } else if masks.items().is_some_and(|masks| !masks.is_empty()) {
                    self.erase_message();
                }
            }
            Err(_) => self.erase_all(),
        }
        true
    }

    /// The event for the audit log, and how many bytes of the request it holds. `effect` is
    /// that of the value before it was masked.
    pub fn into_record(
        self,
        audit: &Audit,
        buffers: &Arc<Buffers>,
        (effect, reason): (Effect, Option<String>),
        revision: &Arc<str>,
    ) -> (Event, u64) {
        let wants = audit.wants;
        let mut decision = audit_log::Decision::new(effect);
        if let Some(reason) = reason {
            decision = decision.reason(reason);
        }
        if let Asked::Path(path) = self.asked {
            decision = decision.path(audit.text(&path.join("/")));
        }
        for (name, revision) in &self.bundles {
            if let Some(revision) = revision {
                decision = decision.revision(audit.text(name), audit.text(revision));
            }
        }
        if let Some((_, time)) = self.metrics.iter().rev().find(|(name, _)| *name == EVAL) {
            decision = decision.duration(Duration::from_nanos(*time));
        }
        if self.told.is_some() {
            let member = |of: &str, name: &str| {
                let value = self.input.as_ref()?.get_str(of)?.get_str(name)?;
                Some(audit.text(value.as_str()?))
            };
            // An empty one stands for what the settings leave out, so the record says so.
            let party = |of: &str, is_wanted: bool| match is_wanted {
                false => Some(Party::new("", "")),
                true => Some(Party::new(member(of, "type")?, member(of, "id")?)),
            };
            if let Some(subject) = party("subject", wants.subject) {
                decision = decision.subject(subject);
            }
            if let Some(resource) = party("resource", wants.resource) {
                decision = decision.resource(resource);
            }
            let action = match wants.action {
                false => Some("".into()),
                true => member("action", "name"),
            };
            if let Some(action) = action {
                decision = decision.action(action);
            }
        }
        for path in &self.erased {
            decision = decision.erased(format!("/decision{path}"));
        }
        for path in &self.masked {
            decision = decision.masked(format!("/decision{path}"));
        }
        let documents = [(wants.input, self.input), (wants.result, self.result)];
        // To weigh one reads all of it, so that is done once.
        let documents = documents.map(|(is_wanted, value)| {
            let size = value.as_ref().filter(|_| is_wanted).map_or(0, weight::of);
            (value, is_wanted, size)
        });
        let bytes = documents.iter().map(|(_, _, size)| size).sum();
        // Without memory the record is without them, and says so.
        let held = buffers.take(&self.payer, bytes).map(Arc::new);
        let bytes = held.as_ref().map_or(0, |_| bytes as u64);
        let document = |value: Value, is_wanted: bool, size: usize| -> Option<Arc<dyn Document>> {
            Some(match (is_wanted, &held) {
                (false, _) => Arc::new(Json::Null),
                (true, Some(held)) => Arc::new(Waiting {
                    size,
                    value,
                    _held: Arc::clone(held),
                }),
                (true, None) => return None,
            })
        };
        let [input, result] = documents;
        if let (Some(value), is_wanted, size) = input {
            decision = match document(value, is_wanted, size) {
                Some(input) => decision.input(input),
                None => decision.erased("/decision/input"),
            };
        }
        if let (Some(value), is_wanted, size) = result {
            decision = match document(value, is_wanted, size) {
                Some(result) => decision.result(result),
                None => decision.erased("/decision/result"),
            };
        }

        let mut event = audit
            .about(Event::decision(decision), self.caller)
            .at(self.at)
            .detail("decision_id", self.id.to_string())
            .detail("revision", &**revision);
        match self.told.and_then(|told| told.index) {
            Some(index) => event = event.detail("index", index),
            // Each record of a batch has an ID of its own.
            None => event = event.id(self.id),
        }
        if let Some(answer) = self.told.and_then(|told| told.answer) {
            event = event.detail("answer", answer);
        }
        if let Asked::Query(query) = self.asked {
            let query = if wants.query { query } else { "" };
            event = event.detail("query", beginning(query, LONGEST_DETAIL));
        }
        if let Some(error) = self.error {
            let text = if wants.error {
                described(&error)
            } else {
                String::new()
            };
            event = event.detail("error", beginning(&text, LONGEST_DETAIL));
        }
        (event, bytes)
    }

    /// Applies a mask: a path to remove, or an object with `op`, `path`, and `value`.
    fn apply(&mut self, mask: &Value) -> Result<(), ()> {
        let member = |name| mask.get_str(name).and_then(Value::as_str);
        let (path, new) = match mask.as_str() {
            Some(path) => (path, None),
            None => match (member("op"), member("path")) {
                (Some("remove"), Some(path)) => (path, None),
                (Some("upsert"), Some(path)) => (
                    path,
                    Some(mask.get_str("value").cloned().unwrap_or_else(Value::null)),
                ),
                _ => return Err(()),
            },
        };
        let mut names = path.strip_prefix('/').ok_or(())?.split('/');
        let part = match names.next() {
            Some("input") => &mut self.input,
            Some("result") => &mut self.result,
            // Results of built-in functions, which this log doesn't have.
            Some("nd_builtin_cache") => return Ok(()),
            _ => return Err(()),
        };
        let names: Vec<&str> = names.collect();
        let is_done = match &new {
            None => part.as_mut().is_some_and(|value| {
                if names.is_empty() {
                    true
                } else {
                    remove(value, &names)
                }
            }),
            Some(new) if names.is_empty() => {
                *part = Some(new.clone());
                true
            }
            Some(new) => part.as_mut().is_some_and(|value| put(value, &names, new)),
        };
        if new.is_none() && names.is_empty() {
            *part = None;
        }
        if is_done {
            if new.is_some() {
                &mut self.masked
            } else {
                &mut self.erased
            }
            .push(path.to_owned());
        }
        Ok(())
    }
}

/// The most bytes of the details `query` and `error`.
const LONGEST_DETAIL: usize = 4096;
/// The time of the evaluation, by OPA's name.
const EVAL: &str = "timer_rego_query_eval_ns";

/// What a value means as a decision, and why, if that isn't plain.
pub(crate) fn effect(
    result: &Result<Option<&Value>, Value>,
    is_authzen: bool,
) -> (Effect, Option<String>) {
    let value = match result {
        Ok(Some(value)) => *value,
        Ok(None) => {
            let reason = is_authzen.then(|| "undefined".to_owned());
            return (Effect::Undefined, reason);
        }
        Err(error) => {
            let code = error.get_str("code").and_then(Value::as_str);
            return (Effect::Indeterminate, code.map(str::to_owned));
        }
    };
    let own = value.get_str("decision").filter(|_| is_authzen);
    match own.unwrap_or(value).as_bool() {
        Some(true) => (Effect::Permit, None),
        Some(false) => (Effect::Deny, None),
        _ if is_authzen => (Effect::Other, Some("not_a_decision".into())),
        _ => (Effect::Other, None),
    }
}

/// The message of an error, and where in the policy it is.
fn described(error: &Value) -> String {
    let member = |name: &str| error.get_str(name).and_then(Value::as_str);
    let Some(message) = member("message") else {
        return String::new();
    };
    let place = error.get_str("location").and_then(|at| {
        let file = at.get_str("file")?.as_str()?;
        Some(format!("{file}:{}: ", json::to_json(at.get_str("row")?)))
    });
    format!("{}{message}", place.unwrap_or_default())
}

/// An input or a result, until its record is written.
struct Waiting {
    value: Value,
    size: usize,
    _held: Arc<Held>,
}

impl Document for Waiting {
    fn to_json(&self) -> Json {
        converted(&self.value, 0)
    }

    fn size(&self) -> usize {
        self.size
    }
}

/// More levels than the log writes.
const DEEPEST: usize = 24;

/// The value as the log has it. A set is an array, and a key that isn't a text is its JSON,
/// as in OPA. Numbers keep their digits.
fn converted(value: &Value, depth: usize) -> Json {
    if depth > DEEPEST {
        return Json::Null;
    }
    if let Some(text) = value.as_str() {
        return text.into();
    }
    if let Some(is_true) = value.as_bool() {
        return is_true.into();
    }
    if let Some(items) = value.items() {
        let items = items.iter().map(|item| converted(item, depth + 1));
        return items.collect();
    }
    if let Some(entries) = value.entries() {
        let entries = entries.map(|(key, value)| {
            let key = key
                .as_str()
                .map_or_else(|| json::to_json(key), str::to_owned);
            (key, converted(value, depth + 1))
        });
        return Json::Object(entries.collect());
    }
    serde_json::from_str(&json::to_json(value)).unwrap_or(Json::Null)
}

/// A name in a mask, as it is, and as RFC 6901 has it.
fn spellings(name: &str) -> impl Iterator<Item = String> {
    let plain = name.replace("~1", "/").replace("~0", "~");
    std::iter::once(name.to_owned()).chain(Some(plain).filter(|plain| plain != name))
}

/// Changes the members that names lead to. An item of an array becomes null in
/// place of being removed, so that the others keep their places for other masks.
fn edit(value: &mut Value, names: &[&str], new: Option<&Value>) -> bool {
    let Some((name, below)) = names.split_first() else {
        return false;
    };
    if let Some(items) = value.items() {
        let Some(at) = name.parse::<usize>().ok().filter(|at| *at < items.len()) else {
            return false;
        };
        let mut items = items.to_vec();
        let done = match below {
            [] => {
                items[at] = new.cloned().unwrap_or_else(Value::null);
                true
            }
            below => edit(&mut items[at], below, new),
        };
        // A set is written as an array, and is one here from now on.
        *value = Value::array(items);
        return done;
    }
    let Some(entries) = value.entries() else {
        return false;
    };
    let names: Vec<String> = spellings(name).collect();
    let mut kept: Vec<(Value, Value)> = Vec::new();
    let mut is_done = false;
    // The keys `1` and `"1"` are written alike, so one name can mean both.
    for (key, value) in entries {
        let mut value = value.clone();
        if names.iter().any(|name| shows_as(key, name)) {
            match (below, new) {
                ([], None) => {
                    is_done = true;
                    continue;
                }
                ([], Some(new)) => {
                    is_done = true;
                    value = new.clone();
                }
                (below, new) => is_done |= edit(&mut value, below, new),
            }
        }
        kept.push((key.clone(), value));
    }
    *value = Value::object(kept);
    is_done
}

/// Whether a key is written so in JSON.
fn shows_as(key: &Value, name: &str) -> bool {
    match key.as_str() {
        Some(key) => key == name,
        None => json::to_json(key) == name,
    }
}

fn remove(value: &mut Value, names: &[&str]) -> bool {
    edit(value, names, None)
}

/// Sets a member, and makes it with those before it if they aren't there.
fn put(value: &mut Value, names: &[&str], new: &Value) -> bool {
    edit(value, names, Some(new)) || value.set_path(names.iter().copied(), new.clone()).is_ok()
}

fn number(number: u64) -> Value {
    i64::try_from(number).unwrap_or(i64::MAX).into()
}

/// A time as RFC 3339 has it, in UTC.
pub(crate) fn timestamp(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (days, seconds) = ((since.as_secs() / 86_400) as i64, since.as_secs() % 86_400);
    // The days of 400 years from 1 March are always the same number.
    let shifted = days + 719_468;
    let (era, day) = (shifted.div_euclid(146_097), shifted.rem_euclid(146_097));
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) = (
        day - (153 * month + 2) / 5 + 1,
        if month < 10 { month + 3 } else { month - 9 },
    );
    let year = year + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z",
        since.subsec_nanos()
    )
}

#[cfg(test)]
mod tests;
