//! The environment of an evaluation: the input, the data, the replacements by
//! `with`, and the values of rules evaluated so far with all of these.

use super::memo::Memo;
use super::{Machine, Res, held};
use crate::builtins::Context;
use crate::error::At;
use crate::ir::Callee;
use crate::plan::{CallBy, Change, Expr, NodeId};
use crate::value::{Source, Value};
use std::cell::OnceCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::Rc;

/// The state of a rule that was read at least once.
#[derive(Clone)]
pub enum Known {
    /// The rule is being evaluated. Reading it again would be recursion.
    Open,
    Value(Option<Value>),
    Torn(Rc<Torn>),
}

/// An object for which rules give conflicting values at some paths. The object
/// still has values at all other paths, because OPA only evaluates it for the
/// key that is read.
pub struct Torn {
    /// The object without the conflicting paths.
    pub value: Value,
    /// Each conflicting path, with the position of the rule that gave the
    /// second value, if known.
    pub places: Vec<(Vec<Value>, At)>,
}

/// The replacement of a function.
#[derive(Clone)]
pub enum Mock<'p> {
    Call(Callee),
    Value(Value),
    /// A document of the policy, which is evaluated when the function is
    /// called.
    Late(&'p Expr),
}

/// Identifies the function that a call names.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallKey {
    Builtin(&'static str),
    Func(usize),
    Custom(u16),
}

impl CallKey {
    pub fn of(callee: Callee) -> CallKey {
        match callee {
            Callee::Builtin(builtin) => CallKey::Builtin(builtin.name),
            Callee::Func(id) => CallKey::Func(id),
            Callee::Custom(custom) => CallKey::Custom(custom.id),
        }
    }
}

pub struct Env<'p> {
    pub input: Option<Value>,
    /// The original data, without the replacements by `with`.
    given: Value,
    replaced: Option<Replaced>,
    pub mocks: Mocks<'p>,
    pub known: Seen,
    /// The results of functions that could return something else in another
    /// call.
    pub given_before: Option<Box<Applied>>,
    /// The same environment without replaced functions. It is made when the body of a
    /// replacement first runs, and keeps the values evaluated in it.
    pub plain: Option<Box<Env<'p>>>,
}

/// Results of functions, by function and arguments. As in OPA, `1` and `1.0`
/// are the same argument.
pub type Applied = Memo<Value>;

/// The values that `with data.x as y` puts in place of data and rules.
struct Replaced {
    /// The replaced paths, one for each `with`.
    paths: Vec<Vec<Value>>,
    /// The new values, each at its path, and nothing else.
    tree: Value,
    /// The original data merged with the new values. It is made when a
    /// reference first needs a value that contains both.
    whole: OnceCell<Value>,
}

/// Whether everything below a value of `data` has the same source.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Below {
    All(Source),
    /// A `with` replaced something below the value. The value as a whole is
    /// right, but a member must be read by its own longer path.
    Mixed,
}

/// The functions that were replaced. In most evaluations there are none, and
/// nothing is allocated.
#[derive(Clone, Default)]
pub struct Mocks<'p>(Option<Rc<Mocked<'p>>>);

#[derive(Clone, Default)]
struct Mocked<'p> {
    by: HashMap<CallKey, Mock<'p>>,
    /// Whether any replacement added to this environment may return different
    /// results for the same arguments.
    varies: bool,
}

impl<'p> Mocks<'p> {
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn get(&self, key: &CallKey) -> Option<&Mock<'p>> {
        self.0.as_ref()?.by.get(key)
    }

    pub fn varies(&self) -> bool {
        self.0.as_ref().is_some_and(|mocked| mocked.varies)
    }

    fn insert(&mut self, key: CallKey, mock: Mock<'p>, varies: bool) {
        let mocked = Rc::make_mut(self.0.get_or_insert_default());
        mocked.by.insert(key, mock);
        mocked.varies |= varies;
    }
}

/// How many rules' values are kept in a list before they move to a map.
const FEW: usize = 16;

/// The values of rules so far. Most decisions read only a few rules, which are
/// found faster in a list than in a map.
#[derive(Default)]
pub struct Seen {
    few: Vec<(NodeId, Known)>,
    many: HashMap<NodeId, Known, BuildHasherDefault<IdHasher>>,
}

impl Seen {
    pub fn get(&self, node: &NodeId) -> Option<&Known> {
        if self.many.is_empty() {
            let found = self.few.iter().find(|(own, _)| own == node);
            return found.map(|(_, known)| known);
        }
        self.many.get(node)
    }

    pub fn insert(&mut self, node: NodeId, known: Known) {
        if self.many.is_empty() {
            if let Some(there) = self.few.iter_mut().find(|(own, _)| *own == node) {
                there.1 = known;
                return;
            }
            if self.few.len() < FEW {
                self.few.push((node, known));
                return;
            }
            self.many.extend(self.few.drain(..));
        }
        self.many.insert(node, known);
    }
}

impl<'p> Env<'p> {
    pub fn new(input: Option<Value>, data: Value) -> Env<'p> {
        Env {
            input,
            given: data,
            replaced: None,
            mocks: Mocks::default(),
            known: Seen::default(),
            given_before: None,
            plain: None,
        }
    }

    /// Forgets which rules were being evaluated when an error occurred, so that the
    /// evaluation can continue. The enclosing rules are still being evaluated, and get
    /// their entry again once they have a value. None of them can read itself, because
    /// loading already checked for recursion.
    pub fn forget_unfinished(&mut self) {
        let is_done = |known: &Known| !matches!(known, Known::Open);
        for env in [
            Some(&mut self.known),
            self.plain.as_mut().map(|p| &mut p.known),
        ] {
            let Some(known) = env else { continue };
            known.few.retain(|(_, known)| is_done(known));
            known.many.retain(|_, known| is_done(known));
        }
    }

    /// Returns a copy of the environment without any evaluated values, to be
    /// changed.
    fn fresh(&self) -> Env<'p> {
        Env {
            input: self.input.clone(),
            given: self.given.clone(),
            replaced: self.replaced.as_ref().map(|r| Replaced {
                paths: r.paths.clone(),
                tree: r.tree.clone(),
                whole: r.whole.clone(),
            }),
            mocks: self.mocks.clone(),
            known: Seen::default(),
            given_before: None,
            plain: None,
        }
    }

    /// Returns a copy of the environment without replaced functions.
    pub fn without_mocks(&self) -> Env<'p> {
        Env {
            mocks: Mocks::default(),
            ..self.fresh()
        }
    }

    /// Returns the original data if none of it is replaced. Every member below
    /// it then has the source `Source::Data`.
    pub fn given(&self) -> Option<&Value> {
        self.replaced.is_none().then_some(&self.given)
    }

    pub fn is_replaced(&self, path: &[Value]) -> bool {
        let replaced = self.replaced.as_ref();
        replaced.is_some_and(|r| r.paths.iter().any(|r| path.starts_with(r)))
    }

    /// Returns the original data at a path.
    fn given_at<'v>(&'v self, path: &'v [Value]) -> Option<&'v Value> {
        path.iter()
            .try_fold(&self.given, |value, key| value.step(key, Source::Data))
    }
}

fn down<'v>(value: &'v Value, path: &'v [Value]) -> Option<&'v Value> {
    path.iter()
        .try_fold(value, |value, key| value.step(key, Source::Value))
}

/// Merges `a` into `b`. Objects that are in both are merged too, and otherwise
/// the value of `a` is used.
pub fn over(context: &mut Context, a: &Value, b: &Value) -> Res<Value> {
    let (Some(left), Some(right)) = (a.pairs(), b.pairs()) else {
        return Ok(a.clone());
    };
    context.tick((left.len() + right.len()) as u64)?;
    context.tick(Value::sorting(left.iter().map(|(key, _)| key)))?;
    let mut all: Vec<_> = right
        .iter()
        .filter(|(key, _)| a.get(key).is_none())
        .cloned()
        .collect();
    for (key, value) in left {
        let value = match b.get(key) {
            Some(below) => over(context, value, below)?,
            None => value.clone(),
        };
        all.push((key.clone(), value));
    }
    let all = Value::object(all);
    context.grow(held(&all))?;
    Ok(all)
}

/// The numbers of nodes are small and dense, so spreading their bits is
/// sufficient.
#[derive(Default)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }
    fn write_usize(&mut self, id: usize) {
        self.0 = (id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

impl<'p> Machine<'p> {
    /// Returns the data at a path, without the values of rules.
    ///
    /// As in OPA, the values that a `with` replaces are stored separately from the
    /// original data, and the two are read by different rules
    /// (`evalResolver.Resolve` in `v1/topdown/eval.go`). At a replaced path and below
    /// it, there is only the new value, and a key must have the right type: `7` never
    /// finds `"7"`. Above a replaced path, the new values are merged into the original
    /// data: objects are merged, and any other new value replaces the old one.
    /// Everywhere else, the original data is read as if there were no `with`. This
    /// includes `data.a[1]` together with `with data.a["1"] as x`.
    pub fn data(&mut self, path: &[Value]) -> Res<Option<(Value, Below)>> {
        let given = (Below::All(Source::Data), self.env.given_at(path));
        let (below, value) = match &self.env.replaced {
            Some(replaced) if self.env.is_replaced(path) => {
                (Below::All(Source::Value), down(&replaced.tree, path))
            }
            Some(replaced) if replaced.paths.iter().any(|r| r.starts_with(path)) => {
                let whole = match replaced.whole.get() {
                    Some(whole) => whole,
                    None => {
                        let whole = over(&mut self.context, &replaced.tree, &self.env.given)?;
                        replaced.whole.get_or_init(|| whole)
                    }
                };
                (Below::Mixed, down(whole, path))
            }
            _ => given,
        };
        Ok(value.map(|value| (value.clone(), below)))
    }

    /// Returns the environment that the `with` modifiers of a statement make,
    /// or `None` if one of their values is undefined.
    pub fn changed(&mut self, changes: &'p [Change]) -> Res<Option<Env<'p>>> {
        let mut env = self.env.fresh();
        for change in changes {
            match change {
                Change::Input(path, expr) => {
                    let Some(value) = self.expr(expr)? else {
                        return Ok(None);
                    };
                    env.input = Some(self.placed(env.input.as_ref(), path, value)?);
                }
                Change::Data(path, expr) => {
                    let Some(value) = self.expr(expr)? else {
                        return Ok(None);
                    };
                    let (paths, tree) = match env.replaced.take() {
                        Some(replaced) => (replaced.paths, Some(replaced.tree)),
                        None => (Vec::new(), None),
                    };
                    let tree = self.placed(tree.as_ref(), path, value)?;
                    env.replaced = Some(Replaced {
                        paths: [paths, vec![path.clone()]].concat(),
                        tree,
                        whole: OnceCell::new(),
                    });
                }
                Change::Call(callee, by) => {
                    let mock = match by {
                        CallBy::Call(by) => Mock::Call(*by),
                        CallBy::Late(expr) => Mock::Late(expr),
                        CallBy::Value(expr) => match self.expr(expr)? {
                            Some(value) => Mock::Value(value),
                            None => return Ok(None),
                        },
                    };
                    let varies = matches!(by, CallBy::Call(by) if self.program.varies(*by));
                    env.mocks.insert(CallKey::of(*callee), mock, varies);
                }
            }
        }
        Ok(Some(env))
    }

    /// Returns the document with `value` at `path`. Anything on the path that
    /// isn't an object is replaced with one.
    fn placed(&mut self, document: Option<&Value>, path: &[Value], value: Value) -> Res<Value> {
        let Some((key, rest)) = path.split_first() else {
            return Ok(value);
        };
        let below = document.and_then(|d| d.pairs().and(d.get(key)));
        let new = self.placed(below, rest, value)?;
        let mut entries = document
            .and_then(Value::pairs)
            .map(<[_]>::to_vec)
            .unwrap_or_default();
        self.context.tick(entries.len() as u64)?;
        match entries.binary_search_by(|(k, _)| k.cmp(key)) {
            Ok(at) => entries[at].1 = new,
            Err(at) => entries.insert(at, (key.clone(), new)),
        }
        self.made(Value::object(entries))
    }
}
