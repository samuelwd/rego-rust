//! What an evaluation sees: the input, the data, what `with` replaced, and the
//! rules' values so far under all three.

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

/// A rule's value, once asked for.
#[derive(Clone)]
pub enum Known {
    /// Under way: to ask again is recursion.
    Open,
    Value(Option<Value>),
    Torn(Rc<Torn>),
}

/// An object whose rules disagree at some places. As OPA, which evaluates it
/// for the one key that is asked for, it still answers for every other place.
pub struct Torn {
    /// The object without those places.
    pub value: Value,
    /// Each with the rule that gave the second value, where that is known.
    pub places: Vec<(Vec<Value>, At)>,
}

/// What a function was replaced with.
#[derive(Clone)]
pub enum Mock<'p> {
    Call(Callee),
    Value(Value),
    /// A document of the policy, evaluated where the function is called.
    Late(&'p Expr),
}

/// Which function a call names, as a key.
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
    /// The data given, whatever a `with` puts in its place.
    given: Value,
    replaced: Option<Replaced>,
    pub mocks: Mocks<'p>,
    pub known: Seen,
    /// What functions gave whose next call could give something else.
    pub given_before: Option<Box<Applied>>,
    /// The same world with every function itself again, once a replacement's own
    /// body was run in it. What is known there is kept too.
    pub plain: Option<Box<Env<'p>>>,
}

/// Values of functions, by the function and its arguments. As in OPA, `1` and
/// `1.0` are one argument.
pub type Applied = Memo<Value>;

/// What `with data.x as y` put in the place of data and rules.
struct Replaced {
    /// The places, one for each `with`.
    paths: Vec<Vec<Value>>,
    /// The new values, each at its place, and nothing else.
    tree: Value,
    /// The data given with the new values over it, once a reference needs a
    /// value that holds both.
    whole: OnceCell<Value>,
}

/// How far a value of `data` is of one source.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Below {
    All(Source),
    /// Something below it was put there by a `with`. The value is right as a
    /// whole; for a step down, ask with the longer path.
    Mixed,
}

/// The functions replaced: mostly none, which costs nothing.
#[derive(Clone, Default)]
pub struct Mocks<'p>(Option<Rc<Mocked<'p>>>);

#[derive(Clone, Default)]
struct Mocked<'p> {
    by: HashMap<CallKey, Mock<'p>>,
    /// Whether two calls of a replacement may give two values.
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

/// How many rules' values are kept in a list before they go in a map.
const FEW: usize = 16;

/// The rules' values so far. A decision reads a handful of rules, which are
/// found sooner in a list than in a map.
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

    /// Forgets what was under way when an error came, for an evaluation that goes
    /// on after it. The rules around, which are under way still, are noted again
    /// once they have a value; none can read itself, as the policy was loaded.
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

    /// The same world with nothing evaluated yet, to change.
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

    /// The same world with every function itself again.
    pub fn without_mocks(&self) -> Env<'p> {
        Env {
            mocks: Mocks::default(),
            ..self.fresh()
        }
    }

    /// The data given, when nothing of it is replaced. Every step down from
    /// it is one of `Source::Data`.
    pub fn given(&self) -> Option<&Value> {
        self.replaced.is_none().then_some(&self.given)
    }

    pub fn is_replaced(&self, path: &[Value]) -> bool {
        let replaced = self.replaced.as_ref();
        replaced.is_some_and(|r| r.paths.iter().any(|r| path.starts_with(r)))
    }

    /// The data given at a path.
    fn given_at<'v>(&'v self, path: &'v [Value]) -> Option<&'v Value> {
        path.iter()
            .try_fold(&self.given, |value, key| value.step(key, Source::Data))
    }
}

fn down<'v>(value: &'v Value, path: &'v [Value]) -> Option<&'v Value> {
    path.iter()
        .try_fold(value, |value, key| value.step(key, Source::Value))
}

/// `a` over `b`: objects that both have are joined, and else `a`'s is kept.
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

/// Node numbers are small and dense: spreading their bits is enough.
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
    /// The data at a path, without what the rules make of it.
    ///
    /// OPA keeps what a `with` replaces beside the data given, and reads the
    /// two by different rules (`evalResolver.Resolve` in `v1/topdown/eval.go`).
    /// At a place that was replaced and below it there is the new value alone,
    /// and a key is what it is: `7` never finds `"7"`. Above such a place the
    /// value is both, the new over the old, objects joined. Anywhere else the
    /// data given is as if there was no `with`: that holds for `data.a[1]`
    /// beside `with data.a["1"] as x` too.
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

    /// The world a statement's `with`s make, or `None` when a value they give
    /// has none itself.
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

    /// The document with `value` at `path`. What is on the way and is no
    /// object becomes one.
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
