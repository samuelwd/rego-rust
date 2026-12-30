//! Lowers terms to expressions and patterns, and lowers `=` and `:=` between terms.

use super::expand::same;
use super::{Fail, Lower, READ, Res};
use crate::error::{At, LoadCode};
use crate::ir::{Callee, Head, Part, Term, Var};
use crate::plan::{Call, Compr, Expr, Iter, Key, Op, Pattern, Root, Step, TextPart};
use crate::value::{Repr, Value};
use std::collections::BTreeMap;

/// The values of a term, which a pattern can be matched against.
enum Source {
    /// One value.
    One(Expr),
    /// The values of a reference that can have several.
    Each(Root, Vec<Key>),
    /// The pairs of path and value that `walk` returns.
    Walk(Expr),
}

impl Lower<'_> {
    pub(super) fn arity(&self, callee: Callee) -> usize {
        match callee {
            Callee::Builtin(builtin) => builtin.arity,
            Callee::Func(id) => self.arities[id],
            Callee::Custom(custom) => usize::from(custom.arity),
        }
    }

    /// Lowers a term to one expression. If the term is a reference that can have several
    /// values, a step that iterates over them is added first.
    pub(super) fn term(&mut self, term: &Term, out: &mut Vec<Step>) -> Res<Expr> {
        stacker::maybe_grow(128 * 1024, 1024 * 1024, || {
            match self.source(term, out)? {
                Source::One(expr) => Ok(expr),
                several => Ok(Expr::Slot(self.each(several, out))),
            }
        })
    }

    /// Adds a step that goes through the values, and returns the variable that holds each
    /// value.
    fn each(&mut self, source: Source, out: &mut Vec<Step>) -> Var {
        let var = self.fresh();
        out.push(match source {
            Source::One(expr) => Step::Match(Pattern::Bind(var), expr),
            Source::Each(root, path) => iter(root, path, Pattern::Bind(var)),
            Source::Walk(expr) => Step::Walk(expr, Pattern::Bind(var)),
        });
        var
    }

    /// Evaluates a term in a step of its own. Returns a variable or constant with its
    /// value.
    pub(super) fn place(&mut self, term: &Term, out: &mut Vec<Step>) -> Res<Term> {
        Ok(match self.source(term, out)? {
            Source::One(Expr::Slot(slot)) => Term::Var(slot),
            Source::One(Expr::Const(value)) => Term::Const(value),
            source => Term::Var(self.each(source, out)),
        })
    }

    fn list(&mut self, terms: &[Term], out: &mut Vec<Step>) -> Res<Vec<Expr>> {
        let mut done: Vec<Option<Expr>> = vec![None; terms.len()];
        // A later term can give a value to a variable of an earlier term, as in
        // `foo == input.foos[foo]`. A term that failed is tried again only if a variable
        // got a value since then. Otherwise, it would fail in the same way, and nested
        // terms would double the work at each level.
        let mut failed: Vec<Option<(usize, String)>> = vec![None; terms.len()];
        loop {
            let mut tried = false;
            for (at, term) in terms.iter().enumerate() {
                let known = self.trail.len();
                let same = failed[at].as_ref().is_some_and(|(then, _)| *then == known);
                if done[at].is_some() || same {
                    continue;
                }
                tried = true;
                match self.attempt(out, |l, out| l.term(term, out)) {
                    Ok(expr) => {
                        done[at] = Some(expr);
                        failed[at] = None;
                    }
                    Err(Fail::Unsafe(name)) => failed[at] = Some((known, name)),
                    Err(hard) => return Err(hard),
                }
            }
            match failed.iter().flatten().next() {
                None => return Ok(done.into_iter().flatten().collect()),
                Some((_, name)) if !tried => return Err(Fail::Unsafe(name.clone())),
                Some(_) => {}
            }
        }
    }

    fn source(&mut self, term: &Term, out: &mut Vec<Step>) -> Res<Source> {
        Ok(Source::One(match term {
            Term::Const(value) => Expr::Const(value.clone()),
            Term::Var(var) if self.is_bound(*var) => Expr::Slot(*var),
            Term::Var(var) => return self.unsafe_var(*var),
            Term::Wildcard => return Err(Fail::Unsafe("_".into())),
            Term::Ref(reference) => {
                let (root, path) = self.reference(&reference.0, &reference.1, out)?;
                if path.iter().any(|key| matches!(key, Key::Each(_))) {
                    return Ok(Source::Each(root, path));
                }
                let keys: Vec<Expr> = path
                    .into_iter()
                    .filter_map(|key| match key {
                        Key::At(expr) => Some(expr),
                        Key::Each(_) => None,
                    })
                    .collect();
                match root {
                    Root::Slot(slot) if keys.is_empty() => Expr::Slot(slot),
                    Root::Expr(expr) if keys.is_empty() => expr,
                    root => Expr::Ref(Box::new((root, keys))),
                }
            }
            Term::Call(callee, args, at) => {
                if args.len() != self.arity(*callee) {
                    return self.hard(LoadCode::Type, "a call in a term must not take its result");
                }
                let args = self.list(args, out)?;
                if let Callee::Func(id) = callee {
                    self.calls.push(*id);
                }
                self.varies |= callee.varies();
                return self.call(*callee, args, *at);
            }
            Term::Array(items) => {
                let items = self.list(items, out)?;
                match constants(&items) {
                    Some(values) => Expr::Const(Value::array(values)),
                    None => Expr::Array(items),
                }
            }
            Term::Set(items) => {
                let items = self.list(items, out)?;
                match constants(&items) {
                    Some(values) => Expr::Const(Value::set(values)),
                    None => Expr::Set(items),
                }
            }
            Term::Object(entries) => {
                let keys: Vec<Term> = entries.iter().map(|(k, _)| k.clone()).collect();
                let values: Vec<Term> = entries.iter().map(|(_, v)| v.clone()).collect();
                let keys = self.list(&keys, out)?;
                let values = self.list(&values, out)?;
                match (constants(&keys), constants(&values)) {
                    (Some(k), Some(v)) => {
                        Expr::Const(Value::object(k.into_iter().zip(v).collect()))
                    }
                    _ => Expr::Object(keys.into_iter().zip(values).collect()),
                }
            }
            Term::ArrayCompr(head, body) => {
                Expr::ArrayCompr(Box::new(self.compr(None, head, body)?))
            }
            Term::SetCompr(head, body) => Expr::SetCompr(Box::new(self.compr(None, head, body)?)),
            Term::ObjectCompr(head, body) => {
                Expr::ObjectCompr(Box::new(self.compr(Some(&head.0), &head.1, body)?))
            }
            Term::Template(parts) => {
                let mut texts = Vec::new();
                for part in parts {
                    texts.push(match part {
                        Part::Text(text) => TextPart::Text(text.clone()),
                        Part::Term(head, body) => TextPart::Term(self.compr(None, head, body)?),
                    });
                }
                Expr::Template(texts)
            }
        }))
    }

    pub(super) fn compr(
        &mut self,
        key: Option<&Term>,
        head: &Term,
        body: &crate::ir::Body,
    ) -> Res<Compr> {
        let heads: Vec<&Term> = key.into_iter().chain([head]).collect();
        let (steps, mut heads) = self.closure(body, &heads)?;
        let head = heads.pop().unwrap_or(Expr::Const(Value(Repr::Null)));
        let key = heads.pop();
        Ok(Compr {
            steps: steps.into(),
            key,
            head,
            at: body.at,
        })
    }

    fn call(&mut self, callee: Callee, mut args: Vec<Expr>, at: At) -> Res<Source> {
        if let Callee::Builtin(builtin) = callee {
            if builtin.name == "walk" {
                return Ok(Source::Walk(args.swap_remove(0)));
            }
            if let Some(op) = Op::of(builtin.name)
                && args.len() == 2
            {
                let right = args.swap_remove(1);
                let left = args.swap_remove(0);
                return Ok(Source::One(Expr::Compare(op, Box::new((left, right)))));
            }
        }
        self.spend(READ)?;
        Ok(Source::One(Expr::Call(Box::new(Call {
            callee,
            args: args.into(),
            at,
        }))))
    }

    /// Lowers a reference to its root and keys. A key that is a variable without a value
    /// iterates over all keys, and the variable gets each of them as its value.
    fn reference(
        &mut self,
        head: &Head,
        keys: &[Term],
        out: &mut Vec<Step>,
    ) -> Res<(Root, Vec<Key>)> {
        let (mut root, skip) = match head {
            Head::Input => (Root::Input, 0),
            Head::Data => self.data(keys)?,
            Head::Term(term) => match self.term(term, out)? {
                Expr::Slot(slot) => (Root::Slot(slot), 0),
                expr => (Root::Expr(expr), 0),
            },
        };
        let mut path: Vec<Key> = Vec::new();
        for key in &keys[skip..] {
            let next = match key {
                Term::Wildcard if self.negated => return Err(Fail::Unsafe("_".into())),
                Term::Wildcard => Key::Each(Pattern::Any),
                Term::Var(var) if !self.is_bound(*var) => {
                    self.bind(*var)?;
                    match self.has_value(*var) {
                        true => Key::At(Expr::Slot(*var)),
                        false => Key::Each(Pattern::Bind(*var)),
                    }
                }
                _ => {
                    let mut steps = Vec::new();
                    match self.attempt(&mut steps, |l, steps| l.term(key, steps)) {
                        Ok(expr) => {
                            let each = path.iter().any(|k| matches!(k, Key::Each(_)));
                            if !steps.is_empty() && each {
                                // The steps can read variables that the previous keys give
                                // a value, so the iteration over those keys comes first.
                                let var = self.fresh();
                                let so_far = std::mem::take(&mut path);
                                out.push(iter(root, so_far, Pattern::Bind(var)));
                                root = Root::Slot(var);
                            }
                            out.append(&mut steps);
                            Key::At(expr)
                        }
                        Err(Fail::Unsafe(_)) if matches!(key, Term::Array(_) | Term::Object(_)) => {
                            let mut later = Vec::new();
                            let pattern = self.pattern(key, &mut later)?;
                            if let Some((_, term)) = later.first() {
                                let mut none = Vec::new();
                                return Err(match self.term(term, &mut none) {
                                    Err(fail) => fail,
                                    Ok(_) => Fail::Unsafe("a key's part".into()),
                                });
                            }
                            Key::Each(pattern)
                        }
                        Err(fail) => return Err(fail),
                    }
                }
            };
            path.push(next);
        }
        Ok((root, path))
    }

    /// Records what a reference into `data` reads. Returns its root, and the number of keys
    /// that lead there.
    fn data(&mut self, keys: &[Term]) -> Res<(Root, usize)> {
        self.spend(READ + keys.len())?;
        self.reads.push(
            keys.iter()
                .map(|key| match key {
                    Term::Const(value) => Some(value.clone()),
                    _ => None,
                })
                .collect(),
        );
        let start = self.root(keys);
        // A function has no value. If this were allowed, an empty node could be taken for
        // a value, and the statement would hold.
        if let Root::Node(node) = start.0
            && self.nodes[node].function
        {
            let name = crate::program::path_text(&self.nodes[node].path);
            let message = format!("function {name} used as reference, not called");
            return self.hard(LoadCode::Type, message);
        }
        Ok(start)
    }

    /// Returns the root of a reference into `data`, and how many of its keys lead there.
    /// The root is `Root::Data` with 0 keys if there is no rule or package on the path.
    pub(super) fn root(&self, keys: &[Term]) -> (Root, usize) {
        let mut node = 0;
        for (at, key) in keys.iter().enumerate() {
            let here = &self.nodes[node];
            let Term::Const(key) = key else {
                return (Root::Node(node), at);
            };
            if here.rules.is_some() || here.function {
                return (Root::Node(node), at);
            }
            match here.children.get(key) {
                Some(child) => node = *child,
                None => return (Root::Data, 0),
            }
        }
        (Root::Node(node), keys.len())
    }

    /// Lowers `a = b`. Variables without a value on either side get one from the other side.
    pub(super) fn unify(&mut self, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        self.equal(a, b, Gives::Either, out)
    }

    /// Lowers `a := b`. Only variables on the left side can get a value from the other side.
    /// The right side can only give values to variables in the keys of its references. In `u
    /// := usr; u = "root"`, nothing gives `usr` a value, so the policy is refused, as in OPA
    /// (`fromAssignment` in `v1/ast/compile.go`).
    pub(super) fn assign(&mut self, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        self.equal(a, b, Gives::Right, out)
    }

    fn equal(&mut self, a: &Term, b: &Term, gives: Gives, out: &mut Vec<Step>) -> Res<()> {
        if !self.may_give(a, b) {
            return self.compared(a, b, out);
        }
        match (a, b) {
            (Term::Array(xs), Term::Array(ys)) if xs.len() == ys.len() => {
                return self.pairs(xs.iter().zip(ys).collect(), gives, out);
            }
            (Term::Object(xs), Term::Object(ys)) => {
                if let Some(pairs) = same_keys(xs, ys) {
                    return self.pairs(pairs, gives, out);
                }
                // As in OPA (`unify` in `v1/ast/unify.go`), a variable in the value of a
                // key gets a value only if the other side has the same key. The values of
                // all other keys must already be known.
                for (xs, ys) in [(xs, ys), (ys, xs)] {
                    let known = constant_keys(ys);
                    let has = |key: &Term| match key {
                        Term::Const(key) => known.contains_key(key),
                        key => ys.iter().any(|(k, _)| same(k, key)),
                    };
                    let alone = xs.iter().filter(|(key, _)| !has(key));
                    let mut values = alone.map(|(_, value)| value);
                    values.try_for_each(|value| self.closed(value))?;
                }
            }
            _ => {}
        }
        // The value of the right side is matched against the left side. If the right side
        // isn't known and this is `=`, the sides are exchanged.
        match self.attempt(out, |l, out| l.match_to(a, b, out)) {
            Err(Fail::Unsafe(name)) if gives == Gives::Either => match self.match_to(b, a, out) {
                Err(Fail::Unsafe(_)) => Err(Fail::Unsafe(name)),
                done => done,
            },
            done => done,
        }
    }

    /// Returns whether to let one side give the other its values. This is always so in a
    /// statement that is lowered early (`early.rs`), whatever the shapes of its sides. The
    /// sides can still turn out to be different.
    pub(super) fn may_give(&self, a: &Term, b: &Term) -> bool {
        self.loose || may_give(a, b)
    }

    /// Lowers an equation in which neither side gives the other a value.
    pub(super) fn compared(&mut self, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        let a = self.term(a, out)?;
        let b = self.term(b, out)?;
        out.push(Step::Match(Pattern::Eq(a), b));
        Ok(())
    }

    /// Lowers an equation for each pair, in an order in which every variable that is read
    /// has a value.
    fn pairs(&mut self, pairs: Pairs, gives: Gives, out: &mut Vec<Step>) -> Res<()> {
        let mut left = pairs;
        while !left.is_empty() {
            let before = left.len();
            let mut later = Vec::new();
            let mut missing = None;
            for (a, b) in left {
                match self.attempt(out, |l, out| l.equal(a, b, gives, out)) {
                    Ok(()) => {}
                    Err(Fail::Unsafe(name)) => {
                        missing = Some(name);
                        later.push((a, b));
                    }
                    Err(hard) => return Err(hard),
                }
            }
            if later.len() == before {
                return Err(Fail::Unsafe(missing.unwrap_or_default()));
            }
            left = later;
        }
        Ok(())
    }

    /// Matches the value of `source` against `pattern`.
    pub(super) fn match_to(
        &mut self,
        pattern: &Term,
        source: &Term,
        out: &mut Vec<Step>,
    ) -> Res<()> {
        let source = self.source(source, out)?;
        let mut later = Vec::new();
        let pattern = self.pattern(pattern, &mut later)?;
        out.push(match (source, pattern) {
            (Source::One(expr), Pattern::Any) => Step::Defined(expr),
            (Source::One(expr), pattern) => Step::Match(pattern, expr),
            (Source::Each(root, path), pattern) => iter(root, path, pattern),
            (Source::Walk(expr), pattern) => Step::Walk(expr, pattern),
        });
        for (var, term) in later {
            self.unify(&Term::Var(var), &term, out)?;
        }
        Ok(())
    }

    /// Lowers a term to a pattern. A part that needs steps of its own to evaluate becomes a
    /// variable in the pattern, and is added to `later`. The caller has to compare the two
    /// after the match.
    pub(super) fn pattern(&mut self, term: &Term, later: &mut Vec<(Var, Term)>) -> Res<Pattern> {
        self.spend(1)?;
        Ok(match term {
            Term::Wildcard if self.negated => return Err(Fail::Unsafe("_".into())),
            Term::Wildcard => Pattern::Any,
            Term::Var(var) if self.is_bound(*var) => Pattern::Eq(Expr::Slot(*var)),
            Term::Var(var) => {
                self.bind(*var)?;
                match self.has_value(*var) {
                    true => Pattern::Eq(Expr::Slot(*var)),
                    false => Pattern::Bind(*var),
                }
            }
            Term::Const(value) => Pattern::Eq(Expr::Const(value.clone())),
            Term::Array(items) => Pattern::Array(
                items
                    .iter()
                    .map(|item| self.pattern(item, later))
                    .collect::<Res<_>>()?,
            ),
            Term::Object(entries) => {
                // As in OPA, all keys must be known before any value is matched. A key
                // can't use a variable that gets its value in the same pattern.
                let mut keys = Vec::with_capacity(entries.len());
                for (key, _) in entries {
                    let mut steps = Vec::new();
                    keys.push(self.term(key, &mut steps)?);
                    if !steps.is_empty() {
                        return Err(Fail::Unsafe("an object's key".into()));
                    }
                }
                let values = entries.iter().map(|(_, value)| self.pattern(value, later));
                let values = values.collect::<Res<Vec<_>>>()?;
                Pattern::Object(keys.into_iter().zip(values).collect())
            }
            other => {
                let mut steps = Vec::new();
                let mark = self.trail.len();
                let expr = self.attempt(&mut steps, |l, steps| l.term(other, steps))?;
                if steps.is_empty() {
                    return Ok(Pattern::Eq(expr));
                }
                self.unbind_to(mark);
                let var = self.fresh();
                later.push((var, other.clone()));
                Pattern::Bind(var)
            }
        })
    }
}

fn iter(root: Root, path: Vec<Key>, out: Pattern) -> Step {
    Step::Iter(Box::new(Iter {
        root,
        path,
        guards: Vec::new(),
        out,
        find: None,
    }))
}

fn constants(exprs: &[Expr]) -> Option<Vec<Value>> {
    exprs
        .iter()
        .map(|e| match e {
            Expr::Const(value) => Some(value.clone()),
            _ => None,
        })
        .collect()
}

/// Which side of `a = b` or `a := b` can give the other its values.
#[derive(Clone, Copy, PartialEq)]
enum Gives {
    /// Each side can give values to the other (`=`).
    Either,
    /// Only the right side gives values to the left (`:=`).
    Right,
}

type Pairs<'t> = Vec<(&'t Term, &'t Term)>;

/// Returns whether variables on one side of `=` can get values from the other side
/// according to OPA (`unify` in `v1/ast/unify.go`). In `[x] = {"a": 1}` or
/// `[x, y] = [1]`, they can't. If no other statement gives them a value, they are unsafe.
pub(super) fn may_give(a: &Term, b: &Term) -> bool {
    match (a, b) {
        (Term::Const(a), Term::Array(_) | Term::Object(_)) => shaped(b, a),
        (Term::Array(_) | Term::Object(_), Term::Const(b)) => shaped(a, b),
        (Term::Array(a), Term::Array(b)) => a.len() == b.len(),
        (Term::Object(a), Term::Object(b)) => a.len() == b.len(),
        (Term::Array(_), Term::Object(_)) | (Term::Object(_), Term::Array(_)) => false,
        (Term::Array(_) | Term::Object(_), Term::Set(_))
        | (Term::Set(_), Term::Array(_) | Term::Object(_)) => false,
        // An array on the left can get values from any comprehension, and an object from
        // none. A comprehension on the left can give values only to a right side of the
        // same type.
        (Term::Object(_), Term::ArrayCompr(..) | Term::SetCompr(..) | Term::ObjectCompr(..))
        | (Term::ArrayCompr(..) | Term::SetCompr(..), Term::Object(_))
        | (Term::SetCompr(..) | Term::ObjectCompr(..), Term::Array(_)) => false,
        _ => true,
    }
}

/// Returns whether the arrays and objects in a term have the same shape as the constant, at
/// all levels, so that the constant can give values to the term's variables. An object's
/// computed keys and all other terms count as matching.
fn shaped(term: &Term, value: &Value) -> bool {
    match term {
        Term::Array(items) => value.items().is_some_and(|values| {
            let each = items.iter().zip(values);
            matches!(value, Value(Repr::Array(_)))
                && items.len() == values.len()
                && each.into_iter().all(|(item, value)| shaped(item, value))
        }),
        Term::Object(entries) => value.pairs().is_some_and(|pairs| {
            entries.len() == pairs.len()
                && entries.iter().all(|(key, item)| match key {
                    Term::Const(key) => value.get(key).is_some_and(|value| shaped(item, value)),
                    _ => true,
                })
        }),
        _ => true,
    }
}

/// Returns the pairs of values that have the same key in two object terms. Returns `None`
/// if a key isn't a constant, or if `ys` lacks a key of `xs`.
pub(super) fn same_keys<'t>(xs: &'t [(Term, Term)], ys: &'t [(Term, Term)]) -> Option<Pairs<'t>> {
    let known = constant_keys(ys);
    let constant = ys.iter().all(|(key, _)| matches!(key, Term::Const(_)));
    let pair = |(key, value): &'t (Term, Term)| match key {
        Term::Const(key) if constant => Some((value, *known.get(key)?)),
        _ => None,
    };
    xs.iter().map(pair).collect()
}

/// Returns the values of an object term by key, for its constant keys only. If a key
/// occurs several times, its first value counts.
fn constant_keys(entries: &[(Term, Term)]) -> BTreeMap<&Value, &Term> {
    let mut all = BTreeMap::new();
    for (key, value) in entries {
        if let Term::Const(key) = key {
            all.entry(key).or_insert(value);
        }
    }
    all
}
