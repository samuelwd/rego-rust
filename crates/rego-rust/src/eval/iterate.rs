//! References: one value for known keys, or every value there is.

use super::env::Below;
use super::{Machine, Res, Then};
use crate::error::{EvalCode, Fault};
use crate::lookup::{self, Find, Late};
use crate::plan::{Expr, Iter, Key, NodeId, Pattern, Root};
use crate::stack::with_room;
use crate::value::{Repr, Source, Value};

/// What the guards of an iteration compare its values with.
struct Against {
    others: Vec<Option<Value>>,
    /// The steps of comparing one value with them all.
    steps: u64,
}

/// One loop of an iteration: what it goes through, and what of it is wanted.
#[derive(Clone, Copy)]
struct Round<'l, 'p> {
    list: List<'l>,
    source: Source,
    pattern: &'p Pattern,
    /// The keys after this loop's.
    rest: &'p [Key],
    iter: &'p Iter,
    against: &'l Against,
}

/// What a `walk` is asked for, when that is a pair as `[path, value]`.
struct Asked<'p> {
    pair: Option<(&'p Pattern, &'p Pattern)>,
    /// The keys on the path, by their depth, that are known before the walk
    /// starts and equal to an array's place without being written as one.
    given: Vec<(usize, Value)>,
}

impl<'p> Machine<'p> {
    /// The value of a reference whose keys are all known.
    pub fn reference(&mut self, root: &'p Root, keys: &'p [Expr]) -> Res<Option<Value>> {
        let start = match root {
            Root::Input => self.env.input.clone(),
            Root::Data => match self.env.given() {
                Some(data) => Some(data.clone()),
                None => return self.beside(Vec::new(), keys),
            },
            Root::Slot(slot) => Some(self.slot(*slot)?.clone()),
            Root::Expr(expr) => self.expr(expr)?,
            Root::Node(node) => return self.below_node(*node, keys),
        };
        match start {
            Some(value) => self.steps_down(value, root.source(), keys),
            None => Ok(None),
        }
    }

    fn steps_down(
        &mut self,
        mut value: Value,
        source: Source,
        keys: &'p [Expr],
    ) -> Res<Option<Value>> {
        for key in keys {
            let Some(key) = self.expr(key)? else {
                return Ok(None);
            };
            match self.context.step(&value, &key, source)? {
                Some(below) => value = below.clone(),
                None => return Ok(None),
            }
        }
        Ok(Some(value))
    }

    /// Goes down from a place in the data, some of which a `with` replaced.
    fn beside(&mut self, mut path: Vec<Value>, keys: &'p [Expr]) -> Res<Option<Value>> {
        for key in keys {
            match self.expr(key)? {
                Some(key) => path.push(key),
                None => return Ok(None),
            }
        }
        Ok(self.data(&path)?.map(|(value, _)| value))
    }

    /// Follows known keys down the tree of rules, to the first rule or to the
    /// data beside them, and from there down that.
    fn below_node(&mut self, start: NodeId, keys: &'p [Expr]) -> Res<Option<Value>> {
        let mut node = start;
        for (at, key) in keys.iter().enumerate() {
            let here = &self.program.nodes[node];
            if self.env.is_replaced(&here.path) {
                return self.beside(here.path.clone(), &keys[at..]);
            }
            if here.rules.is_some() {
                return match self.node_for(node, keys[at..].iter())? {
                    Some(value) => self.steps_down(value, Source::Value, &keys[at..]),
                    None => Ok(None),
                };
            }
            let Some(key) = self.expr(key)? else {
                return Ok(None);
            };
            match here.children.get(&key) {
                Some(child) => node = *child,
                None if here.function => return Ok(None),
                None => {
                    let mut path = here.path.clone();
                    path.push(key);
                    return self.beside(path, &keys[at + 1..]);
                }
            }
        }
        self.node(node)
    }

    /// Calls `then` for every value of the reference that fits.
    pub fn iterate(&mut self, iter: &'p Iter, then: Then<'_, 'p>) -> Res<bool> {
        let mut against = Vec::with_capacity(iter.guards.len());
        for guard in &iter.guards {
            let other = self.expr(&guard.other)?;
            // No value will pass. What the reference itself evaluates may end
            // in an error all the same.
            if other.is_none() && iter.only_reads() {
                return Ok(false);
            }
            against.push(other);
        }
        let steps = against.iter().flatten().map(Value::reading);
        let against = Against {
            steps: steps.fold(0, u64::saturating_add),
            others: against,
        };
        self.context.tick(against.steps)?;
        let start = match &iter.root {
            Root::Input => self.env.input.clone(),
            Root::Data => match self.env.given() {
                Some(data) => Some(data.clone()),
                None => {
                    return self.each_beside(&mut Vec::new(), &iter.path, iter, &against, then);
                }
            },
            Root::Slot(slot) => Some(self.slot(*slot)?.clone()),
            Root::Expr(expr) => self.expr(expr)?,
            Root::Node(node) => return self.each_node(*node, &iter.path, iter, &against, then),
        };
        // A body may hold many iterations, each inside the one before.
        with_room(|| match &start {
            Some(value) => self.each(value, iter.root.source(), &iter.path, iter, &against, then),
            None => Ok(false),
        })
    }

    /// The same from a value on. `source` says how its members are reached.
    fn each(
        &mut self,
        value: &Value,
        source: Source,
        path: &'p [Key],
        iter: &'p Iter,
        against: &Against,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        let Some((key, rest)) = path.split_first() else {
            if !self.fits(value, iter, against)? || !self.matches(&iter.out, value)? {
                return Ok(false);
            }
            return then(self);
        };
        let pattern = match key {
            Key::At(expr) => {
                let Some(key) = self.expr(expr)? else {
                    return Ok(false);
                };
                return match self.context.step(value, &key, source)? {
                    Some(below) => self.each(below, source, rest, iter, against, then),
                    None => Ok(false),
                };
            }
            Key::Each(pattern) => pattern,
        };
        let Some(list) = List::of(value) else {
            return Ok(false);
        };
        let count = list.count();
        let each = match rest.iter().any(|key| matches!(key, Key::Each(_))) {
            true => 1,
            false => against.steps.saturating_add(1),
        };
        self.context.tick((count as u64).saturating_mul(each))?;
        let level = iter.path.len() - path.len();
        let round = Round {
            list,
            source,
            pattern,
            rest,
            iter,
            against,
        };
        match &iter.find {
            Some(find)
                if find.level == level
                    && lookup::fits(count)
                    && against.steps == 0
                    && !self.plain =>
            {
                self.found(value, round, find, then)
            }
            _ => self.members(round, 0..count, &mut 0, then),
        }
    }

    /// Goes through those members alone that are equal to what the loop wants,
    /// which a table may know, or the order of the list.
    fn found(
        &mut self,
        value: &Value,
        round: Round<'_, 'p>,
        find: &'p Find,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        let list = round.list;
        let count = list.count();
        let given = match round.source {
            Source::Data => find.given,
            Source::Value => 0,
        };
        let Some(wanted) = self.wanted(round, find, given)? else {
            return Ok(false);
        };
        if !lookup::is_small(wanted.iter(), count) {
            return self.members(round, 0..count, &mut 0, then);
        }
        // Where the loop stopped, and so how many it has read.
        let mut read = count;
        let one = match (value, find.paths.iter().position(Vec::is_empty)) {
            _ if find.key.is_some() => Some(list.place(&wanted[0])),
            // A set is sorted by what is compared.
            (Value(Repr::Set(_)), Some(at)) => Some(list.place(&wanted[at])),
            _ => None,
        };
        if let Some(one) = one {
            return self.members(round, one.into_iter(), &mut read, then);
        }
        let lookups = value.lookups();
        if let Some(table) = lookups.and_then(|l| l.find(&find.paths, given)) {
            return self.members(round, table.members(wanted.iter()), &mut read, then);
        }
        // Most members of a long loop fail, and are left out here by their
        // first comparison: of a text it reads no more than the print.
        let (path, first) = (&find.paths[0], &wanted[0]);
        let done = match (list, path.as_slice()) {
            (List::Array(items), []) if matches!(first, Value(Repr::String(..))) => {
                let some = (0..count).filter(|at| items[*at].same_text(first));
                self.members(round, some, &mut read, then)
            }
            _ => {
                let same = |at: &usize| lookup::at(list.at(*at), path, given) == Some(first);
                self.members(round, (0..count).filter(same), &mut read, then)
            }
        };
        if let Some(lookups) = lookups {
            let stop = self.context.stop();
            lookups.note((&find.paths, given), read, count, |at| list.at(at), stop);
        }
        done
    }

    /// What the members are looked up by, or `None` when some of it has no
    /// value, which nothing is equal to.
    fn wanted(
        &mut self,
        round: Round<'_, 'p>,
        find: &'p Find,
        given: usize,
    ) -> Res<Option<Vec<Value>>> {
        let mut wanted = Vec::with_capacity(find.paths.len());
        for expr in find.key.iter().chain(&find.values) {
            match self.expr(expr)? {
                Some(value) => wanted.push(value),
                None => return Ok(None),
            }
        }
        if let Some(late) = &find.late {
            let Round {
                list,
                rest,
                iter,
                against,
                ..
            } = round;
            match self.late(late, list, given, rest, iter, against)? {
                Some(value) => wanted.push(value),
                None => return Ok(None),
            }
        }
        Ok(Some(wanted))
    }

    /// The value of the rule that a late comparison names, asked for when the
    /// first member comes to it. `None` when none does, or it has no value.
    fn late(
        &mut self,
        late: &'p Late,
        list: List<'_>,
        given: usize,
        rest: &'p [Key],
        iter: &'p Iter,
        against: &Against,
    ) -> Res<Option<Value>> {
        let paths = iter.find.as_ref().and_then(|find| find.paths.last());
        let comes = |at: usize| {
            let member = list.at(at);
            let value = rest.iter().try_fold(member, |value, key| match key {
                Key::At(Expr::Const(key)) if given > 0 => value.step(key, Source::Data),
                Key::At(Expr::Const(key)) => value.step(key, Source::Value),
                _ => None,
            });
            value.is_some_and(|value| fits(value, iter, against))
                && (late.left
                    || paths.is_some_and(|path| lookup::at(member, path, given).is_some()))
        };
        if (0..list.count()).any(comes) {
            return self.expr(&late.value);
        }
        Ok(None)
    }

    /// Goes through the members at these places, in order.
    fn members(
        &mut self,
        round: Round<'_, 'p>,
        places: impl Iterator<Item = usize>,
        read: &mut usize,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        match self.context.is_watched() {
            true => self.members_as::<true>(round, places, read, then),
            false => self.members_as::<false>(round, places, read, then),
        }
    }

    /// The same, for an evaluation that something may stop or that nothing can: this
    /// loop is the innermost there is, and the other has no such question in it.
    fn members_as<const WATCHED: bool>(
        &mut self,
        round: Round<'_, 'p>,
        places: impl Iterator<Item = usize>,
        read: &mut usize,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        let Round {
            list,
            source,
            pattern,
            rest,
            iter,
            against,
        } = round;
        let last = rest.is_empty();
        for (nth, at) in places.enumerate() {
            let item = list.at(at);
            if WATCHED && (against.steps > 0 || nth % 1024 == 1023) {
                self.context.pulse(against.steps.max(1024))?;
            }
            let fits_all = !last
                || match WATCHED {
                    true => self.fits(item, iter, against)?,
                    false => fits(item, iter, against),
                };
            if !fits_all {
                continue;
            }
            let fit = match (pattern, list) {
                (Pattern::Any, _) => true,
                (_, List::Array(_)) => self.matches(pattern, &Value(Repr::Number(at.into())))?,
                (_, List::Set(_)) => self.matches(pattern, item)?,
                (_, List::Object(entries)) => self.matches(pattern, &entries[at].0)?,
            };
            if fit && self.each(item, source, rest, iter, against, then)? {
                *read = at + 1;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `fits`, which asks meanwhile whether to stop when it takes long.
    #[inline]
    fn fits(&mut self, value: &Value, iter: &Iter, against: &Against) -> Res<bool> {
        match self.context.is_long(against.steps) {
            true => self.fits_long(value, iter, against),
            false => Ok(fits(value, iter, against)),
        }
    }

    #[cold]
    fn fits_long(&mut self, value: &Value, iter: &Iter, against: &Against) -> Res<bool> {
        for (guard, other) in iter.guards.iter().zip(&against.others) {
            let (Some(below), Some(other)) = (lookup::at(value, &guard.path, 0), other) else {
                return Ok(false);
            };
            if !self.context.holds(guard.op, below, other)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The same from a place in the data, some of which a `with` replaced.
    fn each_beside(
        &mut self,
        place: &mut Vec<Value>,
        path: &'p [Key],
        iter: &'p Iter,
        against: &Against,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        let (key, rest) = match (path.split_first(), self.data(place)?) {
            (_, None) => return Ok(false),
            (_, Some((value, Below::All(source)))) => {
                return self.each(&value, source, path, iter, against, then);
            }
            (None, Some((value, Below::Mixed))) => {
                return self.each(&value, Source::Value, path, iter, against, then);
            }
            (Some((Key::At(expr), rest)), Some(_)) => {
                let Some(key) = self.expr(expr)? else {
                    return Ok(false);
                };
                (key, rest)
            }
            (Some((Key::Each(pattern), rest)), Some((value, Below::Mixed))) => {
                self.context.tick(value.count() as u64)?;
                for key in keys(&value) {
                    if self.matches(pattern, &key)? {
                        place.push(key);
                        let stopped = self.each_beside(place, rest, iter, against, then)?;
                        place.pop();
                        if stopped {
                            return Ok(true);
                        }
                    }
                }
                return Ok(false);
            }
        };
        place.push(key);
        let stopped = self.each_beside(place, rest, iter, against, then);
        place.pop();
        stopped
    }

    /// The same through the tree of rules, where the keys are the rules' and
    /// the packages' names together with those of the data given.
    fn each_node(
        &mut self,
        node: NodeId,
        path: &'p [Key],
        iter: &'p Iter,
        against: &Against,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        let here = &self.program.nodes[node];
        let mut place = here.path.clone();
        if self.env.is_replaced(&here.path) {
            return self.each_beside(&mut place, path, iter, against, then);
        }
        if here.function {
            return Ok(false);
        }
        let (key, rest) = match path.split_first() {
            Some(split) if here.rules.is_none() => split,
            _ => {
                let known = path.iter().map_while(|key| match key {
                    Key::At(expr) => Some(expr),
                    Key::Each(_) => None,
                });
                return match self.node_for(node, known)? {
                    Some(value) => self.each(&value, Source::Value, path, iter, against, then),
                    None => Ok(false),
                };
            }
        };
        let pattern = match key {
            Key::At(expr) => {
                let Some(key) = self.expr(expr)? else {
                    return Ok(false);
                };
                if let Some(child) = here.children.get(&key) {
                    return self.each_node(*child, rest, iter, against, then);
                }
                place.push(key);
                return self.each_beside(&mut place, rest, iter, against, then);
            }
            Key::Each(pattern) => pattern,
        };
        // OPA goes through the keys of the data first, and then through those
        // that rules alone have (`evalTree.enumerate`).
        let base = self.data(&here.path)?;
        let given = base.as_ref().map_or(0, |(value, _)| value.count());
        self.context.tick((given + here.children.len()) as u64)?;
        for key in base.iter().flat_map(|(value, _)| keys(value)) {
            if !self.matches(pattern, &key)? {
                continue;
            }
            let stopped = match here.children.get(&key) {
                Some(child) => self.each_node(*child, rest, iter, against, then)?,
                None => {
                    place.push(key);
                    let stopped = self.each_beside(&mut place, rest, iter, against, then)?;
                    place.pop();
                    stopped
                }
            };
            if stopped {
                return Ok(true);
            }
        }
        for (key, child) in &here.children {
            let there = base.as_ref().and_then(|(value, _)| value.get(key));
            if there.is_none()
                && self.matches(pattern, key)?
                && self.each_node(*child, rest, iter, against, then)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `walk`: the value itself and everything below it, each with its path.
    /// <https://www.openpolicyagent.org/docs/policy-reference/builtins/graph>
    pub fn walk(&mut self, value: &Value, out: &'p Pattern, then: Then<'_, 'p>) -> Res<bool> {
        // `[_, x]` needs no path, and most uses are that.
        let pair = match out {
            Pattern::Array(pair) if pair.len() == 2 => Some((&pair[0], &pair[1])),
            _ => None,
        };
        // OPA goes down a path that it is given by its keys, and `1e0`, though it
        // is equal to 1, finds no item of an array.
        let mut given = Vec::new();
        if let Some((Pattern::Array(way), _)) = pair {
            let mut own = Vec::new();
            out.binds(&mut own);
            for (at, key) in way.iter().enumerate() {
                let Pattern::Eq(key) = key else {
                    continue;
                };
                let mut read = Vec::new();
                key.slots(&mut read);
                // What the pattern itself gives a value is not known yet.
                if key.is_plain()
                    && !read.iter().any(|slot| own.contains(slot))
                    && let Some(key) = self.expr(key)?
                    && !key.names_one_place()
                {
                    given.push((at, key));
                }
            }
        }
        let mut path = Vec::new();
        self.walk_from(value, &mut path, out, &Asked { pair, given }, then)
    }

    fn walk_from(
        &mut self,
        value: &Value,
        path: &mut Vec<Value>,
        out: &'p Pattern,
        asked: &Asked<'p>,
        then: Then<'_, 'p>,
    ) -> Res<bool> {
        // The path is copied for each value, unless nothing asks for it.
        let copied = match asked.pair {
            Some((Pattern::Any, _)) => 0,
            _ => path.len() as u64 / 16,
        };
        self.context.tick(1 + copied)?;
        let fits = match asked.pair {
            Some((Pattern::Any, item)) => self.matches(item, value)?,
            Some((way, item)) => {
                let way_here = self.made(Value::array(path.clone()))?;
                self.matches(way, &way_here)? && self.matches(item, value)?
            }
            None => {
                let way_here = self.made(Value::array(path.clone()))?;
                let both = self.made(Value::array(vec![way_here, value.clone()]))?;
                self.matches(out, &both)?
            }
        };
        if fits && then(self)? {
            return Ok(true);
        }
        let wanted = asked.given.iter().find(|(at, _)| *at == path.len());
        if let (Value(Repr::Array(_)), Some((_, key))) = (value, wanted)
            && value.get(key).is_none()
        {
            return Ok(false);
        }
        let mut below = |m: &mut Self, key: Value, item: &Value| {
            path.push(key);
            let stopped = with_room(|| m.walk_from(item, path, out, asked, then));
            path.pop();
            stopped
        };
        match value {
            Value(Repr::Array(_)) => {
                for (at, item) in value.items().unwrap_or_default().iter().enumerate() {
                    if below(self, Value(Repr::Number(at.into())), item)? {
                        return Ok(true);
                    }
                }
            }
            Value(Repr::Set(_)) => {
                for item in value.items().unwrap_or_default() {
                    if below(self, item.clone(), item)? {
                        return Ok(true);
                    }
                }
            }
            Value(Repr::Object(_)) => {
                for (key, item) in value.pairs().unwrap_or_default() {
                    if below(self, key.clone(), item)? {
                        return Ok(true);
                    }
                }
            }
            _ => {}
        }
        Ok(false)
    }

    pub fn recursion(name: &str) -> Fault {
        Fault::new(EvalCode::Internal, format!("{name} depends on itself"))
    }
}

/// The keys of a value's members, in order.
fn keys(value: &Value) -> impl Iterator<Item = Value> {
    let items = value.items().unwrap_or_default().iter().enumerate();
    let entries = value.pairs().unwrap_or_default().iter();
    items
        .map(move |(at, item)| match value {
            Value(Repr::Set(_)) => item.clone(),
            _ => Value(Repr::Number(at.into())),
        })
        .chain(entries.map(|(key, _)| key.clone()))
}

/// The members an iteration goes through, by their places.
#[derive(Clone, Copy)]
enum List<'v> {
    Array(&'v [Value]),
    Set(&'v [Value]),
    Object(&'v [(Value, Value)]),
}

impl<'v> List<'v> {
    fn of(value: &'v Value) -> Option<List<'v>> {
        match value {
            Value(Repr::Array(_)) => value.items().map(List::Array),
            Value(Repr::Set(_)) => value.items().map(List::Set),
            Value(Repr::Object(_)) => value.pairs().map(List::Object),
            _ => None,
        }
    }

    fn count(self) -> usize {
        match self {
            List::Array(items) | List::Set(items) => items.len(),
            List::Object(entries) => entries.len(),
        }
    }

    fn at(self, place: usize) -> &'v Value {
        match self {
            List::Array(items) | List::Set(items) => &items[place],
            List::Object(entries) => &entries[place].1,
        }
    }

    /// Where the member with this key is. A set's member is its own key.
    fn place(self, key: &Value) -> Option<usize> {
        match self {
            List::Array(items) => {
                let Value(Repr::Number(at)) = key else {
                    return None;
                };
                let at = usize::try_from(at.to_i64()?).ok()?;
                (at < items.len()).then_some(at)
            }
            List::Set(items) => items.binary_search(key).ok(),
            List::Object(entries) => entries.binary_search_by(|(own, _)| own.cmp(key)).ok(),
        }
    }
}

/// Whether a value passes the iteration's guards. A value without the guard's
/// keys has nothing to compare, and fails.
fn fits(value: &Value, iter: &Iter, against: &Against) -> bool {
    iter.guards
        .iter()
        .zip(&against.others)
        .all(
            |(guard, other)| match (lookup::at(value, &guard.path, 0), other) {
                (Some(below), Some(other)) => guard.op.holds(below, other),
                _ => false,
            },
        )
}
