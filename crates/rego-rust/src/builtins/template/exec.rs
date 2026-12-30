//! Runs a template as Go's `text/template/exec.go` does.

use super::MAIN;
use super::functions::{self, Function};
use super::parse::{List, Node, Operand, Pipe, Templates};
use crate::builtins::{Context, Failure};
use crate::error::{EvalCode, Fault};
use crate::value::{Repr, Value};
use std::rc::Rc;

/// How deep templates can call each other. Go's limit is 100,000.
const MAX_DEPTH: usize = 2000;

/// A value in a template, by its Go type.
#[derive(Clone)]
pub enum Item<'v> {
    /// No value, such as a missing key.
    Missing,
    /// JSON's null.
    Null,
    Bool(bool),
    Int(i64),
    /// One byte of a text.
    Byte(u8),
    Float(f64),
    /// A number from the policy, as its text.
    Number(Rc<str>),
    Text(&'v str),
    Made(Rc<str>),
    List(Slice<'v>),
    Map(&'v [(Value, Value)]),
}

/// A part of an array: `all[start..start + length]`. `room` is the capacity of
/// Go's slice. Items after the end of the array are null.
#[derive(Clone, Copy)]
pub struct Slice<'v> {
    pub all: &'v [Value],
    pub start: usize,
    pub length: usize,
    pub room: usize,
}

impl<'v> Slice<'v> {
    pub fn get(&self, at: usize) -> Item<'v> {
        self.all.get(self.start + at).map_or(Item::Null, Item::from)
    }
}

impl<'v> From<&'v Value> for Item<'v> {
    fn from(value: &'v Value) -> Item<'v> {
        match value {
            Value(Repr::Null) => Item::Null,
            Value(Repr::Bool(b)) => Item::Bool(*b),
            Value(Repr::Number(n)) => Item::Number(n.to_string().into()),
            Value(Repr::Object(_)) => Item::Map(value.pairs().unwrap_or_default()),
            Value(Repr::Array(_)) | Value(Repr::Set(_)) => {
                let all = value.items().unwrap_or_default();
                // An estimate of the capacity of Go's slice: a power of two up
                // to length 512, and no extra capacity above that.
                let room = match all.len() {
                    0 => 0,
                    length @ 1..=512 => length.next_power_of_two(),
                    length => length,
                };
                Item::List(Slice {
                    all,
                    start: 0,
                    length: all.len(),
                    room,
                })
            }
            _ => Item::Text(value.as_str().unwrap_or_default()),
        }
    }
}

impl Item<'_> {
    pub fn is_nil(&self) -> bool {
        matches!(self, Item::Missing | Item::Null)
    }

    pub fn is_true(&self) -> bool {
        match self {
            Item::Missing | Item::Null => false,
            Item::Bool(b) => *b,
            Item::Int(n) => *n != 0,
            Item::Byte(n) => *n != 0,
            Item::Float(n) => *n != 0.0,
            Item::List(list) => list.length > 0,
            Item::Map(map) => !map.is_empty(),
            Item::Number(_) | Item::Text(_) | Item::Made(_) => {
                self.text().is_some_and(|t| !t.is_empty())
            }
        }
    }

    /// Returns the value's text, also for a number from the policy.
    pub fn text(&self) -> Option<&str> {
        match self {
            Item::Number(text) | Item::Made(text) => Some(text),
            Item::Text(text) => Some(text),
            _ => None,
        }
    }
}

pub fn fail<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Failed(format!("template: {}", message.into())))
}

/// How the loop around a list of nodes continues after the list.
#[derive(PartialEq)]
enum Next {
    On,
    Break,
    Continue,
}

pub struct Run<'v, 't, 'c> {
    pub context: &'c mut Context,
    templates: &'t Templates<'t>,
    out: String,
    /// The variables of the running template. The newest is last.
    names: Vec<(&'t str, Item<'v>)>,
    depth: usize,
}

pub fn run<'v>(
    context: &mut Context,
    templates: &Templates,
    data: Item<'v>,
) -> Result<String, Failure> {
    let mut run = Run {
        context,
        templates,
        out: String::new(),
        names: vec![("$", data.clone())],
        depth: 0,
    };
    if let Some(main) = templates.get(MAIN) {
        run.list(&data, main)?;
    }
    Ok(run.out)
}

impl<'v, 't> Run<'v, 't, '_> {
    fn write(&mut self, text: &str) -> Result<(), Failure> {
        self.made(self.out.len() + text.len(), text.len())?;
        self.out.push_str(text);
        Ok(())
    }

    /// Checks the size of a text that is about to be made, and counts the steps
    /// for it.
    pub fn made(&mut self, size: usize, new: usize) -> Result<(), Failure> {
        self.context.room(size)?;
        Ok(self.context.tick(1 + new as u64 / 16)?)
    }

    fn list(&mut self, dot: &Item<'v>, list: &'t List<'t>) -> Result<Next, Failure> {
        for node in list {
            self.context.tick(1)?;
            let next = match node {
                Node::Text(text) => {
                    self.write(text)?;
                    Next::On
                }
                Node::Action(pipe) => {
                    let value = self.pipe(dot, pipe)?;
                    if pipe.names.is_empty() {
                        let text = functions::printed(self, &value)?;
                        self.write(&text)?;
                    }
                    Next::On
                }
                Node::If(pipe, then, other) | Node::With(pipe, then, other) => {
                    let mark = self.names.len();
                    let value = self.pipe(dot, pipe)?;
                    let next = if !value.is_true() {
                        self.inner(dot, other)?
                    } else if matches!(node, Node::With(..)) {
                        self.inner(&value, then)?
                    } else {
                        self.inner(dot, then)?
                    };
                    self.names.truncate(mark);
                    next
                }
                Node::Range(pipe, list, other) => {
                    let mark = self.names.len();
                    let next = self.range(dot, pipe, list, other)?;
                    self.names.truncate(mark);
                    next
                }
                Node::Template(name, pipe) => {
                    self.template(dot, name, pipe.as_ref())?;
                    Next::On
                }
                Node::Break => Next::Break,
                Node::Continue => Next::Continue,
            };
            if next != Next::On {
                return Ok(next);
            }
        }
        Ok(Next::On)
    }

    fn inner(&mut self, dot: &Item<'v>, list: &'t List<'t>) -> Result<Next, Failure> {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || self.list(dot, list))
    }

    fn range(
        &mut self,
        dot: &Item<'v>,
        pipe: &'t Pipe<'t>,
        list: &'t List<'t>,
        other: &'t List<'t>,
    ) -> Result<Next, Failure> {
        let mut ran = false;
        match self.pipe(dot, pipe)? {
            Item::Missing | Item::Null => {}
            Item::List(items) => {
                for at in 0..items.length {
                    ran = true;
                    let index = Item::Int(i64::try_from(at).unwrap_or(i64::MAX));
                    if !self.turn(pipe, index, &items.get(at), list)? {
                        break;
                    }
                }
            }
            Item::Map(entries) => {
                for (key, value) in entries {
                    ran = true;
                    if !self.turn(pipe, Item::from(key), &Item::from(value), list)? {
                        break;
                    }
                }
            }
            Item::Int(_) | Item::Byte(_) if pipe.names.len() > 1 => {
                return fail("can't iterate over more than one variable");
            }
            Item::Int(end) => {
                for at in 0..end {
                    ran = true;
                    if !self.turn(pipe, Item::Missing, &Item::Int(at), list)? {
                        break;
                    }
                }
            }
            Item::Byte(end) => {
                for at in 0..end {
                    ran = true;
                    if !self.turn(pipe, Item::Missing, &Item::Byte(at), list)? {
                        break;
                    }
                }
            }
            _ => return fail("range can't iterate over the value"),
        }
        if ran {
            return Ok(Next::On);
        }
        // As in Go, a `break` in the `else` part belongs to this loop.
        let next = self.inner(dot, other)?;
        Ok(if next == Next::Break { Next::On } else { next })
    }

    /// Runs one iteration of a loop. Returns `false` on `break` and `true`
    /// otherwise.
    fn turn(
        &mut self,
        pipe: &'t Pipe<'t>,
        index: Item<'v>,
        value: &Item<'v>,
        list: &'t List<'t>,
    ) -> Result<bool, Failure> {
        self.context.tick(1)?;
        let mark = self.names.len();
        let given = match pipe.names.len() {
            0 => vec![],
            1 => vec![value.clone()],
            _ => vec![index, value.clone()],
        };
        let declared = mark - if pipe.assign { 0 } else { given.len() };
        for (at, item) in given.into_iter().enumerate() {
            if pipe.assign {
                self.assign(pipe.names[at], item)?;
            } else {
                self.names[declared + at].1 = item;
            }
        }
        let next = self.inner(value, list)?;
        self.names.truncate(mark);
        Ok(next != Next::Break)
    }

    fn template(
        &mut self,
        dot: &Item<'v>,
        name: &str,
        pipe: Option<&'t Pipe<'t>>,
    ) -> Result<(), Failure> {
        let templates = self.templates;
        let Some(list) = templates.get(name) else {
            return fail(format!("template {name:?} not defined"));
        };
        if self.depth >= MAX_DEPTH {
            let message = "a template runs others too deep";
            return Err(Fault::new(EvalCode::Depth, message).into());
        }
        let dot = pipe.map_or(Ok(Item::Missing), |pipe| self.pipe(dot, pipe))?;
        self.depth += 1;
        let names = std::mem::replace(&mut self.names, vec![("$", dot.clone())]);
        self.inner(&dot, list)?;
        self.names = names;
        self.depth -= 1;
        Ok(())
    }

    fn assign(&mut self, name: &str, item: Item<'v>) -> Result<(), Failure> {
        match self.names.iter_mut().rev().find(|(n, _)| *n == name) {
            Some(known) => {
                known.1 = item;
                Ok(())
            }
            None => fail(format!("undefined variable: {name}")),
        }
    }

    fn pipe(&mut self, dot: &Item<'v>, pipe: &'t Pipe<'t>) -> Result<Item<'v>, Failure> {
        let mut value = None;
        for command in &pipe.commands {
            let made = self.command(dot, command, value)?;
            value = Some(if made.is_nil() { Item::Missing } else { made });
        }
        let value = value.unwrap_or(Item::Missing);
        for name in &pipe.names {
            if pipe.assign {
                self.assign(name, value.clone())?;
            } else {
                self.names.push((name, value.clone()));
            }
        }
        Ok(value)
    }

    fn command(
        &mut self,
        dot: &Item<'v>,
        command: &'t [Operand<'t>],
        last: Option<Item<'v>>,
    ) -> Result<Item<'v>, Failure> {
        self.context.tick(1)?;
        if let Operand::Function(function) = command[0] {
            return self.call(dot, function, &command[1..], last);
        }
        if matches!(command[0], Operand::Nil) {
            return fail("nil is not a command");
        }
        self.value(dot, &command[0], command.len() > 1 || last.is_some())
    }

    /// Returns an operand's value. `given` says whether arguments follow the
    /// operand, which only a function accepts.
    fn value(
        &mut self,
        dot: &Item<'v>,
        operand: &'t Operand<'t>,
        given: bool,
    ) -> Result<Item<'v>, Failure> {
        self.context.tick(1)?;
        let (start, fields) = match operand {
            Operand::Field(fields) => (dot.clone(), fields),
            Operand::Variable(name, fields) => {
                let known = self.names.iter().rev().find(|(n, _)| n == name);
                let Some((_, item)) = known else {
                    return fail(format!("undefined variable: {name}"));
                };
                (item.clone(), fields)
            }
            Operand::Chain(inner, fields) => (self.value(dot, inner, false)?, fields),
            Operand::Function(function) => return self.call(dot, *function, &[], None),
            _ if given => return fail("can't give argument to non-function"),
            Operand::Pipe(pipe) => {
                return stacker::maybe_grow(64 * 1024, 1024 * 1024, || self.pipe(dot, pipe));
            }
            Operand::Dot => return Ok(dot.clone()),
            Operand::Nil => return Ok(Item::Null),
            Operand::Bool(b) => return Ok(Item::Bool(*b)),
            Operand::Int(n) => return Ok(Item::Int(*n)),
            Operand::Float(n) => return Ok(Item::Float(*n)),
            Operand::Text(text) => {
                self.made(text.len(), text.len())?;
                return Ok(Item::Made(text.as_str().into()));
            }
        };
        if fields.is_empty() && given {
            return fail("can't give argument to non-function");
        }
        let mut item = start;
        for (at, name) in fields.iter().enumerate() {
            let given = given && at + 1 == fields.len();
            item = self.field(&item, name, given)?;
        }
        Ok(item)
    }

    fn field(&mut self, from: &Item<'v>, name: &str, given: bool) -> Result<Item<'v>, Failure> {
        self.context.tick(1)?;
        match from {
            Item::Missing => Ok(Item::Missing),
            Item::Null => fail(format!("nil pointer evaluating interface {{}}.{name}")),
            Item::Map(_) if given => fail(format!("{name} is not a method but has arguments")),
            Item::Map(map) => Ok(functions::entry(map, name).unwrap_or(Item::Missing)),
            _ => fail(format!("can't evaluate field {name}")),
        }
    }

    fn call(
        &mut self,
        dot: &Item<'v>,
        function: Function,
        operands: &'t [Operand<'t>],
        last: Option<Item<'v>>,
    ) -> Result<Item<'v>, Failure> {
        let count = operands.len() + usize::from(last.is_some());
        let (least, most) = function.arguments();
        if count < least || count > most {
            return fail(format!("wrong number of args for {}", function.name()));
        }
        // `and` and `or` stop at the first value that determines the result.
        let stops = match function {
            Function::And => Some(false),
            Function::Or => Some(true),
            _ => None,
        };
        let mut args = Vec::with_capacity(count);
        for operand in operands {
            let item = self.value(dot, operand, false)?;
            if stops == Some(item.is_true()) {
                return Ok(item);
            }
            args.push(item);
        }
        args.extend(last);
        if stops.is_some() {
            return Ok(args.pop().unwrap_or(Item::Missing));
        }
        functions::call(self, function, &args)
    }
}
