//! Evaluates expressions. An expression has one value, or none (undefined).

use super::env::{CallKey, Mock};
use super::{Machine, Res, weight};
use crate::builtins::Failure;
use crate::error::{EvalCode, Fault};
use crate::ir::Callee;
use crate::lookup;
use crate::plan::{Compr, Expr, Op, Root, TextPart};
use crate::value::{Repr, Value};

/// The built-in function that `x in xs` calls.
const MEMBER: &str = "internal.member_2";

/// The result of [`Machine::peek`], which looks up a value without evaluating
/// anything.
pub enum Peek<'v> {
    Value(&'v Value),
    /// The expression is undefined.
    Nothing,
    /// The expression has to be evaluated.
    Ask,
}

impl<'p> Machine<'p> {
    /// Returns a reference to the value of a constant, a variable, or a simple
    /// reference, without copying the value.
    pub fn peek<'v>(&'v self, expr: &'v Expr) -> Peek<'v> {
        match expr {
            Expr::Const(value) => Peek::Value(value),
            Expr::Slot(slot) => match &self.stack[self.base + *slot as usize] {
                Some(value) => Peek::Value(value),
                None => Peek::Ask,
            },
            Expr::Ref(reference) => {
                let start = match &reference.0 {
                    Root::Input => self.env.input.as_ref(),
                    Root::Data => match self.env.given() {
                        Some(data) => Some(data),
                        None => return Peek::Ask,
                    },
                    Root::Slot(slot) => match &self.stack[self.base + *slot as usize] {
                        Some(value) => Some(value),
                        None => return Peek::Ask,
                    },
                    Root::Node(_) | Root::Expr(_) => return Peek::Ask,
                };
                let mut value = match start {
                    Some(value) => value,
                    None => return Peek::Nothing,
                };
                let source = reference.0.source();
                for key in &reference.1 {
                    let key = match key {
                        Expr::Const(key) => key,
                        key => match self.peek(key) {
                            Peek::Value(key) => key,
                            other => return other,
                        },
                    };
                    // Looking up a long key costs steps, which `peek` can't count.
                    if key.reading() > 0 {
                        return Peek::Ask;
                    }
                    match value.step(key, source) {
                        Some(below) => value = below,
                        None => return Peek::Nothing,
                    }
                }
                Peek::Value(value)
            }
            _ => Peek::Ask,
        }
    }

    /// Returns whether a statement that consists of only this expression holds: the
    /// expression has a value other than `false`.
    pub fn test(&mut self, expr: &'p Expr) -> Res<bool> {
        if let Expr::Compare(op, sides) = expr {
            return Ok(self.compare(*op, sides)? == Some(true));
        }
        Ok(match self.peek(expr) {
            Peek::Value(value) => !matches!(value, Value(Repr::Bool(false))),
            Peek::Nothing => false,
            Peek::Ask => !matches!(self.expr(expr)?, None | Some(Value(Repr::Bool(false)))),
        })
    }

    fn compare(&mut self, op: Op, sides: &'p (Expr, Expr)) -> Res<Option<bool>> {
        self.compared(op, &sides.0, &sides.1)
    }

    /// Returns whether the comparison holds, or `None` if a side is undefined.
    pub fn compared(&mut self, op: Op, left: &'p Expr, right: &'p Expr) -> Res<Option<bool>> {
        match (self.peek(left), self.peek(right)) {
            (Peek::Value(a), Peek::Value(b)) if op.steps(a, b) == 0 => {
                return Ok(Some(op.holds(a, b)));
            }
            // If only the right side is known to be undefined, the left side must
            // still be evaluated, because a rule there may end in an error.
            (Peek::Nothing, _) | (Peek::Value(_), Peek::Nothing) => return Ok(None),
            _ => {}
        }
        let Some(a) = self.expr(left)? else {
            return Ok(None);
        };
        let Some(b) = self.expr(right)? else {
            return Ok(None);
        };
        self.context.tick(op.steps(&a, &b))?;
        Ok(Some(self.context.holds(op, &a, &b)?))
    }

    /// Evaluates the expression. Returns `None` if it is undefined.
    pub fn expr(&mut self, expr: &'p Expr) -> Res<Option<Value>> {
        match self.peek(expr) {
            Peek::Value(value) => return Ok(Some(value.clone())),
            Peek::Nothing => return Ok(None),
            Peek::Ask => {}
        }
        Ok(match expr {
            Expr::Const(value) => Some(value.clone()),
            Expr::Slot(slot) => Some(self.slot(*slot)?.clone()),
            Expr::Ref(reference) => self.reference(&reference.0, &reference.1)?,
            Expr::Array(items) => match self.exprs(items)? {
                Some(items) => Some(self.made(Value::array(items))?),
                None => None,
            },
            Expr::Set(items) => match self.exprs(items)? {
                Some(items) => Some(self.set_of(items)?),
                None => None,
            },
            Expr::Object(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (key, value) in entries {
                    let Some(key) = self.expr(key)? else {
                        return Ok(None);
                    };
                    let Some(value) = self.expr(value)? else {
                        return Ok(None);
                    };
                    out.push((key, value));
                }
                Some(self.object_of(out)?)
            }
            Expr::Compare(op, sides) => self.compare(*op, sides)?.map(Value::from),
            Expr::ArrayCompr(compr) => {
                let list = self.collect(compr)?;
                Some(self.made(Value::array(list))?)
            }
            Expr::SetCompr(compr) => {
                let list = self.collect(compr)?;
                Some(self.set_of(list)?)
            }
            Expr::ObjectCompr(compr) => Some(self.object_compr(compr)?),
            Expr::Call(call) => match &*call.args {
                // Most calls have one or two arguments, which don't need a `Vec`.
                [a] => {
                    let Some(a) = self.expr(a)? else {
                        return Ok(None);
                    };
                    self.call(call.callee, &[a]).map_err(|f| f.at(call.at))?
                }
                [a, b] => {
                    if let Some(found) = self.member_in_place(call.callee, a, b)? {
                        return Ok(Some(Value(Repr::Bool(found))));
                    }
                    let Some(a) = self.expr(a)? else {
                        return Ok(None);
                    };
                    let Some(b) = self.expr(b)? else {
                        return Ok(None);
                    };
                    self.call(call.callee, &[a, b]).map_err(|f| f.at(call.at))?
                }
                args => {
                    let Some(args) = self.exprs(args)? else {
                        return Ok(None);
                    };
                    self.call(call.callee, &args).map_err(|f| f.at(call.at))?
                }
            },
            Expr::Template(parts) => Some(self.template(parts)?),
        })
    }

    fn exprs(&mut self, exprs: &'p [Expr]) -> Res<Option<Vec<Value>>> {
        let mut out = Vec::with_capacity(exprs.len());
        for expr in exprs {
            match self.expr(expr)? {
                Some(value) => out.push(value),
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    /// Makes a set of the values, and counts the steps of sorting them.
    pub fn set_of(&mut self, list: Vec<Value>) -> Res<Value> {
        self.context.tick(Value::sorting(list.iter()))?;
        let set = self.context.set(list)?;
        self.made(set)
    }

    pub(super) fn collect(&mut self, compr: &'p Compr) -> Res<Vec<Value>> {
        let mut out = Vec::new();
        self.run(&compr.steps, &mut |m| {
            if let Some(value) = m.expr(&compr.head)? {
                m.context.grow(size_of::<Value>() as u64)?;
                out.push(value);
            }
            Ok(false)
        })?;
        Ok(out)
    }

    fn object_compr(&mut self, compr: &'p Compr) -> Res<Value> {
        let mut out: Vec<(Value, Value)> = Vec::new();
        self.run(&compr.steps, &mut |m| {
            let key = match &compr.key {
                Some(key) => m.expr(key)?,
                None => None,
            };
            if let (Some(key), Some(value)) = (key, m.expr(&compr.head)?) {
                m.context.grow(size_of::<(Value, Value)>() as u64)?;
                out.push((key, value));
            }
            Ok(false)
        })?;
        self.object_of(out).map_err(|fault| fault.at(compr.at))
    }

    /// Makes an object of the entries. Fails with [`EvalCode::Conflict`] if a key has
    /// two different values.
    ///
    /// OPA has this rule for object comprehensions. This engine also applies it to
    /// object literals. For example, if `input.k` is `"admin"`, then
    /// `{"admin": false, input.k: true}` doesn't say which value counts.
    fn object_of(&mut self, mut entries: Vec<(Value, Value)>) -> Res<Value> {
        self.context
            .tick(Value::sorting(entries.iter().map(|(key, _)| key)))?;
        self.context.sort(&mut entries, |(key, _)| key)?;
        for pair in entries.windows(2) {
            if !self.context.same(&pair[0].0, &pair[1].0)? {
                continue;
            }
            self.context.tick(pair[0].1.equating(&pair[1].1))?;
            if !self.context.same(&pair[0].1, &pair[1].1)? {
                return Err(Fault::new(EvalCode::Conflict, "object keys must be unique"));
            }
        }
        let object = self.context.object(entries)?;
        self.made(object)
    }

    /// Evaluates a template string. An undefined part is written as `<undefined>`.
    /// <https://www.openpolicyagent.org/docs/policy-language#string-interpolation>
    fn template(&mut self, parts: &'p [TextPart]) -> Res<Value> {
        let mut out = self.context.buffer();
        for part in parts {
            let before = out.len();
            match part {
                TextPart::Text(text) => out.push_str(text)?,
                TextPart::Term(compr) => {
                    let mut values = self.collect(compr)?;
                    self.context.tick(Value::sorting(values.iter()))?;
                    values.dedup();
                    match values.as_slice() {
                        [] => out.push_str("<undefined>")?,
                        [Value(Repr::String(text, _))] => out.push_str(text)?,
                        [Value(Repr::Bytes(bytes))] => out.push_bytes(bytes)?,
                        [value] => value.write_term(&mut out)?,
                        _ => {
                            let message = "template-strings must not produce multiple outputs";
                            return Err(Fault::new(EvalCode::Conflict, message).at(compr.at));
                        }
                    }
                }
            }
            self.context.grow(out.len() - before)?;
        }
        self.made(out.value())
    }

    /// Calls a function, or its replacement if a `with` replaces the function.
    pub fn call(&mut self, callee: Callee, args: &[Value]) -> Res<Option<Value>> {
        if !self.env.mocks.is_empty()
            && let Some(mock) = self.env.mocks.get(&CallKey::of(callee))
        {
            return match mock.clone() {
                Mock::Value(value) => Ok(Some(value)),
                // The expression uses the function replacements from `with`.
                // `call_unmocked` disables those replacements for the call.
                Mock::Late(expr) => self.expr(expr),
                Mock::Call(by) => self.call_unmocked(by, args),
            };
        }
        self.call_itself(callee, args)
    }

    /// Evaluates `x in xs` without copying either side. Returns `None` if the call has
    /// to be evaluated the usual way, for example because a side isn't known yet.
    fn member_in_place(&mut self, callee: Callee, a: &'p Expr, b: &'p Expr) -> Res<Option<bool>> {
        let Callee::Builtin(builtin) = callee else {
            return Ok(None);
        };
        if builtin.name != MEMBER || self.plain || !self.env.mocks.is_empty() {
            return Ok(None);
        }
        let (Peek::Value(a), Peek::Value(b)) = (self.peek(a), self.peek(b)) else {
            return Ok(None);
        };
        // Searching for a long value costs steps, which must be counted before the
        // search. `call_itself` does that.
        if lookup::reading(a, b) > 0 {
            return Ok(None);
        }
        let (found, steps) = lookup::member(a, b, self.context.stop());
        let size = weight(a) + weight(b);
        self.context.tick(1 + size / 16 + steps)?;
        Ok(Some(found))
    }

    pub(super) fn call_itself(&mut self, callee: Callee, args: &[Value]) -> Res<Option<Value>> {
        let builtin = match callee {
            Callee::Func(id) => return self.function(id, args),
            Callee::Builtin(builtin) => builtin,
            Callee::Custom(custom) => return self.custom(custom, args),
        };
        // The cost of a call depends on the size of its arguments.
        let size: u64 = args.iter().map(weight).sum();
        self.context.tick(1 + size / 16)?;
        if builtin.name == MEMBER {
            let reading = lookup::reading(&args[0], &args[1]);
            self.context.tick(reading)?;
            if self.context.is_long(reading) {
                if !matches!(args[1], Value(Repr::Set(_))) {
                    self.context.tick(args[1].count() as u64)?;
                }
                let found = self.context.is_among(&args[1], &args[0])?;
                return Ok(Some(Value(Repr::Bool(found))));
            }
        }
        // A string that isn't UTF-8 is passed only to built-in functions that are
        // known to handle it as OPA does. For any other function, the evaluation ends
        // with an error, because an undefined call could make a `not` hold.
        #[cfg(debug_assertions)]
        for arg in args.iter().filter(|arg| arg.size() < 1 << 14) {
            assert_eq!(arg.holds_raw(), arg.finds_raw(), "{arg}");
        }
        let run = if args.iter().any(Value::holds_raw) {
            builtin.for_raw()?
        } else {
            builtin.run
        };
        let out = if builtin.name == MEMBER && !self.plain {
            let (found, steps) = lookup::member(&args[0], &args[1], self.context.stop());
            self.context.tick(steps)?;
            Ok(Value(Repr::Bool(found)))
        } else {
            run(&mut self.context, args)
        };
        match out {
            Ok(value) => Ok(Some(self.made(value)?)),
            Err(Failure::Limit(error)) => Err(error),
            Err(Failure::Nothing) => Ok(None),
            Err(Failure::Type(message)) if self.strict => {
                let message = format!("{}: {message}", builtin.name);
                Err(Fault::new(EvalCode::Type, message))
            }
            Err(Failure::Failed(message)) if self.strict => {
                let message = format!("{}: {message}", builtin.name);
                Err(Fault::new(EvalCode::Builtin, message))
            }
            Err(Failure::Type(_) | Failure::Failed(_)) => Ok(None),
        }
    }
}
