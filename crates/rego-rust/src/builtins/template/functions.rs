//! The functions of a template, as in Go's `text/template/funcs.go`, and the
//! printing of a template's values.

use super::exec::{Item, Run, Slice, fail};
use crate::buffer::Buffer;
use crate::builtins::sprintf::{self, Arg, Shown, Spec, padded, verbed};
use crate::builtins::{Context, Failure, regexes, uri};
use crate::error::{EvalCode, Fault};
use crate::value::Value;
use std::cmp::Ordering;
use std::fmt::Write as _;

macro_rules! functions {
    ($($variant:ident $name:literal $least:literal $most:expr;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq)]
        pub enum Function { $($variant,)* }

        impl Function {
            pub fn named(name: &str) -> Option<Function> {
                match name { $($name => Some(Function::$variant),)* _ => None }
            }

            pub fn name(self) -> &'static str {
                match self { $(Function::$variant => $name,)* }
            }

            /// Returns the smallest and the largest number of arguments.
            pub fn arguments(self) -> (usize, usize) {
                match self { $(Function::$variant => ($least, $most),)* }
            }
        }
    };
}

const ANY: usize = usize::MAX;

functions! {
    And "and" 1 ANY;
    Call "call" 1 ANY;
    Html "html" 0 ANY;
    Index "index" 1 ANY;
    Slice "slice" 1 ANY;
    Js "js" 0 ANY;
    Len "len" 1 1;
    Not "not" 1 1;
    Or "or" 1 ANY;
    Print "print" 0 ANY;
    Printf "printf" 1 ANY;
    Println "println" 0 ANY;
    UrlQuery "urlquery" 0 ANY;
    Eq "eq" 1 ANY;
    Ge "ge" 2 2;
    Gt "gt" 2 2;
    Le "le" 2 2;
    Lt "lt" 2 2;
    Ne "ne" 2 2;
}

pub fn entry<'v>(map: &'v [(Value, Value)], name: &str) -> Option<Item<'v>> {
    let at = map.binary_search_by(|(key, _)| key.as_str().unwrap_or_default().cmp(name));
    at.ok().map(|at| Item::from(&map[at].1))
}

pub fn call<'v>(
    run: &mut Run<'v, '_, '_>,
    function: Function,
    args: &[Item<'v>],
) -> Result<Item<'v>, Failure> {
    let first = args.first();
    let made = match function {
        Function::And | Function::Or | Function::Call => return fail("call of a non-function"),
        Function::Html => html(&joined(run, args)?),
        Function::Js => js(&joined(run, args)?),
        Function::UrlQuery => uri::encoded(joined(run, args)?.as_bytes()),
        Function::Print => print(run, args, false)?,
        Function::Println => print(run, args, true)?,
        Function::Printf => {
            let Some(format) = first.filter(|f| !matches!(f, Item::Number(_))) else {
                return fail("wrong type for value; expected string");
            };
            let Some(format) = format.text() else {
                return fail("wrong type for value; expected string");
            };
            run.made(format.len(), format.len())?;
            sprintf::format(run.context, format, &args[1..])?
        }
        Function::Index => return index(run, args),
        Function::Slice => return slice(run, args),
        Function::Len => {
            let length = match first {
                Some(Item::List(list)) => list.length,
                Some(Item::Map(map)) => map.len(),
                Some(item) if item.text().is_some() => item.text().map_or(0, str::len),
                _ => return fail("error calling len"),
            };
            return Ok(Item::Int(i64::try_from(length).unwrap_or(i64::MAX)));
        }
        Function::Not => return Ok(Item::Bool(!first.is_some_and(Item::is_true))),
        Function::Eq => {
            if args.len() < 2 {
                return fail("missing argument for comparison");
            }
            for other in &args[1..] {
                if equal(run, &args[0], other)? {
                    return Ok(Item::Bool(true));
                }
            }
            return Ok(Item::Bool(false));
        }
        Function::Ne => return Ok(Item::Bool(!equal(run, &args[0], &args[1])?)),
        Function::Lt => return Ok(Item::Bool(less(run, args)?)),
        Function::Ge => return Ok(Item::Bool(!less(run, args)?)),
        Function::Le | Function::Gt => {
            let found = less(run, args)? || equal(run, &args[0], &args[1])?;
            return Ok(Item::Bool(found == (function == Function::Le)));
        }
    };
    run.made(made.len(), made.len())?;
    Ok(Item::Made(made.into()))
}

/// Returns the kind of a value, as Go distinguishes kinds for `eq` and `lt`.
fn kind(item: &Item) -> u8 {
    match item {
        Item::Missing | Item::Null => 0,
        Item::Bool(_) => 1,
        Item::Int(_) | Item::Byte(_) => 2,
        Item::Float(_) => 3,
        Item::Number(_) | Item::Text(_) | Item::Made(_) => 4,
        Item::List(_) => 5,
        Item::Map(_) => 6,
    }
}

fn whole(item: &Item) -> Option<i64> {
    match item {
        Item::Int(n) => Some(*n),
        Item::Byte(n) => Some(i64::from(*n)),
        _ => None,
    }
}

fn order(run: &mut Run, one: &Item, other: &Item) -> Result<Option<Ordering>, Failure> {
    Ok(match (one, other) {
        (Item::Bool(a), Item::Bool(b)) => Some(a.cmp(b)),
        (Item::Float(a), Item::Float(b)) => a.partial_cmp(b),
        (one, other) => match (one.text(), other.text()) {
            (Some(a), Some(b)) => {
                run.context.tick(a.len().min(b.len()) as u64 / 64)?;
                Some(a.cmp(b))
            }
            _ => whole(one).zip(whole(other)).map(|(a, b)| a.cmp(&b)),
        },
    })
}

fn equal(run: &mut Run, one: &Item, other: &Item) -> Result<bool, Failure> {
    run.context.tick(1)?;
    match (kind(one), kind(other)) {
        (0, 0) => Ok(true),
        (0, _) | (_, 0) => Ok(false),
        (a, b) if a != b => fail("incompatible types for comparison"),
        (5 | 6, _) => fail("non-comparable type"),
        _ => Ok(order(run, one, other)? == Some(Ordering::Equal)),
    }
}

fn less(run: &mut Run, args: &[Item]) -> Result<bool, Failure> {
    match (kind(&args[0]), kind(&args[1])) {
        (2, 2) | (3, 3) | (4, 4) => Ok(order(run, &args[0], &args[1])? == Some(Ordering::Less)),
        (0 | 5 | 6, _) | (_, 0 | 5 | 6) | (1, 1) => fail("invalid type for comparison"),
        _ => fail("incompatible types for comparison"),
    }
}

/// Returns the index for a list or a text of this length. The length itself is
/// accepted too.
fn place(index: &Item, length: usize) -> Result<usize, Failure> {
    let Some(at) = whole(index) else {
        return fail("cannot index slice/array with the value");
    };
    match usize::try_from(at) {
        Ok(at) if at <= length => Ok(at),
        _ => fail(format!("index out of range: {at}")),
    }
}

fn index<'v>(run: &mut Run<'v, '_, '_>, args: &[Item<'v>]) -> Result<Item<'v>, Failure> {
    let mut item = args[0].clone();
    if item.is_nil() {
        return fail("index of untyped nil");
    }
    for index in &args[1..] {
        run.context.tick(1)?;
        item = match &item {
            Item::List(list) => match place(index, list.length)? {
                at if at < list.length => list.get(at),
                at => return fail(format!("index out of range: {at}")),
            },
            Item::Map(map) => match index {
                Item::Text(_) | Item::Made(_) => {
                    entry(map, index.text().unwrap_or_default()).unwrap_or(Item::Null)
                }
                _ => return fail("the value is no key of a map"),
            },
            other => match other.text() {
                Some(text) => match text.as_bytes().get(place(index, text.len())?) {
                    Some(byte) => Item::Byte(*byte),
                    None => return fail("index out of range"),
                },
                None => return fail("can't index the item"),
            },
        };
    }
    Ok(item)
}

fn slice<'v>(run: &mut Run<'v, '_, '_>, args: &[Item<'v>]) -> Result<Item<'v>, Failure> {
    if args.len() > 4 {
        return fail("too many slice indexes");
    }
    let (length, room) = match &args[0] {
        Item::List(list) => (list.length, list.room),
        item => match item.text() {
            Some(_) if args.len() == 4 => return fail("cannot 3-index slice a string"),
            Some(text) => (text.len(), text.len()),
            None => return fail("can't slice the item"),
        },
    };
    let mut places = [0, length, room];
    for (at, index) in args[1..].iter().enumerate() {
        places[at] = place(index, room)?;
    }
    let [start, end, room] = places;
    if start > end || end > room {
        return fail("invalid slice index");
    }
    if let Item::List(list) = &args[0] {
        return Ok(Item::List(Slice {
            all: list.all,
            start: list.start + start,
            length: end - start,
            room: room - start,
        }));
    }
    let Some(part) = args[0].text().and_then(|t| t.get(start..end)) else {
        let message = "a template cuts a character in two, which is not supported";
        return Err(Fault::new(EvalCode::Internal, message).into());
    };
    run.made(part.len(), part.len())?;
    Ok(match &args[0] {
        Item::Number(_) => Item::Number(part.into()),
        Item::Text(text) => Item::Text(&text[start..end]),
        _ => Item::Made(part.into()),
    })
}

/// Returns the text that an action prints for a value.
pub fn printed(run: &mut Run, item: &Item) -> Result<String, Failure> {
    match item {
        Item::Missing | Item::Null => Ok("<no value>".into()),
        item => {
            let mut out = run.context.buffer();
            item.shown('v', &Spec::default(), run.context, &mut out)?;
            Ok(out.done())
        }
    }
}

/// Formats the arguments as Go's `fmt.Sprint` does, or as `fmt.Sprintln` does
/// if `line` is true.
fn print(run: &mut Run, args: &[Item], line: bool) -> Result<String, Failure> {
    let mut out = run.context.buffer();
    for (at, item) in args.iter().enumerate() {
        let texts = item.text().is_some() || at > 0 && args[at - 1].text().is_some();
        if at > 0 && (line || !texts) {
            out.push(' ')?;
        }
        item.shown('v', &Spec::default(), run.context, &mut out)?;
    }
    if line {
        out.push('\n')?;
    }
    Ok(out.done())
}

/// Returns the arguments as one text, for `html` and similar functions.
fn joined(run: &mut Run, args: &[Item]) -> Result<String, Failure> {
    let none = || Item::Text("<no value>");
    let args: Vec<Item> = args
        .iter()
        .map(|i| if i.is_nil() { none() } else { i.clone() })
        .collect();
    print(run, &args, false)
}

fn html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\0' => out.push('\u{fffd}'),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn js(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '\'' | '"' => {
                out.push('\\');
                out.push(c);
            }
            '<' | '>' | '&' | '=' | '\0'..='\x1f' => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c if !c.is_ascii() && !regexes::printable(c) => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn type_name(item: &Item) -> &'static str {
    match item {
        Item::Missing | Item::Null => "<nil>",
        Item::Bool(_) => "bool",
        Item::Int(_) => "int",
        Item::Byte(_) => "uint8",
        Item::Float(_) => "float64",
        Item::Number(_) => "json.Number",
        Item::Text(_) | Item::Made(_) => "string",
        Item::List(_) => "[]interface {}",
        Item::Map(_) => "map[string]interface {}",
    }
}

impl Shown for Item<'_> {
    fn size(&self) -> Option<i64> {
        whole(self)
    }

    fn extra(&self, context: &mut Context, out: &mut Buffer) -> Result<(), Failure> {
        out.push_str(type_name(self))?;
        if self.is_nil() {
            return Ok(());
        }
        out.push('=')?;
        self.shown('v', &Spec::default(), context, out)
    }

    fn shown(
        &self,
        verb: char,
        spec: &Spec,
        context: &mut Context,
        out: &mut Buffer,
    ) -> Result<(), Failure> {
        if verb == 'T' || (self.is_nil() && verb == 'v') {
            return verbed(
                's',
                spec,
                &Arg::Text(type_name(self).as_bytes().into()),
                out,
            );
        }
        self.within(verb, spec, context, false, out)
    }
}

impl Item<'_> {
    /// Prints a value with a verb. `inside` says whether the value is in a list
    /// or a map, where a null isn't reported as a wrong argument for the verb.
    fn within(
        &self,
        verb: char,
        spec: &Spec,
        context: &mut Context,
        inside: bool,
        out: &mut Buffer,
    ) -> Result<(), Failure> {
        context.tick(1)?;
        let arg = match self {
            Item::Missing | Item::Null if !inside => {
                out.push_str("%!")?;
                out.push(verb)?;
                return Ok(out.push_str("(<nil>)")?);
            }
            Item::Missing | Item::Null => {
                let nil = spec.sharp_v && verb == 'v';
                return Ok(out.push_str(if nil { "interface {}(nil)" } else { "<nil>" })?);
            }
            Item::Bool(b) if matches!(verb, 't' | 'v') => {
                return padded(if *b { "true" } else { "false" }, spec, out);
            }
            Item::Bool(_) => None,
            Item::Byte(n) if verb == 'v' && spec.sharp_v => {
                return Ok(out.push_str(&format!("0x{n:x}"))?);
            }
            Item::Int(n) => Some(Arg::Int(*n)),
            Item::Byte(n) => Some(Arg::Int(i64::from(*n))),
            Item::Float(n) => Some(Arg::Float(*n)),
            Item::Number(_) | Item::Text(_) | Item::Made(_) => {
                let text = self.text().unwrap_or_default();
                context.tick(text.len() as u64 / 16)?;
                Some(Arg::Text(text.as_bytes().into()))
            }
            // Go checks only an outermost list or map for whether it is an
            // error value.
            Item::List(_) | Item::Map(_) if verb == 'w' && !inside => None,
            Item::List(_) | Item::Map(_) => return self.many(verb, spec, context, out),
        };
        let good = match arg {
            None => "",
            Some(Arg::Int(_)) => "vbcdoOqxXU",
            Some(Arg::Float(_)) => "vbgGxXfFeE",
            Some(_) => "vsqxX",
        };
        if let Some(arg) = arg.filter(|_| good.contains(verb)) {
            return verbed(verb, spec, &arg, out);
        }
        out.push_str("%!")?;
        out.push(verb)?;
        out.push('(')?;
        out.push_str(type_name(self))?;
        out.push('=')?;
        self.within('v', spec, context, inside, out)?;
        Ok(out.push(')')?)
    }

    fn many(
        &self,
        verb: char,
        spec: &Spec,
        context: &mut Context,
        out: &mut Buffer,
    ) -> Result<(), Failure> {
        let source = verb == 'v' && spec.sharp_v;
        match self {
            _ if source => {
                out.push_str(type_name(self))?;
                out.push('{')?;
            }
            Item::Map(_) => out.push_str("map[")?,
            _ => out.push('[')?,
        }
        let between = if source { ", " } else { " " };
        let count = match self {
            Item::List(list) => list.length,
            Item::Map(map) => map.len(),
            _ => 0,
        };
        for at in 0..count {
            if at > 0 {
                out.push_str(between)?;
            }
            let item = match self {
                Item::Map(map) => {
                    Item::from(&map[at].0).within(verb, spec, context, true, out)?;
                    out.push(':')?;
                    Item::from(&map[at].1)
                }
                Item::List(list) => list.get(at),
                _ => Item::Null,
            };
            item.within(verb, spec, context, true, out)?;
        }
        Ok(out.push(if source { '}' } else { ']' })?)
    }
}
