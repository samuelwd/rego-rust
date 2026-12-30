//! `/v1/query`: evaluates queries that a client sends as text.

use std::collections::BTreeMap;

use rego_rust::{Engine, EvalError, LoadCode, LoadError, Options, Query, Value};

use crate::world::World;

/// The longest query in bytes. The deadline and a cancellation also stop the
/// compilation of a query, but the limits on steps and memory don't cover it.
pub(crate) const LONGEST: usize = 64 << 10;

/// The variable bound to a query's value. [`has_value`] rejects underscores outside
/// string literals, so the query can't use the same variable name.
const VALUE: &str = "value_of_query";

/// Returns whether a query contains only whitespace and comments.
pub(crate) fn is_empty(text: &str) -> bool {
    text.lines()
        .all(|line| matches!(line.trim_start().as_bytes().first(), None | Some(b'#')))
}

/// A compiled query. If the query looks like a single expression, a second query for
/// its value tells false from undefined.
pub(crate) struct Prepared {
    query: Query,
    value: Option<Query>,
}

impl Prepared {
    pub fn new(engine: &Engine, text: &str, options: &Options) -> Result<Self, LoadError> {
        let query = engine.query_with(text, options)?;
        // The text may turn out not to be an expression. The error is then ignored,
        // and only the first query is used.
        let value = has_value(text)
            .then(|| engine.query_with(&format!("{VALUE} = ({text})"), options))
            .transpose();
        // A cancellation isn't ignored: without the second query, a false expression
        // would be reported as undefined.
        let value = match value {
            Err(error) if error.code == LoadCode::Cancelled => return Err(error),
            value => value.ok().flatten(),
        };
        Ok(Prepared { query, value })
    }

    /// Returns the solutions, each as an object of its variables.
    pub fn solutions(
        &self,
        world: &World,
        input: Option<&Value>,
        options: &Options,
    ) -> Result<Vec<Value>, EvalError> {
        let evaluate = |query| {
            world
                .policies
                .engine
                .eval(query, &world.data, input, options)
        };
        let rows = evaluate(&self.query)?;
        if rows.is_empty()
            && let Some(query) = &self.value
        {
            // As in OPA, a single expression that is false counts as a solution.
            let rows = evaluate(query)?;
            let is_false =
                |row: &BTreeMap<String, Value>| row.len() == 1 && row.contains_key(VALUE);
            return Ok(if rows.iter().all(is_false) {
                rows.iter().map(|_| object(BTreeMap::new())).collect()
            } else {
                Vec::new()
            });
        }
        Ok(rows.into_iter().map(object).collect())
    }
}

fn object(row: BTreeMap<String, Value>) -> Value {
    Value::object(
        row.into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
}

/// Returns whether a query looks like a single expression with a value, such as `1 >
/// 2`, rather than several expressions or one that binds variables.
fn has_value(text: &str) -> bool {
    let mut rest = text;
    let mut words = String::new();
    // Collects the text outside of strings.
    while let Some(at) = rest.find(['"', '`', '#', '$', '\n', ';', '_']) {
        words.push_str(&rest[..at]);
        let end = match rest.as_bytes()[at] {
            b'"' => 1 + crate::answer::end_of_text(&rest[at + 1..]),
            b'`' => match rest[at + 1..].find('`') {
                Some(end) => end + 2,
                None => return false,
            },
            _ => return false,
        };
        words.push(' ');
        rest = &rest[at + end..];
    }
    words.push_str(rest);
    let is_word = |word: &str| {
        matches!(
            word,
            "not" | "some" | "every" | "with" | "if" | "in" | "import"
        )
    };
    if words
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(is_word)
    {
        return false;
    }
    // Every `=` must be a part of a comparison.
    let plain = ["==", "!=", "<=", ">="]
        .iter()
        .fold(words, |words, sign| words.replace(sign, " "));
    !plain.contains('=')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_expression_has_a_value() {
        for one in [
            "1 > 2",
            "data.a.b",
            "data.a == 1",
            "f(\"x := 1; not _\")",
            "a != `=`",
            "x[i] <= 1",
        ] {
            assert!(has_value(one), "{one}");
        }
        for other in [
            "x := 1",
            "x = 1",
            "not a",
            "a; b",
            "a\nb",
            "data.a[_]",
            "some x in y",
            "a # b",
            "`",
            "$\"a\"",
            "a == b = c",
            "x in y",
        ] {
            assert!(!has_value(other), "{other}");
        }
    }

    #[test]
    fn a_query_can_be_empty() {
        for (text, want) in [
            ("", true),
            (" \n # a\n#b", true),
            ("x", false),
            ("# a\nx", false),
        ] {
            assert_eq!(is_empty(text), want);
        }
    }

    /// A stopped query must be reported as a stopped evaluation, not as an empty
    /// result.
    #[test]
    fn a_query_that_is_stopped_is_no_mistake_of_the_client() {
        let engine = Engine::load(&[("a.rego", "package a\nx := 1")]).unwrap();
        let cancel = rego_rust::Cancel::new();
        cancel.cancel();
        let options = Options::default().with_cancel(cancel);
        let error = Prepared::new(&engine, "data.a.x > 1", &options)
            .err()
            .unwrap();
        assert_eq!(error.code, LoadCode::Cancelled);
        let refused = crate::answer::Refused::of_query(&error, "data.a.x > 1");
        assert_eq!(refused.status, hyper::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(refused.cause().to_string().contains("cancelled"));
    }
}
