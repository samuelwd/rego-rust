//! `strings.render_template`: Go's `text/template` for Rego's values.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/strings>
//! <https://pkg.go.dev/text/template>
//!
//! This is the whole template language, except for what Rego's values can't use:
//! methods, functions as values, and channels. As in OPA, a number from the policy
//! is a text in a template: `{{if .n}}` is true for 0, and `eq .n 2` fails. A
//! complex number, or a slice that splits a UTF-8 character, ends the evaluation
//! with an error.

mod exec;
mod functions;
mod lex;
mod parse;

use super::{Context, Failure, Out, failed, object, text};
use crate::value::{Repr, Value, quote_go};
use exec::Item;

/// The name that OPA gives the template. A `define` can replace the template
/// with this name.
const MAIN: &str = "template";

pub fn render(context: &mut Context, args: &[Value]) -> Out {
    let source = text(args, 0)?;
    object(args, 1)?;
    if !readable(context, &args[1])? {
        return failed("the variables are not JSON");
    }
    context.tick(1 + source.len() as u64)?;
    let templates = parse::templates(context, source)?;
    let out = exec::run(context, &templates, Item::from(&args[1]))?;
    if !out.contains("<no value>") {
        return Ok(out.into());
    }
    let shown = out.replace("<no value>", "<undefined>");
    // Freed first, because the value is another copy of the text.
    drop(out);
    Ok(shown.into())
}

/// Returns whether the value's text in Rego's notation is also JSON, because
/// OPA passes the variables to the template in that form. The text isn't JSON
/// for a set, for an object with a key that isn't a string, or for a string
/// with a character that JSON escapes differently.
fn readable(context: &mut Context, value: &Value) -> Result<bool, Failure> {
    context.tick(1)?;
    if let Some(text) = value.as_str() {
        context.tick(text.len() as u64 / 16)?;
        if text.chars().all(|c| (' '..='~').contains(&c)) {
            return Ok(true);
        }
        let mut quoted = String::new();
        quote_go(text, &mut quoted);
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            if c == '\\' && matches!(chars.next(), Some('a' | 'v' | 'x' | 'U')) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if matches!(value, Value(Repr::Set(_))) {
        return Ok(false);
    }
    for item in value.items().unwrap_or_default() {
        if !readable(context, item)? {
            return Ok(false);
        }
    }
    for (key, item) in value.pairs().unwrap_or_default() {
        if key.as_str().is_none() || !readable(context, key)? || !readable(context, item)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::lex::{Number, number, unquoted};

    #[test]
    fn numbers_are_read_as_go_reads_them() {
        assert_eq!(number("0x1F").ok(), Some(Number::Int(31)));
        assert_eq!(number("012").ok(), Some(Number::Int(10)));
        assert_eq!(number("1_000").ok(), Some(Number::Int(1000)));
        assert_eq!(number("0x_1").ok(), Some(Number::Int(1)));
        assert_eq!(number("1__0").ok(), None);
        assert_eq!(number("089").ok(), None);
        assert_eq!(number("1e3").ok(), Some(Number::Float(1000.0)));
        assert_eq!(number("0x1p-2").ok(), Some(Number::Float(0.25)));
        assert_eq!(number("9223372036854775808").ok(), None);
        assert_eq!(
            number("-9223372036854775808").ok(),
            Some(Number::Int(i64::MIN))
        );
    }

    #[test]
    fn quotes_are_taken_off_as_go_does() {
        assert_eq!(unquoted(r#""a\tb\x41\101\u00e9""#), Some("a\tbAAé".into()));
        assert_eq!(unquoted("`a\\t\r`"), Some("a\\t".into()));
        assert_eq!(unquoted(r#""\'""#), None);
    }
}
