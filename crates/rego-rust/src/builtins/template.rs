//! `strings.render_template`: Go's `text/template` over the values Rego has.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/strings>
//! <https://pkg.go.dev/text/template>
//!
//! The whole template language is here but what Rego's values cannot reach:
//! methods, functions as values and channels. A number that comes from the
//! policy is a text to a template, as in OPA: `{{if .n}}` holds for 0, and
//! `eq .n 2` fails. A complex number ends the evaluation with an error.

mod exec;
mod functions;
mod lex;
mod parse;

use super::{Context, Failure, Out, failed, object, text};
use crate::value::{Repr, Value, quote_go};
use exec::Item;

/// The name OPA gives the template, which a `define` may take over.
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
    // The value is one more copy.
    drop(out);
    Ok(shown.into())
}

/// Whether the value's own text is JSON too, which is how OPA hands it over:
/// a set is not, nor a key that is no string, nor a text with a character
/// JSON escapes otherwise.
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
