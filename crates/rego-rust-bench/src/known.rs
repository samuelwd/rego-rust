//! Differences from OPA that are known, so that a comparison fails only for a
//! new one.
//!
//! Each function here looks for one kind in what the two engines said, not in
//! the look of the policy alone. What no such rule can tell from a fault stands
//! in `known.txt`, with its whole text.

use rego_rust::{LoadError, Value};

/// Policies that were looked into by hand, with a line `---` between them.
const LISTED: &str = include_str!("known.txt");

/// Whether `known.txt` has this policy, with its query if it is about one.
pub fn listed(text: &str) -> bool {
    LISTED.split("---\n").any(|one| one.trim() == text.trim())
}

/// A call before `in`: OPA looks for the function `f` in `some f(x) in xs`
/// under that name alone, and finds none. `declares` tells whether the policy
/// has a function.
pub fn call_before_in(errors: &[(String, String)], declares: impl Fn(&str) -> bool) -> bool {
    let unfound = |(code, message): &(String, String)| {
        let name = message.strip_prefix("undefined function ");
        code == "rego_type_error" && name.is_some_and(&declares)
    };
    !errors.is_empty() && errors.iter().all(unfound)
}

/// `input` or `data` in a key before `in`, as in `some data.b[input.id] in xs`:
/// rego-rust takes it for a variable that `some` declares, if `xs` is under the
/// same root as the reference. `message` is that of our
/// refusal, about `text`.
pub fn root_before_in(message: &str, text: &str) -> bool {
    let shadowed = ["var input ", "var data "]
        .iter()
        .any(|start| message.starts_with(start))
        || message == "with keyword target must be input, data or a function";
    let in_key = |rest: &str| {
        let line = rest.lines().next().unwrap_or("");
        line.split_once(" in ")
            .is_some_and(|(before, _)| ["[input", "[data"].iter().any(|root| before.contains(root)))
    };
    shadowed && text.split("some ").skip(1).any(in_key)
}

/// A variable that an inner body of a query or of an `every` uses, and that a
/// `some` declares only after that body: `error` is ours, about `text`, which
/// has a query after its policy as `query: ...`.
pub fn declared_after(error: &LoadError, text: &str) -> bool {
    let name = error.message.strip_prefix("var ");
    let Some(name) = name.and_then(|rest| rest.strip_suffix(" is unsafe")) else {
        return false;
    };
    let text = match text.rsplit_once("query: ") {
        Some((_, query)) if &*error.location.file == "query" => query,
        _ => text,
    };
    let row = usize::try_from(error.location.row).unwrap_or(0);
    let col = usize::try_from(error.location.col).unwrap_or(0);
    let line = text.lines().nth(row.saturating_sub(1)).unwrap_or("");
    let Some(rest) = line.get(col.saturating_sub(1)..) else {
        return false;
    };
    let mut depth = 0;
    for (at, sign) in rest.char_indices() {
        match sign {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            's' if depth < 0 => {
                let declared = rest[at..].strip_prefix("some ").map(|names| {
                    let end = names.find([';', '}']).unwrap_or(names.len());
                    let names = names[..end].split(" in ").next().unwrap_or("");
                    names.split(',').any(|one| one.trim() == name)
                });
                if declared == Some(true) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// A number whose exponent is past what this engine holds, in the call or in a
/// text that it reads: the evaluation ends with an error.
pub fn extreme_exponent(call: &str, ours: Option<&Value>) -> bool {
    let long = |part: &str| {
        let digits = part.trim_start_matches(['+', '-']).bytes();
        digits.take_while(u8::is_ascii_digit).count() > 9
    };
    let ended = ours
        .and_then(Value::as_str)
        .is_some_and(|text| text == "ends with size_exceeded: a number's exponent is too large");
    ended && call.split(['e', 'E']).skip(1).any(long)
}
