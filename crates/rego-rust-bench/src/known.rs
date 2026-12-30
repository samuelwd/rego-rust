//! Known differences from OPA, so that a comparison fails only for a new
//! difference.
//!
//! Each function here recognizes one kind of difference by an engine's errors
//! or answer, and some also look at the policy's text. A difference that no
//! such function can tell from a fault is listed in `known.txt`, with the whole
//! text of its policy.

use rego_rust::{LoadError, Value};

/// Policies that were examined by hand, with a line `---` between them.
const LISTED: &str = include_str!("known.txt");

/// Returns whether `known.txt` has this policy, including its query if the
/// difference is in a query.
pub fn listed(text: &str) -> bool {
    LISTED.split("---\n").any(|one| one.trim() == text.trim())
}

/// Returns whether OPA's errors are those for a function call before `in`, as
/// in `some f(x) in xs`: OPA looks for `f` under that name alone, and doesn't
/// find the function. `declares` returns whether the policy has a function of
/// that name. This doesn't check that the policy has such a call.
pub fn call_before_in(errors: &[(String, String)], declares: impl Fn(&str) -> bool) -> bool {
    let unfound = |(code, message): &(String, String)| {
        let name = message.strip_prefix("undefined function ");
        code == "rego_type_error" && name.is_some_and(&declares)
    };
    !errors.is_empty() && errors.iter().all(unfound)
}

/// Returns whether our engine refuses `input` or `data` in a key before `in`,
/// as in `some data.b[input.id] in xs`. If `xs` is under the same root as the
/// reference, rego-rust treats that root as a variable that `some` declares.
/// `message` is our engine's error about the policy `text`.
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

/// Returns whether our engine refuses a variable because an inner body uses it
/// before a later `some` declares it. The inner body belongs to a query or an
/// `every`. `error` is our engine's error about `text`, in which a query may
/// follow the policy as `query: ...`.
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

/// Returns whether our evaluation ended because a number's exponent is larger
/// than our engine supports. The number is in the call or in a string that the
/// call reads.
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
