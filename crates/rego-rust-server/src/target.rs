//! Parses the target of a request: its route, the names in its path, and its query
//! parameters.

use hyper::StatusCode;

use crate::answer::{Answer, INVALID, Refused};
use rego_rust::Value;

/// The routes of the server. The paths of data don't include `v1/data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Route {
    /// `/`
    Default,
    Data(Vec<String>),
    /// `/v0/data`
    OldData(Vec<String>),
    Query,
    /// The paths that the crate `authzen-rust` answers.
    Authzen,
    /// `/v1/policies`
    Policies,
    /// `/v1/policies/<id>`. An ID can contain slashes.
    Policy(String),
    Health,
    HealthRule(String),
    Metrics,
    Reload,
    /// A path of OPA's API that this server doesn't support, and the methods that OPA
    /// allows there.
    LeftOut(String, &'static str),
}

/// Splits a path into its names, and decodes their percent-encoding.
pub(crate) fn names(path: &str) -> Result<Vec<String>, Answer> {
    let invalid = |message: &str| Refused::invalid(message).answer();
    let raw: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    let names = raw.iter().map(|name| {
        let bytes = decoded(name, false)
            .ok_or_else(|| invalid("the path has a broken percent-encoding"))?;
        let name =
            String::from_utf8(bytes).map_err(|_| invalid("a name in the path isn't UTF-8"))?;
        if name.contains('\0') {
            Err(invalid("a name in the path has a zero byte"))
        } else {
            Ok(name)
        }
    });
    let names = names.collect::<Result<Vec<_>, _>>()?;
    // OPA redirects a path that has an empty name, `.`, or `..` to its normalized form.
    // This server refuses the path instead: a response for the normalized path could be
    // mistaken for a decision about the path that was requested.
    let is_bad = |(at, name): (usize, &&str)| {
        matches!(*name, "." | "..") || name.is_empty() && !(at == 0 && raw.len() == 1)
    };
    if raw.iter().enumerate().any(is_bad) {
        let mut clean: Vec<&str> = Vec::new();
        for name in &names {
            match name.as_str() {
                "" | "." => {}
                ".." => drop(clean.pop()),
                name => clean.push(name),
            }
        }
        let clean: Vec<String> = clean.into_iter().map(str::to_owned).collect();
        return Err(match Route::of(&clean) {
            Ok(_) => invalid(
                "a path can't end with a slash or have an empty name, a dot, or two dots in it",
            ),
            Err(answer) => answer,
        });
    }
    Ok(names)
}

/// Splits names at the slashes that they contain.
pub(crate) fn split(names: &[String]) -> Vec<String> {
    let parts = names.iter().flat_map(|name| name.split('/'));
    parts.map(str::to_owned).collect()
}

impl Route {
    pub fn of(names: &[String]) -> Result<Route, Answer> {
        let texts: Vec<&str> = names.iter().map(String::as_str).collect();
        let below = |count: usize| names[count..].to_vec();
        Ok(match texts.as_slice() {
            [] | [""] => Route::Default,
            ["v1", "data", ..] => Route::Data(below(2)),
            ["v0", "data", ..] => Route::OldData(below(2)),
            ["v1", "query"] => Route::Query,
            ["access", "v1", ..] | [".well-known", "authzen-configuration", ..] => Route::Authzen,
            ["health"] => Route::Health,
            ["health", rule] => Route::HealthRule((*rule).to_owned()),
            ["metrics"] => Route::Metrics,
            ["reload"] => Route::Reload,
            ["v1", "policies"] => Route::Policies,
            ["v1", "policies", id @ ..] => Route::Policy(id.join("/")),
            ["v1", "compile", ..] => Route::LeftOut("/v1/compile".into(), "POST"),
            ["v1", part @ ("config" | "status")] => Route::LeftOut(format!("/v1/{part}"), "GET"),
            _ => return Err(not_found()),
        })
    }
}

pub(crate) fn not_found() -> Answer {
    Refused::new(
        StatusCode::NOT_FOUND,
        INVALID,
        "There's nothing at this path",
    )
    .answer()
}

/// Decodes percent-encoding. Returns `None` if it's invalid.
fn decoded(text: &str, plus_is_space: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            b'+' if plus_is_space => b' ',
            byte => byte,
        });
    }
    Some(out)
}

/// Converts bytes to text. As in OPA, each byte that isn't valid UTF-8 becomes U+FFFD.
pub(crate) fn text_of(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut text = String::with_capacity(error.as_bytes().len());
            for chunk in error.as_bytes().utf8_chunks() {
                text.push_str(chunk.valid());
                chunk.invalid().iter().for_each(|_| text.push('\u{fffd}'));
            }
            text
        }
    }
}

/// The parameters of a query string, in their original order. Parameters that can't be
/// decoded are left out.
#[derive(Debug, Default)]
pub(crate) struct Parameters(Vec<(String, String)>);

impl Parameters {
    pub fn read(query: Option<&str>) -> Self {
        let parts = query
            .unwrap_or_default()
            .split('&')
            .filter(|part| !part.is_empty() && !part.contains(';'));
        let read = |part: &str| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            Some((
                text_of(decoded(name, true)?),
                text_of(decoded(value, true)?),
            ))
        };
        Parameters(parts.filter_map(read).collect())
    }

    /// Returns the last value of a parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(own, _)| own == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns the value of a parameter that may occur only once. Otherwise the policy
    /// that authorizes requests could check one value while the server uses another.
    pub fn one(&self, name: &str) -> Result<Option<&str>, Refused> {
        let mut values = self.0.iter().filter(|(own, _)| own == name);
        let value = values.next().map(|(_, value)| value.as_str());
        match values.next() {
            None => Ok(value),
            Some(_) => Err(Refused::invalid(format!(
                "the parameter {name} is there twice"
            ))),
        }
    }

    /// Returns whether a parameter is present without a value, or with the value `true`,
    /// ignoring case. If the parameter is repeated, its last value counts.
    pub fn is_on(&self, name: &str) -> bool {
        self.get(name)
            .is_some_and(|value| value.is_empty() || value.eq_ignore_ascii_case("true"))
    }

    /// Returns all parameters, each with the list of its values, for the input of
    /// `system.authz`.
    pub fn value(&self) -> Value {
        lists(
            self.0
                .iter()
                .map(|(name, value)| (name.clone(), value.clone())),
        )
    }
}

/// Groups values by name, into an object with a list for each name.
pub(crate) fn lists(all: impl Iterator<Item = (String, String)>) -> Value {
    let mut lists = std::collections::BTreeMap::<String, Vec<Value>>::new();
    for (name, value) in all {
        lists.entry(name).or_default().push(value.into());
    }
    Value::object(
        lists
            .into_iter()
            .map(|(name, values)| (name.into(), Value::array(values)))
            .collect(),
    )
}

/// Parses a name in a path as an integer. Leading zeros and a plus sign aren't accepted,
/// so each integer has only one spelling. `system.authz` sees the text of the path, so
/// `7` and `007` must not lead to the same value.
pub(crate) fn integer(name: &str) -> Option<i64> {
    let digits = name.strip_prefix('-').unwrap_or(name);
    let is_plain =
        name == "0" || digits.bytes().all(|byte| byte.is_ascii_digit()) && !digits.starts_with('0');
    is_plain.then(|| name.parse().ok()).flatten()
}

/// Parses a name in a path as an array index.
pub(crate) fn place(name: &str) -> Option<usize> {
    usize::try_from(integer(name)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_integer_has_one_spelling() {
        assert_eq!(integer("0"), Some(0));
        assert_eq!(integer("70"), Some(70));
        assert_eq!(integer("-7"), Some(-7));
        assert_eq!(place("-7"), None);
        for text in [
            "",
            "-",
            "+",
            "+7",
            "007",
            "00",
            "-0",
            "-07",
            " 7",
            "7 ",
            "7.0",
            "1e1",
            "\u{0667}",
            "99999999999999999999",
        ] {
            assert_eq!(integer(text), None, "{text}");
        }
    }

    fn route(path: &str) -> Result<Route, u16> {
        names(path)
            .and_then(|names| Route::of(&names))
            .map_err(|answer| answer.status().as_u16())
    }

    #[test]
    fn a_path_names_one_route() {
        let data = |names: &[&str]| {
            Ok(Route::Data(
                names.iter().map(|name| (*name).to_owned()).collect(),
            ))
        };
        assert_eq!(route("/"), Ok(Route::Default));
        assert_eq!(route("/v1/data"), data(&[]));
        assert_eq!(
            route("/v1/data/a%2Fb/c+d/%C3%A9"),
            data(&["a/b", "c+d", "é"])
        );
        assert_eq!(route("/v1/query"), Ok(Route::Query));
        assert_eq!(route("/health/live"), Ok(Route::HealthRule("live".into())));
        for (path, status) in [
            ("/v1/data/", 400),
            ("/v1//data", 400),
            ("//v1/data", 400),
            ("/v1/data/../query", 400),
            ("/v1/data/./a", 400),
            ("/v1/data/a/..", 400),
            ("//", 400),
            ("/unknown/", 404),
            ("/v1%2Fdata/a", 404),
            ("/V1/data", 404),
            ("/v1/database", 404),
            ("/v1", 404),
            ("/v1/data/%", 400),
            ("/v1/data/%2", 400),
            ("/v1/data/%zz", 400),
            ("/v1/data/%FF", 400),
            ("/v1/data/%00", 400),
        ] {
            assert_eq!(route(path), Err(status), "{path}");
        }
    }

    #[test]
    fn parameters_are_read_as_opa_does() {
        let read = |query| Parameters::read(Some(query));
        for on in [
            "pretty",
            "pretty=",
            "pretty=true",
            "pretty=TRUE",
            "a&pretty",
            "pretty=1&pretty",
            "%70retty",
        ] {
            assert!(read(on).is_on("pretty"), "{on}");
        }
        for off in [
            "",
            "pretty=1",
            "pretty=yes",
            "Pretty",
            "pretty&pretty=false",
            "pretty=%zz",
            "pretty;a",
        ] {
            assert!(!read(off).is_on("pretty"), "{off}");
        }
        assert_eq!(
            read("q=a+b%2B&q=c%20%FF%FE").get("q"),
            Some("c \u{fffd}\u{fffd}")
        );
        assert_eq!(read("q=a+b%2B").get("q"), Some("a b+"));
        assert!(Parameters::read(None).get("q").is_none());
    }
}
