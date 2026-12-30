//! Sends the cases to a server and judges its answers.

use crate::case::{Allow, Answer, Area, Case, Folder, Kind, Raw, Request, Step};
use crate::compare::{differences, recorded, without_lacking};
use crate::http::{Connection, Received};
use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;

/// The servers to ask, each as `host:port`.
#[derive(Clone, Debug, Default)]
pub struct Servers {
    /// The server for each folder. The cases of a folder without a server are
    /// skipped.
    pub folders: BTreeMap<Folder, String>,
    /// The servers for `PUT`, `PATCH`, and `DELETE`, if they aren't the ones in
    /// `folders`.
    pub admin: BTreeMap<Folder, String>,
}

#[derive(Clone, Debug)]
pub struct Options {
    /// Every case needs OPA's answer with OPA's wording, whatever its kind.
    /// This is for checking OPA itself.
    pub strict: bool,
    /// Shuffles the cases that don't depend on others.
    pub seed: Option<u64>,
    /// Runs only the cases whose name or area contains this text.
    pub only: Option<String>,
    /// How long to wait for one answer.
    pub patience: Duration,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            strict: false,
            seed: None,
            only: None,
            patience: Duration::from_secs(20),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Every answer equals OPA's.
    Same,
    /// Some answers differ from OPA's, within the limits of the case.
    Allowed,
    /// The server refused the request, as the case allows.
    Refused,
    /// Other answers: every difference in the first step that has any, with the
    /// number of the step.
    Differs(Vec<String>),
    /// There is no server for the case's folder.
    Skipped,
}

#[derive(Clone, Debug)]
pub struct Judged<'a> {
    pub area: &'a str,
    pub case: &'a Case,
    pub outcome: Outcome,
}

impl Judged<'_> {
    /// Returns whether the outcome counts as a failure of the server.
    #[must_use]
    pub fn fails(&self, strict: bool) -> bool {
        match self.outcome {
            Outcome::Same | Outcome::Skipped => false,
            Outcome::Allowed | Outcome::Refused => strict,
            Outcome::Differs(_) => strict || self.case.kind != Kind::Documents,
        }
    }
}

/// Runs the cases once, and returns the outcome of each in the order in which
/// they ran.
#[must_use]
pub fn run<'a>(areas: &'a [Area], servers: &Servers, options: &Options) -> Vec<Judged<'a>> {
    let chosen = order(areas, options);
    let judge = |(area, case): (&'a Area, &'a Case)| Judged {
        area: &area.name,
        case,
        outcome: judge(case, servers, options),
    };
    chosen.into_iter().map(judge).collect()
}

/// Returns the chosen cases. The cases that don't depend on others come first,
/// shuffled if there is a seed. The others follow in the order of the files.
#[must_use]
pub fn order<'a>(areas: &'a [Area], options: &Options) -> Vec<(&'a Area, &'a Case)> {
    let all = areas
        .iter()
        .flat_map(|area| area.cases.iter().map(move |case| (area, case)));
    let chosen = all.filter(|(area, case)| match &options.only {
        Some(text) => area.name.contains(text) || case.name.contains(text),
        None => true,
    });
    let (alone, mut free): (Vec<_>, Vec<_>) = chosen.partition(|(_, case)| case.alone);
    if let Some(mut state) = options.seed {
        for last in (1..free.len()).rev() {
            free.swap(last, below(&mut state, last + 1));
        }
    }
    free.extend(alone);
    free
}

/// Returns a random number below `end`, generated with SplitMix64.
fn below(state: &mut u64, end: usize) -> usize {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^= mixed >> 31;
    usize::try_from(mixed % end as u64).unwrap_or(0)
}

fn judge(case: &Case, servers: &Servers, options: &Options) -> Outcome {
    let Some(mut client) = Client::new(case, servers, options.patience) else {
        return Outcome::Skipped;
    };
    let mut allowed = false;
    for (place, step) in case.steps.iter().enumerate() {
        let (answers, closes) = match client.take(step) {
            Ok(taken) => taken,
            Err(error) => return Outcome::Differs(vec![format!("step {}: {error}", place + 1)]),
        };
        let mut found = Vec::new();
        if step.answers.is_empty() {
            found.push("no recorded answer".to_string());
        }
        // A request that is sent many times has one recorded answer.
        let expected = step.answers.iter().cycle();
        for (expected, got) in expected.zip(&answers) {
            let mut one = differences(expected, got, options.strict);
            if !one.is_empty() && !options.strict {
                // Answers after a refusal may differ because of it, so the case
                // ends here. Answers before the refusal must not differ.
                if found.is_empty() && case.allow == Some(Allow::Refusal) && refuses(got) {
                    return Outcome::Refused;
                }
                let without = without_lacking(expected, got, &case.may_lack);
                let own = case.allow == Some(Allow::Status) && got.status == expected.status;
                if own || differences(&without, got, false).is_empty() {
                    allowed = true;
                    one.clear();
                }
            }
            found.extend(one);
        }
        if let Some(raw) = &step.raw
            && raw.closes != closes
        {
            found.push(match closes {
                None => "it sent more than its answers".into(),
                Some(true) => "it closed the connection".into(),
                Some(false) => "it left the connection open".into(),
            });
        }
        if !found.is_empty() {
            found.dedup();
            let place = place + 1;
            return Outcome::Differs(
                found
                    .into_iter()
                    .map(|f| format!("step {place}: {f}"))
                    .collect(),
            );
        }
    }
    if allowed {
        Outcome::Allowed
    } else {
        Outcome::Same
    }
}

/// Returns whether an answer counts as a refusal of the request: a status from
/// 400 to 499, or 501, with a code and a message.
fn refuses(got: &Received) -> bool {
    let says = |json: &serde_json::Value, name| {
        json.get(name)
            .and_then(|text| text.as_str())
            .is_some_and(|text| !text.is_empty())
    };
    let answer = got.answer(false);
    (matches!(got.status, 400..=499) || got.status == 501)
        && answer
            .json
            .is_some_and(|json| says(&json, "code") && says(&json, "message"))
}

/// Records a server's answers in a case.
///
/// # Errors
/// If the server doesn't answer, or gives different answers to the same
/// request.
pub fn record(case: &mut Case, servers: &Servers, options: &Options) -> Result<(), String> {
    let mut client = Client::new(case, servers, options.patience).ok_or("no server for it")?;
    for place in 0..case.steps.len() {
        let step = &case.steps[place];
        let (answers, closes) = client
            .take(step)
            .map_err(|e| format!("step {}: {e}", place + 1))?;
        let recorded = answers
            .iter()
            .map(|got| recorded(case, got, step.exact_bytes));
        let mut recorded = recorded.collect::<Result<Vec<Answer>, String>>()?;
        if step.raw.is_none() {
            recorded.dedup();
            if recorded.len() != 1 {
                return Err(format!(
                    "step {}: different answers to one request",
                    place + 1
                ));
            }
        }
        let step = &mut case.steps[place];
        step.answers = recorded;
        if let Some(raw) = &mut step.raw {
            if closes.is_none() {
                return Err(format!("step {}: more answers than `methods`", place + 1));
            }
            raw.closes = closes;
        }
    }
    Ok(())
}

/// The connections of one case. Requests to the same address share a
/// connection, except those of `raw` and `at_once`.
struct Client<'a> {
    host: &'a str,
    admin: &'a str,
    patience: Duration,
    open: BTreeMap<&'a str, Connection>,
}

type Taken = (Vec<Received>, Option<bool>);

impl<'a> Client<'a> {
    fn new(case: &Case, servers: &'a Servers, patience: Duration) -> Option<Client<'a>> {
        let host = servers.folders.get(&case.server)?;
        let admin = servers.admin.get(&case.server).unwrap_or(host);
        Some(Client {
            host,
            admin,
            patience,
            open: BTreeMap::new(),
        })
    }

    /// Sends a step's requests and returns the answers. For `raw`, the second
    /// value says whether the server then closed the connection.
    fn take(&mut self, step: &Step) -> Result<Taken, String> {
        match (&step.request, &step.raw) {
            (Some(request), _) => match step.at_once {
                Some(at) => Ok((self.at_once(request, at.connections, at.times)?, None)),
                None => Ok((vec![self.ask(request)?], None)),
            },
            (None, Some(raw)) => self.raw(raw),
            (None, None) => Err("a step without a request".into()),
        }
    }

    fn ask(&mut self, request: &Request) -> Result<Received, String> {
        let host = self.address(request);
        let mut connection = match self.open.remove(host) {
            Some(connection) => connection,
            None => Connection::open(host, self.patience)?,
        };
        let answer = connection.ask(request)?;
        if connection.has_more() {
            return Err("it sent more than its answer".into());
        }
        if !answer.ends {
            self.open.insert(host, connection);
        }
        Ok(answer)
    }

    fn address(&self, request: &Request) -> &'a str {
        let writes = ["PUT", "PATCH", "DELETE"].contains(&request.method.as_str());
        if writes { self.admin } else { self.host }
    }

    fn at_once(
        &self,
        request: &Request,
        connections: usize,
        times: usize,
    ) -> Result<Vec<Received>, String> {
        let host = self.address(request);
        let one = || {
            let mut connection = Connection::open(host, self.patience)?;
            (0..times)
                .map(|_| connection.ask(request))
                .collect::<Result<Vec<_>, String>>()
        };
        thread::scope(|scope| {
            let all: Vec<_> = (0..connections).map(|_| scope.spawn(one)).collect();
            let mut answers = Vec::new();
            for one in all {
                answers.extend(one.join().map_err(|_| "a connection's thread panicked")??);
            }
            Ok(answers)
        })
    }

    fn raw(&self, raw: &Raw) -> Result<Taken, String> {
        let mut connection = Connection::open(self.host, self.patience)?;
        connection.send(&raw.bytes(self.host));
        let answers = raw.methods.iter().map(|method| connection.answer(method));
        let answers = answers.collect::<Result<Vec<_>, String>>()?;
        Ok((answers, connection.closes()))
    }
}
