//! The policies for the speed comparison, each with its data and input. They
//! are made up here and are the same every time. They are also written as
//! files, so that `opa bench` reads the same text as the other engines.

use std::fmt::Write as _;
use std::path::Path;
use std::{fs, io};

pub struct Workload {
    pub name: &'static str,
    pub about: &'static str,
    pub policy: String,
    pub data: String,
    pub input: String,
    /// The expected value of `data.bench.allow`. The `speed` program doesn't
    /// time an engine that gives another value.
    pub allow: bool,
}

/// The rule that every workload evaluates.
pub const RULE: &str = "data.bench.allow";

pub fn all() -> Vec<Workload> {
    vec![team(), list(), rbac(), rules(), prefixes(), scan()]
}

/// Checks of one token. They are timed only when they are named, because
/// regorus has no `io.jwt` functions. The keys were made for this file, and the
/// private keys were deleted.
pub fn tokens() -> Vec<Workload> {
    let one = |name, about, call: String| Workload {
        name,
        about,
        policy: format!("package bench\n\ndefault allow := false\n\nallow if {call}\n"),
        data: "{}".into(),
        input: "{}".into(),
        allow: true,
    };
    vec![
        one(
            "token-hs256",
            "a token signed with a secret",
            format!("io.jwt.verify_hs256(\"{HS256}\", \"{SECRET}\")"),
        ),
        one(
            "token-rs256",
            "a token signed with an RSA key of 2,048 bits",
            format!("io.jwt.verify_rs256(\"{RS256}\", `{RS256_KEY}`)"),
        ),
        one(
            "token-es256",
            "a token signed with a P-256 key",
            format!("io.jwt.verify_es256(\"{ES256}\", `{ES256_KEY}`)"),
        ),
        one(
            "token-decode-verify",
            "the same token, with its claims, checked with a JSON Web Key",
            format!(
                "io.jwt.decode_verify(\"{ES256}\", {{\"cert\": `{ES256_JWK}`, \"alg\": \"ES256\", \"iss\": \"https://issuer.example.com\", \"aud\": \"api\"}})[0]"
            ),
        ),
    ]
}

const SECRET: &str = "a-made-up-secret-of-32-character";
const HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaSIsInN1YiI6InVzZXItNzciLCJleHAiOjQxMDI0NDQ4MDAsInNjb3BlIjoicmVhZCJ9.PGiHPxiyoEd7Lxzt3DWLKYLzupDJ2aTYAIn4fE1ljg4";
const RS256: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaSIsInN1YiI6InVzZXItNzciLCJleHAiOjQxMDI0NDQ4MDAsInNjb3BlIjoicmVhZCJ9.bSSSnVZvIJF4bPSS_4bQnSqJFKQWl0NoUh5lCauqw_89SmJ5AGRiYVzf4FwNHAQIUP238Ohr5GAYkgIppduiDTypd2inpJUJnEWyEslKj2TYNFsa5nxPV3R1jSuWUXRgCMi7MxPeqYKZFCIPx5pYrG4aXqEobQVlEO2KBNTLF7CJ_zHPuZl5AA9qSLxgUG284OATEam2kRtcDPvHt3jwR7s1sGuiGkqbjaOPDgTq-viZt0c-pTWZizUJ-ljqwzkgJBcmjNjmc19CJCChd-A_bdIwTOpm5fxvqhYFrBLFn0_jq-V_hkU_MkzXLlRhtMzpun3OR8l7Deq5UHuTHy_90w";
const RS256_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtzspLUVAXye4iRCTpVqt
nc2HcFiCkLadEoEeePNcSk16PeYoG1n47u3Tzv8oRkjmNeEo72J571yemThtw7lS
kEJqSulSVLol8dyrGWddvdytqlXR1rMj0SvUF6QlW5dnANhUCABcPY+MC97FseuA
46ec/dthBvRoMYTDwdRv9ESQa31wgf9MsoBc2h3A0RCkYQteyYmkwhX0fRL3+e2N
feGbmVlyQuIlYlLprS94RJcYInhUP+/3Xlf6QBwAz6/KZlZlOpcWwWV06COySZuD
xNR/uY4kD3AG8/FPalHAxoDflr7mNvXeFWu16r1eoZor4k6or/O/9IVIKIA/yuGi
YwIDAQAB
-----END PUBLIC KEY-----
";
const ES256: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaSIsInN1YiI6InVzZXItNzciLCJleHAiOjQxMDI0NDQ4MDAsInNjb3BlIjoicmVhZCJ9.aEFkT2ilVQAwkSIcDkz-3mGRHscIOdv9zqjh6nloGwHSvmvEcsAmLqumO8tna723Mazmf-V3Y16Z2MmkbIfqjw";
const ES256_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI7tdRP2JUegI4wJiUjtJvD3Vlan1
ERXrtzSIBZZadLypvT02JwhXwDKV1aj3eDpUVj6XGzrWkvFiYLeDlGO3OQ==
-----END PUBLIC KEY-----
";
const ES256_JWK: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"I7tdRP2JUegI4wJiUjtJvD3Vlan1ERXrtzSIBZZadLw","y":"qb09NicIV8AyldWo93g6VFY-lxs61pLxYmC3g5Rjtzk"}]}"#;

const TEAM: &str = r#"package bench

default allow := false

allow if {
	input.action == "read"
	not input.resource.archived
	input.user.id in data.teams[input.resource.team].members
}

allow if {
	input.user.role == "admin"
	input.resource.org == input.user.org
}
"#;

fn team() -> Workload {
    let mut data = String::from("{\"teams\": {");
    for team in 0..20 {
        let members: Vec<String> = (0..10)
            .map(|m| format!("\"user-{}\"", team * 10 + m))
            .collect();
        let comma = if team == 0 { "" } else { "," };
        let _ = write!(
            data,
            "{comma}\"team-{team}\": {{\"members\": [{}]}}",
            members.join(",")
        );
    }
    data += "}}";
    Workload {
        name: "team",
        about: "a small allow or deny by team membership, and the answer is allow",
        policy: TEAM.into(),
        data,
        input: r#"{"user": {"id": "user-77", "role": "member", "org": "o1"}, "action": "read", "resource": {"id": "doc-9", "team": "team-7", "org": "o1"}}"#.into(),
        allow: true,
    }
}

/// The requested group is as long as the other groups and starts with the same
/// characters, so no engine can tell them apart by length.
const LIST: &str = r#"package bench

default allow := false

allow if {
	some group in input.groups
	group == "group-admin"
}
"#;

fn list() -> Workload {
    let groups: Vec<String> = (0..10_000).map(|g| format!("\"group-{g:05}\"")).collect();
    Workload {
        name: "list",
        about: "an input that lists 10,000 groups, none of them the one asked for",
        policy: LIST.into(),
        data: "{}".into(),
        input: format!("{{\"groups\": [{}]}}", groups.join(",")),
        allow: false,
    }
}

const RBAC: &str = r#"package bench

default allow := false

allow if {
	some binding in data.bindings
	binding.user == input.user
	some grant in data.roles[binding.role].grants
	grant.action == input.action
	grant.resource == input.resource
}
"#;

fn rbac() -> Workload {
    let mut data = String::from("{\"roles\": {");
    for role in 0..1000 {
        let comma = if role == 0 { "" } else { "," };
        let grants: Vec<String> = ["read", "write", "list", "delete", "share"]
            .iter()
            .map(|action| format!(r#"{{"action": "{action}", "resource": "res-{role}"}}"#))
            .collect();
        let _ = write!(
            data,
            "{comma}\"role-{role}\": {{\"grants\": [{}]}}",
            grants.join(",")
        );
    }
    data += "}, \"bindings\": [";
    for binding in 0..10_000 {
        let comma = if binding == 0 { "" } else { "," };
        let (user, role) = (binding % 2500, binding * 7 % 1000);
        let _ = write!(
            data,
            "{comma}{{\"user\": \"user-{user}\", \"role\": \"role-{role}\"}}"
        );
    }
    data += "]}";
    // User 2499 has four bindings. The second one, in the middle of the list,
    // is the first with role 993.
    Workload {
        name: "rbac",
        about: "a role check over 1,000 roles and a list of 10,000 bindings, the 5,000th of which allows",
        policy: RBAC.into(),
        data,
        input: r#"{"user": "user-2499", "action": "share", "resource": "res-993"}"#.into(),
        allow: true,
    }
}

fn rules() -> Workload {
    let mut policy = String::from("package bench\n\ndefault allow := false\n");
    for rule in 0..1000 {
        let _ = write!(
            policy,
            "\nallow if {{\n\tinput.action == \"action-{rule}\"\n\tinput.resource.kind == \"kind-{}\"\n\tinput.user.level >= {}\n}}\n",
            rule % 50,
            rule % 5,
        );
    }
    Workload {
        name: "rules",
        about: "1,000 small rules, one of which applies",
        policy,
        data: "{}".into(),
        input: r#"{"user": {"id": "u1", "level": 9}, "action": "action-777", "resource": {"kind": "kind-27"}}"#.into(),
        allow: true,
    }
}

/// Returns a workload of 1,000 rules, each with a condition on the input's text
/// that isn't `==`.
fn conditions(name: &'static str, about: &'static str, condition: &str, action: &str) -> Workload {
    let mut policy = String::from("package bench\n\ndefault allow := false\n");
    for rule in 0..1000 {
        let condition = condition.replace("RULE", &rule.to_string());
        let _ = write!(
            policy,
            "\nallow if {{\n\t{condition}\n\tinput.user.level >= {}\n}}\n",
            rule % 5,
        );
    }
    Workload {
        name,
        about,
        policy,
        data: "{}".into(),
        input: format!(r#"{{"user": {{"id": "u1", "level": 9}}, "action": "{action}"}}"#),
        allow: true,
    }
}

/// The rule indexes of OPA and our engine both support `startswith`.
fn prefixes() -> Workload {
    conditions(
        "prefixes",
        "1,000 small rules, one of which applies by how the input's action starts",
        "startswith(input.action, \"action-RULE:\")",
        "action-777:read",
    )
}

/// OPA's trace shows no index for `contains`: OPA evaluates every rule up to
/// the one that applies. Our engine searches for all strings at once.
fn scan() -> Workload {
    conditions(
        "scan",
        "1,000 small rules, one of which applies by a text within the input's action",
        "contains(input.action, \":action-RULE:\")",
        "read:action-777:x",
    )
}

/// Writes the files of every workload to a folder of its own below `dir`.
///
/// # Errors
/// If a file can't be written.
pub fn write(dir: &Path) -> io::Result<()> {
    for workload in all().into_iter().chain(tokens()) {
        let own = dir.join(workload.name);
        fs::create_dir_all(&own)?;
        fs::write(own.join("policy.rego"), &workload.policy)?;
        fs::write(own.join("data.json"), &workload.data)?;
        fs::write(own.join("input.json"), &workload.input)?;
    }
    Ok(())
}
