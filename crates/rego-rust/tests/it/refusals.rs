//! Tests which policies are refused when they are loaded, and with which error.

use crate::refusal;
use rego_rust::Engine;

#[test]
fn a_built_in_this_engine_lacks() {
    let refused =
        refusal("p := http.send({\"method\": \"GET\", \"url\": \"https://example.com\"})");
    assert!(
        refused.contains("unsupported") && refused.contains("http.send"),
        "{refused}"
    );
    for name in ["any([true])", "net.lookup_ip_addr(\"a\")", "opa.runtime()"] {
        let refused = refusal(&format!("p := {name}"));
        let short = name.split('(').next().expect("a name");
        assert!(
            refused.contains("unsupported") && refused.contains(short),
            "{refused}"
        );
    }
}

/// `scripts/check-features.sh` runs this test, in a build without the default
/// features. Builds with any of the features below leave it out.
#[cfg(not(any(
    feature = "digests",
    feature = "fips",
    feature = "fips-aws-lc",
    feature = "graphql",
    feature = "json-schema"
)))]
#[test]
fn a_built_in_whose_feature_is_off() {
    for (name, feature) in [
        ("io.jwt.decode", "crypto"),
        ("io.jwt.decode_verify", "crypto"),
        ("crypto.x509.parse_certificates", "crypto"),
        ("crypto.parse_private_keys", "crypto"),
        ("providers.aws.sign_req", "crypto"),
        ("crypto.md5", "digests"),
        ("crypto.sha1", "digests"),
        ("crypto.sha256", "digests"),
        ("crypto.hmac.md5", "digests"),
        ("crypto.hmac.equal", "digests"),
        ("graphql.is_valid", "graphql"),
        ("json.match_schema", "json-schema"),
        ("json.verify_schema", "json-schema"),
    ] {
        let refused = refusal(&format!("p := {name}(\"a\")"));
        assert!(
            refused.contains("unsupported") && refused.contains(name) && refused.contains(feature),
            "{refused}"
        );
    }
}

/// MD5 is also refused inside a `not` and in a query. The other `crypto.*`
/// functions aren't.
#[cfg(any(feature = "fips", feature = "fips-aws-lc"))]
#[test]
fn md5_in_fips_mode() {
    let engine = Engine::load(&[("t.rego", "package t")]).expect("the policy loads");
    for call in ["crypto.md5(\"a\")", "crypto.hmac.md5(\"a\", \"b\")"] {
        let name = call.split('(').next().expect("a name");
        let query = engine.query(&format!("x := {call}"));
        for refused in [
            refusal(&format!("p := {call}")),
            refusal(&format!("p if not {call}")),
            query.expect_err("the query is refused").to_string(),
        ] {
            assert!(refused.contains("unsupported"), "{refused}");
            assert!(refused.contains(name), "{refused}");
            assert!(refused.contains("FIPS mode has no MD5"), "{refused}");
        }
    }
    let policy = "package t\np := crypto.sha1(\"a\")\nq := crypto.hmac.sha1(\"a\", \"b\")";
    assert!(Engine::load(&[("t.rego", policy)]).is_ok());
}

#[test]
fn a_function_nobody_defines() {
    assert!(refusal("p := nope(1)").contains("undefined function nope"));
    assert!(refusal("f(x) := x\np := f(1, 2, 3)").contains("rego_type_error"));
}

#[test]
fn a_variable_with_no_value() {
    assert!(refusal("p := x").contains("var x is unsafe"));
    assert!(refusal("p if not input.xs[x]").contains("var x is unsafe"));
    assert!(refusal("p if { y > 1; y = z }").contains("rego_unsafe_var_error"));
}

#[test]
fn an_assignment_gives_its_right_side_no_value() {
    for body in [
        "u := usr; u = \"root\"",
        "u := usr; \"root\" = u",
        "[u, r] := [usr, input.s]; u = \"root\"",
        "u := {\"n\": usr}; u = {\"n\": \"root\"}",
        "some x in [\"root\"]; u := usr; u = x",
        "u := usr with input as 1; u = \"root\"",
        "every x in [1] { u := usr; u = x }",
        "u := f(usr); u = 1",
        "u := [x | x := usr]; u = [1]",
    ] {
        let refused = refusal(&format!("p if {{ {body} }}\nf(x) := x"));
        assert!(
            refused.contains("rego_unsafe_var_error: var usr is unsafe"),
            "{body}: {refused}"
        );
    }
    // Another statement can give `usr` its value, before or after the one that
    // reads `usr`.
    let given = "p := u if { u := [usr, i]; usr = i; i = 2 }";
    assert_eq!(crate::p(given), "[2, 2]");
    assert_eq!(crate::p("p := u if { u := usr; usr = u; u = 3 }"), "3");
}

#[test]
fn a_function_named_without_its_call() {
    for body in [
        "f",
        "data.t.f",
        "data.t[\"f\"]",
        "lib.f",
        "f.a",
        "data.t.f[input.x]",
        "not f",
        "[f]",
        "f != false",
        "f(f)",
        "input[f]",
        "x := f; x",
        "x := [y | y := f]",
        "every x in [1] { x == 1; f }",
        "input.x with input.x as f",
        "input.x with input.x as {\"a\": f}",
        "f(1) with f as [f]",
        "data.r with data.r as f",
        "g with g as f",
    ] {
        let refused = refusal(&format!(
            "import data.t as lib\np if {{ {body} }}\nf(x) := x\ng := 5"
        ));
        let why = ["rego_type_error: function data.t.f used as reference, not called"];
        assert!(
            why.iter().any(|why| refused.contains(why)),
            "{body}: {refused}"
        );
    }
    // The name of a function is allowed where it replaces another function.
    let replaced = "f(x) := [x]\np := [a, b] if { a := count([1]) with count as f; \
        b := f([1, 2]) with data.t.f as count }";
    assert_eq!(crate::p(replaced), "[[[1]], 2]");
}

#[test]
fn a_document_below_a_function() {
    let below = |rule: &str| refusal(&format!("f(x) := x\n{rule}"));
    for rule in ["f.g := 1", "f.g(y) := y", "f.g[y] := 1 if some y in [1]"] {
        assert!(below(rule).contains("rego_type_error: function data.t.f conflicts"));
    }
    let beside = refusal("u.f(x) := x\nu[k] := v if some k, v in [1]");
    assert!(beside.contains("function data.t.u.f conflicts with the rule above"));
    let refused = below("p if { f(1) with data.t.f.x as 2 }");
    assert!(refused.contains("cannot partially replace"), "{refused}");
}

/// OPA 1.22.2 refuses each of these policies too.
#[track_caller]
fn all_refused(why: &str, policies: &[&str]) {
    for policy in policies {
        let refused = refusal(policy);
        assert!(refused.contains(why), "{policy}: {refused}");
    }
}

#[test]
fn sides_of_an_equation_that_give_each_other_nothing() {
    all_refused(
        "rego_unsafe_var_error",
        &[
            "p if [x, y] = [1]",
            "p if [x] = {\"a\": 1}",
            "p if [x] = 1",
            "p if [[x], 1] = [1, 1]",
            "p if [x] = {1}",
            "p if {\"x\": x, \"y\": 1} = {\"x\": y}",
            "p if {\"a\": x} = {\"a\": y | y = 1}",
            "p if { [u] := [usr, 1]; u = 1 }",
        ],
    );
    assert_eq!(
        crate::p("p := x if [[x], {\"a\": 2}] = [[1], {\"a\": 2}]"),
        "1"
    );
    assert_eq!(
        crate::p_with("p if { x = 1; [x] = input.a }", r#"{"a": [1, 2]}"#),
        "undefined"
    );
}

#[test]
fn a_built_in_whose_name_something_else_has() {
    all_refused(
        "undefined function",
        &[
            "startswith := false\np if startswith(\"a\", \"a\")",
            "p if { upper := \"b\"; upper(\"a\") }",
            "p if { upper = \"b\"; upper(\"a\") }",
            "f(count) := count(count)",
            "p if every upper in [1] { upper == 1; upper(\"a\") }",
            "import input.startswith\np if startswith(\"a\", \"a\")",
            "io.other := 1\np if io.jwt.decode(\"a.b.c\")",
            "lt := 1\np if 1 < 2",
            "equal := 1\np if 1 == 1",
            "eq := 1\np if input.x = 1",
            "assign := 1\np if x := 1",
            "internal := 1\np if 1 in [1]",
            "print := 5\np if print(\"a\")",
        ],
    );
    all_refused(
        "var count referenced above",
        &[
            "p if { count := count([1]); count > 0 }",
            "p if { count([1]); count := 1 }",
        ],
    );
    // A function of the policy replaces the built-in function with that name.
    assert_eq!(
        crate::p("print(x) := false\np if print(\"a\")"),
        "undefined"
    );
    assert_eq!(crate::p("plus(x, y) := 100\np := 1 + 1"), "100");
}

#[test]
fn texts_with_parts_that_may_have_several_values() {
    let undeclared = [
        "p := $\"{input.xs[_]}\"",
        "p := $\"{input.xs[i]}\"",
        "p := [x | x := $\"{input.xs[_]}\"]",
    ];
    all_refused("is undeclared", &undeclared);
    all_refused("walk", &["p := $\"{walk([1])}\""]);
    let within = "p := $\"{[x | x := [1, 2][_]]} {i}\" if some i in [3]";
    assert_eq!(crate::p(within), "\"[1, 2] 3\"");
}

#[test]
fn imports_with_the_same_name() {
    all_refused(
        "import must not shadow",
        &[
            "import rego.v1\nimport rego.v1",
            "import future.keywords.in\nimport future.keywords.in",
            "import future.keywords\nimport data.keywords",
            "import data.a\nimport input.a",
        ],
    );
    let named = ["import rego.v1 as x", "import future.keywords as x"];
    all_refused("imports cannot be aliased", &named);
}

#[test]
fn names_declared_again_by_a_pattern() {
    all_refused(
        "assigned before",
        &["p if { some [input.xs[j], y] in input.ys[j]; y }"],
    );
    all_refused(
        "args must not shadow",
        &["f([input]) := 1", "f({\"a\": data}) := 1"],
    );
    all_refused(
        "variables must not shadow",
        &["p if every input in [1] { input == 1 }"],
    );
    all_refused(
        "rego_compile_error: var k",
        &[
            "p if { k := 0; some input.xs[k] in input.ys }",
            "p if { some k; some input.xs[k] in input.ys; k = 1 }",
        ],
    );
    all_refused(
        "arg k redeclared",
        &["f(k) if some input.xs[k] in input.ys"],
    );
}

#[test]
fn what_a_comprehension_reads_from_its_own_statement() {
    all_refused(
        "rego_unsafe_var_error",
        &[
            "p := z if { [x, y] = [1, [z | z := x]]; z := y }",
            "p := y if { [x, y] = [1, [z | z := x]]; x = 1 }",
            "p := y if { [x, y] = [{\"a\": 5}, x.a] }",
            "p if null < [input.g[x], [x | true]]",
            "p if { [z, x] = [z | true]; z = null }",
            "p if { [z, _] = [z | true]; z = null }",
            "p if { [[{\"b\", z}, x], y] = [[z | some x in [1]], 1]; z = null }",
            "p if { {\"a\": z, \"b\": x} = {\"a\": 1, \"b\": [z | true]}; z = 1 }",
            "f(a) := a\np if { z = [1]; f([1 | w = z], z) }",
            "p if { some [x, z] in [[1, 1]]; count([z | true], z) }",
            // The key of a `some … in` is declared after it was read.
            "p if { z := [y | true]; some input.l[y] in input.l; z == [0] }",
            "p := [1 | some z in [y | true]; some input.l[y] in input.l]",
            "p if { every x in [1 | every y in [1] { y == x }] { x } }\nx := 1",
            // OPA refuses this one too, although `x` has a value.
            "p if { x := \"a\"; input.g[x] == [x | true] }",
            // The `w` in the domain is the new variable, unless `w` was
            // declared before.
            "p if { w = [1]; every w in w { w == 1 } }",
            "w := [1]\np if every w in w { w == 1 }",
            "p if { every y in data.d[w] { w := y }; z = w }",
            "p if every y in data.d[w] { w := y; w }",
            "p if every y in data.d[w] { some w in [y]; w }",
        ],
    );
    for (policy, want) in [
        ("p := y if { x = 1; [x, y] = [1, [z | z := x]] }", "[1]"),
        ("p if { [x, [z | z := x]] = [1, [1]]; x = 1 }", "true"),
        ("p if { x := \"a\"; not input.g[x] == [x | true] }", "true"),
        ("p if { [z] = [1 | z]; z = 1 }", "true"),
        (
            "f(a) := [1, 1]\np if { z = 1; f([z | true], [z, _]) }",
            "true",
        ),
        (
            "p if { [z, x] = [y | y = z; w = 1]; z = 1; w = 1 }",
            "undefined",
        ),
        ("p if { w := [1]; every w in w { w == 1 } }", "true"),
        ("p if { w := [1]; every y in w { w := y; w } }", "true"),
        ("f(w) if every w in w { w == 1 }\np if f([1])", "true"),
        // An inner `x` that is declared later may read the outer one.
        ("p := y if { x := 2; y := [x | x := 2 * x] }", "[4]"),
        ("p := [1 | y > 0; [1 | y > 0; y := 1]] if { y := 1 }", "[1]"),
        (
            "p := [1 | w := [k | some data.t.l[k] in data.t.l]; w == [0, 1]; some data.t.l[k] in data.t.l]\nl := [0, 1]",
            "[1, 1]",
        ),
        ("f(x) := y if { y := [x | x := x + 1] }\np := f(2)", "[3]"),
        (
            "p := [[x, [x | x := x + 1]] | true] if { x := 2 }",
            "[[2, [3]]]",
        ),
    ] {
        assert_eq!(crate::p(policy), want, "{policy}");
    }
    all_refused(
        "referenced above",
        &[
            "x := 1\np := y if { y := [x | x := x + 1] }",
            "p if { z := [w | w := w]; w = 1; z == [1] }",
            // The head of a rule is evaluated separately from its body.
            "p := [w | w := w] if { w := 1 }",
            "p := [1 | [1 | y > 0; y := 1]] if { y := 1 }",
            "p if { [1 | [1 | y = 1; y := 1]]; y = 1 }",
            "p contains [w, [w | w := w]] if { w = 1 }",
            "f(w) := [w | w := w + 1]\np := f(1)",
        ],
    );
}

#[test]
fn what_with_may_not_replace() {
    all_refused(
        "with keyword cannot replace",
        &[
            "p if { true with rego.metadata.chain as [] }",
            "p if { true with rego.metadata.rule as {} }",
            "p if { true with internal.member_2 as true }",
        ],
    );
}

#[test]
fn rules_that_depend_on_themselves() {
    assert!(refusal("p if q\nq if p").contains("rego_recursion_error"));
    assert!(refusal("f(x) := f(x - 1)").contains("rego_recursion_error"));
    // The key is only known during the evaluation.
    assert!(refusal("p if data.t[input.name]").contains("rego_recursion_error"));
}

#[test]
fn rules_that_cannot_share_a_name() {
    assert!(refusal("p := 1\np contains 2").contains("conflicting rules"));
    assert!(refusal("default p := 1\ndefault p := 2").contains("multiple default rules"));
    assert!(refusal("p.a := 1\np := 2").contains("conflict"));
    // This also applies below a variable, whatever name each rule uses for it.
    all_refused(
        "conflicting rules",
        &[
            "u[k] contains 1 if some k in [1]\nu[k] := 1 if some k in [1]",
            "u[k] contains 1 if some k in [1]\nu[j] := 1 if some j in [1]",
            "u[k] contains 1 if some k in [1]\nu[k][2] := 1 if some k in [1]",
            "u[k].a contains 1 if some k in [1]\nu[k].a := 1 if some k in [1]",
        ],
    );
    let refused = refusal("f() contains 1");
    assert!(refused.contains("rego_parse_error"), "{refused}");
}

#[test]
fn text_that_is_no_policy() {
    for text in [
        "p :=", "p := \"a", "p if {", "p := 1 1", "}", "p := 01", "\u{0}",
    ] {
        assert!(
            refusal(text).contains("rego_parse_error"),
            "{text}: {}",
            refusal(text)
        );
    }
}

#[test]
fn a_policy_that_nests_too_deep() {
    for (open, close) in [
        ("[", "]"),
        ("(", ")"),
        ("{\"a\": ", "}"),
        ("not ", ""),
        ("(0 - ", ")"),
    ] {
        let text = format!("p := {}1{}", open.repeat(5000), close.repeat(5000));
        assert!(!refusal(&text).is_empty());
    }
}

#[test]
fn variables_of_every_that_are_unused_or_declared_again() {
    assert!(refusal("p if { every x, y in [1] { y > 0 } }").contains("declared var x unused"));
    assert!(refusal("p if { every x in [1] { x := 2; x } }").contains("var x declared above"));
    assert!(refusal("p if { not f(input.xs[_]) }\nf(x) := x").contains("var _ is unsafe"));
}

/// The pattern of `some … in` doesn't declare a name that also occurs in its
/// domain, even as a variable of a comprehension there. The name then refers to
/// the variable from outside, if there is one.
#[test]
fn a_pattern_declares_nothing_that_its_domain_has() {
    for policy in [
        "p if { some x, z in [w | w = x] }",
        "p if { some x, z in [x | x = 1] }",
        "p if { x := 0; y = 1; some z in [w | w = z; z = y] }",
        "f(w) := w if { some x, z in [w | w = x] }\np := f(1)",
        "p := [x | some x in [x | x := 2]; x := 1] if { x := 5 }",
        "p := {1 | some x, z in {x: y | x = y; x := 1}} if { x := 1; y := 2 }",
        "p := {1 | some x in [1 | x := 1]; some {\"a\": x} in [2]} if { x := 1 }",
    ] {
        assert!(!refusal(policy).is_empty(), "{policy}");
    }
    for (policy, want) in [
        ("p if { some x, z in [w | w = x]; x = 0 }", "true"),
        (
            "p := z if { x := 5; z := [x | some x in [x | x := 2]] }",
            "[]",
        ),
        (
            "p := z if { x := 5; z := [1 | some x in [y | x := 2; y = 3]] }",
            "[]",
        ),
        (
            "p := z if { x := 2; z := [x | some x in [x | x := 2]] }",
            "[2]",
        ),
        ("f(x) := [1 | some x in [2 | x > 0]]\np := f(5)", "[]"),
        ("p := [x | some x in [x | x := 2]]", "[2]"),
        (
            "x := 3\np := [i | some i, x in [x | some x in [3, 4]]]",
            "[0, 1]",
        ),
        ("p := [y | some [y, y] in [[1, 1], [1, 2]]]", "[1]"),
    ] {
        assert_eq!(crate::p(policy), want, "{policy}");
    }
}

/// As in OPA, a name that is declared in the body of an `every` or a `not` has
/// that meaning in the whole body, and hides a rule with the same name.
#[test]
fn names_that_a_body_of_every_declares() {
    let refused = [
        "p if { every r in [2, 3] { y := 1; r }; y }\ny := 1",
        "p if { every r in [2, 3] { some y; y = 1; r }; y }\ny := 1",
        "p := y if { every r in [2, 3] { some y in [1]; y; r } }\ny := 1",
        "p if { every r in [2, 3] { y := [1 | y = 3]; r } }",
        "import future.keywords.not\np if { not { y := 1; y == 2 }; y }\ny := 1",
        "import future.keywords.not\np if { not { y := [y | y = 3]; y == [1] } }",
        "p if { every x in [y | y = x] { x } }\nx := 1",
        "p := [1 | every x in [r | some r in [1 | x > 0]; x := 1] { x > 0 }] if { x := 1 }",
    ];
    all_refused("is unsafe", &refused);
    for policy in [
        "p if { every r in [2, 3] { y := 1; r }; y = 1 }",
        "p if { every r in [2, 3] { y := [y | y := 3]; r } }",
        "p if { every r in [2, 3] { every y in [1] { y }; r }; y }\ny := 1",
        "p if { every x in [x | x := 1] { x } }",
        "p if { every x in [y | y = 1] { y := x; y } }",
        "p if { every x in [x | some x in [2]] { x } }\nx := 1",
        "p if { x := 1; every x in [y | y = x] { x } }",
    ] {
        assert_eq!(crate::p(policy), "true", "{policy}");
    }
}

/// With faults that were planted on purpose, each of these policies loaded, and
/// no other test detected that.
#[test]
fn what_opa_refuses_for_its_names_is_refused() {
    let below = Engine::load(&[
        ("a.rego", "package t\nq := 1"),
        ("b.rego", "package t.q.r\ns := 1"),
    ]);
    let message = below
        .map(|_| ())
        .expect_err("a package below a rule")
        .message;
    assert!(message.contains("conflicts with"), "{message}");
    all_refused(
        "arity mismatch",
        &["f(x) := x\ng(x, y) := x + y\np := y if { y := f(1) with f as g }"],
    );
    all_refused(
        "var x declared above",
        &[
            "p if { some x; some x; x = 1 }",
            "p if every x, x in [1] { x }",
        ],
    );
}

/// If two keys of a pattern turn out to be equal, the evaluation must end with
/// a conflict. Otherwise, both would find the same entry of the object, `role`
/// wouldn't be checked, and the policy could allow what OPA denies.
#[test]
fn keys_of_a_pattern_that_come_out_equal_are_no_match() {
    let request = r#"{"f": "user", "g": "user", "req": {"user": "bob", "role": "admin"}}"#;
    for body in [
        r#"{"user": u, input.f: v} = input.req"#,
        r#"input.req = {"user": u, input.f: v}"#,
        r#"{input.g: u, input.f: v} = input.req"#,
        r#"some {"user": u, input.f: v} in [input.req]"#,
        r#"[{"user": u, input.f: v}] = [input.req]"#,
        r#"every x in [input.req] { {"user": u, input.f: v} = x }"#,
        r#"f(input.f, input.req)"#,
        r#"not {"user": "bob", input.f: 1} = input.req"#,
        r#"some x in [input.req]; {"user": u, input.f: v} = x; u == "eve""#,
    ] {
        let policy = format!("p if {{ {body} }}\nf(k, {{\"user\": y, k: z}}) := true");
        let answer = crate::answers(&policy, request, &rego_rust::Options::default());
        let error = answer.expect_err(body);
        assert_eq!(error.code, rego_rust::EvalCode::Conflict, "{body}");
    }
    // A pattern with two keys doesn't match an object of another size.
    let one = r#"{"f": "user", "req": {"user": "bob"}}"#;
    let policy = "p if { {\"user\": u, input.f: v} = input.req }";
    assert_eq!(crate::p_with(policy, one), "undefined");
    let two = r#"{"f": "role", "req": {"user": "bob", "role": "admin"}}"#;
    assert_eq!(crate::p_with(policy, two), "true");
    // No order of the pattern's parts gives each key a value before it is
    // needed.
    all_refused(
        "rego_unsafe_var_error",
        &["p := v if { {\"a\": k, k: v} = input.o }"],
    );
}

/// If several variables are declared but never used, the error always names the
/// first one in the source.
#[test]
fn the_first_unused_variable_is_named() {
    for (policy, name) in [
        ("p if { some z, y, x, w, v; true }", "z"),
        ("p if {\n some c\n some b\n some a\n true }", "c"),
    ] {
        for _ in 0..20 {
            let source = format!("package test\n{policy}");
            let error = Engine::load(&[("test.rego", &source)]).err();
            let error = error.unwrap_or_else(|| panic!("it loads: {policy}"));
            let said = format!("declared var {name} unused");
            assert!(error.to_string().contains(&said), "{policy}: {error}");
        }
    }
}

/// If a text ends too early, the error says which one: the query, the policy,
/// or the expression in a template string.
#[test]
fn a_text_that_ends_too_early_is_named() {
    let engine = Engine::load(&[("t.rego", "package t")]).expect("a policy");
    for (text, said) in [
        ("x :=", "unexpected end of the query"),
        ("1 +", "unexpected end of the query"),
        ("x := [1", "found the end of the query"),
        (
            "x := $\"{1 +}\"",
            "unexpected end of the template expression",
        ),
        // After a template string, the error names the surrounding text again.
        ("x := $\"{1}\" +", "unexpected end of the query"),
        // A string that contains these words isn't the end.
        ("1 \"the end\"", "unexpected \"the end\""),
    ] {
        let error = engine.query(text).err();
        let error = error.unwrap_or_else(|| panic!("it is read: {text}"));
        assert!(error.to_string().ends_with(said), "{text}: {error}");
    }
    for (policy, said) in [
        ("p :=", "unexpected end of the policy"),
        ("p if {", "unexpected end of the policy"),
        ("p := [1", "found the end of the policy"),
        (
            "p := $\"{1 +}\"",
            "unexpected end of the template expression",
        ),
    ] {
        let refused = refusal(policy);
        assert!(refused.ends_with(said), "{policy}: {refused}");
    }
}

/// Only the head of the rule can use the values that a comprehension gives to
/// an object pattern on its left, and only if the comprehension reads a
/// variable of the same body. OPA 1.22.2 refuses these policies too.
#[test]
fn an_object_pattern_gives_other_statements_nothing() {
    let pattern = "{\"name\": n} = {k: v | some k, v in x}";
    for policy in [
        "p := n if { {\"name\": n} = {k: v | some k, v in input.x} }".into(),
        "p := n if { x := input.x; {\"name\": n} = {k: v | some k, v in input.x} }".into(),
        "p := n if { {\"name\": n} = [v | v := 1] }".into(),
        // `x` comes from outside the body.
        format!("f(x) := n if {{ {pattern} }}"),
        format!("p if {{ every x in input.xs {{ {pattern} }} }}"),
        format!("x := input.x\np := n if {{ {pattern} }}"),
        // Another statement reads `n`.
        format!("p := n if {{ x := input.x; {pattern}; n == \"bob\" }}"),
        format!("p := n if {{ x := input.x; {pattern}; not n == \"eve\" }}"),
        format!("p := n if {{ x := input.x; {pattern}; n in [\"bob\"] }}"),
        format!("p := n if {{ x := input.x; {pattern}; y := [n] }}"),
        format!("p := n if {{ x := input.x; {pattern}; [n | true] }}"),
        format!("p := n if {{ x := input.x; {pattern}; every y in [1] {{ y != n }} }}"),
        format!("p := upper(n) if {{ x := input.x; {pattern} }}"),
        format!("p := [n | true] if {{ x := input.x; {pattern} }}"),
        "p := n if { x := input.x; {\"name\": n} = {k: n | some k, _ in x} }".into(),
        // The comprehension that reads `x` is an argument of a comparison or in
        // a `not`.
        "p := y if { x := input.x; y > count([1 | x]) }".into(),
        format!("p := n if {{ x := input.x; not {pattern}; n = z }}"),
    ] {
        let refused = refusal(&policy);
        assert!(
            refused.contains("rego_unsafe_var_error"),
            "{policy}: {refused}"
        );
    }
}
