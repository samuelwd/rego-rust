use std::collections::BTreeSet;

use super::*;
use crate::settings::{SETTINGS, variable};

fn of(arguments: &str, variables: &[(&str, &str)]) -> Result<Command, String> {
    let variables: Vec<(OsString, OsString)> = variables
        .iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    read(
        arguments.split_whitespace().map(OsString::from),
        variables.into_iter(),
    )
}

fn run_with(arguments: &str, variables: &[(&str, &str)]) -> Config {
    match of(arguments, variables) {
        Ok(Command::Run(config)) => *config,
        other => panic!("{arguments}: {other:?}"),
    }
}

/// By default, a single address can use half of the connections, but always at least one.
#[test]
fn an_address_has_half_of_the_connections() {
    let most = |arguments: &str| {
        run_with(&format!("--policies /p {arguments}"), &[]).connections_per_address
    };
    assert_eq!((most(""), most("--connections 64")), (128, 32));
    assert_eq!((most("--connections 1"), most("--connections 3")), (1, 1));
    assert_eq!(most("--connections 64 --connections-per-address 64"), 64);
}

/// The log cuts a long list, so the settings about access come first.
#[test]
fn the_names_of_settings_begin_with_those_of_access() {
    let variables = [
        ("REGO_SERVER_INSECURE_LISTEN", "true"),
        ("REGO_SERVER_LOG_PRINT", "false"),
    ];
    let config = run_with("--policies /p --budget 5 --listen [::]:1", &variables);
    assert_eq!(config.given, "insecure-listen listen budget policies");
    for name in FIRST {
        assert!(SETTINGS.iter().any(|one| one.name == name), "{name}");
    }
    assert!(FIRST.join(" ").len() < 512);
}

/// Even a client with two names can't have everything.
#[test]
fn a_client_has_a_part() {
    let part = |more: &str| run_with(&format!("--policies /p {more}"), &[]).part();
    let tls = "--tls-cert /c --tls-key /k --client-ca /a";
    assert_eq!((part(""), part("--tokens /t"), part(tls)), (2, 2, 2));
    assert_eq!(part(&format!("{tls} --tokens /t")), 3);
}

#[test]
fn the_defaults_are_those_of_the_table() {
    let config = run_with("--policies /p", &[]);
    assert_eq!(config.listen.to_string(), "127.0.0.1:8181");
    assert_eq!(
        (config.socket_mode, config.admin_socket_mode),
        (0o600, 0o600)
    );
    assert_eq!(
        (config.connections_per_address, config.shutdown_delay),
        (128, Duration::ZERO)
    );
    assert!(config.allowed_hosts.is_empty() && (1..=4).contains(&config.threads));
    assert_eq!(
        (config.log_format, config.log_level),
        (Format::Text, Level::INFO)
    );
    assert!(config.watch_interval.is_none() && config.admin.is_none() && config.tokens.is_none());
    assert!(config.network.is_none() && config.runtime.is_none());
    assert_eq!(
        (config.queue, config.connections, config.response_bytes),
        (256, 256, 4 << 20)
    );
    // The test `each_size_has_the_memory_for_its_settings` checks the memory that these
    // values need.
    assert_eq!(config.policy_bytes, 1 << 20);
    assert_eq!(
        (
            config.request_bytes,
            config.buffer_bytes,
            config.evaluation_bytes
        ),
        (4 << 20, 64 << 20, 64 << 20)
    );
    assert_eq!(config.default_decision, ["system", "main"]);
    assert_eq!(config.decision_timeout, Duration::from_secs(5));
    assert!(
        !config.query_api && !config.data_writes && !config.passes_token && !config.is_authorized
    );
    assert!(!config.log_policy_errors && !config.log_print && config.audit.is_none());
}

#[test]
fn the_command_line_comes_before_the_environment() {
    let variables = [
        ("REGO_SERVER_POLICY", "/a.rego:/b.json"),
        ("REGO_SERVER_LISTEN", "[::]:1"),
        ("REGO_SERVER_INSECURE_LISTEN", "true"),
        ("REGO_SERVER_LOG_POLICY_ERRORS", "true"),
        ("REGO_SERVER_SERVICE_HOST", "10.0.0.1"),
        ("REGO_SERVER_PORT", "tcp://10.0.0.1:80"),
        ("REGO_SERVER_ALLOWED_HOST", "opa:opa.example"),
        ("REGO_SERVER_NETWORK_HOST", "a.example:443,b.example"),
        ("REGO_SERVER_QUERY_API", "on"),
        ("REGO_SERVER_NETWORK_PRIVATE", "fd00::/8,10.1.0.0/16"),
        ("PATH", "/bin"),
    ];
    let from_environment = run_with("", &variables);
    assert_eq!(
        from_environment.files,
        [PathBuf::from("/a.rego"), PathBuf::from("/b.json")]
    );
    assert_eq!(from_environment.listen.to_string(), "[::]:1");
    assert!(from_environment.log_policy_errors && from_environment.query_api);
    assert_eq!(from_environment.allowed_hosts, ["opa", "opa.example"]);
    let network = from_environment.network.unwrap();
    assert_eq!(network.hosts, ["a.example:443", "b.example"]);
    assert_eq!(
        network.private,
        [
            ("fd00::".parse().unwrap(), 8),
            ("10.1.0.0".parse().unwrap(), 16)
        ]
    );
    let both = run_with(
        "--policy=/c.rego --listen 10.0.0.1:2 --default-decision /app/allow",
        &variables,
    );
    assert_eq!(both.files, [PathBuf::from("/c.rego")]);
    assert_eq!(both.listen.to_string(), "10.0.0.1:2");
    assert_eq!(both.default_decision, ["app", "allow"]);
}

#[test]
fn what_other_machines_reach_is_protected_or_said_not_to_be() {
    for good in [
        "--tokens /t --listen [::1]:80",
        "--tokens /t --listen unix:/s --socket-mode 660",
        "--tokens /t --listen 0.0.0.0:80 --tls-cert /c --tls-key /k",
        "--tokens /t --listen 0.0.0.0:80 --tls-cert /c --tls-key /k --data-writes",
        "--listen 0.0.0.0:80 --insecure-listen",
        "--listen 0.0.0.0:80 --insecure-listen --authorization basic --data-writes",
        "--admin-listen 0.0.0.0:80 --insecure-admin-listen",
        "--authentication token --authorization basic",
        "--data-writes",
        "--network-host a.example --query-api on",
        "--network-host a.example",
    ] {
        run_with(&format!("--policies /p {good}"), &[]);
    }
}

#[test]
fn a_file_comes_last() {
    let text = "# The server\n\n listen = 127.0.0.1:1\npolicy=/a = b.rego\n policy = /c.rego\n\
                log-policy-errors = true\nqueue = 7\n";
    let path = std::env::temp_dir().join(format!("rego-rust-server-{}.conf", std::process::id()));
    std::fs::write(&path, text).unwrap();
    let named = path.to_str().unwrap();
    let variables = [
        ("REGO_SERVER_LOG_POLICY_ERRORS", "false"),
        ("REGO_SERVER_CONFIG", named),
    ];
    let read = run_with("--listen 127.0.0.1:2", &variables);
    assert_eq!(
        read.files,
        [PathBuf::from("/a = b.rego"), PathBuf::from("/c.rego")]
    );
    assert_eq!(
        (read.listen.to_string().as_str(), read.queue),
        ("127.0.0.1:2", 7)
    );
    assert!(!read.log_policy_errors);
    for wrong in [
        "listen",
        "= 1",
        "lisen = secret",
        "queue = 1\nqueue = 2",
        "health-check = true",
        "config = /c",
    ] {
        std::fs::write(&path, wrong).unwrap();
        let error = of(&format!("--policies /p --config {named}"), &[]).unwrap_err();
        assert!(
            error.contains("line ") && !error.contains("secret"),
            "{wrong}: {error}"
        );
    }
    std::fs::remove_file(&path).unwrap();
    assert!(of(&format!("--policies /p --config {named}"), &[]).is_err());
}

/// Variables take precedence over a file. If the image set one, it would silently replace
/// the setting in a file that a user mounts.
#[test]
fn the_image_has_its_settings_in_a_file_alone() {
    let dockerfile = include_str!("../../Dockerfile");
    let variables: Vec<&str> = dockerfile
        .lines()
        .filter(|line| line.contains("REGO_SERVER_"))
        .collect();
    assert_eq!(
        variables,
        ["ENV REGO_SERVER_CONFIG=/etc/rego-rust-server.conf"]
    );
    let copy =
        "COPY --from=build /src/crates/rego-rust-server/image.conf /etc/rego-rust-server.conf";
    assert!(dockerfile.lines().any(|line| line == copy));
    let mut given = Given::from_file(include_str!("../../image.conf")).unwrap();
    // The image only starts with TLS, or if a setting says that TLS isn't needed.
    assert!(
        super::config(&given)
            .unwrap_err()
            .contains("insecure-listen")
    );
    given.0.insert("insecure-listen", vec!["true".into()]);
    let config = super::config(&given).unwrap();
    assert_eq!(config.folder, Some(PathBuf::from("/policies")));
    assert_eq!(config.listen.to_string(), "0.0.0.0:8181");
    assert_eq!(config.metrics.unwrap().to_string(), "127.0.0.1:8383");
}

#[test]
fn what_is_wrong_is_refused() {
    for wrong in [
        "",
        "--listen 127.0.0.1:1",
        "--policies",
        "--policies /p extra",
        "--policies /p --polices /q",
        "--policies /p --policies /q",
        "--policies /p --default-decision /",
        "--policies /p --default-decision a//b",
        "--policies /p --authzen-rule /",
        "--policies /p --authzen-rule a//b",
        "--policies /p --authzen-identifier https://pdp.example.com",
        "--policies /p --authzen-rule a --authzen-identifier http://pdp.example.com",
        "--policies /p --authzen-rule a --authzen-identifier https://pdp.example.com/?a",
        "--policies /p --listen localhost:80",
        "--policies /p --listen 127.0.0.1:80 --admin-listen 127.0.0.1:80",
        "--policies /p --client-ca /ca",
        "--policies /p --tls-cert /c",
        "--policies /p --tls-cert /c --tls-key /k --client-ca=",
        "--policies /p --listen unix:",
        "--policies /p --listen unix:/s --admin-listen unix:/s",
        "--policies /p --listen 127.0.0.1:80 --metrics-listen 127.0.0.1:80",
        "--policies /p --admin-listen 127.0.0.1:80 --metrics-listen 127.0.0.1:80",
        "--policies /p --metrics-listen unix:/s",
        "--policies /p --socket-mode 1777",
        "--policies /p --admin-socket-mode rw",
        "--policies /p --allowed-host=",
        "--policies /p --allowed-host opa.example:8080",
        "--policies /p --allowed-host https://opa.example",
        "--policies /p --connections-per-address 0",
        "--policies /p --log-format xml",
        "--policies /p --log-level trace",
        "--policies /p --watch-interval 0",
        "--policies /p --watch-interval=",
        "--policies /p --query-api no",
        "--policies /p --authorization yes",
        // Either nothing would check the token, or two settings would.
        "--policies /p --authentication token",
        "--policies /p --authentication token --authorization basic --tokens /t",
        "--policies /p --network-private 10.0.0.0/8",
        "--policies /p --network-host https://a.example",
        "--policies /p --network-host *.example",
        "--policies /p --network-host a.example --network-private 10.0.0.0",
        "--policies /p --network-host a.example --network-private 10.0.0.0/33",
        // Any machine could send requests, reload the files, or change the data.
        "--policies /p --listen 0.0.0.0:80",
        "--policies /p --listen 10.0.0.1:80 --insecure-admin-listen",
        "--policies /p --admin-listen 0.0.0.0:80 --insecure-listen",
        "--policies /p --admin-listen 0.0.0.0:80 --tls-cert /c --tls-key /k",
        "--policies /p --listen 0.0.0.0:80 --insecure-listen --data-writes",
        "--policies /p --listen 0.0.0.0:80 --tls-cert /c --tls-key /k --data-writes",
        // Anybody on the network path could read a token.
        "--policies /p --tokens /t --listen 0.0.0.0:80 --insecure-listen",
        "--policies /p --authentication token --authorization basic --listen 0.0.0.0:80 --insecure-listen",
        "--policies /p --threads 0",
        "--policies /p --connections 0",
        "--policies /p --body-timeout 99999999999999",
        "--policies /p --budget many",
        "--policies /p --buffer-bytes 33554431",
        // Four times this is 0 in 64 bits.
        "--policies /p --request-bytes 4611686018427387904",
        "--policies /p --threads 4611686018427387904",
        "--policies /p --log-policy-errors=false",
    ] {
        assert!(of(wrong, &[]).is_err(), "{wrong}");
    }
    for wrong in [
        ("REGO_SERVER_CLINET_CA", "/ca"),
        ("REGO_SERVER_LOG_POLICY_ERRORS", "yes"),
        ("REGO_SERVER_CLIENT_CA", ""),
        ("REGO_SERVER_ADMIN_LISTEN", ""),
        ("REGO_SERVER_AUDIT_LOG", ""),
        ("REGO_SERVER_AUTHZEN_RULE", " "),
        ("REGO_SERVER_THREADS", ""),
        ("REGO_SERVER_POLICY", "/a::/b"),
        ("REGO_SERVER_NETWORK_HOST", ""),
    ] {
        let error = of("--policies /p", &[wrong]).unwrap_err();
        assert!(
            error.contains(wrong.0) || error.contains("true or"),
            "{error}"
        );
    }
}

/// Whoever sets something expects it to have an effect.
#[test]
fn a_setting_without_an_effect_is_refused() {
    let tls = "--tls-cert /c --tls-key /k";
    for (more, name) in [
        ("--socket-mode 660", "socket-mode"),
        ("--admin-socket-mode 660", "admin-socket-mode"),
        (
            "--admin-listen 127.0.0.1:1 --admin-socket-mode 660",
            "admin-socket-mode",
        ),
        (
            "--listen unix:/s --connections-per-address 3",
            "connections-per-address",
        ),
        (
            "--listen unix:/s --allowed-host opa.example",
            "allowed-host",
        ),
        ("--bundle-verify-key a=/k", "bundle-verify-key"),
        ("--insecure-listen", "insecure-listen"),
        (
            &format!("--listen 0.0.0.0:80 --insecure-listen {tls}"),
            "insecure-listen",
        ),
        ("--insecure-admin-listen", "insecure-admin-listen"),
        (
            "--admin-listen 127.0.0.1:1 --insecure-admin-listen",
            "insecure-admin-listen",
        ),
        (
            "--connections 3 --connections-per-address 4",
            "connections-per-address",
        ),
        (
            "--bundle-service https://b.invalid --bundle-download a=a --insecure-bundle-service",
            "insecure-bundle-service",
        ),
        ("--policy-bytes 16777217", "policy-bytes"),
        ("--health-check yes", "health-check"),
    ] {
        let error = of(&format!("--policies /p {more}"), &[]).unwrap_err();
        assert!(error.starts_with(name), "{more}: {error}");
    }
    // A setting that is turned off doesn't count as given.
    run_with("--policies /p", &[("REGO_SERVER_INSECURE_LISTEN", "false")]);
}

/// Somebody can write a secret in the wrong place.
#[test]
fn no_error_quotes_a_value_that_can_be_a_secret() {
    for wrong in [
        "--policies /p secret",
        "--policies /p --tokenss=secret",
        "--policies /p -secret",
        "--bundle-service https://b.invalid --bundle-download app/secret",
        "--bundle-service https://user:secret@b.invalid --bundle-download a=a",
    ] {
        let error = of(wrong, &[]).unwrap_err();
        assert!(!error.contains("secret"), "{wrong}: {error}");
    }
}

/// The table in `docs/server.md` must have every setting with its variable and its
/// default.
#[test]
fn the_documentation_lists_every_setting() {
    let document = include_str!("../../../../docs/server.md");
    let mut names = BTreeSet::new();
    for one in SETTINGS {
        assert!(names.insert(one.name), "{} is there twice", one.name);
        let start = format!("| `--{}", one.name);
        let mut rows = document.lines();
        let row = rows.find(|line| {
            line.strip_prefix(&start)
                .is_some_and(|rest| rest.starts_with(['`', ' ']))
        });
        let row = row.unwrap_or_else(|| panic!("docs/server.md has no row for --{}", one.name));
        assert!(row.contains(&format!("`{}`", variable(one.name))), "{row}");
        assert!(
            one.default.is_empty() || row.contains(&format!("`{}`", one.default)),
            "{row}"
        );
    }
}

#[test]
fn a_bundle_service_is_a_url_that_can_be_trusted() {
    let service = |more: &str| run_with(more, &[]).service.unwrap();
    let one =
        service("--bundle-service https://b.example/opa/ --bundle-download app=/x/app.tar.gz?v=1");
    assert_eq!(
        (one.host.as_str(), one.port, one.is_https),
        ("b.example", 443, true)
    );
    assert_eq!(one.authority, "b.example");
    assert_eq!(
        one.bundles,
        [("app".into(), "/opa/x/app.tar.gz?v=1".into())]
    );
    assert_eq!(
        (one.interval, one.time),
        (Duration::from_secs(60), Duration::from_secs(60))
    );
    assert_eq!((one.most, one.is_local), (64 << 20, false));
    let two = service(
        "--bundle-service http://[::1]:8080 --bundle-download a=a --bundle-download=b=b --bundle-token /t",
    );
    assert_eq!(
        (two.host.as_str(), two.port, two.is_local),
        ("::1", 8080, true)
    );
    assert_eq!(
        two.bundles,
        [("a".into(), "/a".into()), ("b".into(), "/b".into())]
    );
    let far = "--bundle-service http://b.example --bundle-download a=a";
    assert!(!service(&format!("{far} --insecure-bundle-service")).is_local);

    let https = "--bundle-service https://b.example";
    let many: String = (0..33)
        .map(|n| format!(" --bundle-download b{n}=b"))
        .collect();
    for (bad, message) in [
        (far.into(), "TLS"),
        (
            format!("{far} --insecure-bundle-service --bundle-token /t"),
            "https",
        ),
        (https.into(), "bundle-download"),
        (format!("{https}{many}"), "32"),
        (format!("{https} --bundle-download a"), "<name>=<value>"),
        (format!("{https} --bundle-download a="), "<name>=<value>"),
        (format!("{https} --bundle-download a/b=x"), "<name>=<value>"),
        (
            format!("{https} --bundle-download a=x --bundle-download a=y"),
            "twice",
        ),
        (format!("{https} --bundle-download a=x#y"), "URL"),
        (
            format!("{https} --bundle-download a=x --bundle-cert /c"),
            "together",
        ),
        (
            format!("{https} --bundle-download a=x --bundle-interval 0"),
            "at least 1",
        ),
        (
            "--policies /p --bundle-token /t".into(),
            "needs a bundle-service",
        ),
        (
            "--policies /p --bundle-verify-scope read".into(),
            "bundle-verify-key",
        ),
        (
            "--policies /p --bundle-verify-key a=k --bundle-verify-key a=l".into(),
            "twice",
        ),
        (
            "--bundle-service http://localhost --bundle-download a=x --bundle-ca /c".into(),
            "https",
        ),
    ] {
        let error = of(&bad, &[]).unwrap_err();
        assert!(error.contains(message), "{bad}: {error}");
    }
    for bad in [
        "b.example",
        "/b",
        "ftp://b.example",
        "https://user:secret@b.example",
        "https://b.example?secret",
        "https://b.example/#secret",
        "https://b.example:x",
        "https://b.example:0",
        "https://",
    ] {
        let error = of(
            &format!("--bundle-service {bad} --bundle-download a=a"),
            &[],
        )
        .unwrap_err();
        assert!(
            error.contains("must be a URL") && !error.contains("secret"),
            "{bad}: {error}"
        );
    }
}

/// The chart refuses settings that aren't in its lists, so the lists must have every
/// setting except the two modes of Unix sockets, which the chart doesn't use.
#[test]
fn the_chart_knows_every_setting() {
    let chart = include_str!("../../../../deploy/helm/rego-rust-server/templates/_helpers.tpl");
    let starts = [
        "{{- $numbers :=",
        "{{- $others :=",
        "{{- range list \"admin-listen\"",
        "{{- range list \"network-ca\"",
    ];
    let mut named: Vec<&str> = Vec::new();
    for line in chart.lines() {
        if starts.iter().any(|start| line.starts_with(start)) {
            named.extend(line.split('"').skip(1).step_by(2));
        }
    }
    for one in SETTINGS {
        let is_for_a_socket = one.name.ends_with("socket-mode");
        let count = named.iter().filter(|name| **name == one.name).count();
        assert_eq!(count, usize::from(!is_for_a_socket), "{}", one.name);
    }
    assert_eq!(named.len(), SETTINGS.len() - 2);
}

/// Returns the value after a name in a file from `deploy`, such as `memory: 1Gi`. If the
/// name occurs several times, the last one counts.
fn said<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    let mut lines = text.lines().rev();
    let value = lines.find_map(|line| line.trim().strip_prefix(name))?;
    Some(value.trim().trim_matches('"'))
}

/// Each size has the same settings for the chart and for a container. Its memory is
/// enough for the sum that `docs/server.md` explains.
#[test]
fn each_size_has_the_memory_for_its_settings() {
    let chart = include_str!("../../../../deploy/helm/rego-rust-server/values.yaml");
    let compose = include_str!("../../../../deploy/compose/compose.yaml");
    let page = include_str!("../../../../docs/deployment.md");
    assert_eq!(said(chart, "memory:"), Some("4Gi"));
    assert!(compose.contains("mem_limit: ${SERVER_MEMORY:-4g}"));
    assert!(compose.contains("cpus: ${SERVER_CPUS:-0}"));
    let sizes = [
        (
            1,
            include_str!("../../../../deploy/helm/rego-rust-server/sizes/1g.yaml"),
            include_str!("../../../../deploy/sizes/1g.env"),
        ),
        (
            2,
            include_str!("../../../../deploy/helm/rego-rust-server/sizes/2g.yaml"),
            include_str!("../../../../deploy/sizes/2g.env"),
        ),
        // These are the defaults, for which there are no files. On a machine with 4 or
        // more CPUs, the server uses 4 threads. The limit of 4 CPUs is the chart's, and
        // Compose sets none.
        (
            4,
            "threads: 4\ncpu: 4\nmemory: 4Gi",
            "REGO_SERVER_THREADS=4\nSERVER_CPUS=4\nSERVER_MEMORY=4g",
        ),
        (
            8,
            include_str!("../../../../deploy/helm/rego-rust-server/sizes/8g.yaml"),
            include_str!("../../../../deploy/sizes/8g.env"),
        ),
    ];
    for (gib, values, container) in sizes {
        let memory = |unit: &str| format!("{gib}{unit}");
        assert_eq!(said(values, "memory:"), Some(memory("Gi").as_str()));
        assert_eq!(
            said(container, "SERVER_MEMORY="),
            Some(memory("g").as_str())
        );
        assert_eq!(said(values, "cpu:"), said(container, "SERVER_CPUS="));
        let row = page
            .lines()
            .find(|line| line.starts_with(&format!("| {gib} GiB")))
            .unwrap_or_else(|| panic!("docs/deployment.md has no row for {gib} GiB"));
        let lines = container
            .lines()
            .filter(|line| line.starts_with("REGO_SERVER_"));
        let variables: Vec<(&str, &str)> = lines.filter_map(|line| line.split_once('=')).collect();
        let mut known = 0;
        for one in SETTINGS {
            let name = variable(one.name);
            let of_container = variables.iter().find(|(other, _)| *other == name);
            let of_container = of_container.map(|(_, value)| *value);
            assert_eq!(
                said(values, &format!("{}:", one.name)),
                of_container,
                "{gib}g: {name}"
            );
            let Some(value) = of_container else { continue };
            known += 1;
            let passed_on = compose
                .lines()
                .any(|line| line.trim() == format!("{name}:"));
            assert!(passed_on, "compose.yaml doesn't pass {name} on");
            let told = format!("`{}={value}`", one.name);
            assert!(gib == 4 || row.contains(&told), "{gib}g: {told}");
        }
        assert_eq!(known, variables.len(), "{gib}g has an unknown setting");
        let config = run_with("--policies /p", &variables);
        let running = config.threads as u64 * 4 * config.evaluation_bytes;
        let sum = running
            + config.long_call_bytes
            + config.buffer_bytes as u64
            + config.connections as u64 * (168 << 10)
            + 2 * config.data_bytes as u64
            // Policies of the maximum size, with ordinary rules
            + (123 << 20)
            // Patterns, schemas, and the caches of their searches
            + (128 << 20);
        // A fifth of the memory is left for glibc and the kernel.
        assert!(sum <= (gib << 30) / 5 * 4, "{gib}g: {} MiB", sum >> 20);
        let sum = sum.div_ceil(1 << 20);
        let thousands = match sum / 1000 {
            0 => String::new(),
            thousands => format!("{thousands},"),
        };
        let digits = if sum < 1000 { 0 } else { 3 };
        let told = format!("| {thousands}{:0digits$} MiB |", sum % 1000);
        assert!(row.contains(&told), "{gib}g: {sum}");
        // With a shorter queue, some requests would get a 503 even if each connection has
        // only one.
        assert!(config.queue >= config.connections, "{gib}g");
    }
}
