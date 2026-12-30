//! What the host program can give to policies in addition to data and input: network
//! access, runtime information, custom functions, and a receiver for `print`.

use crate::error::Location;
use crate::function::Function;
use crate::value::Value;
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

/// Enables the built-in functions that need the network or runtime information,
/// adds custom functions, and receives the messages of `print`.
///
/// By default, a policy that calls `http.send`, `net.lookup_ip_addr`, or
/// `opa.runtime` fails to load. Pass a `Host` to
/// [`Engine::load_with_host`](crate::Engine::load_with_host).
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Host {
    /// Enables `http.send` and `net.lookup_ip_addr` for the hosts in [`Network`].
    /// Requires the `network` Cargo feature.
    pub network: Option<Network>,
    /// Enables `opa.runtime`, which returns this value. The environment is never
    /// read. In OPA, the value is an object with `config`, `env`, `version`, and
    /// `commit`.
    pub runtime: Option<Value>,
    /// The functions that policies can call in addition to the built-in ones.
    pub functions: Vec<Function>,
    /// The built-in functions that policies can call. Defaults to `None`, which
    /// allows all.
    pub allowed_builtins: Option<BTreeSet<String>>,
    /// Receives the messages of `print`. Defaults to `None`, which ignores the calls
    /// without evaluating their arguments.
    pub print: Option<PrintHook>,
}

impl Host {
    /// Adds a function to [`Host::functions`].
    ///
    /// Loading fails with [`LoadCode::Function`](crate::LoadCode::Function) if a
    /// policy can't call the function by its name, or if the name is a built-in
    /// function's or another added function's.
    #[must_use]
    pub fn with_function(mut self, function: Function) -> Host {
        self.functions.push(function);
        self
    }

    /// Sets [`Host::allowed_builtins`], the built-in functions that policies and
    /// queries can call. Loading fails for any other, with
    /// [`LoadCode::Type`](crate::LoadCode::Type) and the message
    /// `undefined function` with the name. For a template string, it fails with
    /// [`LoadCode::Compile`](crate::LoadCode::Compile) and
    /// `template-strings are not supported`.
    ///
    /// The list does what `builtins` does in a
    /// [capabilities file](https://www.openpolicyagent.org/docs/deployments#capabilities)
    /// of OPA, and has the same names. Operators are functions too: a policy with
    /// `=`, `:=`, `some x in xs`, or `every` needs `eq`, and `==` needs `equal`. See
    /// [Allowed functions](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#allowed-functions).
    ///
    /// An unknown name has no effect. The functions in [`Host::functions`] are
    /// always allowed. A listed function that needs a Cargo feature or another
    /// setting of `Host` still needs it.
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::{Engine, Host};
    ///
    /// let host = Host::default().with_allowed_builtins(["eq", "equal", "lower"]);
    /// let load = |rule: &str| {
    ///     let policy = format!("package example\n{rule}");
    ///     Engine::load_with_host(&[("example.rego", &policy)], host.clone())
    /// };
    /// assert!(load(r#"allow if lower(input.role) == "admin""#).is_ok());
    /// let error = load(r#"allow if upper(input.role) == "ADMIN""#).unwrap_err();
    /// assert_eq!(error.message, "undefined function upper");
    /// ```
    #[must_use]
    pub fn with_allowed_builtins<N: Into<String>>(
        mut self,
        names: impl IntoIterator<Item = N>,
    ) -> Host {
        self.allowed_builtins = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Returns whether `allowed_builtins` permits this name. Other reasons why a function can be
    /// unavailable, such as a disabled Cargo feature, are checked elsewhere.
    pub(crate) fn allows(&self, name: &str) -> bool {
        let allowed = self.allowed_builtins.as_ref();
        allowed.is_none_or(|allowed| allowed.contains(name))
    }

    /// Sets [`Host::network`].
    #[must_use]
    pub fn with_network(mut self, network: Network) -> Host {
        self.network = Some(network);
        self
    }

    /// Sets [`Host::print`] to a hook that calls `run` with the location of the
    /// `print` call and the message.
    ///
    /// A message can contain text from the input as it is, including line breaks.
    /// With the default [`Limits`](crate::Limits), one evaluation can pass up to
    /// 100,000 messages and 16 MiB of text to `run`.
    ///
    /// The hook runs on the thread of the evaluation, which waits for it. One
    /// `Engine` calls it for all its evaluations, and evaluations on several threads
    /// call it at the same time.
    ///
    /// A policy with `print` calls is slower with a hook. See
    /// [`print`](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#print).
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::{Engine, Host, Options, Value};
    /// use std::sync::{Arc, Mutex};
    ///
    /// let messages = Arc::new(Mutex::new(Vec::new()));
    /// let host = Host::default().with_print({
    ///     let messages = messages.clone();
    ///     move |location, message| {
    ///         let line = format!("{}:{}: {message}", location.file, location.row);
    ///         messages.lock().unwrap().push(line);
    ///     }
    /// });
    /// let policy = "package example\nallow if {\n  print(\"user\", input.user)\n  input.admin\n}";
    /// let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
    /// let query = engine.query("data.example.allow")?;
    /// let input = rego_rust::json::parse(r#"{"user": {"name": "ann"}}"#)?;
    /// engine.eval(&query, &Value::null(), Some(&input), &Options::default())?;
    /// assert_eq!(
    ///     *messages.lock().unwrap(),
    ///     [r#"example.rego:3: user {"name": "ann"}"#]
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn with_print(mut self, run: impl Fn(&Location, &str) + Send + Sync + 'static) -> Host {
        self.print = Some(PrintHook::new(run));
        self
    }

    /// Sets [`Host::runtime`].
    #[must_use]
    pub fn with_runtime(mut self, runtime: Value) -> Host {
        self.runtime = Some(runtime);
        self
    }
}

type Run = dyn Fn(&Location, &str) + Send + Sync;

/// Receives the messages of `print`. See [`Host::with_print`].
#[derive(Clone)]
pub struct PrintHook(Arc<AssertUnwindSafe<Box<Run>>>);

impl PrintHook {
    /// Creates a hook that calls `run` with the location of the `print` call and
    /// the message.
    pub fn new(run: impl Fn(&Location, &str) + Send + Sync + 'static) -> PrintHook {
        PrintHook(Arc::new(AssertUnwindSafe(Box::new(run))))
    }

    pub(crate) fn call(&self, location: &Location, message: &str) {
        (self.0)(location, message);
    }
}

impl fmt::Debug for PrintHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrintHook")
    }
}

/// The hosts that `http.send` and `net.lookup_ip_addr` can reach, and the limits
/// on their use.
///
/// `max_requests` and `time` apply to all calls in one evaluation together,
/// including redirects and retries.
///
/// # Examples
///
/// ```
/// use rego_rust::{Host, Network};
///
/// let network = Network::to(["api.example.com:443"]).with_max_requests(4);
/// let host = Host::default().with_network(network);
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Network {
    /// The allowed hosts, written as in a URL: `api.example.com` for every port,
    /// or `api.example.com:443` for one port. Wildcards aren't supported.
    pub hosts: Vec<String>,
    /// The non-public address ranges that an allowed host name can resolve to,
    /// each as an address and prefix length, such as `(10.1.0.0, 16)`.
    ///
    /// An IP address in `hosts` doesn't need an entry here. Defaults to none.
    pub private: Vec<(IpAddr, u8)>,
    /// Maximum number of requests and lookups in one evaluation, including
    /// redirects and retries. Exceeding it returns
    /// [`EvalCode::Budget`](crate::EvalCode::Budget). Defaults to 16.
    pub max_requests: u32,
    /// Maximum number of redirects for one request. Defaults to 10.
    ///
    /// Below 10, exceeding it returns
    /// [`EvalCode::Budget`](crate::EvalCode::Budget). At 10 or more, the call
    /// fails as in OPA.
    pub max_redirects: u32,
    /// Maximum size of a request body or response body, in bytes. Exceeding it
    /// returns [`EvalCode::Size`](crate::EvalCode::Size). Defaults to 4,194,304
    /// (4 MiB).
    pub max_body: usize,
    /// Maximum total time for all requests and lookups in one evaluation,
    /// including the time to read responses. Exceeding it returns
    /// [`EvalCode::Budget`](crate::EvalCode::Budget). Defaults to 10 seconds.
    pub time: Duration,
    /// Whether a policy can set `tls_insecure_skip_verify`, which disables
    /// certificate verification. Defaults to `false`.
    pub allow_unverified_tls: bool,
    /// Whether a policy can set a `Host` header or `tls_server_name` that isn't
    /// in `hosts`, as in OPA. Defaults to `false`.
    ///
    /// If one address serves several sites, a policy that can reach one of them
    /// can then reach all of them.
    pub allow_other_names: bool,
    /// The trusted certificate authorities, in PEM format. Defaults to `None`,
    /// which uses the system's.
    pub authorities: Option<String>,
}

impl Network {
    /// Creates a `Network` that allows these hosts, with the default limits.
    pub fn to<H: Into<String>>(hosts: impl IntoIterator<Item = H>) -> Network {
        Network {
            hosts: hosts.into_iter().map(Into::into).collect(),
            private: Vec::new(),
            max_requests: 16,
            max_redirects: 10,
            max_body: 4 * 1024 * 1024,
            time: Duration::from_secs(10),
            allow_unverified_tls: false,
            allow_other_names: false,
            authorities: None,
        }
    }

    /// Sets [`Network::private`].
    #[must_use]
    pub fn with_private(mut self, networks: impl IntoIterator<Item = (IpAddr, u8)>) -> Network {
        self.private = networks.into_iter().collect();
        self
    }

    /// Sets [`Network::max_requests`].
    #[must_use]
    pub fn with_max_requests(mut self, requests: u32) -> Network {
        self.max_requests = requests;
        self
    }

    /// Sets [`Network::max_redirects`].
    #[must_use]
    pub fn with_max_redirects(mut self, redirects: u32) -> Network {
        self.max_redirects = redirects;
        self
    }

    /// Sets [`Network::max_body`].
    #[must_use]
    pub fn with_max_body(mut self, bytes: usize) -> Network {
        self.max_body = bytes;
        self
    }

    /// Sets [`Network::time`].
    #[must_use]
    pub fn with_time(mut self, time: Duration) -> Network {
        self.time = time;
        self
    }

    /// Sets [`Network::allow_unverified_tls`].
    #[must_use]
    pub fn with_allow_unverified_tls(mut self, allow: bool) -> Network {
        self.allow_unverified_tls = allow;
        self
    }

    /// Sets [`Network::allow_other_names`].
    #[must_use]
    pub fn with_allow_other_names(mut self, allow: bool) -> Network {
        self.allow_other_names = allow;
        self
    }

    /// Sets [`Network::authorities`].
    #[must_use]
    pub fn with_authorities(mut self, pem: impl Into<String>) -> Network {
        self.authorities = Some(pem.into());
        self
    }
}
