//! Starts the program and communicates with it over raw HTTP.

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const JSON: (&str, &str) = ("Content-Type", "application/json");
pub const PROGRAM: &str = env!("CARGO_BIN_EXE_rego-rust-server");
/// The time limit for things that should happen soon. It's long because the
/// machine may be busy.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Creates a new, empty folder.
pub fn folder() -> PathBuf {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "{}-{}",
        std::process::id(),
        NUMBER.fetch_add(1, Ordering::Relaxed)
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).expect("a folder");
    folder
}

/// Creates a folder with one policy file.
pub fn folder_with(policy: &str) -> PathBuf {
    let folder = folder();
    std::fs::write(folder.join("a.rego"), policy).expect("a file");
    folder
}

/// `allow` is always true, and `given` returns `input.given`.
pub const ALLOWS: &str = "package app\nallow := true\ngiven := input.given\n";
pub const DENIES: &str = "package app\nallow := false\n";
/// The number of steps grows with the square of `input.n`. With [`PRINTS`], the
/// log shows when the evaluation begins.
pub const SLOW: &str = "package app\nallow if {\n  print(\"begins\")\n  every i in numbers.range(1, input.n) {\n    \
    every j in numbers.range(1, input.n) { i + j > 0 }\n  }\n}\n";

/// Settings that let [`SLOW`] run to its end.
pub const PATIENT: [&str; 6] = [
    "--budget",
    "1000000000000",
    "--evaluation-bytes",
    "1000000000000",
    "--decision-timeout",
    "600",
];

pub const PRINTS: &str = "--log-print";

pub fn with_n(n: u32) -> String {
    format!("{{\"input\":{{\"n\":{n}}}}}")
}

/// A request with an empty input.
pub const EMPTY: &str = "{\"input\":{}}";
pub const ALLOWED: &str = "{\"result\":true}\n";
pub const DENIED: &str = "{\"result\":false}\n";

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(PROGRAM);
    // The environment is cleared so that the settings of the user who runs the
    // tests have no effect.
    command.env_clear().args(arguments).stdin(Stdio::null());
    command
}

/// Runs the program until it exits.
pub fn run(arguments: &[&str], variables: &[(&str, &str)]) -> Output {
    command(arguments)
        .envs(variables.iter().copied())
        .output()
        .expect("the program runs")
}

/// Writes the audit log to standard output in OPA's format, with all optional
/// values.
pub const OPA_LOG: [&str; 3] = [
    "--audit-log=opa",
    "--audit-include=/decision",
    "--audit-include=/details",
];

/// Writes the settings of the audit log to a file, and returns the argument that
/// names the file.
pub fn audit_config(text: &str) -> String {
    let file = folder().join("audit.json");
    std::fs::write(&file, text).expect("a file");
    format!("--audit-config={}", file.display())
}

/// Returns the argument for an audit log on standard output that refuses decisions
/// if their records can't be written.
pub fn strict_log() -> String {
    audit_config(
        r#"{"destinations":[{"type":"stdout","format":"opa","on_full":"stop"}],"include":["/decision"]}"#,
    )
}

/// A running server. It's stopped when this value is dropped.
pub struct Server {
    child: Child,
    pub address: SocketAddr,
    pub admin: SocketAddr,
    log: Arc<Mutex<String>>,
    output: Arc<Mutex<String>>,
}

/// Collects the lines that a program writes, on a separate thread.
fn collected(from: impl Read + Send + 'static) -> Arc<Mutex<String>> {
    let text = Arc::new(Mutex::new(String::new()));
    let copy = Arc::clone(&text);
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            let mut text = copy.lock().expect("the text");
            text.push_str(&line);
            text.push('\n');
        }
    });
    text
}

impl Server {
    /// Starts the server with a folder of policies, on two free ports.
    pub fn start(folder: &Path, arguments: &[&str]) -> Self {
        let folder = folder.to_str().expect("a name");
        let mut all = vec![
            "--policies",
            folder,
            "--listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
        ];
        all.extend(arguments);
        let mut server = Self::spawn(&mut command(&all));
        server.admin = server.logged_address("listening for admin");
        server
    }

    /// Starts the server with a standard output that nothing reads.
    pub fn start_with_closed_output(folder: &Path, arguments: &[&str]) -> Self {
        let folder = folder.to_str().expect("a name");
        let mut all = vec![
            "--policies",
            folder,
            "--listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
        ];
        all.extend(arguments);
        let (reader, writer) = io::pipe().expect("a pipe");
        drop(reader);
        let mut command = command(&all);
        command.stdout(writer);
        let mut server = Self::spawn_to(&mut command);
        server.admin = server.logged_address("listening for admin");
        server
    }

    /// Starts the server with settings from the environment, and without an admin
    /// listener unless they include one.
    pub fn start_by_environment(variables: &[(&str, &str)]) -> Self {
        Self::spawn(command(&[]).envs(variables.iter().copied()))
    }

    fn spawn(command: &mut Command) -> Self {
        Self::spawn_to(command.stdout(Stdio::piped()))
    }

    fn spawn_to(command: &mut Command) -> Self {
        let mut child = command
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program runs");
        let log = collected(child.stderr.take().expect("its standard error"));
        let output = child.stdout.take().map(collected).unwrap_or_default();
        let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut server = Server {
            child,
            address: unknown,
            admin: unknown,
            log,
            output,
        };
        server.address = server.logged_address("listening for decisions");
        server
    }

    /// Waits for the log line that contains `text`, and returns its address. For a
    /// Unix socket, returns the current `self.address`.
    pub fn logged_address(&mut self, text: &str) -> SocketAddr {
        until("the server listens", || {
            assert!(
                self.child.try_wait().expect("its state").is_none(),
                "it ended: {}",
                self.log()
            );
            let log = self.log();
            let line = log.lines().find(|line| line.contains(text))?;
            let Some((_, address)) = line.split_once("://") else {
                assert!(line.contains("unix:"), "{line}");
                return Some(self.address);
            };
            address.split(['/', '"', ' ']).next()?.parse().ok()
        })
    }

    /// Returns the peak memory of the process in MiB.
    pub fn peak_memory(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id()))
            .expect("its status");
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .expect("its peak");
        line.trim()
            .trim_end_matches(" kB")
            .parse::<u64>()
            .expect("a number")
            / 1024
    }

    pub fn log(&self) -> String {
        self.log.lock().expect("the log").clone()
    }

    /// Waits until the audit log on standard output has at least `count` lines,
    /// and returns them.
    pub fn decisions(&self, count: usize) -> Vec<String> {
        until("the audit log", || {
            let output = self.output.lock().expect("the output").clone();
            let lines: Vec<String> = output.lines().map(str::to_owned).collect();
            (lines.len() >= count).then_some(lines)
        })
    }

    pub fn wait_for_log(&self, text: &str) {
        until(text, || self.log().contains(text).then_some(()));
    }

    /// Waits until `count` evaluations have printed that they begin.
    pub fn wait_until_begun(&self, count: usize) {
        until("evaluations that run", || {
            (self.log().matches("begins").count() >= count).then_some(())
        });
    }

    pub fn signal(&self, name: &str) {
        let kill = format!("kill -{name} {}", self.child.id());
        assert!(
            Command::new("sh")
                .args(["-c", &kill])
                .status()
                .expect("sh runs")
                .success()
        );
    }

    /// Waits until the process exits.
    pub fn end(&mut self) -> ExitStatus {
        until("the end of the server", || {
            self.child.try_wait().expect("its state")
        })
    }

    /// Returns whether the process is still running.
    pub fn runs(&mut self) -> bool {
        self.child.try_wait().expect("its state").is_none()
    }

    pub fn connect(&self) -> TcpStream {
        connect(self.address)
    }

    /// Asks for `data.app.allow` on a new connection.
    pub fn decide(&self, body: &str) -> Answer {
        self.post("/v1/data/app/allow", &[JSON], body.as_bytes())
    }

    pub fn post(&self, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        self.send("POST", path, headers, body)
    }

    pub fn get(&self, path: &str) -> Answer {
        self.send("GET", path, &[], b"")
    }

    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        exchange(&mut self.connect(), &message(method, path, headers, body)).expect("an answer")
    }

    /// Sends a change of data or policies to the admin listener.
    pub fn change(&self, method: &str, path: &str, body: &str) -> Answer {
        let message = message(method, path, &[JSON], body.as_bytes());
        exchange(&mut connect(self.admin), &message).expect("an answer")
    }

    pub fn ask(
        &self,
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Answer {
        exchange(&mut connect(address), &message(method, path, headers, b"")).expect("an answer")
    }

    pub fn reload(&self) -> Answer {
        self.ask(self.admin, "POST", "/reload", &[])
    }

    /// Returns the value of a metric.
    pub fn metric(&self, name: &str) -> u64 {
        let text = self.ask(self.admin, "GET", "/metrics", &[]).body;
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
        value
            .unwrap_or_else(|| panic!("{name} isn't in {text}"))
            .parse()
            .expect("a number")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Calls `attempt` until it returns a value. Panics after [`PATIENCE`].
pub fn until<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "waited too long: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).expect("a connection");
    stream.set_read_timeout(Some(PATIENCE)).expect("a timeout");
    stream
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut lines = self.head.lines().filter_map(|line| line.split_once(": "));
        lines
            .find(|(own, _)| own.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

pub fn message(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut message = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (name, value) in headers {
        message += &format!("{name}: {value}\r\n");
    }
    if matches!(method, "POST" | "PUT" | "PATCH") {
        message += &format!("Content-Length: {}\r\n", body.len());
    }
    let mut message = (message + "\r\n").into_bytes();
    message.extend(body);
    message
}

/// Sends a message and reads the response. The stream isn't closed on this side.
pub fn exchange(stream: &mut (impl Read + Write), message: &[u8]) -> io::Result<Answer> {
    stream.write_all(message)?;
    stream.flush()?;
    read_answer(stream, message.starts_with(b"HEAD"))
}

pub fn read_answer(stream: &mut impl Read, has_no_body: bool) -> io::Result<Answer> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).expect("text");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("a status");
    let mut answer = Answer {
        status,
        head,
        body: String::new(),
    };
    let length: usize = answer
        .header("content-length")
        .map_or(0, |length| length.parse().expect("a number"));
    let mut body = vec![0; if has_no_body { 0 } else { length }];
    stream.read_exact(&mut body)?;
    answer.body = String::from_utf8(body).expect("text");
    Ok(answer)
}

/// Sets a flag when dropped, so that the other threads of a test end even if the
/// test fails.
pub struct Over<'a>(pub &'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
