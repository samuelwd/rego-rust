//! Starts OPA on the loopback address, once for each folder.

use crate::case::{Folder, Request};
use crate::http::Connection;
use crate::run::Servers;
use std::fs::{self, File};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, thread};

/// The running OPA processes. They are stopped when this value is dropped.
pub struct Started {
    children: Vec<Child>,
    logs: Vec<PathBuf>,
    pub servers: Servers,
}

impl Drop for Started {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for log in &self.logs {
            let _ = fs::remove_file(log);
        }
    }
}

/// Starts OPA once for each folder, and waits until every server is healthy.
///
/// # Errors
/// If a server doesn't start, or isn't healthy within 60 seconds.
pub fn start(opa: &Path, folders: &Path) -> Result<Started, String> {
    // OPA runs in another folder than this program, so its path must be
    // absolute.
    let opa = opa
        .canonicalize()
        .map_err(|e| format!("{}: {e}", opa.display()))?;
    let mut started = Started {
        children: Vec::new(),
        logs: Vec::new(),
        servers: Servers::default(),
    };
    for folder in Folder::ALL {
        let free = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let host = free.local_addr().map_err(|e| e.to_string())?.to_string();
        drop(free);
        let mut command = Command::new(&opa);
        command.args([
            "run",
            "--server",
            "--skip-version-check",
            "--log-level",
            "error",
        ]);
        command.args(["--addr", &host]);
        // OPA's answers contain file names as given here. With relative names,
        // the answers are the same on every machine.
        command.current_dir(folders);
        let config = format!("{}.yaml", folder.name());
        if folders.join(&config).exists() {
            command.args(["--config-file", &config]);
        }
        command.arg(folder.name());
        // The log shows why OPA didn't start.
        let log = env::temp_dir().join(format!("opa-{}-{}.log", process::id(), folder.name()));
        let file = File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
        started.logs.push(log);
        let errors = file.try_clone().map_err(|e| e.to_string())?;
        command.stdin(Stdio::null()).stdout(file).stderr(errors);
        let child = command
            .spawn()
            .map_err(|e| format!("{}: {e}", opa.display()))?;
        started.children.push(child);
        started.servers.folders.insert(folder, host);
    }
    let hosts = started.servers.folders.values().zip(&started.logs);
    for ((host, log), child) in hosts.zip(&mut started.children) {
        wait(host, child)
            .map_err(|e| format!("{e}\n{}", fs::read_to_string(log).unwrap_or_default()))?;
    }
    Ok(started)
}

fn wait(host: &str, child: &mut Child) -> Result<(), String> {
    let health = Request {
        method: "GET".into(),
        target: "/health".into(),
        ..Request::default()
    };
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("OPA ended before it answered: {status}"));
        }
        let answer =
            Connection::open(host, Duration::from_secs(5)).and_then(|mut c| c.ask(&health));
        if answer.as_ref().is_ok_and(|a| a.status == 200) {
            return Ok(());
        }
        if Instant::now() > until {
            return Err(format!("OPA isn't healthy at {host}: {answer:?}"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}
