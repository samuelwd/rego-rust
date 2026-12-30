#![no_main]
//! Tests the path, the parameters, and the `Host` header of a request. The
//! result must be a route with the requested names, or a refusal.

include!("server.rs");

use std::sync::LazyLock;

use hyper::header::{HOST, HeaderValue};
use hyper::{HeaderMap, Uri, Version};
use libfuzzer_sys::fuzz_target;

use crate::hosts::Hosts;
use crate::server::Side;
use crate::target::{Parameters, Route};

static HOSTS: LazyLock<Hosts> = LazyLock::new(|| {
    let arguments = ["--policies", "/none", "--allowed-host", "opa.example"].map(Into::into);
    match config::read(arguments.into_iter(), std::iter::empty()) {
        Ok(config::Command::Run(config)) => Hosts::of(&config, Side::Main),
        _ => panic!("the settings are valid"),
    }
});

/// Encodes a name for a path.
fn encoded(name: &str) -> String {
    let byte = |byte: u8| match byte.is_ascii_alphanumeric() {
        true => char::from(byte).to_string(),
        false => format!("%{byte:02X}"),
    };
    name.bytes().map(byte).collect()
}

fuzz_target!(|text: &str| {
    let (target, host) = text.split_once('\n').unwrap_or((text, "localhost"));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if let Ok(names) = target::names(path) {
        let is_root = names.len() == 1 && names[0].is_empty();
        // An encoded dot is part of a name, as in OPA.
        let mut raw = path.strip_prefix('/').unwrap_or(path).split('/');
        assert!(is_root || raw.all(|name| !matches!(name, "" | "." | "..")));
        assert!(is_root || names.iter().all(|name| !name.is_empty()));
        // If the names are encoded again, the path must give the same names.
        let again: Vec<_> = names.iter().map(|name| encoded(name)).collect();
        let again = target::names(&format!("/{}", again.join("/")));
        assert!(again.is_ok_and(|again| again == names));
        if let Ok(Route::Data(below) | Route::OldData(below)) = Route::of(&names) {
            assert_eq!(below, names[2..]);
        }
    }
    let parameters = Parameters::read(Some(query));
    let _ = (
        parameters.is_on("pretty"),
        parameters.get("input"),
        parameters.value(),
    );
    let Ok(value) = HeaderValue::from_str(host) else {
        return;
    };
    let headers = HeaderMap::from_iter([(HOST, value)]);
    if HOSTS
        .check(Version::HTTP_11, &headers, &Uri::from_static("/"))
        .is_ok()
    {
        // The server has a list of names here, so `check` refuses an empty host
        // too.
        let name = host.rsplit_once(':').map_or(host, |(name, port)| {
            if port.bytes().all(|byte| byte.is_ascii_digit()) {
                name
            } else {
                host
            }
        });
        let bare = name.trim_start_matches('[').trim_end_matches(']');
        let is_address = bare.parse::<std::net::IpAddr>().is_ok();
        let is_ours = |own: &str| name.eq_ignore_ascii_case(own);
        assert!(
            is_address || is_ours("localhost") || is_ours("opa.example"),
            "{host:?}"
        );
    }
});
