#![no_main]
//! The body of a request: a value within the limits, or an error. What is read is
//! what the engine's own parsers read, and the indented form is the same value.

include!("server.rs");

use libfuzzer_sys::fuzz_target;
use rego_rust::json;

const MOST: usize = 1 << 20;

fuzz_target!(|bytes: &[u8]| {
    let Some((kind, body)) = bytes.split_first() else {
        return;
    };
    let body = match kind & 1 {
        0 => body.to_vec(),
        _ => {
            let memory = buffers::Buffers::new(8 * MOST, 2);
            let mut held = memory.open(&buffers::Payer::Admin);
            match body::unpacked(body, MOST, &mut held) {
                body::Unpacked::Whole(body) => body,
                body::Unpacked::Invalid(_) => return,
                body::Unpacked::NoMemory => panic!("there's enough"),
            }
        }
    };
    assert!(body.len() <= MOST);
    if kind & 2 != 0 {
        let _ = body::yaml_of(body, MOST);
        return;
    }
    let text = std::str::from_utf8(&body).map(str::to_owned);
    let read = body::json_of(body, MOST);
    if let Ok(text) = text
        && let Ok(whole) = body::whole_json(&text, MOST)
    {
        assert!(
            read.as_ref()
                .is_ok_and(|read| read.as_ref() == Some(&whole))
        );
    }
    if let Ok(Some(value)) = read {
        let compact = json::to_json(&value);
        let pretty = answer::indented(&compact, 16 * MOST).expect("a small one fits");
        assert_eq!(json::parse(&pretty).as_ref(), Ok(&value));
    }
});
