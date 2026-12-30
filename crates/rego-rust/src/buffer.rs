//! A buffer for text that has a size limit.

use crate::error::{EvalCode, Fault};
use crate::stop::Stop;
use crate::value::Value;

/// The number of bytes that a watched buffer accepts between two checks of
/// whether to stop. A single write can be longer, and is checked once before
/// it.
const TURN: usize = 1 << 16;

/// Refuses a write that would make the text longer than the limit.
#[derive(Debug)]
pub struct Buffer {
    /// UTF-8, unless `push_bytes` added other bytes.
    bytes: Vec<u8>,
    most: usize,
    /// The length up to which `far` isn't called. This is `most`, or less if
    /// something can stop the evaluation.
    next: usize,
    stop: Option<Stop>,
}

impl Buffer {
    pub fn new(most: u64) -> Buffer {
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        Buffer {
            bytes: Vec::new(),
            most,
            next: most,
            stop: None,
        }
    }

    /// Like `new`, but also checks regularly whether the evaluation must stop.
    pub fn watched(most: u64, stop: &Stop) -> Buffer {
        let mut out = Buffer::new(most);
        if stop.is_set() {
            out.next = out.most.min(TURN);
            out.stop = Some(stop.clone());
        }
        out
    }

    /// Creates another buffer with this limit in bytes, which stops for the
    /// same reasons.
    pub fn beside(&self, most: u64) -> Buffer {
        match &self.stop {
            Some(stop) => Buffer::watched(most, stop),
            None => Buffer::new(most),
        }
    }

    #[inline]
    pub fn push_str(&mut self, text: &str) -> Result<(), Fault> {
        self.push_bytes(text.as_bytes())
    }

    /// Appends bytes that may not be UTF-8. `value` keeps them as they are,
    /// and `done` replaces invalid bytes with U+FFFD.
    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), Fault> {
        self.room(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    #[inline]
    pub fn push(&mut self, c: char) -> Result<(), Fault> {
        if let (true, Ok(byte)) = (c.is_ascii(), u8::try_from(c)) {
            self.room(1)?;
            self.bytes.push(byte);
            return Ok(());
        }
        self.push_str(c.encode_utf8(&mut [0; 4]))
    }

    /// Appends the same character `times` times.
    pub fn fill(&mut self, c: char, times: usize) -> Result<(), Fault> {
        self.room(c.len_utf8().saturating_mul(times))?;
        let mut encoded = [0; 4];
        let encoded = c.encode_utf8(&mut encoded).as_bytes();
        for _ in 0..times {
            self.bytes.extend_from_slice(encoded);
        }
        Ok(())
    }

    /// Fails if this many more bytes don't fit.
    #[inline]
    pub fn room(&mut self, more: usize) -> Result<(), Fault> {
        if self.next.saturating_sub(self.bytes.len()) < more {
            return self.far(more);
        }
        Ok(())
    }

    #[cold]
    fn far(&mut self, more: usize) -> Result<(), Fault> {
        if self.most.saturating_sub(self.bytes.len()) < more {
            return Err(Fault::new(
                EvalCode::Size,
                "a text being written is too large",
            ));
        }
        if let Some(stop) = &self.stop {
            stop.check()?;
        }
        let next = self.bytes.len().saturating_add(more).saturating_add(TURN);
        self.next = next.min(self.most);
        Ok(())
    }

    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Returns how many more bytes fit.
    pub fn left(&self) -> u64 {
        self.most.saturating_sub(self.bytes.len()) as u64
    }

    pub fn ends_with(&self, c: char) -> bool {
        self.bytes.ends_with(c.encode_utf8(&mut [0; 4]).as_bytes())
    }

    /// Returns the text.
    pub fn done(self) -> String {
        // Invalid UTF-8 is replaced by visible characters, not dropped.
        String::from_utf8(self.bytes)
            .unwrap_or_else(|error| crate::runes::shown(error.as_bytes()).into_owned())
    }

    /// Returns the content as a string value, even if it isn't UTF-8.
    pub fn value(self) -> Value {
        Value::from_bytes(self.bytes)
    }
}
