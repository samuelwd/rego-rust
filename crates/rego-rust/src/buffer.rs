//! A string being written that knows how long it may become.

use crate::error::{EvalCode, Fault};
use crate::stop::Stop;
use crate::value::Value;

/// How many bytes are written between two looks at whether to stop.
const TURN: usize = 1 << 16;

/// Stops at its limit, before it takes the memory.
#[derive(Debug)]
pub struct Buffer {
    /// Text, but for what `push_bytes` was given.
    bytes: Vec<u8>,
    most: usize,
    /// How long it may become before `far` is asked: `most`, or less when
    /// something may stop the evaluation.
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

    /// The same, which asks meanwhile whether to stop.
    pub fn watched(most: u64, stop: &Stop) -> Buffer {
        let mut out = Buffer::new(most);
        if stop.is_set() {
            out.next = out.most.min(TURN);
            out.stop = Some(stop.clone());
        }
        out
    }

    /// Another of so many bytes, which stops as this one does.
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

    /// Bytes that may be no text. Whoever pushes any ends with `value`.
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

    /// The same character so many times.
    pub fn fill(&mut self, c: char, times: usize) -> Result<(), Fault> {
        self.room(c.len_utf8().saturating_mul(times))?;
        let mut encoded = [0; 4];
        let encoded = c.encode_utf8(&mut encoded).as_bytes();
        for _ in 0..times {
            self.bytes.extend_from_slice(encoded);
        }
        Ok(())
    }

    /// Whether so many bytes more would fit.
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

    /// How many bytes more would fit.
    pub fn left(&self) -> u64 {
        self.most.saturating_sub(self.bytes.len()) as u64
    }

    pub fn ends_with(&self, c: char) -> bool {
        self.bytes.ends_with(c.encode_utf8(&mut [0; 4]).as_bytes())
    }

    /// The text written.
    pub fn done(self) -> String {
        // Bytes that are no text are shown, and never dropped.
        String::from_utf8(self.bytes)
            .unwrap_or_else(|error| crate::runes::shown(error.as_bytes()).into_owned())
    }

    /// The string written, of whatever bytes it holds.
    pub fn value(self) -> Value {
        Value::from_bytes(self.bytes)
    }
}
