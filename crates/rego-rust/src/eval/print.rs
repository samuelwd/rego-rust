//! `print`, for a host that takes what it writes.
//!
//! An argument is evaluated as a set of its values, and each choice of one value
//! from each argument is a message, as in OPA (`rewritePrintCalls` in
//! `v1/ast/compile.go`, `builtinPrint` in `v1/topdown/print.go`).

use super::{Machine, Res};
use crate::error::EvalCode;
use crate::plan::Print;
use crate::value::{Repr, Value};

/// The steps of a message, and the size of each byte of it. What a hook does with
/// one, such as to write it to a log, takes longer than to make it, and stays: the
/// default limits allow 100,000 messages and 16 MiB.
const MESSAGE: u64 = 1000;
const TEXT: u64 = 16;

impl<'p> Machine<'p> {
    /// Gives the host each message. The call itself always holds.
    pub(super) fn print(&mut self, print: &'p Print) -> Res<()> {
        // Of the program, and not of the machine, which is changed below.
        let program = self.program;
        let Some(hook) = &program.cache.host.print else {
            return Ok(());
        };
        let mut args = Vec::with_capacity(print.args.len());
        let mut failed = None;
        for arg in &print.args {
            let values = match self.collect(arg) {
                // The message comes before the error that ends the evaluation, with
                // no value in its place.
                Err(error) if matches!(error.code, EvalCode::Type | EvalCode::Builtin) => {
                    failed.get_or_insert(error);
                    // Another argument may read the same rule.
                    self.env.forget_unfinished();
                    Vec::new()
                }
                values => values?,
            };
            args.push(self.set_of(values)?);
        }
        let mut chosen = vec![0; args.len()];
        loop {
            self.context.tick(MESSAGE + args.len() as u64)?;
            let mut line = self.context.buffer();
            for (at, (arg, place)) in args.iter().zip(&chosen).enumerate() {
                if at > 0 {
                    line.push(' ')?;
                }
                match arg.items().unwrap_or_default().get(*place) {
                    None => line.push_str("<undefined>")?,
                    Some(Value(Repr::String(text, _))) => line.push_str(text)?,
                    Some(Value(Repr::Bytes(bytes))) => line.push_bytes(bytes)?,
                    Some(value) => value.write_term(&mut line)?,
                }
            }
            self.context.grow(line.len().saturating_mul(TEXT))?;
            self.context.tick(line.len() / 16)?;
            hook.call(&print.location, &line.done());
            // The last argument changes first.
            let next = chosen
                .iter()
                .zip(&args)
                .rposition(|(at, arg)| at + 1 < arg.count());
            let Some(next) = next else { break };
            chosen[next] += 1;
            chosen[next + 1..].fill(0);
        }
        failed.map_or(Ok(()), Err)
    }
}
