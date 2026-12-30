//! `print`, for a host that receives the messages.
//!
//! Each argument is evaluated to the set of its values. As in OPA, there is a message
//! for each combination of one value from every argument (`rewritePrintCalls` in
//! `v1/ast/compile.go`, `builtinPrint` in `v1/topdown/print.go`).

use super::{Machine, Res};
use crate::error::EvalCode;
use crate::plan::Print;
use crate::value::{Repr, Value};

/// The steps for a message, and the size to count for each byte of it. What a hook does
/// with a message, such as writing it to a log, takes longer than making it, and the
/// result can outlive the evaluation. The default limits allow 100,000 messages and 16
/// MiB.
const MESSAGE: u64 = 1000;
const TEXT: u64 = 16;

impl<'p> Machine<'p> {
    /// Passes each message to the host. A successful `print` always holds.
    /// Argument type and built-in errors are returned after printing the
    /// messages. Other evaluation errors stop printing immediately.
    pub(super) fn print(&mut self, print: &'p Print) -> Res<()> {
        // Borrows from the program and not from the machine, which is changed
        // below.
        let program = self.program;
        let Some(hook) = &program.cache.host.print else {
            return Ok(());
        };
        let mut args = Vec::with_capacity(print.args.len());
        let mut failed = None;
        for arg in &print.args {
            let values = match self.collect(arg) {
                // The message is still printed, without a value for this argument, before
                // the error ends the evaluation.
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
