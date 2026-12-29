//! What is kept because evaluating it again could give something else.
//!
//! OPA keeps a function's value by its arguments until the evaluation ends, or
//! until the statement with a `with` it was called in does (`evalCache` in
//! `v1/topdown/eval.go` at v1.22.2). Nobody can tell from a function that always
//! gives the same, so only one that can reach a call that doesn't is kept here.

use super::env::Applied;
use super::{LIST, Machine, Res};
use crate::ir::Callee;
use crate::plan::Group;
use crate::value::Value;

impl<'p> Machine<'p> {
    /// Whether evaluating the group twice may give two values.
    #[inline]
    pub(super) fn varies(&self, group: &Group) -> bool {
        group.varies || self.env.mocks.varies()
    }

    /// A function's value, evaluated for the first of the calls with these
    /// arguments. As in OPA, a call that gives none is evaluated again.
    #[cold]
    pub(super) fn applied_once(&mut self, id: usize, args: &[Value]) -> Res<Option<Value>> {
        self.context.tick(1)?;
        // As in OPA, `1` and `1.0` are one argument.
        let new = || Box::new(Applied::new(false));
        // To look for the arguments is to read them.
        self.context.within(args)?;
        let known = self.env.given_before.get_or_insert_with(new);
        let place = match known.get(&mut self.context, id, args)? {
            Ok(value) => return Ok(Some(value.clone())),
            Err(place) => place,
        };
        let program = self.program;
        let value = self.applied(&program.functions[id], args)?;
        if let Some(value) = &value {
            // The values are counted where they are made.
            self.context.grow(LIST + Applied::entry(args))?;
            let known = self.env.given_before.get_or_insert_with(new);
            known.keep(place, id, args.to_vec(), value.clone());
        }
        Ok(value)
    }

    /// Calls what a `with` put in a function's place. Its own body calls every
    /// function itself, in one world for all the calls of one `with`.
    #[cold]
    pub(super) fn call_unmocked(&mut self, by: Callee, args: &[Value]) -> Res<Option<Value>> {
        let plain = self.env.plain.take();
        let mut plain = plain.unwrap_or_else(|| Box::new(self.env.without_mocks()));
        std::mem::swap(&mut self.env, &mut *plain);
        let result = self.call_itself(by, args);
        std::mem::swap(&mut self.env, &mut *plain);
        self.env.plain = Some(plain);
        result
    }
}
