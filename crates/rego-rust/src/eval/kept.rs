//! Results that are kept because a second evaluation could give another result.
//!
//! OPA keeps the result of a function for its arguments until the evaluation ends,
//! or until the statement with the `with` around the call ends (`evalCache` in
//! `v1/topdown/eval.go` at v1.22.2). This makes no difference for a function that
//! always returns the same result. The evaluator caches functions that may reach
//! a varying call and all functions in an environment with a varying replacement.

use super::env::Applied;
use super::{LIST, Machine, Res};
use crate::ir::Callee;
use crate::plan::Group;
use crate::value::Value;

impl<'p> Machine<'p> {
    /// Returns whether two evaluations of the group can give different values.
    #[inline]
    pub(super) fn varies(&self, group: &Group) -> bool {
        group.varies || self.env.mocks.varies()
    }

    /// Returns the first defined result for these arguments and reuses it on
    /// later calls. As in OPA, an undefined result isn't cached, so the next
    /// call evaluates the function again.
    #[cold]
    pub(super) fn applied_once(&mut self, id: usize, args: &[Value]) -> Res<Option<Value>> {
        self.context.tick(1)?;
        // As in OPA, `1` and `1.0` are the same argument.
        let new = || Box::new(Applied::new(false));
        // Looking up the arguments means reading them.
        self.context.within(args)?;
        let known = self.env.given_before.get_or_insert_with(new);
        let place = match known.get(&mut self.context, id, args)? {
            Ok(value) => return Ok(Some(value.clone())),
            Err(place) => place,
        };
        let program = self.program;
        let value = self.applied(&program.functions[id], args)?;
        if let Some(value) = &value {
            // The size of the value was already counted when the value was
            // made.
            self.context.grow(LIST + Applied::entry(args))?;
            let known = self.env.given_before.get_or_insert_with(new);
            known.keep(place, id, args.to_vec(), value.clone());
        }
        Ok(value)
    }

    /// Calls the function that a `with` put in place of another. Functions
    /// called in its body aren't replaced. All calls under the same `with`
    /// share one environment for this.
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
