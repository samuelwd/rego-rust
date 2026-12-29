//! Calls of the functions that the host adds.

use super::memo::Memo;
use super::{LIST, Machine, Res, held};
use crate::builtins::raw;
use crate::error::{EvalCode, Fault};
use crate::ir::Custom;
use crate::value::Value;

/// What the calls so far gave.
pub type Answers = Memo<Answer>;

#[derive(Clone)]
pub enum Answer {
    Value(Value),
    Undefined,
    /// An error, and whether it ends the evaluation when it is not strict.
    Error(String, bool),
}

impl Machine<'_> {
    /// Calls a function of the host's. It costs by all that is in the arguments
    /// and in the result: a function can go through both, and what it makes was
    /// counted nowhere else.
    #[cold]
    pub(super) fn custom(&mut self, custom: Custom, args: &[Value]) -> Res<Option<Value>> {
        // Of the program, and not of the machine, which is changed below.
        let program = self.program;
        let internal = |why: &str| Err(Fault::new(EvalCode::Internal, why));
        let Some(function) = program.cache.host.functions.get(usize::from(custom.id)) else {
            return internal("a policy calls a function that the host does not have");
        };
        let name = &function.name;
        let parameters = &function.signature.parameters;
        if parameters.len() != args.len() {
            return internal("a function is called with too many or too few arguments");
        }
        self.context.tick(1)?;
        self.context.within(args)?;
        if args.iter().any(Value::holds_raw) {
            return Err(raw::unread(name));
        }
        let wrong = (parameters.iter().zip(args)).position(|(own, arg)| !own.has(arg));
        if let Some(at) = wrong {
            if !self.strict {
                return Ok(None);
            }
            let (wanted, got) = (parameters[at].as_str(), args[at].type_name());
            let message = format!("{name}: operand {} must be {wanted} but got {got}", at + 1);
            return Err(Fault::new(EvalCode::Type, message));
        }
        // OPA goes by the arguments' text, and so `1` and `1.0` are two.
        let new = || Box::new(Answers::new(true));
        let which = usize::from(custom.id);
        let mut place = None;
        if !function.nondeterministic {
            let known = self.answers.get_or_insert_with(new);
            match known.get(&mut self.context, which, args)? {
                Ok(answer) => {
                    let answer = answer.clone();
                    return self.answered(name, answer);
                }
                Err(free) => place = Some(free),
            }
        }
        let answer = match function.run(args) {
            Ok(None) => Answer::Undefined,
            Err(error) => {
                self.context.grow(error.message.len() as u64)?;
                Answer::Error(error.message, error.ends)
            }
            Ok(Some(value)) => {
                let result = function.signature.result;
                if !result.has(&value) {
                    let (wanted, got) = (result.as_str(), value.type_name());
                    let message = format!("{name}: the result must be {wanted} but is {got}");
                    return Err(Fault::new(EvalCode::Internal, message));
                }
                let value = self.made(value)?;
                // What `made` counts is the value without those in it.
                let below = value.size().saturating_sub(held(&value));
                self.context.grow(below)?;
                self.context.tick(value.size() / 16)?;
                Answer::Value(value)
            }
        };
        if let Some(place) = place {
            self.context.grow(LIST + Answers::entry(args))?;
            let known = self.answers.get_or_insert_with(new);
            known.keep(place, which, args.to_vec(), answer.clone());
        }
        self.answered(name, answer)
    }

    /// What a call comes to.
    fn answered(&self, name: &str, answer: Answer) -> Res<Option<Value>> {
        match answer {
            Answer::Value(value) => Ok(Some(value)),
            Answer::Error(message, ends) if ends || self.strict => {
                let message = format!("{name}: {message}");
                Err(Fault::new(EvalCode::Builtin, message))
            }
            Answer::Undefined | Answer::Error(..) => Ok(None),
        }
    }
}
