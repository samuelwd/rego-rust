//! Functions about Rego itself: `rego.parse_module`, and the annotations that
//! `rego.metadata.chain` and `rego.metadata.rule` return.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/rego>

pub mod annotations;
mod module;

use super::{Context, Failure, Out, failed, text};
use crate::ast::{Stmt, TemplatePart};
use crate::error::{EvalCode, Fault, LoadCode, LoadError};
use crate::lexer::{self, Part, Tok, Token};
use crate::parser;
use crate::program::MAX_SOURCE;
use crate::value::Value;
use std::sync::Arc;

/// The size in bytes that the syntax tree takes for each token.
const TREE: usize = 200;
/// The additional size for each statement, in a list that doubles its capacity
/// as it grows.
const STATEMENT: usize = 2 * size_of::<Stmt>();
/// The additional size for a template string: its parts, and the lists of the parts and of
/// their tokens. Each list starts with room for four.
const TEMPLATE: usize = 4 * (size_of::<TemplatePart>() + size_of::<Part>() + size_of::<Token>());
/// The size in bytes to count for a comment, in addition to its text: two objects with
/// five names. [`module::write`] doubles the number, and the objects can take twice as
/// much again.
const COMMENT: usize = 128;

pub fn parse_module(context: &mut Context, args: &[Value]) -> Out {
    let (name, source) = (text(args, 0)?, text(args, 1)?);
    if source.len() > MAX_SOURCE {
        let message = format!("the module is longer than {MAX_SOURCE} bytes");
        return Err(Fault::new(EvalCode::Size, message).into());
    }
    context.tick(source.len() as u64)?;
    // Each byte can be a token, and the tree has at least one term for most tokens. Each
    // `#` can start a comment.
    let comments = source.bytes().filter(|b| *b == b'#').count();
    let tokens = source.len().saturating_mul(size_of::<Token>());
    context.room(tokens.saturating_add(comments.saturating_mul(COMMENT)))?;
    if context.is_apart(source.len() as u64) {
        let (name, source) = (name.to_owned(), source.to_owned());
        let each = size_of::<Token>() + TREE;
        let made = context.made_from(source.len(), 5 * each as u64 / 2);
        let bytes = made.saturating_add(source.len() as u64);
        return context.apart_with(bytes, move |context| read(context, &name, &source))?;
    }
    read(context, name, source)
}

fn read(context: &mut Context, name: &str, source: &str) -> Out {
    let file: Arc<str> = name.into();
    let (tokens, comments) = lexer::tokens_and_comments(&file, source).map_err(unread)?;
    let tree = in_tree(&tokens);
    context.room(tree)?;
    let tokens: Arc<[Token]> = tokens.into();
    let module = parser::module_of(file.clone(), tokens.clone()).map_err(unread)?;
    // The values are made while the tree still exists. The tree counts half, because values
    // may take twice their counted size.
    let held = tree as u64 / 2;
    context.size -= held;
    let made = module::write(context, name, source, &module, tokens, comments);
    context.size += held;
    made
}

/// Returns the largest size that the syntax tree of these tokens can take.
fn in_tree(tokens: &[Token]) -> usize {
    let mut taken = 0_usize;
    let mut row = 0;
    for token in tokens {
        // A statement begins on a new line, or after one of these symbols.
        let begins = token.row != row;
        let more = match &token.tok {
            Tok::Sym(";" | "{" | "|") => STATEMENT,
            Tok::Template(parts) => {
                let inner = parts.iter().map(|part| match part {
                    Part::Text(text) => text.len(),
                    Part::Tokens(tokens) => in_tree(tokens),
                });
                TEMPLATE + inner.sum::<usize>()
            }
            _ => 0,
        };
        taken = taken.saturating_add(TREE + more + if begins { STATEMENT } else { 0 });
        row = token.end_row;
    }
    taken
}

/// Returns the error for a module without a syntax tree. If OPA could parse the
/// module, the error ends the evaluation instead of only failing the call.
fn unread(error: LoadError) -> Failure {
    let code = match error.code {
        LoadCode::TooLarge => EvalCode::Depth,
        // OPA's parser accepts these modules, and its compiler reports the
        // errors later.
        LoadCode::Unsupported | LoadCode::Compile => EvalCode::Internal,
        _ => return Failure::Failed(error.to_string()),
    };
    Fault::new(code, error.to_string()).into()
}

/// Calls of these two functions are replaced when a policy is loaded. A call
/// that is still evaluated is outside a rule.
pub fn metadata_chain(_: &mut Context, _: &[Value]) -> Out {
    failed("the rego.metadata.chain function must only be called within the scope of a rule")
}

pub fn metadata_rule(_: &mut Context, _: &[Value]) -> Out {
    failed("the rego.metadata.rule function must only be called within the scope of a rule")
}
