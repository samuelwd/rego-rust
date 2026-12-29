//! What Rego says about itself: `rego.parse_module`, and the annotations
//! `rego.metadata.chain` and `rego.metadata.rule` give.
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

/// What the tree takes for a token, in bytes.
const TREE: usize = 200;
/// What the tree takes in addition for each statement, in a list that doubles.
const STATEMENT: usize = 2 * size_of::<Stmt>();
/// What a template string takes in addition: its parts, and the lists of them and of their
/// tokens, which begin with room for four.
const TEMPLATE: usize = 4 * (size_of::<TemplatePart>() + size_of::<Part>() + size_of::<Token>());
/// What a comment counts, in bytes, beside its text: two objects with five names.
/// [`module::write`] doubles it, and they take up to twice as much again.
const COMMENT: usize = 128;

pub fn parse_module(context: &mut Context, args: &[Value]) -> Out {
    let (name, source) = (text(args, 0)?, text(args, 1)?);
    if source.len() > MAX_SOURCE {
        let message = format!("the module is longer than {MAX_SOURCE} bytes");
        return Err(Fault::new(EvalCode::Size, message).into());
    }
    context.tick(source.len() as u64)?;
    // Each byte can be a token, and the tree has a term or more for most tokens. Each `#`
    // can be a comment.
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
    // The values are made beside the tree. It counts half, as they may take twice their size.
    let held = tree as u64 / 2;
    context.size -= held;
    let made = module::write(context, name, source, &module, tokens, comments);
    context.size += held;
    made
}

/// The most that the tree of these tokens takes.
fn in_tree(tokens: &[Token]) -> usize {
    let mut taken = 0_usize;
    let mut row = 0;
    for token in tokens {
        // A statement begins on a line of its own, or after one of these.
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

/// Why there is no tree. What OPA could read is no failure of the module's.
fn unread(error: LoadError) -> Failure {
    let code = match error.code {
        LoadCode::TooLarge => EvalCode::Depth,
        // The parser of OPA has no such errors: its compiler finds them later.
        LoadCode::Unsupported | LoadCode::Compile => EvalCode::Internal,
        _ => return Failure::Failed(error.to_string()),
    };
    Fault::new(code, error.to_string()).into()
}

/// These two are answered when a policy is loaded. A call that is left is
/// one outside a rule.
pub fn metadata_chain(_: &mut Context, _: &[Value]) -> Out {
    failed("the rego.metadata.chain function must only be called within the scope of a rule")
}

pub fn metadata_rule(_: &mut Context, _: &[Value]) -> Out {
    failed("the rego.metadata.rule function must only be called within the scope of a rule")
}
