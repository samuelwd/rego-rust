//! Graphs as objects: each key a node, its value the nodes it leads to.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/graph>

use super::{Context, Failure, Out, list, object};
use crate::value::Value;
use std::collections::HashSet;

/// The nodes that one leads to, if it is in the graph.
fn edges<'v>(
    context: &mut Context,
    graph: &'v Value,
    node: &Value,
) -> Result<Option<&'v [Value]>, Failure> {
    let among = graph.pairs().map_or(0, <[_]>::len);
    context.tick(1 + node.finding(among))?;
    Ok(context
        .find(graph, node)?
        .map(|to| to.items().unwrap_or_default()))
}

pub fn reachable(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let mut left: Vec<&Value> = list(args, 1)?.iter().collect();
    let mut found = HashSet::new();
    while let Some(node) = left.pop() {
        if let Some(next) = edges(context, &args[0], node)? {
            context.tick(node.reading())?;
            if found.insert(node) {
                context.tick(next.len() as u64)?;
                left.extend(next);
            }
        }
    }
    context.tick(Value::sorting(found.iter().copied()))?;
    Ok(context.set(found.into_iter().cloned().collect())?)
}

/// Every path that goes on until it ends or meets itself, as OPA follows them:
/// a start that leads to itself is on its path twice.
pub fn reachable_paths(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let mut paths = Paths {
        graph: &args[0],
        path: Vec::new(),
        out: Vec::new(),
    };
    for start in list(args, 1)? {
        let Some(next) = edges(context, &args[0], start)? else {
            continue;
        };
        paths.path.push(start);
        if next.is_empty() {
            paths.end(context)?;
        }
        for node in next {
            paths.follow(context, node)?;
        }
        paths.path.pop();
    }
    context.tick(Value::sorting(paths.out.iter()))?;
    Ok(context.set(paths.out)?)
}

struct Paths<'v> {
    graph: &'v Value,
    /// The nodes from the start to here.
    path: Vec<&'v Value>,
    out: Vec<Value>,
}

impl<'v> Paths<'v> {
    /// The path ends here.
    fn end(&mut self, context: &mut Context) -> Result<(), Failure> {
        context.tick(self.path.len() as u64)?;
        context.grow(self.path.len() as u64 * 24)?;
        let path = self.path.iter().map(|node| (*node).clone());
        self.out.push(Value::array(path.collect()));
        Ok(())
    }

    fn follow(&mut self, context: &mut Context, node: &'v Value) -> Result<(), Failure> {
        let Some(next) = edges(context, self.graph, node)? else {
            return self.end(context);
        };
        self.path.push(node);
        if next.is_empty() {
            self.end(context)?;
        }
        for node in next {
            context.tick((self.path.len() as u64).saturating_mul(1 + node.reading()))?;
            if self.path.contains(&node) {
                self.end(context)?;
            } else {
                crate::stack::with_room(|| self.follow(context, node))?;
            }
        }
        self.path.pop();
        Ok(())
    }
}
