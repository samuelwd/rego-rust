//! Graphs as objects: each key is a node, and its value lists the nodes that it
//! leads to.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/graph>

use super::{Context, Failure, Out, list, object};
use crate::value::Value;
use std::collections::HashSet;

/// Returns the nodes that `node` leads to, or `None` if `node` isn't in the
/// graph.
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

/// Returns paths from start nodes present in the graph. A path ends at a
/// node without edges or just before a missing or repeated node. As in OPA,
/// a start node that leads directly to itself appears twice on that path.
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
    /// The nodes from the start to the current node.
    path: Vec<&'v Value>,
    out: Vec<Value>,
}

impl<'v> Paths<'v> {
    /// Adds the current path to the results.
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
