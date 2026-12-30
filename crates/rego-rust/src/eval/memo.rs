//! Caches call results by function and arguments for the lifetime of the
//! evaluation or the current `with` environment.
//!
//! An argument can take little memory and still take long to read, because it can
//! contain the same list in many places. Hashing and comparing arguments therefore
//! check meanwhile whether to stop.

use super::Res;
use crate::builtins::{Context, kept::Exact};
use crate::value::Value;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::LazyLock;

/// A random seed, which makes it hard to choose many arguments that have the same
/// hash.
static SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// A hash, and a number that distinguishes the entries with the same hash.
type Place = (u64, u32);

pub struct Memo<T> {
    /// Whether `1` and `1.0` are different arguments.
    exact: bool,
    kept: HashMap<Place, (usize, Vec<Value>, T)>,
}

impl<T> Memo<T> {
    pub fn new(exact: bool) -> Memo<T> {
        Memo {
            exact,
            kept: HashMap::new(),
        }
    }

    /// Returns the size of one more entry, without the values in its arguments.
    pub fn entry(args: &[Value]) -> u64 {
        (size_of::<(Place, (usize, Vec<Value>, T))>() + size_of_val(args)) as u64
    }

    /// Returns the result of an earlier call, or the place at which to keep a
    /// new one.
    pub fn get(
        &self,
        context: &mut Context,
        which: usize,
        args: &[Value],
    ) -> Res<Result<&T, Place>> {
        let hash = Self::hash(context, which, args)?;
        let mut nth = 0;
        'next: loop {
            let place = (hash, nth);
            let Some((of, own, answer)) = self.kept.get(&place) else {
                return Ok(Err(place));
            };
            nth += 1;
            if *of != which || own.len() != args.len() {
                continue;
            }
            for (a, b) in own.iter().zip(args) {
                let same = match self.exact {
                    true => Exact::same(context, a, b)?,
                    false => context.same(a, b)?,
                };
                if !same {
                    continue 'next;
                }
            }
            return Ok(Ok(answer));
        }
    }

    pub fn keep(&mut self, place: Place, which: usize, args: Vec<Value>, answer: T) {
        self.kept.insert(place, (which, args, answer));
    }

    fn hash(context: &mut Context, which: usize, args: &[Value]) -> Res<u64> {
        let mut hasher = SEED.build_hasher();
        hasher.write_usize(which);
        for arg in args {
            context.hash(arg, &mut hasher)?;
        }
        Ok(hasher.finish())
    }
}
