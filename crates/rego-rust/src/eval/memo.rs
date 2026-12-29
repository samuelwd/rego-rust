//! Answers of calls, by their arguments, for the rest of an evaluation.
//!
//! An argument can be small and long to read: one list may be in it at many
//! places. So it is hashed and compared with a look at the time.

use super::Res;
use crate::builtins::{Context, kept::Exact};
use crate::value::Value;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::LazyLock;

/// Nobody outside can make arguments of one hash.
static SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// What equal hashes have: the hash, and which of those with it.
type Place = (u64, u32);

pub struct Memo<T> {
    /// Whether `1` and `1.0` are two arguments.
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

    /// How much one more answer takes, without its arguments' own values.
    pub fn entry(args: &[Value]) -> u64 {
        (size_of::<(Place, (usize, Vec<Value>, T))>() + size_of_val(args)) as u64
    }

    /// What the call gave, or else the place to keep it at.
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
