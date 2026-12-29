//! The memory for the bodies of requests and responses, and for
//! inputs and results that wait to be recorded. Nobody can take so much of it that others have none.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hyper::body::Bytes;

use crate::shares::Who;

/// The first bytes of each body or document, which count for nothing: there are only as
/// many of them as connections and waiting records. So most requests get in when the
/// memory is in use.
pub(crate) const SMALL: usize = 8 << 10;

/// Whose memory it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Payer {
    /// Clients of the admin listener. A part is theirs alone.
    Admin,
    Client(Who),
    /// One that nobody has let in yet. All of these together have a part.
    Stranger(Who),
}

/// How much is taken.
#[derive(Default)]
struct Used {
    all: usize,
    strangers: usize,
    /// Without those of the admin listener.
    each: HashMap<Who, usize>,
}

pub(crate) struct Buffers {
    most: usize,
    /// What one client can have of it: a half for 2, and so on.
    part: usize,
    used: Mutex<Used>,
}

impl Buffers {
    pub fn new(bytes: usize, part: usize) -> Arc<Self> {
        Arc::new(Buffers {
            most: bytes,
            part,
            used: Mutex::default(),
        })
    }

    fn used(&self) -> MutexGuard<'_, Used> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Memory for something whose length isn't known yet.
    pub fn open(self: &Arc<Self>, payer: &Payer) -> Held {
        Held {
            buffers: Arc::clone(self),
            payer: payer.clone(),
            counted: 0,
        }
    }

    /// Memory for so many bytes, if there's enough left.
    pub fn take(self: &Arc<Self>, payer: &Payer, bytes: usize) -> Option<Held> {
        let mut held = self.open(payer);
        held.grow(bytes).then_some(held)
    }

    fn add(&self, payer: &Payer, bytes: usize) -> bool {
        let mut used = self.used();
        let after = |now: usize, most: usize| now.checked_add(bytes).filter(|sum| *sum <= most);
        let (who, is_stranger) = match payer {
            Payer::Admin => {
                let all = after(used.all, self.most);
                used.all = all.unwrap_or(used.all);
                return all.is_some();
            }
            Payer::Client(who) => (who, false),
            Payer::Stranger(who) => (who, true),
        };
        let own = used.each.get(who).copied().unwrap_or(0);
        let part = if is_stranger { 4 } else { self.part };
        let (Some(all), Some(own)) = (
            after(used.all, self.most - self.most / 8),
            after(own, self.most / part),
        ) else {
            return false;
        };
        if is_stranger {
            let Some(strangers) = after(used.strangers, self.most / 2) else {
                return false;
            };
            used.strangers = strangers;
        }
        used.all = all;
        used.each.insert(who.clone(), own);
        true
    }

    fn give_back(&self, payer: &Payer, bytes: usize) {
        let mut used = self.used();
        used.all -= bytes;
        let who = match payer {
            Payer::Admin => return,
            Payer::Client(who) => who,
            Payer::Stranger(who) => {
                used.strangers -= bytes;
                who
            }
        };
        if let Some(own) = used.each.get_mut(who) {
            *own -= bytes;
            if *own == 0 {
                used.each.remove(who);
            }
        }
    }
}

/// A part of the memory, given back when it's dropped.
pub(crate) struct Held {
    buffers: Arc<Buffers>,
    payer: Payer,
    counted: usize,
}

impl Held {
    /// Takes more, up to so many bytes in all. If there isn't enough left, it stays as it
    /// is.
    pub fn grow(&mut self, bytes: usize) -> bool {
        let more = bytes.saturating_sub(SMALL).saturating_sub(self.counted);
        if more > 0 && !self.buffers.add(&self.payer, more) {
            return false;
        }
        self.counted += more;
        true
    }

    /// Makes room for more bytes in a list that this is the memory of, in steps that
    /// double it, but for no more than `most` in all. The error is that there's no memory.
    pub fn make_room(&mut self, list: &mut Vec<u8>, more: usize, most: usize) -> Result<(), ()> {
        if more <= list.capacity() - list.len() {
            return Ok(());
        }
        let needed = list.len() + more;
        let size = needed
            .max(list.capacity() * 2)
            .max(SMALL)
            .min(most.max(needed));
        if !self.grow(size) {
            return Err(());
        }
        list.reserve_exact(size - list.len());
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.counted > 0 {
            self.buffers.give_back(&self.payer, self.counted);
        }
    }
}

/// The body of a response, whose memory is given back when it's sent.
pub(crate) fn body_of(mut bytes: Vec<u8>, held: Held) -> Bytes {
    struct Owner(
        Vec<u8>,
        #[expect(dead_code, reason = "held until the bytes are gone")] Held,
    );
    impl AsRef<[u8]> for Owner {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    // It can have room for twice as much, which isn't counted.
    bytes.shrink_to_fit();
    Bytes::from_owner(Owner(bytes, held))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Client;

    const KB: usize = 1 << 10;

    fn client(name: &str) -> Payer {
        Payer::Client(Who::Client(Client::Token(name.into())))
    }

    fn stranger(last: u8) -> Payer {
        Payer::Stranger(Who::Address([192, 0, 2, last].into()))
    }

    #[test]
    fn memory_comes_back_with_the_last_byte() {
        let buffers = Buffers::new(64 * KB, 2);
        let one = client("one");
        let held = buffers.take(&one, 32 * KB + SMALL).unwrap();
        assert!(buffers.take(&one, SMALL + 1).is_none());
        let body = body_of(vec![1, 2, 3], held);
        let part = body.slice(1..);
        drop(body);
        assert!(buffers.take(&one, SMALL + 1).is_none());
        drop(part);
        assert!(buffers.take(&one, usize::MAX).is_none());
        assert!(buffers.take(&one, 32 * KB + SMALL).is_some());
        assert!(buffers.used().each.is_empty() && buffers.used().all == 0);
    }

    #[test]
    fn nobody_takes_what_others_need() {
        let buffers = Buffers::new(64 * KB, 2);
        let of = |payer: &Payer, kilobytes: usize| buffers.take(payer, kilobytes * KB + SMALL);
        // Strangers have a quarter each, and half together.
        let strangers = [of(&stranger(1), 16), of(&stranger(2), 16)];
        assert!(strangers.iter().all(Option::is_some));
        assert!(of(&stranger(3), 1).is_none() && of(&stranger(1), 1).is_none());
        // What is small gets in.
        assert!(of(&stranger(1), 0).is_some());
        drop(strangers);
        // Each client has half, and a part is left for the admin listener.
        let _one = of(&client("one"), 32).unwrap();
        assert!(of(&client("one"), 1).is_none());
        let _other = of(&client("other"), 24).unwrap();
        assert!(of(&client("other"), 1).is_none() && of(&client("more"), 1).is_none());
        let _admin = of(&Payer::Admin, 8).unwrap();
        assert!(of(&Payer::Admin, 1).is_none());
    }

    #[test]
    fn a_list_grows_with_what_comes() {
        let buffers = Buffers::new(64 * KB, 2);
        let mut held = buffers.open(&client("one"));
        let mut list = Vec::new();
        held.make_room(&mut list, 1, 100 * KB).unwrap();
        assert_eq!((list.capacity(), held.counted), (SMALL, 0));
        list.resize(SMALL, 0);
        held.make_room(&mut list, 1, 100 * KB).unwrap();
        assert_eq!((list.capacity(), held.counted), (2 * SMALL, SMALL));
        list.resize(2 * SMALL, 0);
        held.make_room(&mut list, 1, 2 * SMALL + 10).unwrap();
        assert_eq!(list.capacity(), 2 * SMALL + 10);
        assert!(held.make_room(&mut list, 40 * KB, 100 * KB).is_err());
        assert_eq!(held.counted, SMALL + 10);
    }
}
