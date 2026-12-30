//! The memory for the bodies of requests and responses, and for inputs and results that
//! wait to be recorded. Each client has a limit, so that one client can't take the memory
//! of all others. An eighth of the memory is reserved for the admin listener, whose
//! clients have no limit of their own.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hyper::body::Bytes;

use crate::shares::Who;

/// The first bytes of each body or document, which aren't counted. The number of
/// connections and waiting records limits them already. Because of this, most requests
/// are answered even when the memory is in use.
pub(crate) const SMALL: usize = 8 << 10;

/// Who the memory is counted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Payer {
    /// Clients of the admin listener. A part of the memory is reserved for them.
    Admin,
    Client(Who),
    /// A client that hasn't been authenticated yet. All of these clients together have
    /// one part.
    Stranger(Who),
}

/// How much of the memory is in use.
#[derive(Default)]
struct Used {
    all: usize,
    strangers: usize,
    /// The bytes of each client, without the clients of the admin listener.
    each: HashMap<Who, usize>,
}

pub(crate) struct Buffers {
    most: usize,
    /// The divisor for the part that one client can have: 2 means a half, and so on.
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

    /// Returns the holder for memory whose size isn't known yet.
    pub fn open(self: &Arc<Self>, payer: &Payer) -> Held {
        Held {
            buffers: Arc::clone(self),
            payer: payer.clone(),
            counted: 0,
        }
    }

    /// Takes memory of this size. Returns `None` if there isn't enough left.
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

/// A part of the memory. It is given back when this value is dropped.
pub(crate) struct Held {
    buffers: Arc<Buffers>,
    payer: Payer,
    counted: usize,
}

impl Held {
    /// Increases the memory to `bytes` in all. If there isn't enough left, returns
    /// `false` and keeps the size as it is.
    pub fn grow(&mut self, bytes: usize) -> bool {
        let more = bytes.saturating_sub(SMALL).saturating_sub(self.counted);
        if more > 0 && !self.buffers.add(&self.payer, more) {
            return false;
        }
        self.counted += more;
        true
    }

    /// Makes room for `more` bytes in a list whose memory this value counts. The capacity
    /// is at least doubled each time, but goes above `most` only if the bytes need it.
    /// Returns an error if there isn't enough memory.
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

/// Returns the body of a response. Its memory is given back after the body was sent.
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
    // The list can have twice the capacity that it needs, and the rest isn't counted.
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
        // Each stranger can have a quarter, and all strangers together a half.
        let strangers = [of(&stranger(1), 16), of(&stranger(2), 16)];
        assert!(strangers.iter().all(Option::is_some));
        assert!(of(&stranger(3), 1).is_none() && of(&stranger(1), 1).is_none());
        // A small body is always accepted.
        assert!(of(&stranger(1), 0).is_some());
        drop(strangers);
        // Each client can have a half, and a part is reserved for the admin listener.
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
