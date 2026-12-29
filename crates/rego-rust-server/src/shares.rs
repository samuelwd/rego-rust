//! How many requests of one client are evaluated or wait at once, so that a
//! client can't take every place in the queue.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use crate::auth::Client;
use crate::connections::group;

/// Whose requests count together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Who {
    Client(Client),
    /// One that isn't authenticated.
    Address(IpAddr),
    /// The same on a Unix socket.
    Socket,
}

impl Who {
    pub fn of(client: Option<&Client>, address: Option<IpAddr>) -> Self {
        match (client, address) {
            (Some(client), _) => Who::Client(client.clone()),
            (None, Some(address)) => Who::Address(group(address)),
            (None, None) => Who::Socket,
        }
    }
}

pub(crate) struct Shares {
    most: usize,
    held: Mutex<HashMap<Client, usize>>,
}

impl Shares {
    /// A part of all places for each client: a half for 2, and so on. One at least.
    pub fn new(places: usize, part: usize) -> Arc<Self> {
        Arc::new(Shares {
            most: (places / part).max(1),
            held: Mutex::default(),
        })
    }

    /// Counts a request of a client, or gives `None` if it has too many.
    pub fn take(self: &Arc<Self>, client: &Client) -> Option<Share> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(client.clone()).or_default();
        if *count >= self.most {
            return None;
        }
        *count += 1;
        Some(Share {
            shares: Arc::clone(self),
            client: client.clone(),
        })
    }
}

/// A request that counts for its client until this is dropped.
pub(crate) struct Share {
    shares: Arc<Shares>,
    client: Client,
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self
            .shares
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_has_half_and_gives_it_back() {
        let shares = Shares::new(5, 2);
        let (one, other) = (
            Client::Token("one".into()),
            Client::Certificate("one".into()),
        );
        let held = [shares.take(&one).unwrap(), shares.take(&one).unwrap()];
        assert!(shares.take(&one).is_none());
        assert!(shares.take(&other).is_some());
        drop(held);
        assert!(shares.held.lock().unwrap().is_empty());
        assert!(Shares::new(1, 2).take(&one).is_some());
        // With both names there's a place left for others.
        let shares = Shares::new(3, 3);
        let _held = [&one, &other].map(|client| shares.take(client).unwrap());
        assert!(shares.take(&one).is_none() && shares.take(&other).is_none());
    }
}
