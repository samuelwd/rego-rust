//! The open connections of a listener. This module decides which connection to close when
//! there are too many.
//!
//! A connection is a stranger's until its client has been recognized. A newer connection
//! can displace a stranger's connection, but not a recognized one. So strangers can't
//! keep clients out by holding connections open. A client that has just connected is a
//! stranger too. Therefore the connection to close is chosen from the address that has
//! the most strangers, or from the new connection's own address if that has too many
//! connections.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, watch};

use crate::auth::Client;

pub(crate) struct Connections {
    most: usize,
    /// The maximum number of connections from one address, if there is a limit.
    most_of_address: Option<usize>,
    /// The maximum number of connections of one named client that can't be displaced.
    most_of_client: usize,
    open: Mutex<Open>,
    /// The number of connections whose task still runs, including displaced ones.
    running: watch::Sender<usize>,
}

/// The open connections by their number. Newer connections have higher numbers.
#[derive(Default)]
struct Open {
    next: u64,
    all: HashMap<u64, One>,
    /// Connections of a Unix socket have no address, and count as one address.
    addresses: HashMap<Option<IpAddr>, OfAddress>,
    /// The addresses that have strangers, ordered by the number of strangers and then by
    /// the age of the oldest one. A connection of the last address is closed first.
    crowds: BTreeSet<(usize, Reverse<u64>, Option<IpAddr>)>,
    /// The number of connections of each client that can't be displaced.
    clients: HashMap<Client, usize>,
}

struct One {
    address: Option<IpAddr>,
    displaced: Arc<Notify>,
    /// Set if the connection counts for a client in [`Open::clients`].
    client: Option<Client>,
}

#[derive(Default)]
struct OfAddress {
    open: usize,
    strangers: BTreeSet<u64>,
}

impl OfAddress {
    fn crowd(&self, address: Option<IpAddr>) -> Option<(usize, Reverse<u64>, Option<IpAddr>)> {
        let oldest = self.strangers.first()?;
        Some((self.strangers.len(), Reverse(*oldest), address))
    }
}

impl Open {
    /// Changes the entry of an address, and updates its place in `crowds`.
    fn change(&mut self, address: Option<IpAddr>, change: impl FnOnce(&mut OfAddress)) {
        let of_address = self.addresses.entry(address).or_default();
        if let Some(crowd) = of_address.crowd(address) {
            self.crowds.remove(&crowd);
        }
        change(of_address);
        self.crowds.extend(of_address.crowd(address));
        if of_address.open == 0 {
            self.addresses.remove(&address);
        }
    }

    fn add(&mut self, address: Option<IpAddr>, displaced: Arc<Notify>) -> u64 {
        let number = self.next;
        self.next += 1;
        let one = One {
            address,
            displaced,
            client: None,
        };
        self.all.insert(number, one);
        self.change(address, |own| {
            own.open += 1;
            own.strangers.insert(number);
        });
        number
    }

    /// Returns whether the connection can't be displaced from now on. That is the case if
    /// the client has no name, or has fewer than `most` of these connections.
    fn recognize(&mut self, number: u64, client: Option<&Client>, most: usize) -> bool {
        let Some(one) = self.all.get_mut(&number) else {
            return false;
        };
        if let Some(client) = client {
            let count = self.clients.entry(client.clone()).or_default();
            if *count >= most {
                return false;
            }
            *count += 1;
            one.client = Some(client.clone());
        }
        let address = one.address;
        self.change(address, |own| {
            own.strangers.remove(&number);
        });
        true
    }

    fn forget(&mut self, number: u64) {
        let Some(one) = self.all.get_mut(&number) else {
            return;
        };
        let (address, client) = (one.address, one.client.take());
        self.uncount(client);
        self.change(address, |own| {
            own.strangers.insert(number);
        });
    }

    fn uncount(&mut self, client: Option<Client>) {
        if let Some(client) = client
            && let Some(count) = self.clients.get_mut(&client)
        {
            *count -= 1;
            if *count == 0 {
                self.clients.remove(&client);
            }
        }
    }

    /// Removes a connection. A displaced connection was already removed.
    fn remove(&mut self, number: u64) -> Option<One> {
        let mut one = self.all.remove(&number)?;
        self.uncount(one.client.take());
        self.change(one.address, |own| {
            own.open -= 1;
            own.strangers.remove(&number);
        });
        Some(one)
    }

    /// Returns the oldest stranger of the address that has the most strangers.
    fn next_to_go(&self) -> Option<u64> {
        self.crowds.last().map(|(_, Reverse(oldest), _)| *oldest)
    }

    /// Removes a connection and tells its task to end. Returns `false` if there is none
    /// to remove.
    fn displace(&mut self, number: Option<u64>) -> bool {
        let one = number.and_then(|number| self.remove(number));
        one.map(|one| one.displaced.notify_one()).is_some()
    }
}

/// The result of opening a connection.
pub(crate) struct Opened {
    /// `None` if there is no place for the connection.
    pub place: Option<Place>,
    /// Whether another connection was displaced for this one.
    pub has_displaced: bool,
}

impl Connections {
    /// `part` is the divisor for the connections that one client can keep: 2 means a
    /// half, and so on. Many clients can share one address, so the part is taken from the
    /// limit for an address if that is smaller.
    pub fn new(most: usize, most_of_address: Option<usize>, part: usize) -> Arc<Self> {
        let (running, _) = watch::channel(0);
        Arc::new(Connections {
            most,
            most_of_address,
            most_of_client: (most_of_address.map_or(most, |one| one.min(most)) / part).max(1),
            open: Mutex::default(),
            running,
        })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a place for a new connection. If necessary, the oldest stranger is
    /// displaced: one of the same address if that address has too many connections, or
    /// else one of the address with the most strangers.
    pub fn enter(self: &Arc<Self>, address: Option<IpAddr>) -> Opened {
        let address = address.map(group);
        let mut open = self.open();
        let mut has_displaced = false;
        if let Some(most) = self.most_of_address.filter(|_| address.is_some())
            && let Some(of_address) = open.addresses.get(&address)
            && of_address.open >= most
        {
            let oldest = of_address.strangers.first().copied();
            if !open.displace(oldest) {
                return Opened {
                    place: None,
                    has_displaced,
                };
            }
            has_displaced = true;
        }
        if open.all.len() >= self.most {
            let oldest = open.next_to_go();
            if !open.displace(oldest) {
                return Opened {
                    place: None,
                    has_displaced,
                };
            }
            has_displaced = true;
        }
        let displaced = Arc::new(Notify::new());
        let number = open.add(address, Arc::clone(&displaced));
        self.running.send_modify(|running| *running += 1);
        let place = Place {
            connections: Arc::clone(self),
            number,
            displaced,
            is_known: AtomicBool::new(false),
        };
        Opened {
            place: Some(place),
            has_displaced,
        }
    }

    /// Returns the number of connections that still run.
    pub fn running(&self) -> usize {
        *self.running.borrow()
    }

    /// Waits until no connection runs.
    pub async fn end(&self) {
        // The sender is in `self`, so this can't fail.
        let _ = self
            .running
            .subscribe()
            .wait_for(|running| *running == 0)
            .await;
    }
}

/// Returns the address that stands for all addresses that count as one. For IPv6, that is
/// a network of 64 bits, because a single machine can have all addresses of such a
/// network.
pub(crate) fn group(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

/// The place of an open connection. It is given back when this value is dropped.
pub(crate) struct Place {
    connections: Arc<Connections>,
    number: u64,
    displaced: Arc<Notify>,
    is_known: AtomicBool,
}

impl Place {
    /// Records that the client has been recognized. Its connection can't be displaced
    /// from now on, unless the client already has the maximum number of these. `client`
    /// is `None` for a client without a name.
    pub fn recognize(&self, client: Option<&Client>) {
        if !self.is_known() {
            let most = self.connections.most_of_client;
            let mut open = self.connections.open();
            self.is_known
                .store(open.recognize(self.number, client, most), Relaxed);
        }
    }

    pub fn is_known(&self) -> bool {
        self.is_known.load(Relaxed)
    }

    /// Records that the client is a stranger again. This is called when the client was
    /// refused, or asked for something that needs no authentication. Its earlier
    /// authentication may no longer be valid.
    pub fn forget(&self) {
        if self.is_known.swap(false, Relaxed) {
            self.connections.open().forget(self.number);
        }
    }

    /// Waits until a newer connection has taken the place. This connection must end then.
    pub async fn displaced(&self) {
        self.displaced.notified().await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.connections.open().remove(self.number);
        self.connections
            .running
            .send_modify(|running| *running -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_displaced(place: &Place) -> bool {
        !place.connections.open().all.contains_key(&place.number)
    }

    fn enter(connections: &Arc<Connections>, address: &str) -> Option<Place> {
        connections.enter(Some(address.parse().unwrap())).place
    }

    #[test]
    fn the_oldest_stranger_goes_first() {
        let connections = Connections::new(3, None, 2);
        let places: Vec<Place> = (0..3)
            .map(|_| connections.enter(None).place.unwrap())
            .collect();
        places[0].recognize(None);
        let new = connections.enter(None);
        assert!(new.has_displaced);
        assert_eq!(
            places.iter().map(is_displaced).collect::<Vec<_>>(),
            [false, true, false]
        );
        new.place.as_ref().unwrap().recognize(None);
        places[2].recognize(None);
        // All clients are recognized, so there is no place until a connection ends.
        let refused = connections.enter(None);
        assert!(refused.place.is_none() && !refused.has_displaced);
        assert_eq!(connections.running(), 4);
        // The authentication of one client is no longer valid.
        places[2].forget();
        assert!(connections.enter(None).has_displaced && is_displaced(&places[2]));
        places[2].forget();
        drop(places);
        assert_eq!(connections.running(), 1);
        assert!(!connections.enter(None).has_displaced);
        drop(new);
        let open = connections.open();
        assert!(open.all.is_empty() && open.crowds.is_empty() && open.addresses.is_empty());
    }

    /// A client can't keep all connections, neither of the server nor of an address that
    /// it shares with others, unless the limit is a single connection.
    #[test]
    fn a_client_does_not_keep_all() {
        let [one, other] = ["one", "other"].map(|name| Client::Token(name.into()));
        for (most, most_of_address, part, kept) in [
            (8, Some(4), 2, 2),
            (4, Some(4), 2, 2),
            (4, Some(8), 2, 2),
            (6, None, 3, 2),
            (3, Some(1), 2, 1),
        ] {
            let connections = Connections::new(most, most_of_address, part);
            let places: Vec<Place> = (0..most_of_address.unwrap_or(most).min(most))
                .map(|_| enter(&connections, "192.0.2.1").unwrap())
                .collect();
            for place in &places {
                place.recognize(Some(&one));
                place.recognize(Some(&one));
            }
            let known = places.iter().filter(|place| place.is_known()).count();
            assert_eq!(known, kept);
            let new = enter(&connections, "192.0.2.1");
            assert_eq!(new.is_some(), places.len() > kept);
            let Some(new) = new else { continue };
            new.recognize(Some(&other));
            assert!(new.is_known() && !is_displaced(&new));
            // A client that has given back a connection can keep a new one.
            places[0].forget();
            let again = enter(&connections, "192.0.2.1").unwrap();
            assert!(is_displaced(&places[0]) || is_displaced(&places[kept]));
            again.recognize(Some(&one));
            assert!(again.is_known());
            drop((places, new, again));
            assert!(connections.open().clients.is_empty());
        }
    }

    /// A client that has just connected isn't displaced first, even if many other
    /// connections are newer.
    #[test]
    fn a_flood_displaces_its_own() {
        let connections = Connections::new(8, Some(4), 2);
        let flood = |count: usize| -> Vec<Place> {
            let addresses = ["192.0.2.1", "2001:db8::1", "192.0.2.3"].iter().cycle();
            addresses
                .take(count)
                .filter_map(|address| enter(&connections, address))
                .collect()
        };
        let first = flood(8);
        let new = enter(&connections, "192.0.2.9").unwrap();
        let others = flood(1000);
        assert!(!is_displaced(&new) && first.iter().all(is_displaced));
        // The new connection also stays when the clients of the flood are recognized.
        others.iter().for_each(|place| place.recognize(None));
        let known = others.iter().filter(|place| !is_displaced(place)).count();
        assert_eq!((known, is_displaced(&new)), (7, false));
        // Of two addresses with the same number of strangers, the one with the older
        // connection is chosen.
        drop((new, others));
        let few = [
            "192.0.2.5",
            "192.0.2.4",
            "192.0.2.6",
            "192.0.2.8",
            "192.0.2.7",
        ]
        .map(|address| enter(&connections, address).unwrap());
        let _more = flood(3);
        let _last = enter(&connections, "192.0.2.9").unwrap();
        assert!(is_displaced(&few[0]) && !few[1..].iter().any(is_displaced));
    }

    #[test]
    fn an_address_displaces_its_own() {
        let connections = Connections::new(5, Some(2), 2);
        let other = enter(&connections, "192.0.2.1").unwrap();
        let first = enter(&connections, "192.0.2.2").unwrap();
        // The same address, as a listener for IPv6 reports it.
        let second = enter(&connections, "::ffff:192.0.2.2").unwrap();
        let third = enter(&connections, "192.0.2.2").unwrap();
        assert!(is_displaced(&first) && !is_displaced(&second) && !is_displaced(&other));
        second.recognize(None);
        third.recognize(None);
        assert!(enter(&connections, "192.0.2.2").is_none());
        assert!(!is_displaced(&other));
        // The address has room again after a connection ends.
        drop(third);
        assert!(enter(&connections, "192.0.2.2").is_some());
        // An IPv6 network of 64 bits counts as one address.
        let _held = [
            enter(&connections, "2001:db8::1"),
            enter(&connections, "2001:db8::2"),
        ]
        .map(|place| {
            let place = place.unwrap();
            place.recognize(None);
            place
        });
        assert!(enter(&connections, "2001:db8::3").is_none());
        assert!(enter(&connections, "2001:db8:0:1::1").is_some());
    }
}
