//! Verifies certificate chains like Go 1.27's `Certificate.Verify`. Follows
//! `verify.go` and `cert_pool.go`.

use super::cert::{self, Cert};
use super::{Context, Failure, constraints, is_unable, policies};
use crate::builtins::gourl;
use crate::builtins::primitives::signatures;
use std::net::IpAddr;

/// The requirements of a policy for a chain.
pub struct Options<'a> {
    /// Nanoseconds since 1970.
    pub now: i64,
    /// A name that the leaf must have, or empty.
    pub name: &'a str,
    /// Go's numbers for key uses. The chain must allow at least one of them.
    pub uses: Vec<i64>,
}

/// The maximum number of candidate parents that are tried for one leaf, as in
/// Go. The candidates of all chains count, including those that are rejected
/// before their signature is checked.
const MAX_CHECKS: u32 = 100;
/// `KeyUsageCertSign`.
const SIGNS: i64 = 1 << 5;

/// Keys that Go refuses in any chain, as the SHA-256 hash of the
/// `SubjectPublicKeyInfo`.
const DISTRUSTED: [&str; 8] = [
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Leaf,
    Middle,
    Root,
}

type Chain<'c, 'a> = Vec<&'c Cert<'a>>;

/// Returns the first valid chain from the last certificate to the first, with
/// any of the certificates between them. The first certificate is trusted,
/// because the policy provided it as the root.
pub fn verify<'c, 'a>(
    context: &mut Context,
    certs: &'c [Cert<'a>],
    options: &Options<'_>,
) -> Result<Option<Chain<'c, 'a>>, Failure> {
    let [root, between @ .., leaf] = certs else {
        return Ok(None);
    };
    if !valid(leaf, Place::Leaf, &[], options)
        || !options.name.is_empty() && !named(leaf, options.name)
    {
        return Ok(None);
    }
    let mut middle: Chain<'c, 'a> = Vec::new();
    for cert in between {
        context.tick(1 + middle.len() as u64)?;
        if !middle.iter().any(|other| other.raw == cert.raw) {
            middle.push(cert);
        }
    }
    let mut search = Search {
        root,
        middle,
        options,
        checks: 0,
        found: Vec::new(),
        unsure: None,
    };
    if leaf.raw == root.raw {
        search.found.push(vec![leaf]);
    } else {
        search.build(context, &mut vec![leaf])?;
    }
    for chain in search.found {
        if policies::hold(context, &chain)?
            && usable(&chain, &options.uses)
            && constraints::hold(context, &chain)?
            && !distrusted(&chain)?
        {
            return Ok(Some(chain));
        }
    }
    search.unsure.map_or(Ok(None), Err)
}

struct Search<'c, 'a, 'o> {
    root: &'c Cert<'a>,
    middle: Chain<'c, 'a>,
    options: &'o Options<'o>,
    checks: u32,
    found: Vec<Chain<'c, 'a>>,
    /// Why the search stopped at a signature that this engine can't check. Go
    /// finds the chains in `found` before it reaches this signature.
    unsure: Option<Failure>,
}

impl<'c, 'a> Search<'c, 'a, '_> {
    /// Adds the chains that continue this one to `found`. Tries the root first,
    /// and then the other parents, those with a matching key identifier first.
    /// Stops after `MAX_CHECKS` parents, or at a signature that this engine
    /// can't check.
    fn build(&mut self, context: &mut Context, chain: &mut Chain<'c, 'a>) -> Result<(), Failure> {
        let last = chain[chain.len() - 1];
        let mut parents = vec![(0, Place::Root, self.root)];
        parents.extend(self.middle.iter().map(|cert| (1, Place::Middle, *cert)));
        context.tick(parents.len() as u64)?;
        parents.retain(|(_, _, parent)| parent.raw_subject == last.raw_issuer);
        parents.sort_by_key(|(pool, _, parent)| (*pool, likeness(parent, last)));
        for (_, place, parent) in parents {
            self.checks += 1;
            if self.checks > MAX_CHECKS {
                return Ok(());
            }
            // Go checks the signature before `valid`. The result is the same in
            // this order, and unnecessary signature checks are avoided.
            if parent.public_key.is_none()
                || in_chain(parent, chain)
                || !may_sign(parent)
                || !valid(parent, place, chain, self.options)
            {
                continue;
            }
            match cert::signed_by(context, last, parent) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(failure) if is_unable(&failure) => {
                    self.unsure = Some(failure);
                    return Ok(());
                }
                Err(failure) => return Err(failure),
            }
            chain.push(parent);
            if place == Place::Root {
                self.found.push(chain.clone());
            } else {
                self.build(context, chain)?;
            }
            chain.pop();
            if self.unsure.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Ranks how well the key identifier of a parent matches the one that the child
/// names. 0 is the best rank.
fn likeness(parent: &Cert<'_>, child: &Cert<'_>) -> u8 {
    let own = parent.extensions.subject_key.unwrap_or_default();
    let wanted = child.extensions.authority_key.unwrap_or_default();
    if own == wanted {
        0
    } else if own.is_empty() || wanted.is_empty() {
        1
    } else {
        2
    }
}

/// Returns whether the chain already has a certificate with the same subject,
/// key, and alternative names.
fn in_chain(cert: &Cert<'_>, chain: &[&Cert<'_>]) -> bool {
    let names = |cert: &Cert<'_>| {
        let own = cert.list.iter().find(|one| one.oid == [2, 5, 29, 17]);
        own.map(|one| one.value.to_vec())
    };
    let own = names(cert);
    for other in chain {
        if other.raw_subject != cert.raw_subject || other.raw_key != cert.raw_key {
            continue;
        }
        let theirs = names(other);
        if own == theirs {
            return true;
        }
        if own.is_none() || theirs.is_none() {
            return false;
        }
    }
    false
}

/// Go's `CheckSignatureFrom`, without the check of the signature.
fn may_sign(parent: &Cert<'_>) -> bool {
    let usage = parent.extensions.key_usage;
    let ca = match parent.extensions.basic {
        Some((ca, _)) => ca,
        None => parent.version != 3,
    };
    ca && (usage == 0 || usage & SIGNS != 0)
}

/// Go's `isValid`. `chain` contains the certificates below this one.
fn valid(cert: &Cert<'_>, place: Place, chain: &[&Cert<'_>], options: &Options<'_>) -> bool {
    let extensions = &cert.extensions;
    let nanos = |seconds: i64| i128::from(seconds) * 1_000_000_000;
    let now = i128::from(options.now);
    let below = i64::try_from(chain.len()).unwrap_or(i64::MAX) - 1;
    extensions.unhandled.is_empty()
        && chain
            .last()
            .is_none_or(|child| child.raw_issuer == cert.raw_subject)
        && now >= nanos(cert.not_before.seconds)
        && now <= nanos(cert.not_after.seconds)
        && (place != Place::Middle || extensions.basic.is_some_and(|(ca, _)| ca))
        && extensions
            .basic
            .is_none_or(|(_, most)| most < 0 || below <= most)
}

/// Go's `checkChainForKeyUsage`: returns whether at least one wanted use is
/// allowed by every certificate that has a list of uses.
fn usable(chain: &[&Cert<'_>], wanted: &[i64]) -> bool {
    if wanted.contains(&0) {
        return true;
    }
    // If no use is given, the chain must be valid for server authentication.
    let wanted = if wanted.is_empty() { &[1][..] } else { wanted };
    wanted.iter().any(|wanted| {
        chain.iter().all(|cert| {
            let uses = &cert.extensions.uses;
            uses.is_empty() && cert.extensions.other_uses.is_empty()
                || uses.contains(&0)
                || uses.contains(wanted)
        })
    })
}

fn distrusted(chain: &[&Cert<'_>]) -> Result<bool, Failure> {
    for cert in chain {
        let hash = super::hex(&signatures::sha256(cert.raw_key)?);
        if DISTRUSTED.contains(&hash.as_str()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Go's `VerifyHostname`, which doesn't compare the common name.
fn named(cert: &Cert<'_>, wanted: &str) -> bool {
    let names = &cert.extensions.names;
    let inner = wanted
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    let bare = inner.filter(|inner| !inner.is_empty()).unwrap_or(wanted);
    if let Some(address) = gourl::address(bare) {
        let address: IpAddr = address.to_canonical();
        return names.addresses.contains(&address);
    }
    let wanted = wanted.to_ascii_lowercase();
    let host = wanted.strip_suffix('.').unwrap_or(&wanted);
    let sound = hostname(host, false);
    // Computed only once, because a caller can provide a long name, and a leaf
    // can have many wildcards.
    let parent = host.split_once('.').map(|(_, parent)| parent);
    names.dns.iter().any(|name| {
        let name = name.to_ascii_lowercase();
        if !sound || !hostname(&name, true) {
            // If one of the names isn't a valid hostname, both must be equal
            // except for ASCII case.
            return name == wanted && !matches!(name.as_str(), "" | ".");
        }
        // A wildcard matches exactly the first label.
        match name.strip_prefix("*.") {
            Some(rest) => parent == Some(rest),
            None => name == host,
        }
    })
}

/// Go's `validHostname`.
fn hostname(name: &str, pattern: bool) -> bool {
    let sound = |(at, label): (usize, &str)| {
        if pattern && at == 0 && label == "*" {
            return true;
        }
        let kept = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        !label.is_empty() && !label.starts_with('-') && label.bytes().all(kept)
    };
    name != "*" && name.split('.').enumerate().all(sound)
}
