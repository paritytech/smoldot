// Smoldot
// Copyright (C) 2019-2022  Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Event-fed local view of the statement peers of a chain, the light client's port of the
//! `peers_topology` module of the full node's statement protocol.
//!
//! Every peer is mapped into the 32-byte topic key space by the blake2b-256 hash of its
//! [`PeerId`], and the distance to a topic is the XOR of the two keys. The full nodes keep a
//! topic on the `replication_factor` peers closest to it, so a light client that connects to
//! one of the closest known peers for a topic is likely to reach a holder of that topic.
//!
//! The topology is built from peers learned through discovery, Identify and statement
//! substreams, and remembers them with their addresses after they disconnect, so that a peer
//! close to a topic can be connected again later, even once the address book shared with the
//! block sync has dropped it. It computes XOR distances locally over that learned peer set and
//! never issues a topic-specific lookup, so that nobody learns which topics the local node
//! subscribes to.
//!
//! The full node counts a peer as a statement peer only once Identify confirms it. A light
//! client connects to a handful of peers and gets no Identify answer from the other ones, so a
//! discovered peer counts as a statement peer until Identify or a refused statement substream
//! says otherwise.
//!
//! Only a full node on the DHT path speaks `statement/3`. A peer on an older version wants
//! every statement and is no candidate for a topic, unless no known peer speaks `statement/3`.
//!
//! A light client is never a replica of a topic, so the affinity oracle and the routing of
//! statements between replicas of the full node have no counterpart here.

use crate::util;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{cmp::Reverse, num::NonZeroUsize, ops::Add, time::Duration};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore as _, SeedableRng as _},
};

pub use crate::libp2p::PeerId;

/// A point in the 32-byte key space shared by topics and hashed peer ids.
pub type Key = [u8; 32];

/// Evict a disconnected peer unseen by any event for this long.
const PEER_STALENESS_TTL: Duration = Duration::from_secs(2 * 60 * 60);

/// Hard cap on the known peers. Bounds memory when discovery outruns staleness eviction.
const MAX_KNOWN_PEERS: usize = 8192;

/// Addresses remembered per peer, the newest ones.
const MAX_ADDRESSES_PER_PEER: usize = 10;

/// Configuration passed to [`PeersTopology::new`].
pub struct Config {
    /// Seed used for the randomness of the hash map holding the peers.
    pub randomness_seed: [u8; 32],

    /// Number of statement peers responsible for storing a topic, the replication factor of
    /// the full nodes.
    pub replication_factor: NonZeroUsize,
}

#[derive(Debug)]
struct PeerInfo<TNow> {
    /// `false` once the peer is known to lack the statement protocol.
    supports_protocol: bool,
    /// Whether the peer speaks `statement/3`. `None` until Identify or a substream tells.
    dht_path: Option<bool>,
    /// The statement substream to the peer is open.
    connected: bool,
    /// Cached `peer_key`. The peer id never changes and hashing is costly.
    key: Key,
    /// Time of the most recent event observing this peer, the eviction key for both staleness
    /// and the capacity backstop.
    last_seen: TNow,
    /// Multiaddresses the peer was discovered with, at most `MAX_ADDRESSES_PER_PEER`, the
    /// newest last.
    addresses: Vec<Vec<u8>>,
}

/// Local view of the statement peers of a chain. See the [module documentation](self).
///
/// Events only add peers. The caller runs [`PeersTopology::evict`] periodically to drop stale
/// peers and to hold the cap on the known peers.
#[derive(Debug)]
pub struct PeersTopology<TNow> {
    replication_factor: NonZeroUsize,
    /// Known remote peers, evicted by [`PeersTopology::evict`] once stale or over
    /// `MAX_KNOWN_PEERS`.
    discovered: hashbrown::HashMap<PeerId, PeerInfo<TNow>, util::SipHasherBuild>,
}

impl<TNow> PeersTopology<TNow>
where
    TNow: Clone + Ord + Add<Duration, Output = TNow>,
{
    /// Builds a new topology that knows no peer.
    pub fn new(config: Config) -> Self {
        let mut randomness = ChaCha20Rng::from_seed(config.randomness_seed);

        PeersTopology {
            replication_factor: config.replication_factor,
            discovered: hashbrown::HashMap::with_hasher(util::SipHasherBuild::new({
                let mut seed = [0; 16];
                randomness.fill_bytes(&mut seed);
                seed
            })),
        }
    }

    /// Record that a `FindNode` response listed `peers`, each with its multiaddresses.
    pub fn on_peers_discovered<TAddrs>(
        &mut self,
        peers: impl IntoIterator<Item = (PeerId, TAddrs)>,
        now: &TNow,
    ) where
        TAddrs: IntoIterator<Item = Vec<u8>>,
    {
        for (peer, addresses) in peers {
            let info = self.get_or_insert_peer(peer, now);
            for address in addresses {
                // An address reported again moves to the newest end.
                if let Some(position) = info.addresses.iter().position(|a| *a == address) {
                    info.addresses.remove(position);
                } else if info.addresses.len() >= MAX_ADDRESSES_PER_PEER {
                    info.addresses.remove(0);
                }
                info.addresses.push(address);
            }
        }
    }

    /// Record `statement/3` support from the Identify response, or the lack of the statement
    /// protocol from a statement substream refused for an unknown protocol.
    ///
    /// Peers that do not support the statement protocol remain known but are excluded from
    /// the candidates for a topic. An open statement substream proves support and outweighs
    /// either answer.
    pub fn on_peer_identified(
        &mut self,
        peer: PeerId,
        supports_statement_protocol: bool,
        now: &TNow,
    ) {
        let info = self.get_or_insert_peer(peer, now);
        if info.connected {
            return;
        }
        info.supports_protocol = supports_statement_protocol;
        if supports_statement_protocol {
            info.dht_path = Some(true);
        }
    }

    /// Record that the statement substream to `peer` opened, on `statement/3` if `dht_path`.
    ///
    /// An open substream implies statement protocol support.
    pub fn on_substream_opened(&mut self, peer: PeerId, dht_path: bool, now: &TNow) {
        let info = self.get_or_insert_peer(peer, now);
        info.supports_protocol = true;
        info.dht_path = Some(dht_path);
        info.connected = true;
    }

    /// Record that the statement substream to `peer` closed.
    ///
    /// A peer on an older version keeps its mark, or it would be connected again at once.
    pub fn on_substream_closed(&mut self, peer: PeerId, now: &TNow) {
        if let Some(info) = self.discovered.get_mut(&peer) {
            info.connected = false;
            if *now > info.last_seen {
                info.last_seen = now.clone();
            }
        }
    }

    /// Number of known remote peers, including peers without the statement protocol.
    pub fn known_peers_count(&self) -> usize {
        self.discovered.len()
    }

    /// Known candidates for a topic, in no specific order.
    pub fn statement_peers(&self) -> impl Iterator<Item = &PeerId> {
        self.candidates().map(|(peer, _)| peer)
    }

    /// Multiaddresses `peer` was discovered with. Empty for an unknown peer, or for a peer
    /// learned only from Identify or from a statement substream.
    pub fn peer_addresses(&self, peer: &PeerId) -> impl Iterator<Item = &[u8]> {
        self.discovered
            .get(peer)
            .into_iter()
            .flat_map(|info| info.addresses.iter().map(Vec::as_slice))
    }

    /// Closest known statement peers for `topic`.
    ///
    /// "Closest" is computed over the locally learned statement peers, not by querying the
    /// network for the true global closest peers.
    fn closest_known(&self, topic: &Key, limit: usize) -> Vec<PeerId> {
        self.closest_known_keyed(topic, limit)
            .into_iter()
            .map(|(peer, _)| peer)
            .collect()
    }

    /// Local-only connection candidates for `topics`: a small set of peers, chosen greedily,
    /// covering every topic that has a reachable peer among its `replication_factor` closest
    /// known peers.
    ///
    /// Only the locally learned topology is used, avoiding network lookups that would reveal
    /// the topics.
    ///
    /// A peer that `is_unreachable` is passed over, so another replica of its topic takes its
    /// place. A connected peer that `is_covering`, a member of the previous cover, goes first, so
    /// the replacement keeps the topic when the unreachable peer is tried again. Any other
    /// connected peer gets no preference: the closest known peer is the likeliest replica.
    pub fn peers_for_topics(
        &self,
        topics: &[Key],
        is_unreachable: impl Fn(&PeerId) -> bool,
        is_covering: impl Fn(&PeerId) -> bool,
    ) -> Vec<PeerId> {
        let mut uncovered = topics
            .iter()
            .map(|topic| {
                let mut pool = self.closest_known_keyed(topic, self.replication_factor.get());
                pool.retain(|(peer, _)| !is_unreachable(peer));
                (topic, pool)
            })
            .collect::<Vec<_>>();
        let holds_topic = |peer: &PeerId| {
            is_covering(peer) && self.discovered.get(peer).is_some_and(|info| info.connected)
        };

        // A selected peer covers every topic whose pool holds it, so it never comes up again and
        // each round covers at least one more topic.
        let mut selected = Vec::new();
        while let Some(best_peer) = best_candidate(&uncovered, holds_topic) {
            uncovered.retain(|(_, pool)| !pool_contains(pool, &best_peer));
            selected.push(best_peer);
        }
        selected
    }

    /// Connected peers to send a statement on `topics` to: every connected peer among the
    /// `replication_factor` closest known statement peers of one of the topics, and every
    /// connected peer on an older version.
    ///
    /// The full node also routes to connected peers closer to a topic than itself. A light
    /// client is no replica and has no position in the key space, so it keeps only the replicas.
    pub fn routing_targets(&self, topics: &[Key]) -> BTreeSet<PeerId> {
        let without_dht = self
            .discovered
            .iter()
            .filter(|(_, info)| info.dht_path == Some(false))
            .map(|(peer, _)| peer.clone());
        topics
            .iter()
            .flat_map(|topic| self.closest_known(topic, self.replication_factor.get()))
            .chain(without_dht)
            .filter(|peer| self.discovered.get(peer).is_some_and(|info| info.connected))
            .collect()
    }

    /// Evict disconnected peers unseen for `PEER_STALENESS_TTL` as of `now`, plus any excess
    /// over `MAX_KNOWN_PEERS`, least recently seen first.
    /// Returns whether the candidates for a topic changed.
    pub fn evict(&mut self, now: &TNow) -> bool {
        // The candidates change only when a candidate goes, and `dht_path_known` holds until
        // the first of them does.
        let dht_path_known = self.dht_path_known();
        let mut changed = false;
        self.discovered.retain(|_, info| {
            let keep = info.connected || info.last_seen.clone() + PEER_STALENESS_TTL > *now;
            changed |= !keep && info.is_candidate(dht_path_known);
            keep
        });

        let excess = self.discovered.len().saturating_sub(MAX_KNOWN_PEERS);
        if excess == 0 {
            return changed;
        }
        let mut victims = self
            .discovered
            .iter()
            .filter(|(_, info)| !info.connected)
            .map(|(peer, info)| (info.last_seen.clone(), peer.clone()))
            .collect::<Vec<_>>();
        // Connected peers are never evicted, so there may be fewer victims than `excess`.
        let excess = excess.min(victims.len());
        if excess > 0 {
            victims.select_nth_unstable(excess - 1);
        }
        for (_, peer) in victims.into_iter().take(excess) {
            if let Some(info) = self.discovered.remove(&peer) {
                changed |= info.is_candidate(dht_path_known);
            }
        }
        changed
    }

    /// Insert `peer` if absent, refresh its `last_seen`, and return its record.
    ///
    /// An event delivered late, with a `now` older than the last one, leaves `last_seen` alone.
    fn get_or_insert_peer(&mut self, peer: PeerId, now: &TNow) -> &mut PeerInfo<TNow> {
        let info = self
            .discovered
            .entry(peer)
            .or_insert_with_key(|peer| PeerInfo {
                supports_protocol: true,
                dht_path: None,
                connected: false,
                key: peer_key(peer),
                last_seen: now.clone(),
                addresses: Vec::new(),
            });
        if *now > info.last_seen {
            info.last_seen = now.clone();
        }
        info
    }

    /// `closest_known` paired with each peer's key, so callers that compute further distances
    /// reuse the key instead of looking it up again.
    fn closest_known_keyed(&self, topic: &Key, limit: usize) -> Vec<(PeerId, Key)> {
        let mut candidates = self
            .candidates()
            .map(|(peer, info)| (xor_distance(topic, &info.key), peer, info.key))
            .collect::<Vec<_>>();
        // Only the `limit` closest peers are kept, so the rest need no sorting.
        if limit < candidates.len() {
            candidates.select_nth_unstable(limit);
            candidates.truncate(limit);
        }
        candidates.sort_unstable();
        candidates
            .into_iter()
            .map(|(_, peer, key)| (peer.clone(), key))
            .collect()
    }

    /// Peers that may hold a topic. See the [module documentation](self).
    fn candidates(&self) -> impl Iterator<Item = (&PeerId, &PeerInfo<TNow>)> {
        let dht_path_known = self.dht_path_known();
        self.discovered
            .iter()
            .filter(move |(_, info)| info.is_candidate(dht_path_known))
    }

    /// Whether a known statement peer speaks `statement/3`.
    fn dht_path_known(&self) -> bool {
        self.discovered
            .values()
            .any(|info| info.supports_protocol && info.dht_path == Some(true))
    }
}

impl<TNow> PeerInfo<TNow> {
    /// Whether the peer may hold a topic, given [`PeersTopology::dht_path_known`].
    fn is_candidate(&self, dht_path_known: bool) -> bool {
        self.supports_protocol && !(dht_path_known && self.dht_path == Some(false))
    }
}

/// A peer that `holds_topic` before any other, then the peer covering the most uncovered topics,
/// breaking ties by the smallest distance to any topic it covers, then by the smallest peer id.
fn best_candidate(
    uncovered: &[(&Key, Vec<(PeerId, Key)>)],
    holds_topic: impl Fn(&PeerId) -> bool,
) -> Option<PeerId> {
    // Per peer, the number of uncovered topics it covers and its distance to the closest one.
    let mut scores = BTreeMap::<&PeerId, (usize, Key)>::new();
    for (topic, pool) in uncovered {
        for (peer, key) in pool {
            let (count, best) = scores.entry(peer).or_insert((0, [u8::MAX; 32]));
            *count += 1;
            *best = (*best).min(xor_distance(topic, key));
        }
    }
    scores
        .into_iter()
        .min_by_key(|(peer, (count, best))| {
            (Reverse(holds_topic(peer)), Reverse(*count), *best, *peer)
        })
        .map(|(peer, _)| peer.clone())
}

fn pool_contains(pool: &[(PeerId, Key)], peer: &PeerId) -> bool {
    pool.iter().any(|(candidate, _)| candidate == peer)
}

/// Map a peer id into the 32-byte topic key space, the same way as the full nodes.
///
/// The keys need not match the SHA-256 Kademlia keys because the topology never queries
/// Kademlia by topic.
fn peer_key(peer: &PeerId) -> Key {
    <[u8; 32]>::try_from(blake2_rfc::blake2b::blake2b(32, &[], peer.as_bytes()).as_bytes())
        .expect("blake2b output is 32 bytes; qed")
}

fn xor_distance(a: &Key, b: &Key) -> Key {
    core::array::from_fn(|i| a[i] ^ b[i])
}

#[cfg(test)]
mod tests {
    use super::{
        Config, MAX_ADDRESSES_PER_PEER, MAX_KNOWN_PEERS, PEER_STALENESS_TTL, PeersTopology,
        peer_key,
    };
    use crate::libp2p::{PeerId, peer_id::PublicKey};
    use alloc::collections::BTreeSet;
    use core::{num::NonZeroUsize, time::Duration};

    fn topology(replication_factor: usize) -> PeersTopology<Duration> {
        PeersTopology::new(Config {
            randomness_seed: [0; 32],
            replication_factor: NonZeroUsize::new(replication_factor).unwrap(),
        })
    }

    /// A deterministic peer whose Ed25519 key is 32 bytes of `seed`. Its bytes are the identity
    /// multihash of the protobuf encoding of that key, accepted by the full node as well.
    fn peer(seed: u8) -> PeerId {
        PeerId::from_public_key(&PublicKey::Ed25519([seed; 32]))
    }

    /// A topic whose 32 bytes are all `n`.
    fn topic(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn dht_peer(topology: &mut PeersTopology<Duration>, peer: PeerId, now: Duration) {
        topology.on_peers_discovered([(peer.clone(), Vec::new())], &now);
        topology.on_peer_identified(peer, true, &now);
    }

    #[test]
    fn lifecycle_mutators_are_idempotent_and_filter_protocol_support() {
        let mut topology = topology(2);
        let now = Duration::ZERO;

        dht_peer(&mut topology, peer(2), now);
        dht_peer(&mut topology, peer(2), now);
        // A discovered peer is a candidate until it is known to lack the protocol.
        topology.on_peers_discovered([(peer(3), vec![vec![3], vec![3]])], &now);
        assert_eq!(topology.statement_peers().count(), 2);
        topology.on_peer_identified(peer(3), false, &now);

        assert_eq!(topology.known_peers_count(), 2);
        assert_eq!(topology.closest_known(&topic(9), 10), vec![peer(2)]);
        assert_eq!(
            topology.peers_for_topics(&[topic(9)], |_| false, |_| false),
            vec![peer(2)]
        );
        assert_eq!(
            topology.statement_peers().collect::<Vec<_>>(),
            vec![&peer(2)]
        );

        // Addresses are deduplicated, an address reported again becomes the newest, and the
        // oldest ones go once over the cap.
        assert_eq!(topology.peer_addresses(&peer(3)).collect::<Vec<_>>(), [[3]]);
        let addresses = (0..=MAX_ADDRESSES_PER_PEER as u8).map(|n| vec![n]);
        topology.on_peers_discovered([(peer(3), addresses)], &now);
        assert_eq!(
            topology.peer_addresses(&peer(3)).count(),
            MAX_ADDRESSES_PER_PEER
        );
        assert_eq!(topology.peer_addresses(&peer(3)).next(), Some(&[1][..]));
        assert!(topology.peer_addresses(&peer(2)).next().is_none());

        topology.on_peer_identified(peer(2), false, &now);
        assert!(topology.closest_known(&topic(9), 10).is_empty());
        assert!(
            topology
                .peers_for_topics(&[topic(9)], |_| false, |_| false)
                .is_empty()
        );
        assert_eq!(topology.known_peers_count(), 2);

        // An open substream implies support, even against a later negative answer, and closing
        // it keeps the peer known.
        topology.on_substream_opened(peer(3), true, &now);
        topology.on_peer_identified(peer(3), false, &now);
        assert_eq!(topology.closest_known(&topic(9), 10), vec![peer(3)]);
        topology.on_substream_closed(peer(3), &now);
        assert_eq!(topology.closest_known(&topic(9), 10), vec![peer(3)]);
        assert_eq!(topology.known_peers_count(), 2);
    }

    #[test]
    fn eviction_drops_stale_peers_and_bounds_known_peers() {
        let mut topology = topology(2);
        let start = Duration::from_secs(1);

        dht_peer(&mut topology, peer(2), start);
        topology.on_peer_identified(peer(3), false, &start);
        assert!(!topology.evict(&(start + PEER_STALENESS_TTL - Duration::from_secs(1))));
        assert_eq!(topology.known_peers_count(), 2);

        // Re-seeing peer 2 keeps it past the moment peer 3 goes stale. Dropping peer 3, which
        // lacks the protocol, leaves the candidates unchanged.
        dht_peer(&mut topology, peer(2), start + Duration::from_secs(1));
        assert!(!topology.evict(&(start + PEER_STALENESS_TTL)));
        assert_eq!(topology.known_peers_count(), 1);
        assert!(topology.evict(&(start + PEER_STALENESS_TTL + Duration::from_secs(1))));
        assert_eq!(topology.known_peers_count(), 0);

        // A connected peer outlives the TTL, and an event with an older `now` leaves
        // `last_seen` in place.
        topology.on_substream_opened(peer(2), true, &start);
        dht_peer(&mut topology, peer(3), start);
        topology.on_peers_discovered([(peer(3), Vec::new())], &Duration::ZERO);
        assert!(!topology.evict(&(Duration::ZERO + PEER_STALENESS_TTL)));
        assert!(topology.evict(&(start + PEER_STALENESS_TTL)));
        assert_eq!(topology.closest_known(&topic(9), 10), vec![peer(2)]);
        topology.on_substream_closed(peer(2), &(start + PEER_STALENESS_TTL));
        topology.on_substream_closed(peer(2), &start);
        assert!(!topology.evict(&(start + 2 * PEER_STALENESS_TTL - Duration::from_secs(1))));
        assert!(topology.evict(&(start + 2 * PEER_STALENESS_TTL)));
        assert_eq!(topology.known_peers_count(), 0);

        // Over the cap, the least recently seen peers go first.
        let numbered = |n: u32| {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&n.to_be_bytes());
            PeerId::from_public_key(&PublicKey::Ed25519(key))
        };
        for n in 0..(MAX_KNOWN_PEERS + 50) as u32 {
            dht_peer(
                &mut topology,
                numbered(n),
                start + Duration::from_secs(n.into()),
            );
        }
        dht_peer(
            &mut topology,
            numbered(0),
            start + Duration::from_secs(1 << 20),
        );
        assert!(topology.evict(&start));
        assert_eq!(topology.known_peers_count(), MAX_KNOWN_PEERS);
        let known = topology.closest_known(&topic(9), MAX_KNOWN_PEERS);
        assert!(known.contains(&numbered(0)));
        assert!(!known.contains(&numbered(1)));
        assert!(!known.contains(&numbered(50)));
        assert!(known.contains(&numbered(51)));
    }

    #[test]
    fn queries_match_a_full_node() {
        // Hash computed by a full node from the bytes of `peer(2)`.
        assert_eq!(
            hex::encode(peer_key(&peer(2))),
            "f95abd8fe9f05189865904405fab05419f373b132feec4ae65eb48682588badf"
        );

        // Answers of the peers topology of a full node fed with the same peers: the seeds of
        // the seven closest peers to each topic, then the seeds of the cover of all the topics.
        // The tests of the full node use other peer bytes, a raw identity multihash of 32 bytes
        // of `seed`, so their expected values differ from these.
        type Vector = (
            core::ops::RangeInclusive<u8>,
            usize,
            &'static [u8],
            &'static [&'static [u8]],
            &'static [u8],
        );
        let vectors: [Vector; 3] = [
            (
                2..=30,
                2,
                &[1, 9, 17],
                &[
                    &[15, 7, 12, 21, 4, 5, 13],
                    &[15, 7, 21, 4, 12, 13, 5],
                    &[12, 21, 4, 15, 7, 16, 27],
                ],
                &[15, 12],
            ),
            (
                2..=30,
                20,
                &[1, 9, 17],
                &[
                    &[15, 7, 12, 21, 4, 5, 13],
                    &[15, 7, 21, 4, 12, 13, 5],
                    &[12, 21, 4, 15, 7, 16, 27],
                ],
                &[15],
            ),
            (
                2..=200,
                20,
                &[1, 9, 17, 42, 200],
                &[
                    &[166, 15, 33, 7, 69, 66, 174],
                    &[66, 174, 121, 44, 123, 46, 59],
                    &[94, 196, 64, 12, 68, 45, 51],
                    &[137, 138, 13, 109, 67, 141, 84],
                    &[100, 93, 90, 135, 187, 73, 102],
                ],
                &[166, 100, 137],
            ),
        ];

        for (seeds, replication_factor, topics, closest, cover) in vectors {
            let mut topology = topology(replication_factor);
            for seed in seeds.clone() {
                dht_peer(&mut topology, peer(seed), Duration::ZERO);
            }
            let seed_of = |p: PeerId| seeds.clone().find(|s| peer(*s) == p).unwrap();

            for (topic_seed, expected) in topics.iter().zip(closest) {
                let actual = topology.closest_known(&topic(*topic_seed), 7);
                assert_eq!(
                    actual.into_iter().map(seed_of).collect::<Vec<_>>(),
                    *expected,
                    "closest to topic {topic_seed}"
                );
            }

            let topics = topics.iter().map(|t| topic(*t)).collect::<Vec<_>>();
            let actual = topology.peers_for_topics(&topics, |_| false, |_| false);
            assert_eq!(actual.into_iter().map(seed_of).collect::<Vec<_>>(), cover);
        }
    }

    #[test]
    fn peers_for_topics_replaces_an_unreachable_coverage_peer() {
        let mut topology = topology(2);
        let topic = topic(9);
        for seed in 2..=10 {
            dht_peer(&mut topology, peer(seed), Duration::ZERO);
        }
        let pool = topology.closest_known(&topic, 2);
        let (unreachable, replacement) = (pool[0].clone(), pool[1].clone());
        assert_eq!(
            topology.peers_for_topics(&[topic], |_| false, |_| false),
            vec![unreachable.clone()]
        );

        let skipped = topology.peers_for_topics(&[topic], |peer| *peer == unreachable, |_| false);
        assert_eq!(skipped, vec![replacement.clone()]);

        // The mark of the unreachable peer ends, and the connected replacement keeps the topic.
        topology.on_substream_opened(replacement.clone(), true, &Duration::ZERO);
        assert_eq!(
            topology.peers_for_topics(&[topic], |_| false, |peer| *peer == replacement),
            vec![replacement.clone()]
        );

        // A connected peer outside the previous cover does not pass the closest peer.
        assert_eq!(
            topology.peers_for_topics(&[topic], |_| false, |_| false),
            vec![unreachable]
        );
    }

    #[test]
    fn peers_for_topics_leaves_a_topic_uncovered_when_every_replica_is_unreachable() {
        let mut topology = topology(2);
        let topic = topic(9);
        for seed in 2..=10 {
            dht_peer(&mut topology, peer(seed), Duration::ZERO);
        }
        let pool = topology.closest_known(&topic, 2);

        assert!(
            topology
                .peers_for_topics(&[topic], |peer| pool.contains(peer), |_| false)
                .is_empty()
        );
    }

    #[test]
    fn peers_for_topics_keeps_connected_replacements_over_a_peer_covering_more_topics() {
        // Closest to topic 1 with seeds 2 to 30: 15, 7, 12. Closest to topic 9: 15, 7, 21.
        let mut topology = topology(3);
        for seed in 2..=30 {
            dht_peer(&mut topology, peer(seed), Duration::ZERO);
        }
        let topics = [topic(1), topic(9)];
        assert_eq!(
            topology.peers_for_topics(&topics, |_| false, |_| false),
            vec![peer(15)]
        );

        for seed in [12, 21] {
            topology.on_substream_opened(peer(seed), true, &Duration::ZERO);
        }
        let cover =
            topology.peers_for_topics(&topics, |_| false, |p| [peer(12), peer(21)].contains(p));
        assert_eq!(
            BTreeSet::from_iter(cover),
            BTreeSet::from([peer(12), peer(21)])
        );
    }

    #[test]
    fn routing_targets_are_connected_replicas() {
        // Closest to topic 1 with seeds 2 to 30: 15, 7, 12, 21. Closest to topic 9: 15, 7, 21,
        // 4. Closest to topic 17: 12, 21, 4, 15.
        let mut topology = topology(2);
        for seed in 2..=30 {
            dht_peer(&mut topology, peer(seed), Duration::ZERO);
        }
        assert!(topology.routing_targets(&[topic(1)]).is_empty());

        // Peer 21 is connected but is no replica of topic 1.
        for seed in [7, 21, 4] {
            topology.on_substream_opened(peer(seed), true, &Duration::ZERO);
        }
        assert_eq!(
            topology.routing_targets(&[topic(1)]),
            BTreeSet::from([peer(7)])
        );
        assert!(topology.routing_targets(&[]).is_empty());

        // A peer close to several topics comes once.
        assert_eq!(
            topology.routing_targets(&[topic(1), topic(9)]),
            BTreeSet::from([peer(7)])
        );
        topology.on_substream_opened(peer(12), true, &Duration::ZERO);
        assert_eq!(
            topology.routing_targets(&[topic(17), topic(1), topic(17)]),
            BTreeSet::from([peer(12), peer(21), peer(7)])
        );

        topology.on_substream_closed(peer(7), &Duration::ZERO);
        assert!(topology.routing_targets(&[topic(1)]).is_empty());

        // A connected peer without the DHT path gets every statement.
        topology.on_substream_opened(peer(30), false, &Duration::ZERO);
        assert_eq!(
            topology.routing_targets(&[topic(1)]),
            BTreeSet::from([peer(30)])
        );
        assert_eq!(topology.routing_targets(&[]), BTreeSet::from([peer(30)]));
    }

    #[test]
    fn a_peer_without_dht_is_a_candidate_only_while_no_peer_runs_the_dht_path() {
        // Closest to topic 1 with seeds 2 to 30: 15, 7, 12.
        let mut topology = topology(2);
        let now = Duration::ZERO;
        for seed in 2..=30 {
            topology.on_peers_discovered([(peer(seed), Vec::new())], &now);
        }

        // No peer is known to run the DHT path, so a peer on an older version stays a candidate.
        topology.on_substream_opened(peer(15), false, &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(15), peer(7)]);
        assert_eq!(topology.statement_peers().count(), 29);

        // One peer on `statement/3` is enough to drop it, and closing its substream keeps it out.
        topology.on_substream_opened(peer(30), true, &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(7), peer(12)]);
        assert_eq!(
            topology.peers_for_topics(&[topic(1)], |_| false, |_| false),
            [peer(7)]
        );
        assert_eq!(topology.statement_peers().count(), 28);
        topology.on_substream_closed(peer(15), &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(7), peer(12)]);

        // Identify listing `statement/3` brings it back, and a `statement/3` substream does too.
        topology.on_peer_identified(peer(15), true, &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(15), peer(7)]);
        topology.on_substream_opened(peer(7), false, &now);
        topology.on_peer_identified(peer(7), true, &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(15), peer(12)]);
        topology.on_substream_opened(peer(7), true, &now);
        assert_eq!(topology.closest_known(&topic(1), 2), [peer(15), peer(7)]);
    }

    #[test]
    fn eviction_reports_only_a_change_of_the_candidates() {
        let mut topology = topology(2);
        let start = Duration::ZERO;
        let stale = start + PEER_STALENESS_TTL;

        // Peer 2 is on an older version and peer 3 runs the DHT path, so only peer 3 is a
        // candidate and the eviction of peer 2 changes nothing.
        topology.on_substream_opened(peer(2), false, &start);
        topology.on_substream_closed(peer(2), &start);
        topology.on_substream_opened(peer(3), true, &start);
        assert!(!topology.evict(&stale));
        assert_eq!(topology.known_peers_count(), 1);

        // The eviction of the last peer on the DHT path makes peer 2 a candidate again.
        topology.on_substream_opened(peer(2), false, &stale);
        topology.on_substream_closed(peer(3), &start);
        assert!(topology.evict(&stale));
        assert_eq!(
            topology.statement_peers().collect::<Vec<_>>(),
            vec![&peer(2)]
        );
    }
}
