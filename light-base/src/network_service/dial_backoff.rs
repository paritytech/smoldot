// Smoldot
// Copyright (C) 2026  Parity Technologies (UK) Ltd.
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

//! Ban duration of peers whose connections fail before the handshake.
//!
//! The ban starts at [`FIRST_BAN`] and doubles with each consecutive failure of the same peer,
//! up to [`MAX_BAN`]. A finished handshake with the peer resets it.
//!
//! Failures only count while at least one connection has finished its handshake. When no
//! connection works, the local node is likely offline, and its failures say nothing about the
//! peers: they get [`FIRST_BAN`], so that the node finds peers again quickly once it is back
//! online.

use core::{cmp, ops, time::Duration};
use hashbrown::HashMap;
use smoldot::libp2p::PeerId;

/// Ban after the first failure, and after any failure while offline.
pub(super) const FIRST_BAN: Duration = Duration::from_secs(2);
/// Longest ban.
pub(super) const MAX_BAN: Duration = Duration::from_secs(300);

/// Above this number of peers, the peers whose last failure is older than [`FORGET_AFTER`] are
/// forgotten.
const PRUNE_ABOVE: usize = 1024;
/// See [`PRUNE_ABOVE`].
const FORGET_AFTER: Duration = Duration::from_secs(600);

pub(super) struct DialBackoff<TInstant> {
    /// Number of consecutive failures and time of the last one, per peer.
    failures: HashMap<PeerId, (u32, TInstant), fnv::FnvBuildHasher>,
    /// Number of connections whose handshake has finished and that aren't shut down yet.
    num_handshaken_connections: usize,
}

impl<TInstant> DialBackoff<TInstant>
where
    TInstant: Clone + ops::Sub<TInstant, Output = Duration>,
{
    pub(super) fn new() -> Self {
        DialBackoff {
            failures: HashMap::with_capacity_and_hasher(16, Default::default()),
            num_handshaken_connections: 0,
        }
    }

    /// Must be called when a connection with the given peer has finished its handshake.
    pub(super) fn on_handshake_finished(&mut self, peer_id: &PeerId) {
        self.failures.remove(peer_id);
        self.num_handshaken_connections += 1;
    }

    /// Must be called when a connection whose handshake had finished is shut down.
    pub(super) fn on_handshaken_connection_shutdown(&mut self) {
        debug_assert!(self.num_handshaken_connections > 0);
        self.num_handshaken_connections = self.num_handshaken_connections.saturating_sub(1);
    }

    /// Must be called when a connection with the given peer is shut down before its handshake
    /// has finished. Returns how long to ban the peer.
    pub(super) fn on_pre_handshake_failure(
        &mut self,
        peer_id: &PeerId,
        now: &TInstant,
    ) -> Duration {
        if self.num_handshaken_connections == 0 {
            return FIRST_BAN;
        }

        if self.failures.len() >= PRUNE_ABOVE {
            self.failures
                .retain(|_, (_, last)| now.clone() - last.clone() < FORGET_AFTER);
        }

        let (failures, last) = self
            .failures
            .entry(peer_id.clone())
            .or_insert((0, now.clone()));
        *failures = failures.saturating_add(1);
        *last = now.clone();
        ban_duration(*failures)
    }
}

/// Ban after the given number of consecutive failures, which must be non-zero.
fn ban_duration(failures: u32) -> Duration {
    cmp::min(FIRST_BAN * (1u32 << cmp::min(failures - 1, 8)), MAX_BAN)
}

#[cfg(test)]
mod tests {
    use super::{DialBackoff, FIRST_BAN, MAX_BAN, PRUNE_ABOVE};
    use core::time::Duration;
    use smoldot::libp2p::{PeerId, peer_id::PublicKey};

    fn peer(n: usize) -> PeerId {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(n as u64).to_le_bytes());
        PeerId::from_public_key(&PublicKey::Ed25519(key))
    }

    fn online() -> DialBackoff<Duration> {
        let mut backoff = DialBackoff::new();
        backoff.on_handshake_finished(&peer(0));
        backoff
    }

    #[test]
    fn ban_doubles_then_caps() {
        let mut backoff = online();
        let bans = (0..12)
            .map(|_| backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO))
            .map(|ban| ban.as_secs())
            .collect::<Vec<_>>();
        assert_eq!(bans, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 300]);
    }

    #[test]
    fn handshake_resets_ban() {
        let mut backoff = online();
        for _ in 0..5 {
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO);
        }
        backoff.on_handshake_finished(&peer(1));
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO),
            FIRST_BAN
        );
    }

    #[test]
    fn peers_counted_separately() {
        let mut backoff = online();
        for _ in 0..5 {
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO);
        }
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(2), &Duration::ZERO),
            FIRST_BAN
        );
    }

    #[test]
    fn failures_not_counted_while_offline() {
        let mut backoff = DialBackoff::<Duration>::new();
        for _ in 0..10 {
            assert_eq!(
                backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO),
                FIRST_BAN
            );
        }

        // Going online then offline again: failures counted only in between.
        backoff.on_handshake_finished(&peer(0));
        backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO);
        backoff.on_handshaken_connection_shutdown();
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO),
            FIRST_BAN
        );
        backoff.on_handshake_finished(&peer(0));
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO),
            FIRST_BAN * 2
        );
    }

    #[test]
    fn old_failures_forgotten_when_many_peers() {
        let mut backoff = online();
        for _ in 0..10 {
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO);
        }
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(1), &Duration::ZERO),
            MAX_BAN
        );

        let later = Duration::from_secs(3600);
        for n in 2..PRUNE_ABOVE + 2 {
            backoff.on_pre_handshake_failure(&peer(n), &later);
        }
        assert!(backoff.failures.len() <= PRUNE_ABOVE);
        assert_eq!(
            backoff.on_pre_handshake_failure(&peer(1), &later),
            FIRST_BAN
        );
    }
}
