// Smoldot
// Copyright (C) 2025  Parity Technologies (UK) Ltd.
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

//! Internal metrics, exposed through the `sudo_unstable_metrics` JSON-RPC function.
//!
//! See <https://github.com/paritytech/smoldot/issues/3285>.
//!
//! Counters and gauges are plain relaxed atomics: metrics are advisory and never
//! synchronize other memory.

use crate::{
    network_service::{BanReason, DiscoveredAddressDropReason},
    transactions_service::DropReasonKind,
};
use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, vec::Vec};
use core::{fmt, marker::PhantomData, sync::atomic::Ordering};
use smoldot::{
    json_rpc::methods,
    network::service::{ChainTraffic, ProtocolTraffic},
};
use strum::IntoEnumIterator;

// 64-bit atomics where the target has them (every realistic deployment target: wasm32,
// x86-64, aarch64, 32-bit ARM/x86 with `std`), 32-bit atomics as a fallback for targets
// without them (e.g. `thumbv7m-none-eabi`). Values saturate at the maximum of the chosen
// width instead of wrapping. Durations are tracked in milliseconds so that the 32-bit
// fallback still covers about 49 days.
#[cfg(target_has_atomic = "64")]
mod word {
    pub type Atomic = core::sync::atomic::AtomicU64;
    pub type Word = u64;

    pub fn narrow(n: u64) -> Word {
        n
    }

    pub fn widen(n: Word) -> u64 {
        n
    }
}

#[cfg(not(target_has_atomic = "64"))]
mod word {
    pub type Atomic = core::sync::atomic::AtomicU32;
    pub type Word = u32;

    pub fn narrow(n: u64) -> Word {
        Word::try_from(n).unwrap_or(Word::MAX)
    }

    pub fn widen(n: Word) -> u64 {
        u64::from(n)
    }
}

use word::{narrow, widen};

/// Saturating add; `fetch_add` would wrap on overflow.
fn saturating_add(atomic: &word::Atomic, n: u64) {
    let _ = atomic.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(narrow(n)))
    });
}

/// Monotonically increasing counter.
#[derive(Debug, Default)]
pub struct Counter(word::Atomic);

impl Counter {
    pub fn inc(&self) {
        saturating_add(&self.0, 1);
    }

    pub fn add(&self, n: u64) {
        saturating_add(&self.0, n);
    }

    /// Copies a total that only goes up and is counted elsewhere.
    pub fn set(&self, value: u64) {
        self.0.store(narrow(value), Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        widen(self.0.load(Ordering::Relaxed))
    }
}

/// Value that can go up and down.
#[derive(Debug, Default)]
pub struct Gauge(word::Atomic);

impl Gauge {
    pub fn set(&self, value: u64) {
        self.0.store(narrow(value), Ordering::Relaxed);
    }

    pub fn inc(&self) {
        saturating_add(&self.0, 1);
    }

    pub fn dec(&self) {
        let _ = self
            .0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn get(&self) -> u64 {
        widen(self.0.load(Ordering::Relaxed))
    }
}

/// Success/failure counters and total duration of one network request protocol.
#[derive(Debug, Default)]
pub struct RequestMetrics {
    pub success: Counter,
    pub failure: Counter,
    pub duration_ms: Counter,
}

impl RequestMetrics {
    pub fn observe(&self, is_success: bool, duration: core::time::Duration) {
        if is_success {
            self.success.inc();
        } else {
            self.failure.inc();
        }
        self.duration_ms
            .add(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }
}

/// Metric label: a fieldless enum whose variants are the label values.
///
/// Implemented through strum derives:
/// - `EnumIter` enumerates all label values, so a snapshot reports every one of them,
///   including zero counts;
/// - `IntoStaticStr` turns each variant name into its label string;
/// - `#[strum(serialize_all = "kebab-case")]` sets the casing of those strings;
/// - for enums with payloads, derive `strum::EnumDiscriminants` and use the generated
///   payload-free enum as the label, since label values must be plain strings;
/// - variants marked `#[strum(disabled)]` are excluded from the metric:
///   [`LabeledCounter::inc`] silently ignores them.
pub trait MetricLabel: IntoEnumIterator + Into<&'static str> + PartialEq {}
impl<T: IntoEnumIterator + Into<&'static str> + PartialEq> MetricLabel for T {}

/// Counter broken down by the variants of `L`.
pub struct LabeledCounter<L: MetricLabel> {
    counters: Box<[Counter]>,
    marker: PhantomData<fn(&L)>,
}

impl<L: MetricLabel> LabeledCounter<L> {
    pub fn inc(&self, value: impl Into<L>) {
        let value = value.into();
        // A value absent from the iterator is a `#[strum(disabled)]` variant: not counted.
        if let Some(position) = L::iter().position(|v| v == value) {
            self.counters[position].inc();
        }
    }
}

impl<L: MetricLabel> Default for LabeledCounter<L> {
    fn default() -> Self {
        LabeledCounter {
            counters: L::iter().map(|_| Counter::default()).collect(),
            marker: PhantomData,
        }
    }
}

impl<L: MetricLabel> fmt::Debug for LabeledCounter<L> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_map()
            .entries(
                L::iter()
                    .map(Into::into)
                    .zip(self.counters.iter().map(Counter::get)),
            )
            .finish()
    }
}

/// Metrics of the network service. One instance per process, shared between all chains.
///
/// The connection counters are transport-agnostic (TCP, WebSocket, WebRTC) and count
/// connections, not peers. The light client never listens, so all connections are outbound.
#[derive(Debug, Default)]
pub struct NetworkMetrics {
    /// Dial attempts, no matter the result.
    pub connections_dialed: Counter,
    /// Subset of [`NetworkMetrics::connections_dialed`] that completed the libp2p handshake.
    pub connections_handshakes_finished: Counter,
    /// Connections closed, whether or not the handshake had finished.
    pub connections_shutdowns: Counter,
    /// Bytes read from all connections, as given by the platform.
    ///
    /// On TCP and WebSocket connections, this includes the Noise encryption and Yamux
    /// framing. On WebRTC connections, it is the data channel payloads: the DTLS and SCTP
    /// layers are handled by the platform and not counted.
    pub bytes_received: Counter,
    /// Bytes written to all connections, as given to the platform. See
    /// [`NetworkMetrics::bytes_received`] for what is included.
    pub bytes_sent: Counter,
    /// Addresses obtained through discovery and discarded instead of stored.
    pub(crate) discovery_addresses_dropped: LabeledCounter<DiscoveredAddressDropReason>,
}

/// Per-chain metrics. One instance per chain, shared between all the services of that chain.
#[derive(Debug, Default)]
pub struct ChainMetrics {
    pub blocks_requests: RequestMetrics,
    pub warp_sync_requests: RequestMetrics,
    pub storage_proof_requests: RequestMetrics,
    /// Child trie storage proof requests. Sent over the same wire protocol as
    /// [`ChainMetrics::storage_proof_requests`], but counted separately.
    pub child_storage_proof_requests: RequestMetrics,
    pub call_proof_requests: RequestMetrics,
    pub peer_bans: LabeledCounter<BanReason>,
    pub gossip_peers_connected: Gauge,

    pub sync_blocks_verified: Counter,
    pub sync_block_verify_errors: Counter,
    pub sync_finality_proofs_verified: Counter,
    pub sync_finality_proof_verify_errors: Counter,
    pub sync_warp_fragments_verified: Counter,
    pub sync_best_block_height: Gauge,
    pub sync_finalized_block_height: Gauge,
    pub sync_warp_sync_height: Gauge,
    pub sync_warp_sync_target_height: Gauge,

    /// Runtime compilations, successful or not, including the one done by warp sync.
    pub runtime_compilations: Counter,
    /// Subset of [`ChainMetrics::runtime_compilations`] that failed.
    pub runtime_compilation_errors: Counter,
    /// Total time spent in [`ChainMetrics::runtime_compilations`], in milliseconds.
    pub runtime_compilation_time_ms: Counter,
    /// Runtimes taken from the ones already in memory instead of being compiled, found either
    /// by `:code` Merkle value (no download) or by comparing a downloaded `:code`.
    pub runtime_cache_hits: Counter,
    /// Full downloads of the `:code` storage value.
    pub runtime_code_downloads: Counter,

    pub transactions_dropped: LabeledCounter<DropReasonKind>,
    pub json_rpc_requests: Counter,

    /// Bytes and messages per network protocol, copied from the network service.
    pub traffic: TrafficMetrics,
}

/// Label values of the `protocol` label of the traffic metrics, in the order of
/// [`traffic_protocols`].
const TRAFFIC_PROTOCOLS: [&str; 10] = [
    "blocks",
    "warp-sync",
    "state",
    "storage-proof",
    "call-proof",
    "kademlia",
    "block-announces",
    "transactions",
    "grandpa",
    "statements",
];

fn traffic_protocols(t: &ChainTraffic) -> [&ProtocolTraffic; 10] {
    [
        &t.blocks,
        &t.warp_sync,
        &t.state,
        &t.storage_proof,
        &t.call_proof,
        &t.kademlia,
        &t.block_announces,
        &t.transactions,
        &t.grandpa,
        &t.statements,
    ]
}

/// Per-protocol traffic of one chain: bytes in, bytes out, messages in, messages out.
#[derive(Debug, Default)]
pub struct TrafficMetrics([[Counter; 4]; 10]);

impl TrafficMetrics {
    /// Copies the totals kept by the network service.
    pub fn set(&self, traffic: &ChainTraffic) {
        for (counters, t) in self.0.iter().zip(traffic_protocols(traffic)) {
            counters[0].set(t.bytes_in);
            counters[1].set(t.bytes_out);
            counters[2].set(t.messages_in);
            counters[3].set(t.messages_out);
        }
    }

    fn entries(&self, offset: usize) -> Vec<methods::MetricEntry> {
        TRAFFIC_PROTOCOLS
            .iter()
            .zip(self.0.iter())
            .flat_map(|(protocol, counters)| {
                [
                    entry(
                        &[("protocol", protocol), ("direction", "in")],
                        counters[offset].get(),
                    ),
                    entry(
                        &[("protocol", protocol), ("direction", "out")],
                        counters[offset + 1].get(),
                    ),
                ]
            })
            .collect()
    }
}

impl ChainMetrics {
    pub fn observe_runtime_compilation(&self, duration: core::time::Duration, is_success: bool) {
        self.runtime_compilations.inc();
        if !is_success {
            self.runtime_compilation_errors.inc();
        }
        self.runtime_compilation_time_ms
            .add(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }
}

fn labels(
    entries: &[(&'static str, &'static str)],
) -> BTreeMap<Cow<'static, str>, Cow<'static, str>> {
    entries
        .iter()
        .map(|(k, v)| (Cow::Borrowed(*k), Cow::Borrowed(*v)))
        .collect()
}

fn entry(labels_list: &[(&'static str, &'static str)], value: u64) -> methods::MetricEntry {
    methods::MetricEntry {
        labels: labels(labels_list),
        value: value as f64,
    }
}

fn counter(name: &'static str, value: u64) -> methods::Metric {
    methods::Metric {
        name: Cow::Borrowed(name),
        ty: methods::MetricType::Counter,
        entries: alloc::vec![methods::MetricEntry {
            labels: BTreeMap::new(),
            value: value as f64,
        }],
    }
}

fn labeled_counter<L: MetricLabel>(
    name: &'static str,
    label_key: &'static str,
    counter: &LabeledCounter<L>,
) -> methods::Metric {
    methods::Metric {
        name: Cow::Borrowed(name),
        ty: methods::MetricType::Counter,
        entries: L::iter()
            .map(Into::into)
            .zip(counter.counters.iter())
            .map(|(label, counter)| entry(&[(label_key, label)], counter.get()))
            .collect(),
    }
}

fn gauge(name: &'static str, value: u64) -> methods::Metric {
    methods::Metric {
        name: Cow::Borrowed(name),
        ty: methods::MetricType::Gauge,
        entries: alloc::vec![methods::MetricEntry {
            labels: BTreeMap::new(),
            value: value as f64,
        }],
    }
}

/// Builds the response to `sudo_unstable_metrics` out of the process-wide network metrics and
/// the metrics of the chain the JSON-RPC client is connected to.
pub fn snapshot(network: &NetworkMetrics, chain: &ChainMetrics) -> methods::MetricsSnapshot {
    let request_protocols = [
        ("blocks", &chain.blocks_requests),
        ("warp-sync", &chain.warp_sync_requests),
        ("storage-proof", &chain.storage_proof_requests),
        ("child-storage-proof", &chain.child_storage_proof_requests),
        ("call-proof", &chain.call_proof_requests),
    ];

    let requests_entries = request_protocols
        .into_iter()
        .flat_map(|(protocol, metrics)| {
            [
                methods::MetricEntry {
                    labels: labels(&[("protocol", protocol), ("outcome", "success")]),
                    value: metrics.success.get() as f64,
                },
                methods::MetricEntry {
                    labels: labels(&[("protocol", protocol), ("outcome", "failure")]),
                    value: metrics.failure.get() as f64,
                },
            ]
        })
        .collect::<Vec<_>>();

    let requests_duration_entries = request_protocols
        .into_iter()
        .map(|(protocol, metrics)| methods::MetricEntry {
            labels: labels(&[("protocol", protocol)]),
            value: metrics.duration_ms.get() as f64 / 1_000.0,
        })
        .collect::<Vec<_>>();

    let metrics = alloc::vec![
        counter(
            "networkConnectionsDialedTotal",
            network.connections_dialed.get()
        ),
        counter(
            "networkConnectionsHandshakesFinishedTotal",
            network.connections_handshakes_finished.get()
        ),
        counter(
            "networkConnectionsShutdownsTotal",
            network.connections_shutdowns.get()
        ),
        counter("networkBytesReceivedTotal", network.bytes_received.get()),
        counter("networkBytesSentTotal", network.bytes_sent.get()),
        methods::Metric {
            name: Cow::Borrowed("networkProtocolBytesTotal"),
            ty: methods::MetricType::Counter,
            entries: chain.traffic.entries(0),
        },
        methods::Metric {
            name: Cow::Borrowed("networkProtocolMessagesTotal"),
            ty: methods::MetricType::Counter,
            entries: chain.traffic.entries(2),
        },
        labeled_counter(
            "networkDiscoveryAddressesDroppedTotal",
            "reason",
            &network.discovery_addresses_dropped,
        ),
        methods::Metric {
            name: Cow::Borrowed("networkRequestsTotal"),
            ty: methods::MetricType::Counter,
            entries: requests_entries,
        },
        methods::Metric {
            name: Cow::Borrowed("networkRequestSecondsTotal"),
            ty: methods::MetricType::Counter,
            entries: requests_duration_entries,
        },
        labeled_counter("networkPeerBansTotal", "reason", &chain.peer_bans),
        gauge(
            "networkGossipPeersConnected",
            chain.gossip_peers_connected.get()
        ),
        methods::Metric {
            name: Cow::Borrowed("syncBlocksVerifiedTotal"),
            ty: methods::MetricType::Counter,
            entries: alloc::vec![
                entry(&[("outcome", "success")], chain.sync_blocks_verified.get()),
                entry(
                    &[("outcome", "failure")],
                    chain.sync_block_verify_errors.get(),
                ),
            ],
        },
        methods::Metric {
            name: Cow::Borrowed("syncFinalityProofsVerifiedTotal"),
            ty: methods::MetricType::Counter,
            entries: alloc::vec![
                entry(
                    &[("outcome", "success")],
                    chain.sync_finality_proofs_verified.get(),
                ),
                entry(
                    &[("outcome", "failure")],
                    chain.sync_finality_proof_verify_errors.get(),
                ),
            ],
        },
        counter(
            "syncWarpFragmentsVerifiedTotal",
            chain.sync_warp_fragments_verified.get()
        ),
        gauge("syncBestBlockHeight", chain.sync_best_block_height.get()),
        gauge(
            "syncFinalizedBlockHeight",
            chain.sync_finalized_block_height.get()
        ),
        gauge("syncWarpSyncHeight", chain.sync_warp_sync_height.get()),
        gauge(
            "syncWarpSyncTargetHeight",
            chain.sync_warp_sync_target_height.get()
        ),
        counter("runtimeCompilationsTotal", chain.runtime_compilations.get()),
        counter(
            "runtimeCompilationErrorsTotal",
            chain.runtime_compilation_errors.get()
        ),
        methods::Metric {
            name: Cow::Borrowed("runtimeCompilationSecondsTotal"),
            ty: methods::MetricType::Counter,
            entries: alloc::vec![methods::MetricEntry {
                labels: BTreeMap::new(),
                value: chain.runtime_compilation_time_ms.get() as f64 / 1_000.0,
            }],
        },
        counter("runtimeCacheHitsTotal", chain.runtime_cache_hits.get()),
        counter(
            "runtimeCodeDownloadsTotal",
            chain.runtime_code_downloads.get()
        ),
        labeled_counter(
            "transactionsDroppedTotal",
            "reason",
            &chain.transactions_dropped,
        ),
        counter("jsonrpcRequestsTotal", chain.json_rpc_requests.get()),
    ];

    methods::MetricsSnapshot { metrics }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transactions_dropped_labels() {
        let labels = DropReasonKind::iter()
            .map(<&'static str>::from)
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            [
                "gap-in-chain",
                "max-pending-transactions-reached",
                "invalid",
                "validate-error"
            ]
        );
    }

    #[test]
    fn peer_ban_labels() {
        let labels = BanReason::iter()
            .map(<&'static str>::from)
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            [
                "bad-block-announce",
                "bad-child-trie-root",
                "bad-grandpa-commit",
                "bad-justification",
                "bad-merkle-proof",
                "bad-warp-sync-fragment",
                "invalid-call-proof",
                "blocks-request-failed",
                "call-proof-request-failed",
                "child-storage-request-failed",
                "storage-request-failed",
                "warp-sync-request-failed"
            ]
        );
    }

    #[test]
    fn discovered_address_drop_labels() {
        let labels = DiscoveredAddressDropReason::iter()
            .map(<&'static str>::from)
            .collect::<Vec<_>>();
        assert_eq!(labels, ["peer-id-mismatch", "not-supported", "invalid"]);
    }

    #[test]
    fn traffic_entries() {
        let metrics = TrafficMetrics::default();
        let mut traffic = ChainTraffic::default();
        traffic.grandpa.bytes_in = 10;
        traffic.grandpa.bytes_out = 20;
        traffic.grandpa.messages_in = 1;
        traffic.statements.messages_out = 2;
        metrics.set(&traffic);

        let value = |entries: &[methods::MetricEntry], protocol: &str, direction: &str| {
            entries
                .iter()
                .find(|e| e.labels["protocol"] == protocol && e.labels["direction"] == direction)
                .unwrap()
                .value
        };
        let bytes = metrics.entries(0);
        let messages = metrics.entries(2);
        assert_eq!(bytes.len(), 20);
        assert_eq!(messages.len(), 20);
        assert_eq!(value(&bytes, "grandpa", "in"), 10.0);
        assert_eq!(value(&bytes, "grandpa", "out"), 20.0);
        assert_eq!(value(&messages, "grandpa", "in"), 1.0);
        assert_eq!(value(&messages, "statements", "out"), 2.0);
        assert_eq!(bytes.iter().map(|e| e.value).sum::<f64>(), 30.0);
        assert_eq!(messages.iter().map(|e| e.value).sum::<f64>(), 3.0);
    }

    #[test]
    fn disabled_variants_not_counted() {
        let counter = LabeledCounter::<DropReasonKind>::default();
        counter.inc(&crate::transactions_service::DropReason::Crashed);
        counter.inc(&crate::transactions_service::DropReason::GapInChain);
        let entries = labeled_counter("test", "reason", &counter).entries;
        assert_eq!(entries.len(), 4);
        assert_eq!(entries.iter().map(|e| e.value).sum::<f64>(), 1.0);
    }
}
