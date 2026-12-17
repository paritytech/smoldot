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

//! Background network service.
//!
//! The [`NetworkService`] manages background tasks dedicated to connecting to other nodes.
//! Importantly, its design is oriented towards the particular use case of the light client.
//!
//! The [`NetworkService`] spawns one background task (using [`PlatformRef::spawn_task`]) for
//! each active connection.
//!
//! The objective of the [`NetworkService`] in general is to try stay connected as much as
//! possible to the nodes of the peer-to-peer network of the chain, and maintain open substreams
//! with them in order to send out requests (e.g. block requests) and notifications (e.g. block
//! announces).
//!
//! Connectivity to the network is performed in the background as an implementation detail of
//! the service. The public API only allows emitting requests and notifications towards the
//! already-connected nodes.
//!
//! After a [`NetworkService`] is created, one can add chains using [`NetworkService::add_chain`].
//! If all references to a [`NetworkServiceChain`] are destroyed, the chain is automatically
//! purged.
//!
//! An important part of the API is the list of channel receivers of [`Event`] returned by
//! [`NetworkServiceChain::subscribe`]. These channels inform the foreground about updates to the
//! network connectivity.

use crate::{
    log, metrics,
    platform::{self, PlatformRef, address_parse},
};

use alloc::{
    borrow::ToOwned as _,
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString as _},
    sync::Arc,
    vec::{self, Vec},
};
use core::{
    cmp, mem,
    num::NonZero,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use futures_channel::oneshot;
use futures_lite::FutureExt as _;
use futures_util::{StreamExt as _, future, stream};
use hashbrown::{HashMap, HashSet};
use rand::seq::IteratorRandom as _;
use rand_chacha::rand_core::SeedableRng as _;
use smoldot::{
    header,
    informant::{BytesDisplay, HashDisplay},
    libp2p::{
        connection,
        multiaddr::{self, Multiaddr},
        peer_id,
    },
    network::{
        basic_peering_strategy, bitswap_peering_strategy, codec, peer_steering, peers_topology,
        service,
    },
};
use strum::VariantArray as _;

pub use codec::{AffinityFilter, CallProofRequestConfig, Role};
use service::SendTopicAffinityError;
pub use service::{
    ChainId, EncodedMerkleProof, NotificationsProtocolKind, PeerId, QueueNotificationError,
    SendBitswapMessageError,
};

mod tasks;

/// Delay between two attempts to reopen the transactions, GrandPa and statement substreams
/// of a gossip link. Only the first closing on a link is answered at once, every later one
/// waits this delay.
const SECONDARY_SUBSTREAM_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Configuration for a [`NetworkService`].
pub struct Config<TPlat> {
    /// Access to the platform's capabilities.
    pub platform: TPlat,

    /// Value sent back for the agent version when receiving an identification request.
    pub identify_agent_version: String,

    /// Capacity to allocate for the list of chains.
    pub chains_capacity: usize,

    /// Maximum number of connections that the service can open simultaneously. After this value
    /// has been reached, a new connection can be opened after each
    /// [`Config::connections_open_pool_restore_delay`].
    pub connections_open_pool_size: u32,

    /// Delay after which the service can open a new connection.
    /// The delay is cumulative. If no connection has been opened for example for twice this
    /// duration, then two connections can be opened at the same time, up to a maximum of
    /// [`Config::connections_open_pool_size`].
    pub connections_open_pool_restore_delay: Duration,
}

/// See [`NetworkService::add_chain`].
///
/// Note that this configuration is intentionally missing a field containing the bootstrap
/// nodes of the chain. Bootstrap nodes are supposed to be added afterwards by calling
/// [`NetworkServiceChain::discover`].
pub struct ConfigChain {
    /// Name of the chain, for logging purposes.
    pub log_name: String,

    /// Number of "out slots" of this chain. We establish simultaneously gossip substreams up to
    /// this number of peers.
    pub num_out_slots: usize,

    /// Hash of the genesis block of the chain. Sent to other nodes in order to determine whether
    /// the chains match.
    ///
    /// > **Note**: Be aware that this *must* be the *genesis* block, not any block known to be
    /// >           in the chain.
    pub genesis_block_hash: [u8; 32],

    /// Number and hash of the current best block. Can later be updated with
    /// [`NetworkServiceChain::set_local_best_block`].
    pub best_block: (u64, [u8; 32]),

    /// Optional identifier to insert into the networking protocol names. Used to differentiate
    /// between chains with the same genesis hash.
    pub fork_id: Option<String>,

    /// Number of bytes of the block number in the networking protocol.
    pub block_number_bytes: usize,

    /// Must be `Some` if and only if the chain uses the GrandPa networking protocol. Contains the
    /// number of the finalized block at the time of the initialization.
    pub grandpa_protocol_finalized_block_height: Option<u64>,

    /// If `Some`, enables the statement store protocol.
    pub statement_protocol: Option<TopicAffinityConfig>,

    /// Metrics of the chain.
    pub metrics: Arc<metrics::ChainMetrics>,
}

/// Parameters of the topic affinity filter of a chain. The peers hold one filter per chain, so
/// all the subscribers of the chain share them.
#[derive(Debug, Clone)]
pub struct TopicAffinityConfig {
    /// Seed of the bloom filter.
    pub bloom_seed: u128,
    /// Target false positive rate of the bloom filter.
    pub false_positive_rate: f64,
}

/// Topics that a subscriber wants to receive statements about. See
/// [`NetworkServiceChain::update_topic_affinity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicAffinity {
    /// Every topic.
    All,
    /// The given topics only.
    Topics(Vec<[u8; 32]>),
}

/// Builds the affinity filter of all the subscribers, and returns the topics it holds, so
/// that the network service can pick peers close to them. A subscriber to every topic
/// yields a filter matching everything and no topic.
fn combined_topic_affinity<'a>(
    affinities: impl Iterator<Item = &'a TopicAffinity>,
    config: &TopicAffinityConfig,
) -> (AffinityFilter, Vec<[u8; 32]>) {
    let mut all_topics: Vec<[u8; 32]> = Vec::new();

    for affinity in affinities {
        match affinity {
            TopicAffinity::All => {
                return (AffinityFilter::match_all(config.bloom_seed), Vec::new());
            }
            TopicAffinity::Topics(topics) => {
                all_topics.extend(topics.iter().copied());
            }
        }
    }

    all_topics.sort_unstable();
    all_topics.dedup();
    let filter = AffinityFilter::from_topics(
        all_topics.iter(),
        config.bloom_seed,
        config.false_positive_rate,
    );
    (filter, all_topics)
}

pub struct NetworkService<TPlat: PlatformRef> {
    /// Channel connected to the background service.
    messages_tx: async_channel::Sender<ToBackground<TPlat>>,

    /// Identifier that [`NetworkServiceChain::new_topic_affinity_subscriber`] returns next.
    /// Shared by all the chains, as the background service merges the chains that have the
    /// same genesis block and fork id.
    next_topic_affinity_subscriber: Arc<AtomicUsize>,

    /// See [`Config::platform`].
    platform: TPlat,

    /// Process-wide network metrics, shared with the background service.
    metrics: Arc<metrics::NetworkMetrics>,
}

impl<TPlat: PlatformRef> NetworkService<TPlat> {
    /// Initializes the network service with the given configuration.
    pub fn new(config: Config<TPlat>) -> Arc<Self> {
        let (main_messages_tx, main_messages_rx) = async_channel::bounded(4);

        let metrics = Arc::new(metrics::NetworkMetrics::default());

        let network = service::ChainNetwork::new(service::Config {
            chains_capacity: config.chains_capacity,
            connections_capacity: 32,
            // Shortened from 8s: parallel dials hold slots until this fires.
            handshake_timeout: Duration::from_secs(4),
            randomness_seed: {
                let mut seed = [0; 32];
                config.platform.fill_random_bytes(&mut seed);
                seed
            },
        });

        // Spawn main task that processes the network service.
        let (tasks_messages_tx, tasks_messages_rx) = async_channel::bounded(32);
        let task = Box::pin(background_task(BackgroundTask {
            randomness: rand_chacha::ChaCha20Rng::from_seed({
                let mut seed = [0; 32];
                config.platform.fill_random_bytes(&mut seed);
                seed
            }),
            identify_agent_version: config.identify_agent_version,
            tasks_messages_tx,
            tasks_messages_rx: Box::pin(tasks_messages_rx),
            peering_strategy: basic_peering_strategy::BasicPeeringStrategy::new(
                basic_peering_strategy::Config {
                    randomness_seed: {
                        let mut seed = [0; 32];
                        config.platform.fill_random_bytes(&mut seed);
                        seed
                    },
                    peers_capacity: 50, // TODO: ?
                    chains_capacity: config.chains_capacity,
                },
            ),
            bitswap_peering_strategy: bitswap_peering_strategy::BitswapPeeringStrategy::new(
                bitswap_peering_strategy::Config {
                    randomness_seed: {
                        let mut seed = [0; 32];
                        config.platform.fill_random_bytes(&mut seed);
                        seed
                    },
                    peers_capacity: 50, // TODO: hardcoded to the same value as `peering_strategy`.
                },
            ),
            network,
            connections_open_pool_size: config.connections_open_pool_size,
            connections_open_pool_restore_delay: config.connections_open_pool_restore_delay,
            num_recent_connection_opening: 0,
            next_recent_connection_restore: None,
            platform: config.platform.clone(),
            metrics: metrics.clone(),
            open_gossip_links: BTreeMap::new(),
            v2_statement_peers: HashMap::with_capacity_and_hasher(4, Default::default()),
            current_affinity_filter: HashMap::with_capacity_and_hasher(4, Default::default()),
            events_pending_send: VecDeque::with_capacity(4),
            event_senders: either::Left(Vec::new()),
            pending_new_subscriptions: Vec::new(),
            bitswap_event_pending_send: None,
            bitswap_connected_peers: 0,
            bitswap_event_senders: either::Left(Vec::new()),
            pending_new_bitswap_subscriptions: Vec::new(),
            statement_event_senders: Vec::new(),
            important_nodes: HashMap::with_capacity_and_hasher(16, Default::default()),
            main_messages_rx: Box::pin(main_messages_rx),
            messages_rx: stream::SelectAll::new(),
            blocks_requests: HashMap::with_capacity_and_hasher(8, Default::default()),
            grandpa_warp_sync_requests: HashMap::with_capacity_and_hasher(8, Default::default()),
            storage_proof_requests: HashMap::with_capacity_and_hasher(8, Default::default()),
            call_proof_requests: HashMap::with_capacity_and_hasher(8, Default::default()),
            child_storage_proof_requests: HashMap::with_capacity_and_hasher(8, Default::default()),
            chains_by_next_discovery: BTreeMap::new(),
            secondary_reopens: BTreeMap::new(),
            next_peer_steering: None,
            next_bootnode_rotation: Box::pin(config.platform.sleep(BOOTNODE_ROTATION_INTERVAL)),
        }));

        config.platform.spawn_task("network-service".into(), {
            let platform = config.platform.clone();
            async move {
                task.await;
                log!(&platform, Debug, "network", "shutdown");
            }
        });

        Arc::new(NetworkService {
            messages_tx: main_messages_tx,
            next_topic_affinity_subscriber: Arc::new(AtomicUsize::new(0)),
            platform: config.platform,
            metrics,
        })
    }

    /// Returns the process-wide network metrics.
    pub fn metrics(&self) -> Arc<metrics::NetworkMetrics> {
        self.metrics.clone()
    }

    /// Adds a chain to the list of chains that the network service connects to.
    ///
    /// Returns an object representing the chain and that allows interacting with it. If all
    /// references to [`NetworkServiceChain`] are destroyed, the network service automatically
    /// purges that chain.
    pub fn add_chain(&self, config: ConfigChain) -> Arc<NetworkServiceChain<TPlat>> {
        let (messages_tx, messages_rx) = async_channel::bounded(32);
        let chain_metrics = config.metrics.clone();

        // TODO: this code is hacky because we don't want to make `add_chain` async at the moment, because it's not convenient for lib.rs
        self.platform.spawn_task("add-chain-message-send".into(), {
            let config = service::ChainConfig {
                grandpa_protocol_config: config.grandpa_protocol_finalized_block_height.map(
                    |commit_finalized_height| service::GrandpaState {
                        commit_finalized_height,
                        round_number: 1,
                        set_id: 0,
                    },
                ),
                enable_statement_protocol: config.statement_protocol.is_some(),
                fork_id: config.fork_id.clone(),
                block_number_bytes: config.block_number_bytes,
                best_hash: config.best_block.1,
                best_number: config.best_block.0,
                genesis_hash: config.genesis_block_hash,
                role: Role::Light,
                allow_inbound_block_requests: false,
                user_data: Chain {
                    log_name: config.log_name,
                    block_number_bytes: config.block_number_bytes,
                    num_out_slots: config.num_out_slots,
                    local_best_number: config.best_block.0,
                    num_references: NonZero::<usize>::new(1).unwrap(),
                    next_discovery_period: Duration::from_secs(2),
                    next_discovery_when: self.platform.now(),
                    metrics: config.metrics,
                    statement_peering: config.statement_protocol.map(|affinity_config| {
                        new_statement_peering(&self.platform, affinity_config)
                    }),
                },
            };

            let messages_tx = self.messages_tx.clone();
            async move {
                let _ = messages_tx
                    .send(ToBackground::AddChain {
                        messages_rx,
                        config,
                    })
                    .await;
            }
        });

        Arc::new(NetworkServiceChain {
            _keep_alive_messages_tx: self.messages_tx.clone(),
            messages_tx,
            next_topic_affinity_subscriber: self.next_topic_affinity_subscriber.clone(),
            metrics: chain_metrics,
            platform: self.platform.clone(),
        })
    }
}

pub struct NetworkServiceChain<TPlat: PlatformRef> {
    /// Copy of [`NetworkService::messages_tx`]. Used in order to maintain the network service
    /// background task alive.
    _keep_alive_messages_tx: async_channel::Sender<ToBackground<TPlat>>,

    /// Channel to send messages to the background task.
    messages_tx: async_channel::Sender<ToBackgroundChain>,

    /// Copy of [`NetworkService::next_topic_affinity_subscriber`].
    next_topic_affinity_subscriber: Arc<AtomicUsize>,

    /// Metrics of the chain.
    metrics: Arc<metrics::ChainMetrics>,

    /// See [`Config::platform`].
    platform: TPlat,
}

/// Severity of a ban. See [`NetworkServiceChain::ban_and_disconnect`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum BanSeverity {
    Low,
    High,
}

/// Reason for banning a peer. Printed in the logs and used as the `reason` label
/// of the `networkPeerBansTotal` metric.
// Strum derives are explained on [`crate::metrics::MetricLabel`]; `Display`
// additionally prints the same string in log messages.
#[derive(
    Debug, Copy, Clone, PartialEq, Eq, strum::Display, strum::EnumIter, strum::IntoStaticStr,
)]
#[strum(serialize_all = "kebab-case")]
pub enum BanReason {
    BadBlockAnnounce,
    BadChildTrieRoot,
    BadGrandpaCommit,
    BadJustification,
    BadMerkleProof,
    BadWarpSyncFragment,
    InvalidCallProof,
    BlocksRequestFailed,
    CallProofRequestFailed,
    ChildStorageRequestFailed,
    StorageRequestFailed,
    WarpSyncRequestFailed,
}

impl<TPlat: PlatformRef> NetworkServiceChain<TPlat> {
    /// Subscribes to the networking events that happen on the given chain.
    ///
    /// Calling this function returns a `Receiver` that receives events about the chain.
    /// The new channel will immediately receive events about all the existing connections, so
    /// that it is able to maintain a coherent view of the network.
    ///
    /// Note that this function is `async`, but it should return very quickly.
    ///
    /// The `Receiver` **must** be polled continuously. When the channel is full, the networking
    /// connections will be back-pressured until the channel isn't full anymore.
    ///
    /// The `Receiver` never yields `None` unless the [`NetworkService`] crashes or is destroyed.
    /// If `None` is yielded and the [`NetworkService`] is still alive, you should call
    /// [`NetworkServiceChain::subscribe`] again to obtain a new `Receiver`.
    ///
    // TODO: consider not killing the background until the channel is destroyed, as that would be a more sensical behaviour
    pub async fn subscribe(&self) -> async_channel::Receiver<Event> {
        let (tx, rx) = async_channel::bounded(128);

        self.messages_tx
            .send(ToBackgroundChain::Subscribe { sender: tx })
            .await
            .unwrap();

        rx
    }

    /// Subscribes to the Bitswap events that happen on the network. Bitswap events subscription is
    /// separate from other network service events, because Bitswap events are big and are not
    /// needed by the most of subscribers.
    ///
    /// Note that this function is `async`, but it should return very quickly.
    ///
    /// The `Receiver` **must** be polled continuously. When the channel is full, the networking
    /// connections will be back-pressured until the channel isn't full anymore.
    ///
    /// The `Receiver` never yields `None` unless the [`NetworkService`] crashes or is destroyed.
    /// If `None` is yielded and the [`NetworkService`] is still alive, you should call
    /// [`NetworkServiceChain::subscribe_bitswap`] again to obtain a new `Receiver`.
    ///
    // TODO: the last section of the doc seem to contradict itself.
    pub async fn subscribe_bitswap(&self) -> async_channel::Receiver<BitswapEvent> {
        let (tx, rx) = async_channel::bounded(128);

        self.messages_tx
            .send(ToBackgroundChain::SubscribeBitswap { sender: tx })
            .await
            .unwrap();

        rx
    }

    /// Subscribes to the statement notifications that happen on the network.
    ///
    /// Note that this function is `async`, but it should return very quickly.
    ///
    /// The `Receiver` **must** be polled continuously. A statement notification that arrives
    /// when the channel is full closes the channel: the `Receiver` yields the notifications that
    /// it holds, then `None`.
    ///
    /// When `None` is yielded and the [`NetworkService`] is still alive, call
    /// [`NetworkServiceChain::subscribe_statements`] again to obtain a new `Receiver`. The
    /// statements that arrived in between are missed. The peers send every statement that
    /// matches the topic affinity again after a call to
    /// [`NetworkServiceChain::update_topic_affinity`] with `replay`. A peer on the first version
    /// of the statement protocol reads no topic affinity and sends nothing again.
    pub async fn subscribe_statements(&self) -> async_channel::Receiver<StatementEvent> {
        let (tx, rx) = async_channel::bounded(128);

        self.messages_tx
            .send(ToBackgroundChain::SubscribeStatements { sender: tx })
            .await
            .unwrap();

        rx
    }

    /// Starts asynchronously disconnecting the given peer. A [`Event::Disconnected`] will later be
    /// generated. Prevents a new gossip link with the same peer from being reopened for a
    /// little while.
    ///
    /// `reason` is printed in the logs and counted in the metrics.
    ///
    /// Due to race conditions, it is possible to reconnect to the peer soon after, in case the
    /// reconnection was already happening as the call to this function is still being processed.
    /// If that happens another [`Event::Disconnected`] will be delivered afterwards. In other
    /// words, this function guarantees that we will be disconnected in the future rather than
    /// guarantees that we will disconnect.
    pub async fn ban_and_disconnect(
        &self,
        peer_id: PeerId,
        severity: BanSeverity,
        reason: BanReason,
    ) {
        self.metrics.peer_bans.inc(reason);

        let _ = self
            .messages_tx
            .send(ToBackgroundChain::DisconnectAndBan {
                peer_id,
                severity,
                reason,
            })
            .await;
    }

    /// Sends a blocks request to the given peer.
    // TODO: more docs
    pub async fn blocks_request(
        self: Arc<Self>,
        target: PeerId,
        config: codec::BlocksRequestConfig,
        timeout: Duration,
    ) -> Result<Vec<codec::BlockData>, BlocksRequestError> {
        let when_started = self.platform.now();
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::StartBlocksRequest {
                target: target.clone(),
                config,
                timeout,
                result: tx,
            })
            .await
            .unwrap();

        let result = rx.await.unwrap();
        self.metrics
            .blocks_requests
            .observe(result.is_ok(), self.platform.now() - when_started);
        result
    }

    /// Sends a grandpa warp sync request to the given peer.
    // TODO: more docs
    pub async fn grandpa_warp_sync_request(
        self: Arc<Self>,
        target: PeerId,
        begin_hash: [u8; 32],
        timeout: Duration,
    ) -> Result<service::EncodedGrandpaWarpSyncResponse, WarpSyncRequestError> {
        let when_started = self.platform.now();
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::StartWarpSyncRequest {
                target: target.clone(),
                begin_hash,
                timeout,
                result: tx,
            })
            .await
            .unwrap();

        let result = rx.await.unwrap();
        self.metrics
            .warp_sync_requests
            .observe(result.is_ok(), self.platform.now() - when_started);
        result
    }

    pub async fn set_local_best_block(&self, best_hash: [u8; 32], best_number: u64) {
        self.messages_tx
            .send(ToBackgroundChain::SetLocalBestBlock {
                best_hash,
                best_number,
            })
            .await
            .unwrap();
    }

    pub async fn set_local_grandpa_state(&self, grandpa_state: service::GrandpaState) {
        self.messages_tx
            .send(ToBackgroundChain::SetLocalGrandpaState { grandpa_state })
            .await
            .unwrap();
    }

    /// Sends a storage proof request to the given peer.
    // TODO: more docs
    pub async fn storage_proof_request(
        self: Arc<Self>,
        target: PeerId, // TODO: takes by value because of futures longevity issue
        config: codec::StorageProofRequestConfig<impl Iterator<Item = impl AsRef<[u8]> + Clone>>,
        timeout: Duration,
    ) -> Result<service::EncodedMerkleProof, StorageProofRequestError> {
        let when_started = self.platform.now();
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::StartStorageProofRequest {
                target: target.clone(),
                config: codec::StorageProofRequestConfig {
                    block_hash: config.block_hash,
                    keys: config
                        .keys
                        .map(|key| key.as_ref().to_vec()) // TODO: to_vec() overhead
                        .collect::<Vec<_>>()
                        .into_iter(),
                },
                timeout,
                result: tx,
            })
            .await
            .unwrap();

        let result = rx.await.unwrap();
        self.metrics
            .storage_proof_requests
            .observe(result.is_ok(), self.platform.now() - when_started);
        result
    }

    /// Sends a call proof request to the given peer.
    ///
    /// See also [`NetworkServiceChain::call_proof_request`].
    // TODO: more docs
    pub async fn call_proof_request(
        self: Arc<Self>,
        target: PeerId, // TODO: takes by value because of futures longevity issue
        config: codec::CallProofRequestConfig<'_, impl Iterator<Item = impl AsRef<[u8]>>>,
        timeout: Duration,
    ) -> Result<EncodedMerkleProof, CallProofRequestError> {
        let when_started = self.platform.now();
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::StartCallProofRequest {
                target: target.clone(),
                config: codec::CallProofRequestConfig {
                    block_hash: config.block_hash,
                    method: config.method.into_owned().into(),
                    parameter_vectored: config
                        .parameter_vectored
                        .map(|v| v.as_ref().to_vec()) // TODO: to_vec() overhead
                        .collect::<Vec<_>>()
                        .into_iter(),
                },
                timeout,
                result: tx,
            })
            .await
            .unwrap();

        let result = rx.await.unwrap();
        self.metrics
            .call_proof_requests
            .observe(result.is_ok(), self.platform.now() - when_started);
        result
    }

    /// Sends a child storage proof request to the given peer.
    pub async fn child_storage_proof_request(
        self: Arc<Self>,
        target: PeerId,
        config: codec::ChildStorageProofRequestConfig<
            impl AsRef<[u8]> + Clone,
            impl Iterator<Item = impl AsRef<[u8]> + Clone>,
        >,
        timeout: Duration,
    ) -> Result<service::EncodedMerkleProof, ChildStorageProofRequestError> {
        let when_started = self.platform.now();
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::StartChildStorageProofRequest {
                target: target.clone(),
                config: ChildStorageProofRequestConfigOwned {
                    block_hash: config.block_hash,
                    child_trie: config.child_trie.as_ref().to_vec(),
                    keys: config
                        .keys
                        .map(|key| key.as_ref().to_vec())
                        .collect::<Vec<_>>(),
                },
                timeout,
                result: tx,
            })
            .await
            .unwrap();

        let result = rx.await.unwrap();
        self.metrics
            .child_storage_proof_requests
            .observe(result.is_ok(), self.platform.now() - when_started);
        result
    }

    /// Announces transaction to the peers we are connected to.
    ///
    /// Returns a list of peers that we have sent the transaction to. Can return an empty `Vec`
    /// if we didn't send the transaction to any peer.
    ///
    /// Note that the remote doesn't confirm that it has received the transaction. Because
    /// networking is inherently unreliable, successfully sending a transaction to a peer doesn't
    /// necessarily mean that the remote has received it. In practice, however, the likelihood of
    /// a transaction not being received are extremely low. This can be considered as known flaw.
    pub async fn announce_transaction(self: Arc<Self>, transaction: &[u8]) -> Vec<PeerId> {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::AnnounceTransaction {
                transaction: transaction.to_vec(), // TODO: ovheread
                result: tx,
            })
            .await
            .unwrap();

        rx.await.unwrap()
    }

    /// See [`service::ChainNetwork::gossip_send_block_announce`].
    pub async fn send_block_announce(
        self: Arc<Self>,
        target: &PeerId,
        scale_encoded_header: &[u8],
        is_best: bool,
    ) -> Result<(), QueueNotificationError> {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::SendBlockAnnounce {
                target: target.clone(),                              // TODO: overhead
                scale_encoded_header: scale_encoded_header.to_vec(), // TODO: overhead
                is_best,
                result: tx,
            })
            .await
            .unwrap();

        rx.await.unwrap()
    }

    /// Send Bitswap message to the given peer.
    pub async fn send_bitswap_message(
        &self,
        target: PeerId,
        message: Vec<u8>,
    ) -> Result<(), SendBitswapMessageError> {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::SendBitswapMessage {
                target,
                message,
                result: tx,
            })
            .await
            .unwrap();

        rx.await.unwrap()
    }

    /// Broadcast Bitswap message to all [`service::ChainNetwork::established_bitswap_desired`]
    /// peers.
    ///
    /// Returns the peers message was broadcast to or an error if the message cannot be sent
    /// to at least one peer.
    // TODO: better use a dedicated error type instead of reusing a lower-level
    // `SendBitswapMessageErorr`.
    pub async fn broadcast_bitswap_message(
        &self,
        message: Vec<u8>,
    ) -> Result<Vec<PeerId>, SendBitswapMessageError> {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::BroadcastBitswapMessage {
                message,
                result: tx,
            })
            .await
            .unwrap();

        rx.await.unwrap()
    }

    /// Broadcast a statement notification to the connected peers close to its topics, topped up
    /// with other statement peers to `STATEMENT_MIN_RECIPIENTS`.
    pub async fn broadcast_statement(
        self: Arc<Self>,
        statement: Vec<u8>,
    ) -> BroadcastStatementResult {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::BroadcastStatement {
                statement,
                result: tx,
            })
            .await
            .unwrap();

        rx.await.unwrap()
    }

    /// Returns an identifier to pass to [`NetworkServiceChain::update_topic_affinity`], unique
    /// among the users of this chain.
    pub fn new_topic_affinity_subscriber(&self) -> usize {
        self.next_topic_affinity_subscriber
            .fetch_add(1, Ordering::Relaxed)
    }

    /// Turns on the statement protocol of the chain. Has no effect, and the configuration is
    /// dropped, if the protocol is already on.
    ///
    /// Several users share the chain, and the one that started it may have left
    /// [`ConfigChain::statement_protocol`] empty.
    pub async fn enable_statement_protocol(&self, config: TopicAffinityConfig) {
        self.messages_tx
            .send(ToBackgroundChain::EnableStatementProtocol { config })
            .await
            .unwrap();
    }

    /// Updates the topic affinity filter sent to the statement peers, and the topics that the
    /// statement links must cover.
    ///
    /// The filter and the links cover the topics of all the subscribers. The call replaces the
    /// topics of the given subscriber only, and an empty list of topics removes the subscriber.
    ///
    /// The topics stay in the node: the peers close to them are picked among the known peers,
    /// and only the filter goes on the wire.
    ///
    /// A peer answers a changed filter with the statements that the previous filter did not
    /// match. With `replay`, the filter goes out twice, and a peer answers a repeated filter
    /// with every statement that the filter matches.
    pub async fn update_topic_affinity(
        &self,
        subscriber: usize,
        affinity: TopicAffinity,
        replay: bool,
    ) {
        self.messages_tx
            .send(ToBackgroundChain::UpdateTopicAffinity {
                subscriber,
                affinity,
                replay,
            })
            .await
            .unwrap();
    }

    /// Marks the given peers as belonging to the given chain, and adds some addresses to these
    /// peers to the address book.
    ///
    /// The `important_nodes` parameter indicates whether these nodes are considered note-worthy
    /// and should have additional logging.
    pub async fn discover(
        &self,
        list: impl IntoIterator<Item = (PeerId, impl IntoIterator<Item = Multiaddr>)>,
        important_nodes: bool,
    ) {
        self.messages_tx
            .send(ToBackgroundChain::Discover {
                // TODO: overhead
                list: list
                    .into_iter()
                    .map(|(peer_id, addrs)| {
                        (peer_id, addrs.into_iter().collect::<Vec<_>>().into_iter())
                    })
                    .collect::<Vec<_>>()
                    .into_iter(),
                important_nodes,
            })
            .await
            .unwrap();
    }

    /// Returns a list of nodes (their [`PeerId`] and multiaddresses) that we know are part of
    /// the network.
    ///
    /// Nodes that are discovered might disappear over time. In other words, there is no guarantee
    /// that a node that has been added through [`NetworkServiceChain::discover`] will later be
    /// returned by [`NetworkServiceChain::discovered_nodes`].
    pub async fn discovered_nodes(
        &self,
    ) -> impl Iterator<Item = (PeerId, impl Iterator<Item = Multiaddr>)> {
        let (tx, rx) = oneshot::channel();

        self.messages_tx
            .send(ToBackgroundChain::DiscoveredNodes { result: tx })
            .await
            .unwrap();

        rx.await
            .unwrap()
            .into_iter()
            .map(|(peer_id, addrs)| (peer_id, addrs.into_iter()))
    }

    /// Returns an iterator to the list of [`PeerId`]s that we have an established connection
    /// with.
    pub async fn peers_list(&self) -> impl Iterator<Item = PeerId> {
        let (tx, rx) = oneshot::channel();
        self.messages_tx
            .send(ToBackgroundChain::PeersList { result: tx })
            .await
            .unwrap();
        rx.await.unwrap().into_iter()
    }

    /// Returns the number of peers of each notifications protocol.
    pub async fn peer_counts(&self) -> PeerCounts {
        let (tx, rx) = oneshot::channel();
        self.messages_tx
            .send(ToBackgroundChain::PeerCounts { result: tx })
            .await
            .unwrap();
        rx.await.unwrap()
    }
}

/// Number of peers with an open outbound substream, per notifications protocol. See
/// [`NetworkServiceChain::peer_counts`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerCounts([u32; NotificationsProtocolKind::VARIANTS.len()]);

impl PeerCounts {
    pub fn get(&self, protocol: NotificationsProtocolKind) -> u32 {
        self.0[protocol as usize]
    }
}

#[derive(Debug, Clone)]
pub struct BroadcastStatementResult {
    pub sent: usize,
    pub total: usize,
}

/// Event that can happen on the network service.
#[derive(Debug, Clone)]
pub enum Event {
    Connected {
        peer_id: PeerId,
        role: Role,
        best_block_number: u64,
        best_block_hash: [u8; 32],
    },
    Disconnected {
        peer_id: PeerId,
    },
    BlockAnnounce {
        peer_id: PeerId,
        announce: service::EncodedBlockAnnounce,
    },
    GrandpaNeighborPacket {
        peer_id: PeerId,
        finalized_block_height: u64,
    },
    /// Received a GrandPa commit message from the network.
    GrandpaCommitMessage {
        peer_id: PeerId,
        message: service::EncodedGrandpaCommitMessage,
    },
}

/// Bitswap event that can be generated by the network service. Because Bitswap messages are big
/// (up to 2 MiB) and can be delivered at high rate, we use a dedicated subscriber to not copy them
/// to all network service subscribers.
#[derive(Debug, Clone)]
pub enum BitswapEvent {
    BitswapMessage {
        peer_id: PeerId,
        message: service::EncodedBitswapMessage,
    },
}

/// Statement event that can be generated by the network service.
#[derive(Debug, Clone)]
pub enum StatementEvent {
    /// Received a statement notification from the network.
    StatementsNotification {
        peer_id: PeerId,
        statements: Vec<([u8; 32], codec::Statement)>,
    },
}

/// Error returned by [`NetworkServiceChain::blocks_request`].
#[derive(Debug, derive_more::Display, derive_more::Error)]
pub enum BlocksRequestError {
    /// No established connection with the target.
    NoConnection,
    /// Error during the request.
    #[display("{_0}")]
    Request(service::BlocksRequestError),
}

/// Error returned by [`NetworkServiceChain::grandpa_warp_sync_request`].
#[derive(Debug, derive_more::Display, derive_more::Error)]
pub enum WarpSyncRequestError {
    /// No established connection with the target.
    NoConnection,
    /// Error during the request.
    #[display("{_0}")]
    Request(service::GrandpaWarpSyncRequestError),
}

/// Error returned by [`NetworkServiceChain::storage_proof_request`].
#[derive(Debug, derive_more::Display, derive_more::Error, Clone)]
pub enum StorageProofRequestError {
    /// No established connection with the target.
    NoConnection,
    /// Storage proof request is too large and can't be sent.
    RequestTooLarge,
    /// Error during the request.
    #[display("{_0}")]
    Request(service::StorageProofRequestError),
}

/// Error returned by [`NetworkServiceChain::call_proof_request`].
#[derive(Debug, derive_more::Display, derive_more::Error, Clone)]
pub enum CallProofRequestError {
    /// No established connection with the target.
    NoConnection,
    /// Call proof request is too large and can't be sent.
    RequestTooLarge,
    /// Error during the request.
    #[display("{_0}")]
    Request(service::CallProofRequestError),
}

impl CallProofRequestError {
    /// Returns `true` if this is caused by networking issues, as opposed to a consensus-related
    /// issue.
    pub fn is_network_problem(&self) -> bool {
        match self {
            CallProofRequestError::Request(err) => err.is_network_problem(),
            CallProofRequestError::RequestTooLarge => false,
            CallProofRequestError::NoConnection => true,
        }
    }
}

/// Error returned by [`NetworkServiceChain::child_storage_proof_request`].
#[derive(Debug, derive_more::Display, derive_more::Error, Clone)]
pub enum ChildStorageProofRequestError {
    /// No established connection with the target.
    NoConnection,
    /// Child storage proof request is too large and can't be sent.
    RequestTooLarge,
    /// Error during the request.
    #[display("{_0}")]
    Request(service::StorageProofRequestError),
}

impl ChildStorageProofRequestError {
    /// Returns `true` if this is caused by networking issues, as opposed to a consensus-related
    /// issue.
    pub fn is_network_problem(&self) -> bool {
        match self {
            ChildStorageProofRequestError::Request(err) => err.is_network_problem(),
            ChildStorageProofRequestError::RequestTooLarge => false,
            ChildStorageProofRequestError::NoConnection => true,
        }
    }
}

/// Why an address obtained through discovery was discarded. The `reason` label of
/// the `networkDiscoveryAddressesDroppedTotal` metric.
// Strum derives are explained on [`crate::metrics::MetricLabel`]; `Display`
// additionally prints the same string in log messages.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum::Display, strum::EnumIter, strum::IntoStaticStr,
)]
#[strum(serialize_all = "kebab-case")]
pub(crate) enum DiscoveredAddressDropReason {
    /// Address contains a `/p2p/` component that doesn't match the peer it was announced for.
    PeerIdMismatch,
    /// Platform doesn't support connecting to this type of address.
    NotSupported,
    /// Address failed to parse.
    Invalid,
}

/// Owned version of [`codec::ChildStorageProofRequestConfig`] for sending across channel.
struct ChildStorageProofRequestConfigOwned {
    block_hash: [u8; 32],
    child_trie: Vec<u8>,
    keys: Vec<Vec<u8>>,
}

enum ToBackground<TPlat: PlatformRef> {
    AddChain {
        messages_rx: async_channel::Receiver<ToBackgroundChain>,
        config: service::ChainConfig<Chain<TPlat>>,
    },
}

enum ToBackgroundChain {
    RemoveChain,
    Subscribe {
        sender: async_channel::Sender<Event>,
    },
    SubscribeBitswap {
        sender: async_channel::Sender<BitswapEvent>,
    },
    SubscribeStatements {
        sender: async_channel::Sender<StatementEvent>,
    },
    DisconnectAndBan {
        peer_id: PeerId,
        severity: BanSeverity,
        reason: BanReason,
    },
    // TODO: serialize the request before sending over channel
    StartBlocksRequest {
        target: PeerId, // TODO: takes by value because of future longevity issue
        config: codec::BlocksRequestConfig,
        timeout: Duration,
        result: oneshot::Sender<Result<Vec<codec::BlockData>, BlocksRequestError>>,
    },
    // TODO: serialize the request before sending over channel
    StartWarpSyncRequest {
        target: PeerId,
        begin_hash: [u8; 32],
        timeout: Duration,
        result:
            oneshot::Sender<Result<service::EncodedGrandpaWarpSyncResponse, WarpSyncRequestError>>,
    },
    // TODO: serialize the request before sending over channel
    StartStorageProofRequest {
        target: PeerId,
        config: codec::StorageProofRequestConfig<vec::IntoIter<Vec<u8>>>,
        timeout: Duration,
        result: oneshot::Sender<Result<service::EncodedMerkleProof, StorageProofRequestError>>,
    },
    // TODO: serialize the request before sending over channel
    StartCallProofRequest {
        target: PeerId, // TODO: takes by value because of futures longevity issue
        config: codec::CallProofRequestConfig<'static, vec::IntoIter<Vec<u8>>>,
        timeout: Duration,
        result: oneshot::Sender<Result<service::EncodedMerkleProof, CallProofRequestError>>,
    },
    // TODO: serialize the request before sending over channel
    StartChildStorageProofRequest {
        target: PeerId,
        config: ChildStorageProofRequestConfigOwned,
        timeout: Duration,
        result: oneshot::Sender<Result<service::EncodedMerkleProof, ChildStorageProofRequestError>>,
    },
    SetLocalBestBlock {
        best_hash: [u8; 32],
        best_number: u64,
    },
    SetLocalGrandpaState {
        grandpa_state: service::GrandpaState,
    },
    AnnounceTransaction {
        transaction: Vec<u8>,
        result: oneshot::Sender<Vec<PeerId>>,
    },
    SendBlockAnnounce {
        target: PeerId,
        scale_encoded_header: Vec<u8>,
        is_best: bool,
        result: oneshot::Sender<Result<(), QueueNotificationError>>,
    },
    SendBitswapMessage {
        target: PeerId,
        message: Vec<u8>,
        result: oneshot::Sender<Result<(), SendBitswapMessageError>>,
    },
    BroadcastBitswapMessage {
        message: Vec<u8>,
        result: oneshot::Sender<Result<Vec<PeerId>, SendBitswapMessageError>>,
    },
    BroadcastStatement {
        statement: Vec<u8>,
        result: oneshot::Sender<BroadcastStatementResult>,
    },
    EnableStatementProtocol {
        config: TopicAffinityConfig,
    },
    UpdateTopicAffinity {
        subscriber: usize,
        affinity: TopicAffinity,
        replay: bool,
    },
    Discover {
        list: vec::IntoIter<(PeerId, vec::IntoIter<Multiaddr>)>,
        important_nodes: bool,
    },
    DiscoveredNodes {
        result: oneshot::Sender<Vec<(PeerId, Vec<Multiaddr>)>>,
    },
    PeersList {
        result: oneshot::Sender<Vec<PeerId>>,
    },
    PeerCounts {
        result: oneshot::Sender<PeerCounts>,
    },
}

struct BackgroundTask<TPlat: PlatformRef> {
    /// See [`Config::platform`].
    platform: TPlat,

    /// Process-wide network metrics. Also accessible through [`NetworkService::metrics`].
    metrics: Arc<metrics::NetworkMetrics>,

    /// Random number generator.
    randomness: rand_chacha::ChaCha20Rng,

    /// Value provided through [`Config::identify_agent_version`].
    identify_agent_version: String,

    /// Channel to send messages to the background task.
    tasks_messages_tx:
        async_channel::Sender<(service::ConnectionId, service::ConnectionToCoordinator)>,

    /// Channel to receive messages destined to the background task.
    tasks_messages_rx: Pin<
        Box<async_channel::Receiver<(service::ConnectionId, service::ConnectionToCoordinator)>>,
    >,

    /// Data structure holding the entire state of the networking.
    network: service::ChainNetwork<
        Chain<TPlat>,
        async_channel::Sender<service::CoordinatorToConnection>,
        TPlat::Instant,
    >,

    /// All known peers and their addresses.
    peering_strategy: basic_peering_strategy::BasicPeeringStrategy<ChainId, TPlat::Instant>,

    /// Bitswap slot assignment strategy.
    bitswap_peering_strategy: bitswap_peering_strategy::BitswapPeeringStrategy<TPlat::Instant>,

    /// See [`Config::connections_open_pool_size`].
    connections_open_pool_size: u32,

    /// See [`Config::connections_open_pool_restore_delay`].
    connections_open_pool_restore_delay: Duration,

    /// Every time a connection is opened, the value in this field is increased by one. After
    /// [`BackgroundTask::next_recent_connection_restore`] has yielded, the value is reduced by
    /// one.
    num_recent_connection_opening: u32,

    /// Delay after which [`BackgroundTask::num_recent_connection_opening`] is increased by one.
    next_recent_connection_restore: Option<Pin<Box<TPlat::Delay>>>,

    /// List of all open gossip links.
    // TODO: using this data structure unfortunately means that PeerIds are cloned a lot, maybe some user data in ChainNetwork is better? not sure
    open_gossip_links: BTreeMap<(ChainId, PeerId), OpenGossipLinkState>,

    /// Connected peers using statement protocol V2 or V3, per chain.
    v2_statement_peers: HashMap<ChainId, HashSet<PeerId, fnv::FnvBuildHasher>, fnv::FnvBuildHasher>,

    /// Current topic affinity filter per chain, sent to V2 and V3 peers on connect.
    current_affinity_filter: HashMap<ChainId, AffinityFilter, fnv::FnvBuildHasher>,

    /// Important nodes per chain (in practice the bootnodes; see [`NetworkServiceChain::discover`]).
    /// They get extra logging and are never purged from the address book. They are preferred for
    /// out slots while the chain has no open link and avoided otherwise, and their slots are
    /// freed by the rotation once the chain is synced.
    // TODO: should also detect whenever we fail to open a block announces substream with any of these peers
    important_nodes: HashMap<ChainId, HashSet<PeerId, fnv::FnvBuildHasher>, fnv::FnvBuildHasher>,

    /// Events about to be sent on the senders of [`BackgroundTask::event_senders`].
    ///
    /// Network events are only pulled when this queue is empty, keeping it small. A queue is
    /// nonetheless necessary, as processing a [`ToBackgroundChain::DisconnectAndBan`] message can
    /// generate an event while another event is already waiting to be dispatched.
    events_pending_send: VecDeque<(ChainId, Event)>,

    /// Bitswap event about to be sent on the senders of [`BackgroundTask::bitswap_event_senders`].
    bitswap_event_pending_send: Option<BitswapEvent>,

    /// Running count of peers with an open Bitswap substream. Maintained from
    /// `service::Event::BitswapConnected` / `BitswapDisconnected`. Used for diagnostic logging
    /// only; the authoritative per-peer state lives in
    /// [`BackgroundTask::bitswap_peering_strategy`].
    bitswap_connected_peers: usize,

    /// Sending events through the public API.
    ///
    /// Contains either senders, or a `Future` that is currently sending an event and will yield
    /// the senders back once it is finished.
    // TODO: sort by ChainId instead of using a Vec?
    event_senders: either::Either<
        Vec<(ChainId, async_channel::Sender<Event>)>,
        Pin<Box<dyn Future<Output = Vec<(ChainId, async_channel::Sender<Event>)>> + Send>>,
    >,

    /// Whenever [`NetworkServiceChain::subscribe`] is called, the new sender is added to this list.
    /// Once [`BackgroundTask::event_senders`] is ready, we properly initialize these senders.
    pending_new_subscriptions: Vec<(ChainId, async_channel::Sender<Event>)>,

    /// Sending Bitswap events through the public API. We use separate channels for Bitswap events,
    /// because Bitswap messages are big and only few of event subscribers are interested in them.
    ///
    /// Contains either senders, or a `Future` that is currently sending an event and will yield
    /// the senders back once it is finished.
    ///
    /// Note that compared to `event_senders`, `bitswap_event_senders` are not associated with
    /// chains, because Bitswap messages coming from the network do not have the information about
    /// what chain they are coming from.
    bitswap_event_senders: either::Either<
        Vec<async_channel::Sender<BitswapEvent>>,
        Pin<Box<dyn Future<Output = Vec<async_channel::Sender<BitswapEvent>>> + Send>>,
    >,

    /// Whenever [`NetworkServiceChain::subscribe_bitswap`] is called, the new sender is added to
    /// this list. Once [`BackgroundTask::bitswap_event_senders`] is ready, we properly initialize
    /// these senders.
    pending_new_bitswap_subscriptions: Vec<async_channel::Sender<BitswapEvent>>,

    /// Sending statement events through the public API. See [`dispatch_statement_event`].
    statement_event_senders: Vec<(ChainId, async_channel::Sender<StatementEvent>)>,

    main_messages_rx: Pin<Box<async_channel::Receiver<ToBackground<TPlat>>>>,

    messages_rx:
        stream::SelectAll<Pin<Box<dyn stream::Stream<Item = (ChainId, ToBackgroundChain)> + Send>>>,

    blocks_requests: HashMap<
        service::SubstreamId,
        oneshot::Sender<Result<Vec<codec::BlockData>, BlocksRequestError>>,
        fnv::FnvBuildHasher,
    >,

    grandpa_warp_sync_requests: HashMap<
        service::SubstreamId,
        oneshot::Sender<Result<service::EncodedGrandpaWarpSyncResponse, WarpSyncRequestError>>,
        fnv::FnvBuildHasher,
    >,

    storage_proof_requests: HashMap<
        service::SubstreamId,
        oneshot::Sender<Result<service::EncodedMerkleProof, StorageProofRequestError>>,
        fnv::FnvBuildHasher,
    >,

    call_proof_requests: HashMap<
        service::SubstreamId,
        oneshot::Sender<Result<service::EncodedMerkleProof, CallProofRequestError>>,
        fnv::FnvBuildHasher,
    >,

    child_storage_proof_requests: HashMap<
        service::SubstreamId,
        oneshot::Sender<Result<service::EncodedMerkleProof, ChildStorageProofRequestError>>,
        fnv::FnvBuildHasher,
    >,

    /// All chains, indexed by the value of [`Chain::next_discovery_when`].
    chains_by_next_discovery: BTreeMap<(TPlat::Instant, ChainId), Pin<Box<TPlat::Delay>>>,

    /// Gossip links missing a transactions, Grandpa or statement substream, by when to call
    /// [`service::ChainNetwork::gossip_reopen_secondaries`]. One entry per link at most. An
    /// entry that outlives its link is harmless: the call is refused.
    secondary_reopens: BTreeMap<(TPlat::Instant, ChainId, PeerId), Pin<Box<TPlat::Delay>>>,

    /// Delay until the next refresh of the statement links of every chain. `None` while no
    /// chain has topics to cover or links left to close.
    next_peer_steering: Option<Pin<Box<TPlat::Delay>>>,

    /// Delay until the next round of moving out-slots away from the bootnodes.
    next_bootnode_rotation: Pin<Box<TPlat::Delay>>,
}

/// Number of peers per chain kept in the address book, on top of the important nodes (the
/// bootnodes). When a new peer is inserted past the limit, a peer without a slot is purged to make
/// room. Important nodes are never purged, and don't take room from the discovered peers.
const MAX_PEERS_PER_CHAIN: usize = 30;

/// Interval between two rounds of moving out-slots away from the bootnodes. Each round frees at
/// most one bootnode slot per chain.
const BOOTNODE_ROTATION_INTERVAL: Duration = Duration::from_secs(30);

/// The rotation only runs on a chain whose local best block is at most this many blocks behind
/// the best block reported by its peers.
const BOOTNODE_ROTATION_SYNC_MARGIN: u64 = 4;

/// How long a bootnode freed by the rotation can't get the slot back on that chain.
const BOOTNODE_ROTATION_BAN: Duration = Duration::from_secs(300);

/// Interval between two refreshes of the statement links.
const PEER_STEERING_INTERVAL: Duration = Duration::from_secs(5);

/// Delay before the steering opens a link again with a peer that refused one, that lost its
/// connection, or that has no known address.
const PEER_STEERING_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Number of full nodes storing a topic, the replication factor of the statement store.
const STATEMENT_REPLICATION_FACTOR: NonZero<usize> = NonZero::new(20).unwrap();

/// Fewest peers for a submitted statement, since the light client keeps no copy to resend.
const STATEMENT_MIN_RECIPIENTS: usize = 5;

/// Peer choice for the statement protocol of a chain. See the `peers_topology` and
/// `peer_steering` modules.
struct StatementPeering<TInstant> {
    /// Known statement peers, queried for the ones closest to the topics.
    topology: peers_topology::PeersTopology<TInstant>,
    /// Statement links held besides the gossip links.
    steering: peer_steering::PeerSteering<TInstant>,
    /// See [`ConfigChain::statement_protocol`].
    affinity_config: TopicAffinityConfig,
    /// Topics of each subscriber, by the identifier of the subscriber.
    affinities: HashMap<usize, TopicAffinity, fnv::FnvBuildHasher>,
    /// Topics of the subscriptions, the ones the links must cover. See
    /// [`NetworkServiceChain::update_topic_affinity`].
    topics: Vec<[u8; 32]>,
}

fn new_statement_peering<TPlat: PlatformRef>(
    platform: &TPlat,
    affinity_config: TopicAffinityConfig,
) -> StatementPeering<TPlat::Instant> {
    let seed = || {
        let mut seed = [0; 32];
        platform.fill_random_bytes(&mut seed);
        seed
    };
    StatementPeering {
        topology: peers_topology::PeersTopology::new(peers_topology::Config {
            randomness_seed: seed(),
            replication_factor: STATEMENT_REPLICATION_FACTOR,
        }),
        steering: peer_steering::PeerSteering::new(peer_steering::Config {
            randomness_seed: seed(),
        }),
        affinity_config,
        affinities: HashMap::with_capacity_and_hasher(1, Default::default()),
        topics: Vec::new(),
    }
}

struct Chain<TPlat: PlatformRef> {
    log_name: String,

    // TODO: this field is a hack due to the fact that `add_chain` can't be `async`; should eventually be fixed after a lib.rs refactor
    num_references: NonZero<usize>,

    /// See [`ConfigChain::block_number_bytes`].
    // TODO: redundant with ChainNetwork? since we might not need to know this in the future i'm reluctant to add a getter to ChainNetwork
    block_number_bytes: usize,

    /// See [`ConfigChain::num_out_slots`].
    num_out_slots: usize,

    /// Number of the local best block, as last reported with
    /// [`NetworkServiceChain::set_local_best_block`].
    local_best_number: u64,

    /// See [`ConfigChain::metrics`].
    metrics: Arc<metrics::ChainMetrics>,

    /// When the next discovery should be started for this chain.
    next_discovery_when: TPlat::Instant,

    /// After [`Chain::next_discovery_when`] is reached, the following discovery happens after
    /// the given duration.
    next_discovery_period: Duration,

    /// `None` if the chain runs without the statement protocol.
    statement_peering: Option<StatementPeering<TPlat::Instant>>,
}

#[derive(Clone)]
struct OpenGossipLinkState {
    role: Role,
    best_block_number: u64,
    best_block_hash: [u8; 32],
    /// `None` if unknown.
    finalized_block_height: Option<u64>,
    /// Whether a [`service::Event::GossipSecondaryClosed`] was already answered at once.
    secondary_reopened_at_once: bool,
}

async fn background_task<TPlat: PlatformRef>(mut task: BackgroundTask<TPlat>) {
    loop {
        // Yield at every loop in order to provide better tasks granularity.
        futures_lite::future::yield_now().await;

        enum WakeUpReason<TPlat: PlatformRef> {
            ForegroundClosed,
            Message(ToBackground<TPlat>),
            MessageForChain(ChainId, ToBackgroundChain),
            NetworkEvent(service::Event<async_channel::Sender<service::CoordinatorToConnection>>),
            CanAssignSlot(PeerId, ChainId),
            CanAssignBitswapSlot(PeerId),
            NextRecentConnectionRestore,
            CanStartConnect(PeerId),
            CanOpenGossip(PeerId, ChainId, service::GossipKind),
            CanOpenBitswap(PeerId),
            MessageFromConnection {
                connection_id: service::ConnectionId,
                message: service::ConnectionToCoordinator,
            },
            MessageToConnection {
                connection_id: service::ConnectionId,
                message: service::CoordinatorToConnection,
            },
            EventSendersReady,
            BitswapEventSendersReady,
            StartDiscovery(ChainId),
            ReopenSecondaries {
                chain_id: ChainId,
                peer_id: PeerId,
            },
            PeerSteering,
            BootnodeRotation,
        }

        let wake_up_reason = {
            let message_received = async {
                task.main_messages_rx
                    .next()
                    .await
                    .map_or(WakeUpReason::ForegroundClosed, WakeUpReason::Message)
            };
            let message_for_chain_received = async {
                // Note that when the last entry of `messages_rx` yields `None`, `messages_rx`
                // itself will yield `None`. For this reason, we can't use
                // `task.messages_rx.is_empty()` to determine whether `messages_rx` will
                // yield `None`.
                let Some((chain_id, message)) = task.messages_rx.next().await else {
                    future::pending().await
                };
                WakeUpReason::MessageForChain(chain_id, message)
            };
            let message_from_task_received = async {
                let (connection_id, message) = task.tasks_messages_rx.next().await.unwrap();
                WakeUpReason::MessageFromConnection {
                    connection_id,
                    message,
                }
            };
            let service_event = async {
                if let Some(event) = (task.events_pending_send.is_empty()
                    && task.bitswap_event_pending_send.is_none()
                    && task.pending_new_subscriptions.is_empty()
                    && task.pending_new_bitswap_subscriptions.is_empty())
                .then(|| task.network.next_event())
                .flatten()
                {
                    WakeUpReason::NetworkEvent(event)
                } else if let Some(start_connect) = {
                    let x = (task.num_recent_connection_opening < task.connections_open_pool_size)
                        .then(|| {
                            task.network
                                .unconnected_desired()
                                .choose(&mut task.randomness)
                                .cloned()
                        })
                        .flatten();
                    x
                } {
                    WakeUpReason::CanStartConnect(start_connect)
                } else if let Some((peer_id, chain_id, kind)) = {
                    let x = task
                        .network
                        .connected_unopened_gossip_desired()
                        .choose(&mut task.randomness)
                        .map(|(peer_id, chain_id, kind)| (peer_id.clone(), chain_id, kind));
                    x
                } {
                    WakeUpReason::CanOpenGossip(peer_id, chain_id, kind)
                } else if let Some(peer_id) = {
                    let x = task
                        .network
                        .connected_unopened_bitswap_desired()
                        .choose(&mut task.randomness)
                        .cloned();
                    x
                } {
                    WakeUpReason::CanOpenBitswap(peer_id)
                } else if let Some((connection_id, message)) =
                    task.network.pull_message_to_connection()
                {
                    WakeUpReason::MessageToConnection {
                        connection_id,
                        message,
                    }
                } else {
                    'search: loop {
                        let mut earlier_unban = None;

                        for chain_id in task.network.chains().collect::<Vec<_>>() {
                            if task.network.gossip_desired_num(
                                chain_id,
                                service::GossipKind::ConsensusTransactions,
                            ) >= task.network[chain_id].num_out_slots
                            {
                                continue;
                            }

                            let now = task.platform.now();

                            // While the chain has no open link, prefer slots for important nodes
                            // (the bootnodes); otherwise, prefer the other nodes so that light
                            // clients don't all stay on the bootnodes. Fall back to the general
                            // pool in both cases.
                            let want_important =
                                !task.open_gossip_links.keys().any(|(c, _)| *c == chain_id);
                            if let basic_peering_strategy::AssignablePeer::Assignable(peer_id) =
                                task.peering_strategy.pick_assignable_peer_filtered(
                                    &chain_id,
                                    &now,
                                    |peer_id| {
                                        task.important_nodes
                                            .get(&chain_id)
                                            .map_or(false, |nodes| nodes.contains(peer_id))
                                            == want_important
                                    },
                                )
                            {
                                break 'search WakeUpReason::CanAssignSlot(
                                    peer_id.clone(),
                                    chain_id,
                                );
                            }

                            match task.peering_strategy.pick_assignable_peer(&chain_id, &now) {
                                basic_peering_strategy::AssignablePeer::Assignable(peer_id) => {
                                    break 'search WakeUpReason::CanAssignSlot(
                                        peer_id.clone(),
                                        chain_id,
                                    );
                                }
                                basic_peering_strategy::AssignablePeer::AllPeersBanned {
                                    next_unban,
                                } => {
                                    if earlier_unban.as_ref().map_or(true, |b| b > next_unban) {
                                        earlier_unban = Some(next_unban.clone());
                                    }
                                }
                                basic_peering_strategy::AssignablePeer::NoPeer => continue,
                            }
                        }

                        match task
                            .bitswap_peering_strategy
                            .pick_assignable_peer(&task.platform.now())
                        {
                            bitswap_peering_strategy::AssignablePeer::Assignable(peer_id) => {
                                break 'search WakeUpReason::CanAssignBitswapSlot(peer_id.clone());
                            }
                            bitswap_peering_strategy::AssignablePeer::AllPeersBanned {
                                next_unban,
                            } => {
                                if earlier_unban.as_ref().map_or(true, |b| b > next_unban) {
                                    earlier_unban = Some(next_unban.clone());
                                }
                            }
                            bitswap_peering_strategy::AssignablePeer::NoPeer => {}
                        }

                        if let Some(earlier_unban) = earlier_unban {
                            task.platform.sleep_until(earlier_unban).await;
                        } else {
                            future::pending::<()>().await;
                        }
                    }
                }
            };
            let next_recent_connection_restore = async {
                if task.num_recent_connection_opening != 0
                    && task.next_recent_connection_restore.is_none()
                {
                    task.next_recent_connection_restore = Some(Box::pin(
                        task.platform
                            .sleep(task.connections_open_pool_restore_delay),
                    ));
                }
                if let Some(delay) = task.next_recent_connection_restore.as_mut() {
                    delay.await;
                    task.next_recent_connection_restore = None;
                    WakeUpReason::NextRecentConnectionRestore
                } else {
                    future::pending().await
                }
            };
            let finished_sending_event = async {
                if let either::Right(event_sending_future) = &mut task.event_senders {
                    let event_senders = event_sending_future.await;
                    task.event_senders = either::Left(event_senders);
                    WakeUpReason::EventSendersReady
                } else if !task.events_pending_send.is_empty()
                    || !task.pending_new_subscriptions.is_empty()
                {
                    WakeUpReason::EventSendersReady
                } else {
                    future::pending().await
                }
            };
            let finished_sending_bitswap_event = async {
                if let either::Right(bitswap_event_sending_future) = &mut task.bitswap_event_senders
                {
                    let bitswap_event_senders = bitswap_event_sending_future.await;
                    task.bitswap_event_senders = either::Left(bitswap_event_senders);
                    WakeUpReason::BitswapEventSendersReady
                } else if task.bitswap_event_pending_send.is_some()
                    || !task.pending_new_bitswap_subscriptions.is_empty()
                {
                    WakeUpReason::BitswapEventSendersReady
                } else {
                    future::pending().await
                }
            };
            let start_discovery = async {
                let Some(mut next_discovery) = task.chains_by_next_discovery.first_entry() else {
                    future::pending().await
                };
                next_discovery.get_mut().await;
                let ((_, chain_id), _) = next_discovery.remove_entry();
                WakeUpReason::StartDiscovery(chain_id)
            };
            let reopen_secondaries = async {
                let Some(mut next_reopen) = task.secondary_reopens.first_entry() else {
                    future::pending().await
                };
                next_reopen.get_mut().await;
                let ((_, chain_id, peer_id), _) = next_reopen.remove_entry();
                WakeUpReason::ReopenSecondaries { chain_id, peer_id }
            };
            let bootnode_rotation = async {
                task.next_bootnode_rotation.as_mut().await;
                WakeUpReason::BootnodeRotation
            };
            let peer_steering = async {
                let Some(delay) = task.next_peer_steering.as_mut() else {
                    future::pending().await
                };
                delay.await;
                task.next_peer_steering = None;
                WakeUpReason::PeerSteering
            };

            message_for_chain_received
                .or(message_received)
                .or(message_from_task_received)
                .or(service_event)
                .or(next_recent_connection_restore)
                .or(finished_sending_event)
                .or(finished_sending_bitswap_event)
                .or(start_discovery)
                .or(reopen_secondaries)
                .or(peer_steering)
                .or(bootnode_rotation)
                .await
        };

        match wake_up_reason {
            WakeUpReason::ForegroundClosed => {
                // End the task.
                return;
            }
            WakeUpReason::Message(ToBackground::AddChain {
                messages_rx,
                config,
            }) => {
                // TODO: this is not a completely clean way of handling duplicate chains, because the existing chain might have a different best block and role and all ; also, multiple sync services will call set_best_block and set_finalized_block
                let chain_id = match task.network.add_chain(config) {
                    Ok(id) => id,
                    Err(service::AddChainError::Duplicate { existing_identical }) => {
                        task.network[existing_identical].num_references = task.network
                            [existing_identical]
                            .num_references
                            .checked_add(1)
                            .unwrap();
                        existing_identical
                    }
                };

                task.chains_by_next_discovery.insert(
                    (task.network[chain_id].next_discovery_when.clone(), chain_id),
                    Box::pin(
                        task.platform
                            .sleep_until(task.network[chain_id].next_discovery_when.clone()),
                    ),
                );

                task.messages_rx
                    .push(Box::pin(
                        messages_rx
                            .map(move |msg| (chain_id, msg))
                            .chain(stream::once(future::ready((
                                chain_id,
                                ToBackgroundChain::RemoveChain,
                            )))),
                    ) as Pin<Box<_>>);

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "chain-added",
                    id = task.network[chain_id].log_name
                );
            }
            WakeUpReason::EventSendersReady => {
                // Dispatch the pending event, if any, to the various senders.

                // We made sure that the senders were ready before generating an event.
                let either::Left(event_senders) = &mut task.event_senders else {
                    unreachable!()
                };

                if let Some((event_to_dispatch_chain_id, event_to_dispatch)) =
                    task.events_pending_send.pop_front()
                {
                    let mut event_senders = mem::take(event_senders);
                    task.event_senders = either::Right(Box::pin(async move {
                        // Elements in `event_senders` are removed one by one and inserted
                        // back if the channel is still open.
                        for index in (0..event_senders.len()).rev() {
                            let (event_sender_chain_id, event_sender) =
                                event_senders.swap_remove(index);
                            if event_sender_chain_id == event_to_dispatch_chain_id {
                                if event_sender.send(event_to_dispatch.clone()).await.is_err() {
                                    continue;
                                }
                            }
                            event_senders.push((event_sender_chain_id, event_sender));
                        }
                        event_senders
                    }));
                } else if !task.pending_new_subscriptions.is_empty() {
                    let pending_new_subscriptions = mem::take(&mut task.pending_new_subscriptions);
                    let mut event_senders = mem::take(event_senders);
                    // TODO: cloning :-/
                    let open_gossip_links = task.open_gossip_links.clone();
                    task.event_senders = either::Right(Box::pin(async move {
                        for (chain_id, new_subscription) in pending_new_subscriptions {
                            for ((link_chain_id, peer_id), state) in &open_gossip_links {
                                // TODO: optimize? this is O(n) by chain
                                if *link_chain_id != chain_id {
                                    continue;
                                }

                                let _ = new_subscription
                                    .send(Event::Connected {
                                        peer_id: peer_id.clone(),
                                        role: state.role,
                                        best_block_number: state.best_block_number,
                                        best_block_hash: state.best_block_hash,
                                    })
                                    .await;

                                if let Some(finalized_block_height) = state.finalized_block_height {
                                    let _ = new_subscription
                                        .send(Event::GrandpaNeighborPacket {
                                            peer_id: peer_id.clone(),
                                            finalized_block_height,
                                        })
                                        .await;
                                }
                            }

                            event_senders.push((chain_id, new_subscription));
                        }

                        event_senders
                    }));
                }
            }
            WakeUpReason::BitswapEventSendersReady => {
                // We made sure that the senders were ready before generating an event.
                let either::Left(bitswap_event_senders) = &mut task.bitswap_event_senders else {
                    unreachable!()
                };

                if let Some(event_to_dispatch) = task.bitswap_event_pending_send.take() {
                    let mut bitswap_event_senders = mem::take(bitswap_event_senders);
                    task.bitswap_event_senders = either::Right(Box::pin(async move {
                        // Elements in `bitswap_event_senders` are removed one by one and
                        // inserted back if the channel is still open.
                        for index in (0..bitswap_event_senders.len()).rev() {
                            let event_sender = bitswap_event_senders.swap_remove(index);
                            if event_sender.send(event_to_dispatch.clone()).await.is_err() {
                                continue;
                            }
                            bitswap_event_senders.push(event_sender);
                        }
                        bitswap_event_senders
                    }));
                } else if !task.pending_new_bitswap_subscriptions.is_empty() {
                    bitswap_event_senders.append(&mut task.pending_new_bitswap_subscriptions);
                }
            }
            WakeUpReason::MessageFromConnection {
                connection_id,
                message,
            } => {
                task.network
                    .inject_connection_message(connection_id, message);
            }
            WakeUpReason::MessageForChain(chain_id, ToBackgroundChain::RemoveChain) => {
                if let Some(new_ref) =
                    NonZero::<usize>::new(task.network[chain_id].num_references.get() - 1)
                {
                    task.network[chain_id].num_references = new_ref;
                    continue;
                }

                for peer_id in task
                    .network
                    .gossip_connected_peers(chain_id, service::GossipKind::ConsensusTransactions)
                    .cloned()
                    .collect::<Vec<_>>()
                {
                    task.network
                        .gossip_close(
                            chain_id,
                            &peer_id,
                            service::GossipKind::ConsensusTransactions,
                        )
                        .unwrap();

                    let _was_in = task.open_gossip_links.remove(&(chain_id, peer_id));
                    debug_assert!(_was_in.is_some());
                }

                for peer_id in task
                    .network
                    .gossip_connected_peers(chain_id, service::GossipKind::Statement)
                    .cloned()
                    .collect::<Vec<_>>()
                {
                    task.network
                        .gossip_close(chain_id, &peer_id, service::GossipKind::Statement)
                        .unwrap();
                }

                let _was_in = task
                    .chains_by_next_discovery
                    .remove(&(task.network[chain_id].next_discovery_when.clone(), chain_id));
                debug_assert!(_was_in.is_some());
                task.secondary_reopens.retain(|(_, c, _), _| *c != chain_id);

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "chain-removed",
                    id = task.network[chain_id].log_name
                );
                task.v2_statement_peers.remove(&chain_id);
                task.current_affinity_filter.remove(&chain_id);
                task.important_nodes.remove(&chain_id);
                task.network.remove_chain(chain_id).unwrap();
                task.peering_strategy.remove_chain_peers(&chain_id);
            }
            WakeUpReason::MessageForChain(chain_id, ToBackgroundChain::Subscribe { sender }) => {
                task.pending_new_subscriptions.push((chain_id, sender));
            }
            WakeUpReason::MessageForChain(
                _chain_id,
                ToBackgroundChain::SubscribeBitswap { sender },
            ) => {
                task.pending_new_bitswap_subscriptions.push(sender);
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::SubscribeStatements { sender },
            ) => {
                task.statement_event_senders.push((chain_id, sender));
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::DisconnectAndBan {
                    peer_id,
                    severity,
                    reason,
                },
            ) => {
                let ban_duration = Duration::from_secs(match severity {
                    BanSeverity::Low => 10,
                    BanSeverity::High => 40,
                });

                let had_slot = matches!(
                    task.peering_strategy.unassign_slot_and_ban(
                        &chain_id,
                        &peer_id,
                        task.platform.now() + ban_duration,
                    ),
                    basic_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true }
                );

                if had_slot {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "slot-unassigned",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        ?ban_duration,
                        reason = "user-ban",
                        user_reason = reason
                    );
                    task.network.gossip_remove_desired(
                        chain_id,
                        &peer_id,
                        service::GossipKind::ConsensusTransactions,
                    );
                }

                close_block_announces_link(&mut task, chain_id, &peer_id);

                // A statement link survives the closing of the block announces link, so it
                // needs a close of its own.
                task.network.gossip_remove_desired(
                    chain_id,
                    &peer_id,
                    service::GossipKind::Statement,
                );
                if task
                    .network
                    .gossip_close(chain_id, &peer_id, service::GossipKind::Statement)
                    .is_ok()
                {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "statement-protocol-closed",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        reason = "user-ban",
                    );
                }
                if let Some(peering) = &mut task.network[chain_id].statement_peering {
                    peering
                        .topology
                        .on_substream_closed(peer_id.clone(), &task.platform.now());
                    peering
                        .steering
                        .ban(peer_id.clone(), task.platform.now() + ban_duration);
                }
                if let Some(peers) = task.v2_statement_peers.get_mut(&chain_id) {
                    peers.remove(&peer_id);
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::StartBlocksRequest {
                    target,
                    config,
                    timeout,
                    result,
                },
            ) => {
                match &config.start {
                    codec::BlocksRequestConfigStart::Hash(hash) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "blocks-request-started",
                            chain = task.network[chain_id].log_name, target,
                            start = HashDisplay(hash),
                            num = config.desired_count.get(),
                            descending = ?matches!(config.direction, codec::BlocksRequestDirection::Descending),
                            header = ?config.fields.header, body = ?config.fields.body,
                            justifications = ?config.fields.justifications
                        );
                    }
                    codec::BlocksRequestConfigStart::Number(number) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "blocks-request-started",
                            chain = task.network[chain_id].log_name, target, start = number,
                            num = config.desired_count.get(),
                            descending = ?matches!(config.direction, codec::BlocksRequestDirection::Descending),
                            header = ?config.fields.header, body = ?config.fields.body, justifications = ?config.fields.justifications
                        );
                    }
                }

                match task
                    .network
                    .start_blocks_request(&target, chain_id, config.clone(), timeout)
                {
                    Ok(substream_id) => {
                        task.blocks_requests.insert(substream_id, result);
                    }
                    Err(service::StartRequestError::NoConnection) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "blocks-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "NoConnection"
                        );
                        let _ = result.send(Err(BlocksRequestError::NoConnection));
                    }
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::StartWarpSyncRequest {
                    target,
                    begin_hash,
                    timeout,
                    result,
                },
            ) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "warp-sync-request-started",
                    chain = task.network[chain_id].log_name,
                    target,
                    start = HashDisplay(&begin_hash)
                );

                match task
                    .network
                    .start_grandpa_warp_sync_request(&target, chain_id, begin_hash, timeout)
                {
                    Ok(substream_id) => {
                        task.grandpa_warp_sync_requests.insert(substream_id, result);
                    }
                    Err(service::StartRequestError::NoConnection) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "warp-sync-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "NoConnection"
                        );
                        let _ = result.send(Err(WarpSyncRequestError::NoConnection));
                    }
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::StartStorageProofRequest {
                    target,
                    config,
                    timeout,
                    result,
                },
            ) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "storage-proof-request-started",
                    chain = task.network[chain_id].log_name,
                    target,
                    block_hash = HashDisplay(&config.block_hash)
                );

                match task.network.start_storage_proof_request(
                    &target,
                    chain_id,
                    config.clone(),
                    timeout,
                ) {
                    Ok(substream_id) => {
                        task.storage_proof_requests.insert(substream_id, result);
                    }
                    Err(service::StartRequestMaybeTooLargeError::NoConnection) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "storage-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "NoConnection"
                        );
                        let _ = result.send(Err(StorageProofRequestError::NoConnection));
                    }
                    Err(service::StartRequestMaybeTooLargeError::RequestTooLarge) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "storage-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "RequestTooLarge"
                        );
                        let _ = result.send(Err(StorageProofRequestError::RequestTooLarge));
                    }
                };
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::StartCallProofRequest {
                    target,
                    config,
                    timeout,
                    result,
                },
            ) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "call-proof-request-started",
                    chain = task.network[chain_id].log_name,
                    target,
                    block_hash = HashDisplay(&config.block_hash),
                    function = config.method
                );
                // TODO: log parameter

                match task.network.start_call_proof_request(
                    &target,
                    chain_id,
                    config.clone(),
                    timeout,
                ) {
                    Ok(substream_id) => {
                        task.call_proof_requests.insert(substream_id, result);
                    }
                    Err(service::StartRequestMaybeTooLargeError::NoConnection) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "call-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "NoConnection"
                        );
                        let _ = result.send(Err(CallProofRequestError::NoConnection));
                    }
                    Err(service::StartRequestMaybeTooLargeError::RequestTooLarge) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "call-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "RequestTooLarge"
                        );
                        let _ = result.send(Err(CallProofRequestError::RequestTooLarge));
                    }
                };
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::StartChildStorageProofRequest {
                    target,
                    config,
                    timeout,
                    result,
                },
            ) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "child-storage-proof-request-started",
                    chain = task.network[chain_id].log_name,
                    target,
                    block_hash = HashDisplay(&config.block_hash)
                );

                match task.network.start_child_storage_proof_request(
                    &target,
                    chain_id,
                    codec::ChildStorageProofRequestConfig {
                        block_hash: config.block_hash,
                        child_trie: &config.child_trie,
                        keys: config.keys.iter().map(|k| k.as_slice()),
                    },
                    timeout,
                ) {
                    Ok(substream_id) => {
                        task.child_storage_proof_requests
                            .insert(substream_id, result);
                    }
                    Err(service::StartRequestMaybeTooLargeError::NoConnection) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "child-storage-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "NoConnection"
                        );
                        let _ = result.send(Err(ChildStorageProofRequestError::NoConnection));
                    }
                    Err(service::StartRequestMaybeTooLargeError::RequestTooLarge) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "child-storage-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target,
                            error = "RequestTooLarge"
                        );
                        let _ = result.send(Err(ChildStorageProofRequestError::RequestTooLarge));
                    }
                };
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::SetLocalBestBlock {
                    best_hash,
                    best_number,
                },
            ) => {
                task.network
                    .set_chain_local_best_block(chain_id, best_hash, best_number);
                task.network[chain_id].local_best_number = best_number;
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::SetLocalGrandpaState { grandpa_state },
            ) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "local-grandpa-state-announced",
                    chain = task.network[chain_id].log_name,
                    set_id = grandpa_state.set_id,
                    commit_finalized_height = grandpa_state.commit_finalized_height,
                );

                // TODO: log the list of peers we sent the packet to

                task.network
                    .gossip_broadcast_grandpa_state_and_update(chain_id, grandpa_state);
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::AnnounceTransaction {
                    transaction,
                    result,
                },
            ) => {
                // TODO: keep track of which peer knows about which transaction, and don't send it again

                let peers_to_send = task
                    .network
                    .gossip_connected_peers(chain_id, service::GossipKind::ConsensusTransactions)
                    .cloned()
                    .collect::<Vec<_>>();

                let mut peers_sent = Vec::with_capacity(peers_to_send.len());
                let mut peers_queue_full = Vec::with_capacity(peers_to_send.len());
                for peer in &peers_to_send {
                    match task
                        .network
                        .gossip_send_transaction(peer, chain_id, &transaction)
                    {
                        Ok(()) => peers_sent.push(peer.to_base58()),
                        Err(QueueNotificationError::QueueFull) => {
                            peers_queue_full.push(peer.to_base58())
                        }
                        Err(QueueNotificationError::NoConnection) => unreachable!(),
                    }
                }

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "transaction-announced",
                    chain = task.network[chain_id].log_name,
                    transaction =
                        hex::encode(blake2_rfc::blake2b::blake2b(32, &[], &transaction).as_bytes()),
                    size = transaction.len(),
                    peers_sent = peers_sent.join(", "),
                    peers_queue_full = peers_queue_full.join(", "),
                );

                let _ = result.send(peers_to_send);
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::SendBlockAnnounce {
                    target,
                    scale_encoded_header,
                    is_best,
                    result,
                },
            ) => {
                // TODO: log who the announce was sent to
                let _ = result.send(task.network.gossip_send_block_announce(
                    &target,
                    chain_id,
                    &scale_encoded_header,
                    is_best,
                ));
            }
            WakeUpReason::MessageForChain(
                _chain_id,
                ToBackgroundChain::SendBitswapMessage {
                    target,
                    message,
                    result,
                },
            ) => {
                let _ = result.send(task.network.bitswap_send_message(&target, message));
            }
            WakeUpReason::MessageForChain(
                _chain_id,
                ToBackgroundChain::BroadcastBitswapMessage { message, result },
            ) => {
                let peers = task
                    .network
                    .established_bitswap_desired()
                    .cloned()
                    .collect::<Vec<_>>();
                let results = peers
                    .iter()
                    .map(|peer| {
                        (
                            peer,
                            task.network.bitswap_send_message(peer, message.clone()),
                        )
                    })
                    .collect::<Vec<_>>(); // we must collect first to send all messages

                let succeeded_peers = results
                    .iter()
                    .filter_map(|(peer, r)| r.is_ok().then(|| (*peer).clone()))
                    .collect::<Vec<_>>();

                // TODO: introspecting a third-party error type below doesn't seem good.
                let r = if !succeeded_peers.is_empty() {
                    Ok(succeeded_peers)
                } else if results
                    .iter()
                    .any(|(_peer, r)| matches!(r, Err(SendBitswapMessageError::QueueFull)))
                {
                    // `QueueFull` has higher priority than `NoConnection` for possible
                    // back-pressure in higher level code.
                    Err(SendBitswapMessageError::QueueFull)
                } else {
                    // This is only emitted if all peers fail with `NoConnection` or there is no
                    // peers at all.
                    Err(SendBitswapMessageError::NoConnection)
                };

                let _ = result.send(r);
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::BroadcastStatement { statement, result },
            ) => {
                let targets = if let Some(peering) = &task.network[chain_id].statement_peering
                    && let Ok(decoded) = codec::decode_statement(&statement)
                {
                    peering.topology.routing_targets(&decoded.topics)
                } else {
                    BTreeSet::new()
                };
                let all_peers = task
                    .network
                    .gossip_connected_peers(chain_id, service::GossipKind::Statement)
                    .cloned()
                    .collect::<BTreeSet<_>>();

                let mut send = |peer: &&PeerId| {
                    task.network
                        .gossip_send_statement(peer, chain_id, statement.clone())
                        .is_ok()
                };
                let close_sent = targets.iter().filter(&mut send).count();

                // Any peer works as an extra recipient, since a full node routes the statement
                // onwards. The targets that refused would refuse again, so they are skipped.
                let others_sent = all_peers
                    .difference(&targets)
                    .filter(send)
                    .take(STATEMENT_MIN_RECIPIENTS.saturating_sub(close_sent))
                    .count();

                let broadcast = BroadcastStatementResult {
                    sent: close_sent + others_sent,
                    total: all_peers.len(),
                };

                let metrics = &task.network[chain_id].metrics;
                if broadcast.sent == 0 {
                    metrics.statements_submit_not_sent.inc();
                } else {
                    metrics.statements_submitted.inc();
                    metrics
                        .statements_submit_recipients
                        .add(u64::try_from(broadcast.sent).unwrap_or(u64::MAX));
                }

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "statement-broadcast",
                    chain = task.network[chain_id].log_name,
                    sent = broadcast.sent,
                    total = broadcast.total,
                    close_sent,
                );

                let _ = result.send(broadcast);
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::EnableStatementProtocol { config },
            ) => {
                if task.network[chain_id].statement_peering.is_none() {
                    task.network[chain_id].statement_peering =
                        Some(new_statement_peering(&task.platform, config));
                    task.network.enable_statement_protocol(chain_id);
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::UpdateTopicAffinity {
                    subscriber,
                    affinity,
                    replay,
                },
            ) => {
                let Some(peering) = &mut task.network[chain_id].statement_peering else {
                    continue;
                };

                if affinity == TopicAffinity::Topics(Vec::new()) {
                    peering.affinities.remove(&subscriber);
                } else {
                    peering.affinities.insert(subscriber, affinity);
                }

                let (filter, topics) =
                    combined_topic_affinity(peering.affinities.values(), &peering.affinity_config);
                peering.topics = topics;
                if task.next_peer_steering.is_none() {
                    task.next_peer_steering = Some(Box::pin(task.platform.sleep(Duration::ZERO)));
                }

                task.current_affinity_filter
                    .insert(chain_id, filter.clone());
                if let Some(peers) = task.v2_statement_peers.get_mut(&chain_id) {
                    let mut to_remove = Vec::new();
                    for peer_id in peers.iter() {
                        let mut result =
                            task.network.send_topic_affinity(peer_id, chain_id, &filter);
                        if replay && result.is_ok() {
                            result = task.network.send_topic_affinity(peer_id, chain_id, &filter);
                        }
                        if let Err(
                            SendTopicAffinityError::NoConnection
                            | SendTopicAffinityError::ProtocolV1,
                        ) = result
                        {
                            to_remove.push(peer_id.clone());
                        }
                    }
                    for peer_id in &to_remove {
                        peers.remove(peer_id);
                    }
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::Discover {
                    list,
                    important_nodes,
                },
            ) => {
                for (peer_id, addrs) in list {
                    if important_nodes {
                        task.important_nodes
                            .entry(chain_id)
                            .or_default()
                            .insert(peer_id.clone());
                    }

                    // Note that we must call this function before `insert_address`, as documented
                    // in `basic_peering_strategy`.
                    task.peering_strategy.insert_chain_peer_filtered(
                        chain_id,
                        peer_id.clone(),
                        address_book_limit(&task.important_nodes, chain_id),
                        |p| !is_important_node(&task.important_nodes, chain_id, p),
                    );

                    for addr in addrs {
                        let _ =
                            task.peering_strategy
                                .insert_address(&peer_id, addr.into_bytes(), 10);
                        // TODO: constant
                    }
                }
            }
            WakeUpReason::MessageForChain(
                chain_id,
                ToBackgroundChain::DiscoveredNodes { result },
            ) => {
                // TODO: consider returning Vec<u8>s for the addresses?
                let _ = result.send(
                    task.peering_strategy
                        .chain_peers_unordered(&chain_id)
                        .map(|peer_id| {
                            let addrs = task
                                .peering_strategy
                                .peer_addresses(peer_id)
                                .map(|a| Multiaddr::from_bytes(a.to_owned()).unwrap())
                                .collect::<Vec<_>>();
                            (peer_id.clone(), addrs)
                        })
                        .collect::<Vec<_>>(),
                );
            }
            WakeUpReason::MessageForChain(chain_id, ToBackgroundChain::PeersList { result }) => {
                let _ = result.send(
                    task.network
                        .gossip_connected_peers(
                            chain_id,
                            service::GossipKind::ConsensusTransactions,
                        )
                        .cloned()
                        .collect(),
                );
            }
            WakeUpReason::MessageForChain(chain_id, ToBackgroundChain::PeerCounts { result }) => {
                let _ = result.send(PeerCounts(core::array::from_fn(|index| {
                    let protocol = NotificationsProtocolKind::VARIANTS[index];
                    u32::try_from(task.network.num_peers(chain_id, protocol)).unwrap_or(u32::MAX)
                })));
            }
            WakeUpReason::ReopenSecondaries { chain_id, peer_id } => {
                // Refused if the link is gone meanwhile.
                let outcome = task.network.gossip_reopen_secondaries(chain_id, &peer_id);
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-secondaries-reopen",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?outcome,
                );
            }
            WakeUpReason::BootnodeRotation => {
                task.next_bootnode_rotation =
                    Box::pin(task.platform.sleep(BOOTNODE_ROTATION_INTERVAL));

                for chain_id in task.network.chains().collect::<Vec<_>>() {
                    // Proceed only if chain is synced
                    if !is_near_peers_best(
                        task.network[chain_id].local_best_number,
                        task.open_gossip_links
                            .iter()
                            .filter(|((c, _), _)| *c == chain_id)
                            .map(|(_, link)| link.best_block_number),
                    ) {
                        continue;
                    }
                    // Proceed only if the chain has some bootnodes
                    let Some(important) = task.important_nodes.get(&chain_id) else {
                        continue;
                    };

                    let Some(peer_id) = pick_bootnode_to_rotate(
                        task.network.gossip_desired_iter(
                            chain_id,
                            service::GossipKind::ConsensusTransactions,
                        ),
                        |p| important.contains(p),
                        |p| task.open_gossip_links.contains_key(&(chain_id, p.clone())),
                    )
                    .cloned() else {
                        continue;
                    };

                    let now = task.platform.now();
                    // Make sure a non-bootnode peer exists before releasing a slot.
                    let not_bootnode = |p: &PeerId| !important.contains(p);
                    if !matches!(
                        task.peering_strategy.pick_assignable_peer_filtered(
                            &chain_id,
                            &now,
                            not_bootnode
                        ),
                        basic_peering_strategy::AssignablePeer::Assignable(_)
                    ) {
                        continue;
                    }

                    task.peering_strategy.unassign_slot_and_ban(
                        &chain_id,
                        &peer_id,
                        now + BOOTNODE_ROTATION_BAN,
                    );
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "slot-unassigned",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        ban_duration = ?BOOTNODE_ROTATION_BAN,
                        reason = "bootnode-rotation"
                    );
                    task.network.gossip_remove_desired(
                        chain_id,
                        &peer_id,
                        service::GossipKind::ConsensusTransactions,
                    );
                    close_block_announces_link(&mut task, chain_id, &peer_id);
                    forget_following_statement_substream(&mut task, chain_id, &peer_id);
                }
            }
            WakeUpReason::StartDiscovery(chain_id) => {
                // Re-insert the chain in `chains_by_next_discovery`.
                let chain = &mut task.network[chain_id];
                chain.next_discovery_when = task.platform.now() + chain.next_discovery_period;
                chain.next_discovery_period =
                    cmp::min(chain.next_discovery_period * 2, Duration::from_secs(120));
                task.chains_by_next_discovery.insert(
                    (chain.next_discovery_when.clone(), chain_id),
                    Box::pin(
                        task.platform
                            .sleep(task.network[chain_id].next_discovery_period),
                    ),
                );

                // Iterative-style discovery: instead of a single FindNode against one peer,
                // dispatch up to ALPHA=3 FindNode requests in parallel to distinct peers,
                // each with a distinct random target. This gives substantially better DHT
                // coverage per discovery round (more peers asked, more diverse keyspace
                // walked) without requiring a per-query state machine.
                //
                // Order of preference for the target peer pool:
                //  1. Peers we know speak this chain's Kad protocol (from Identify).
                //  2. Peers with an open block-announces gossip substream (best-effort:
                //     they're connected and likely speak Kad even if we haven't gotten
                //     Identify yet).
                const PARALLEL_FIND_NODE_PER_ROUND: usize = 3;

                let mut candidates: Vec<PeerId> = task
                    .network
                    .kademlia_capable_peers(chain_id)
                    .cloned()
                    .collect();
                for p in task
                    .network
                    .gossip_connected_peers(chain_id, service::GossipKind::ConsensusTransactions)
                    .cloned()
                {
                    if !candidates.contains(&p) {
                        candidates.push(p);
                    }
                }

                let started = dispatch_find_node_requests(
                    &mut task.network,
                    &mut task.randomness,
                    chain_id,
                    &candidates,
                    PARALLEL_FIND_NODE_PER_ROUND,
                );

                let chain_log_name = &task.network[chain_id].log_name;
                for (request_target, requested_peer_id) in &started {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "discovery-find-node-started",
                        chain = chain_log_name,
                        request_target,
                        requested_peer_id
                    );
                }
                if started.is_empty() {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "discovery-skipped-no-peer",
                        chain = chain_log_name
                    );
                }
            }
            WakeUpReason::NetworkEvent(service::Event::HandshakeFinished {
                peer_id,
                expected_peer_id,
                id,
            }) => {
                let remote_addr =
                    Multiaddr::from_bytes(task.network.connection_remote_addr(id)).unwrap(); // TODO: review this unwrap
                if let Some(expected_peer_id) = expected_peer_id.as_ref().filter(|p| **p != peer_id)
                {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "handshake-finished-peer-id-mismatch",
                        remote_addr,
                        expected_peer_id,
                        actual_peer_id = peer_id
                    );

                    let _was_in = task
                        .peering_strategy
                        .decrease_address_connections_and_remove_if_zero(
                            expected_peer_id,
                            remote_addr.as_ref(),
                        );
                    debug_assert!(_was_in.is_ok());
                    let _ = task.peering_strategy.increase_address_connections(
                        &peer_id,
                        remote_addr.into_bytes().to_vec(),
                        10,
                    );
                } else {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "handshake-finished",
                        remote_addr,
                        peer_id
                    );
                }

                task.metrics.connections_handshakes_finished.inc();
                task.bitswap_peering_strategy
                    .increase_peer_connections(&peer_id);
            }
            WakeUpReason::NetworkEvent(service::Event::PreHandshakeDisconnected {
                expected_peer_id: Some(_),
                ..
            })
            | WakeUpReason::NetworkEvent(service::Event::Disconnected { .. }) => {
                let (address, peer_id, handshake_finished) = match wake_up_reason {
                    WakeUpReason::NetworkEvent(service::Event::PreHandshakeDisconnected {
                        address,
                        expected_peer_id: Some(peer_id),
                        ..
                    }) => (address, peer_id, false),
                    WakeUpReason::NetworkEvent(service::Event::Disconnected {
                        address,
                        peer_id,
                        ..
                    }) => (address, peer_id, true),
                    _ => unreachable!(),
                };

                task.peering_strategy
                    .decrease_address_connections(&peer_id, &address)
                    .unwrap();
                let address = Multiaddr::from_bytes(address).unwrap();
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "connection-shutdown",
                    peer_id,
                    address,
                    ?handshake_finished
                );
                task.metrics.connections_shutdowns.inc();

                // Ban the peer in order to avoid trying over and over again the same address(es).
                // Even if the handshake was finished, it is possible that the peer simply shuts
                // down connections immediately after it has been opened, hence the ban.
                // Due to race conditions and peerid mismatches, it is possible that there is
                // another existing connection or connection attempt with that same peer. However,
                // it is not possible to be sure that we will reach 0 connections or connection
                // attempts, and thus we ban the peer every time.
                // Pre-handshake failures get a shorter ban: many parallel dials time out
                // before any handshake completes, and a long slot-hold there dominates
                // peer-discovery latency on restarts.
                let ban_duration = if handshake_finished {
                    Duration::from_secs(5)
                } else {
                    Duration::from_secs(2)
                };
                task.network.gossip_remove_desired_all(
                    &peer_id,
                    service::GossipKind::ConsensusTransactions,
                );
                // A peer is dialed on several addresses, and a failed one says nothing while
                // another connection is open or still opening: the statement link goes there.
                if task
                    .network
                    .num_potential_and_established_connections(&peer_id)
                    == 0
                {
                    task.network
                        .gossip_remove_desired_all(&peer_id, service::GossipKind::Statement);
                    // A steered peer whose connection failed or closed is dialed again by the
                    // steering, after a delay rather than at the next refresh.
                    for chain_id in task.network.chains().collect::<Vec<_>>() {
                        if let Some(peering) = &mut task.network[chain_id].statement_peering
                            && peering.steering.is_desired(&peer_id)
                        {
                            peering.steering.ban(
                                peer_id.clone(),
                                task.platform.now() + PEER_STEERING_RETRY_DELAY,
                            );
                        }
                    }
                }
                for (&chain_id, what_happened) in task
                    .peering_strategy
                    .unassign_slots_and_ban(&peer_id, task.platform.now() + ban_duration)
                {
                    if matches!(
                        what_happened,
                        basic_peering_strategy::UnassignSlotsAndBan::Banned { had_slot: true }
                    ) {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "slot-unassigned",
                            chain = &task.network[chain_id].log_name,
                            peer_id,
                            ?ban_duration,
                            // TODO: `reason` might be wrong, `handshake_finished` is not checked.
                            reason = "pre-handshake-disconnect"
                        );
                    }
                }

                if handshake_finished {
                    task.network.bitswap_remove_desired(&peer_id);
                    let what_happened = task
                        .bitswap_peering_strategy
                        .unassign_slot_and_ban(&peer_id, task.platform.now() + ban_duration);
                    if matches!(
                        what_happened,
                        bitswap_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true },
                    ) {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "bitswap-slot-unassigned",
                            peer_id,
                            ?ban_duration,
                            reason = "disconnect",
                        );
                    }
                    let _ = task
                        .bitswap_peering_strategy
                        .decrease_peer_connections(&peer_id);
                }
            }
            WakeUpReason::NetworkEvent(service::Event::PreHandshakeDisconnected {
                expected_peer_id: None,
                ..
            }) => {
                // This path can't be reached as we always set an expected peer id when creating
                // a connection.
                debug_assert!(false);
            }
            WakeUpReason::NetworkEvent(service::Event::PingOutSuccess {
                id,
                peer_id,
                ping_time,
            }) => {
                let remote_addr =
                    Multiaddr::from_bytes(task.network.connection_remote_addr(id)).unwrap(); // TODO: review this unwrap
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "pong",
                    peer_id,
                    remote_addr,
                    ?ping_time
                );
            }
            WakeUpReason::NetworkEvent(service::Event::BlockAnnounce {
                chain_id,
                peer_id,
                announce,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "block-announce-received",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    block_hash = HashDisplay(&header::hash_from_scale_encoded_header(
                        announce.decode().scale_encoded_header
                    )),
                    is_best = announce.decode().is_best
                );

                let decoded_announce = announce.decode();
                if decoded_announce.is_best {
                    let link = task
                        .open_gossip_links
                        .get_mut(&(chain_id, peer_id.clone()))
                        .unwrap();
                    if let Ok(decoded) = header::decode(
                        decoded_announce.scale_encoded_header,
                        task.network[chain_id].block_number_bytes,
                    ) {
                        link.best_block_hash = header::hash_from_scale_encoded_header(
                            decoded_announce.scale_encoded_header,
                        );
                        link.best_block_number = decoded.number;
                    }
                }

                debug_assert!(task.events_pending_send.is_empty());
                task.events_pending_send
                    .push_back((chain_id, Event::BlockAnnounce { peer_id, announce }));
            }
            WakeUpReason::NetworkEvent(service::Event::GossipConnected {
                peer_id,
                chain_id,
                role,
                best_number,
                best_hash,
                kind: service::GossipKind::ConsensusTransactions,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-open-success",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    best_number,
                    best_hash = HashDisplay(&best_hash)
                );

                let _prev_value = task.open_gossip_links.insert(
                    (chain_id, peer_id.clone()),
                    OpenGossipLinkState {
                        best_block_number: best_number,
                        best_block_hash: best_hash,
                        role,
                        finalized_block_height: None,
                        secondary_reopened_at_once: false,
                    },
                );
                debug_assert!(_prev_value.is_none());
                task.network[chain_id].metrics.gossip_peers_connected.inc();

                debug_assert!(task.events_pending_send.is_empty());
                task.events_pending_send.push_back((
                    chain_id,
                    Event::Connected {
                        peer_id,
                        role,
                        best_block_number: best_number,
                        best_block_hash: best_hash,
                    },
                ));
            }
            WakeUpReason::NetworkEvent(service::Event::GossipOpenFailed {
                peer_id,
                chain_id,
                error,
                kind: service::GossipKind::ConsensusTransactions,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-open-error",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?error,
                );
                // Must exceed polkadot-sdk's 5s notification-reject ban; otherwise we retry
                // into a still-active remote ban. 0.5s margin covers network delay and
                // clock skew between the two sides' ban timers.
                let ban_duration = Duration::from_millis(5500);

                // Note that peer doesn't necessarily have an out slot, as this event might happen
                // as a result of an inbound gossip connection.
                let had_slot = if let service::GossipConnectError::GenesisMismatch { .. } = error {
                    matches!(
                        task.peering_strategy
                            .unassign_slot_and_remove_chain_peer(&chain_id, &peer_id),
                        basic_peering_strategy::UnassignSlotAndRemoveChainPeer::HadSlot
                    )
                } else {
                    matches!(
                        task.peering_strategy.unassign_slot_and_ban(
                            &chain_id,
                            &peer_id,
                            task.platform.now() + ban_duration,
                        ),
                        basic_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true }
                    )
                };

                if had_slot {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "slot-unassigned",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        ?ban_duration,
                        reason = "gossip-open-failed"
                    );
                    task.network.gossip_remove_desired(
                        chain_id,
                        &peer_id,
                        service::GossipKind::ConsensusTransactions,
                    );
                }
            }
            WakeUpReason::NetworkEvent(service::Event::GossipDisconnected {
                peer_id,
                chain_id,
                kind: service::GossipKind::ConsensusTransactions,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-closed",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                );
                let ban_duration = Duration::from_secs(10);

                // The secondary substreams close with the block announces substream.
                task.secondary_reopens
                    .retain(|(_, c, p), _| *c != chain_id || *p != peer_id);

                let _was_in = task.open_gossip_links.remove(&(chain_id, peer_id.clone()));
                debug_assert!(_was_in.is_some());
                task.network[chain_id].metrics.gossip_peers_connected.dec();

                // Note that peer doesn't necessarily have an out slot, as this event might happen
                // as a result of an inbound gossip connection.
                if matches!(
                    task.peering_strategy.unassign_slot_and_ban(
                        &chain_id,
                        &peer_id,
                        task.platform.now() + ban_duration,
                    ),
                    basic_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true }
                ) {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "slot-unassigned",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        ?ban_duration,
                        reason = "gossip-closed"
                    );
                    task.network.gossip_remove_desired(
                        chain_id,
                        &peer_id,
                        service::GossipKind::ConsensusTransactions,
                    );
                }

                forget_following_statement_substream(&mut task, chain_id, &peer_id);

                debug_assert!(task.events_pending_send.is_empty());
                task.events_pending_send
                    .push_back((chain_id, Event::Disconnected { peer_id }));
            }
            WakeUpReason::NetworkEvent(service::Event::GossipSecondaryClosed {
                peer_id,
                chain_id,
                error,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-secondary-closed",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?error,
                );

                // The event doesn't say which substream closed. If it was the statement one,
                // the peer stays unreachable for statements until a reopen succeeds. A peer
                // desired under the statement kind has a statement link of its own, which has
                // its own events and might still be opening.
                forget_following_statement_substream(&mut task, chain_id, &peer_id);

                // Reopen at once the first time, as polkadot-sdk reserves the peer for these
                // protocols slightly after block announces open. Afterwards, retry at a short
                // interval rather than in a tight loop.
                let link = task.open_gossip_links.get_mut(&(chain_id, peer_id.clone()));
                let Some(link) = link else {
                    // The link is open while this event can happen.
                    log!(
                        &task.platform,
                        Warn,
                        "network",
                        "gossip-secondary-closed-unknown-link",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                    );
                    continue;
                };
                if !link.secondary_reopened_at_once {
                    link.secondary_reopened_at_once = true;
                    let outcome = task.network.gossip_reopen_secondaries(chain_id, &peer_id);
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "gossip-secondaries-reopen",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        ?outcome,
                    );
                } else if !task
                    .secondary_reopens
                    .keys()
                    .any(|(_, c, p)| *c == chain_id && *p == peer_id)
                {
                    task.secondary_reopens.insert(
                        (
                            task.platform.now() + SECONDARY_SUBSTREAM_RETRY_DELAY,
                            chain_id,
                            peer_id,
                        ),
                        Box::pin(task.platform.sleep(SECONDARY_SUBSTREAM_RETRY_DELAY)),
                    );
                }
            }
            WakeUpReason::NetworkEvent(service::Event::BitswapConnected { peer_id }) => {
                task.bitswap_connected_peers = task.bitswap_connected_peers.saturating_add(1);
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-open-success",
                    peer_id,
                    total = task.bitswap_connected_peers
                );
            }
            WakeUpReason::NetworkEvent(service::Event::BitswapOpenFailed { peer_id, error }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-open-error",
                    peer_id,
                    ?error
                );
                let ban_duration = if error.is_protocol_not_available() {
                    Duration::from_secs(600)
                } else {
                    Duration::from_secs(15)
                };
                if matches!(
                    task.bitswap_peering_strategy
                        .unassign_slot_and_ban(&peer_id, task.platform.now() + ban_duration,),
                    bitswap_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true }
                ) {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "bitswap-slot-unassigned",
                        peer_id,
                        ?ban_duration,
                        reason = "bitswap-open-failed"
                    );
                    task.network.bitswap_remove_desired(&peer_id);
                }
            }
            WakeUpReason::NetworkEvent(service::Event::BitswapMessage { peer_id, message }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-message-received",
                    peer_id
                );
                debug_assert!(task.bitswap_event_pending_send.is_none());
                task.bitswap_event_pending_send =
                    Some(BitswapEvent::BitswapMessage { peer_id, message });
            }
            WakeUpReason::NetworkEvent(service::Event::BitswapDisconnected { peer_id }) => {
                debug_assert!(task.bitswap_connected_peers > 0);
                task.bitswap_connected_peers = task.bitswap_connected_peers.saturating_sub(1);
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-closed",
                    peer_id,
                    total = task.bitswap_connected_peers
                );
                let ban_duration = Duration::from_secs(10);
                if matches!(
                    task.bitswap_peering_strategy
                        .unassign_slot_and_ban(&peer_id, task.platform.now() + ban_duration,),
                    bitswap_peering_strategy::UnassignSlotAndBan::Banned { had_slot: true }
                ) {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "bitswap-slot-unassigned",
                        peer_id,
                        ?ban_duration,
                        reason = "bitswap-closed"
                    );
                    task.network.bitswap_remove_desired(&peer_id);
                }
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                substream_id,
                peer_id,
                chain_id,
                response: service::RequestResult::Blocks(response),
            }) => {
                match &response {
                    Ok(blocks) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "blocks-request-success",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            num_blocks = blocks.len(),
                            block_data_total_size =
                                BytesDisplay(blocks.iter().fold(0, |sum, block| {
                                    let block_size = block.header.as_ref().map_or(0, |h| h.len())
                                        + block
                                            .body
                                            .as_ref()
                                            .map_or(0, |b| b.iter().fold(0, |s, e| s + e.len()))
                                        + block
                                            .justifications
                                            .as_ref()
                                            .into_iter()
                                            .flat_map(|l| l.iter())
                                            .fold(0, |s, j| s + j.justification.len());
                                    sum + u64::try_from(block_size).unwrap()
                                }))
                        );
                    }
                    Err(error) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "blocks-request-error",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            ?error
                        );
                    }
                }

                match &response {
                    Ok(_) => {}
                    Err(service::BlocksRequestError::Request(err)) if !err.is_protocol_error() => {}
                    Err(err) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            format!(
                                "Error in block request with {}. This might indicate an \
                                incompatibility. Error: {}",
                                peer_id, err
                            )
                        );
                    }
                }

                let _ = task
                    .blocks_requests
                    .remove(&substream_id)
                    .unwrap()
                    .send(response.map_err(BlocksRequestError::Request));
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                substream_id,
                peer_id,
                chain_id,
                response: service::RequestResult::GrandpaWarpSync(response),
            }) => {
                match &response {
                    Ok(response) => {
                        // TODO: print total bytes size
                        let decoded = response.decode();
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "warp-sync-request-success",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            num_fragments = decoded.fragments.len(),
                            is_finished = ?decoded.is_finished,
                        );
                    }
                    Err(error) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "warp-sync-request-error",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            ?error,
                        );
                    }
                }

                let _ = task
                    .grandpa_warp_sync_requests
                    .remove(&substream_id)
                    .unwrap()
                    .send(response.map_err(WarpSyncRequestError::Request));
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                substream_id,
                peer_id,
                chain_id,
                response: service::RequestResult::StorageProof(response),
            }) => {
                match &response {
                    Ok(items) => {
                        let decoded = items.decode();
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "storage-proof-request-success",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            total_size = BytesDisplay(u64::try_from(decoded.len()).unwrap()),
                        );
                    }
                    Err(error) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "storage-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            ?error
                        );
                    }
                }

                // Both regular storage proof and child storage proof use the same protocol,
                // so check both HashMaps for the request.
                if let Some(sender) = task.storage_proof_requests.remove(&substream_id) {
                    let _ = sender.send(response.map_err(StorageProofRequestError::Request));
                } else if let Some(sender) = task.child_storage_proof_requests.remove(&substream_id)
                {
                    let _ = sender.send(response.map_err(ChildStorageProofRequestError::Request));
                } else {
                    unreachable!()
                }
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                substream_id,
                peer_id,
                chain_id,
                response: service::RequestResult::CallProof(response),
            }) => {
                match &response {
                    Ok(items) => {
                        let decoded = items.decode();
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "call-proof-request-success",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            total_size = BytesDisplay(u64::try_from(decoded.len()).unwrap())
                        );
                    }
                    Err(error) => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "call-proof-request-error",
                            chain = task.network[chain_id].log_name,
                            target = peer_id,
                            ?error
                        );
                    }
                }

                let _ = task
                    .call_proof_requests
                    .remove(&substream_id)
                    .unwrap()
                    .send(response.map_err(CallProofRequestError::Request));
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                peer_id: requestee_peer_id,
                chain_id,
                response: service::RequestResult::KademliaFindNode(Ok(nodes)),
                ..
            }) => {
                // Track whether this response taught us anything new. If so, we reset the
                // chain's discovery backoff so that the next FindNode round runs at the
                // initial 2s interval rather than continuing to back off — Kademlia is
                // making progress, walk the DHT eagerly.
                let mut any_new_peer = false;
                for (peer_id, mut addrs) in nodes {
                    // Make sure to not insert too many address for a single peer.
                    // While the .
                    if addrs.len() >= 10 {
                        addrs.truncate(10);
                    }

                    let mut valid_addrs = Vec::with_capacity(addrs.len());
                    for addr in addrs {
                        match Multiaddr::from_bytes(addr) {
                            Ok(mut a) => {
                                if !pop_p2p_if_matches(&mut a, &peer_id) {
                                    let reason = DiscoveredAddressDropReason::PeerIdMismatch;
                                    log!(
                                        &task.platform,
                                        Debug,
                                        "network",
                                        "discovered-address-dropped",
                                        chain = &task.network[chain_id].log_name,
                                        reason,
                                        announced_peer_id = peer_id,
                                        addr = &a,
                                        obtained_from = requestee_peer_id
                                    );
                                    task.metrics.discovery_addresses_dropped.inc(reason);
                                    continue;
                                }
                                if platform::address_parse::multiaddr_to_address(&a)
                                    .ok()
                                    .map_or(false, |addr| {
                                        task.platform.supports_connection_type((&addr).into())
                                    })
                                {
                                    valid_addrs.push(a)
                                } else {
                                    let reason = DiscoveredAddressDropReason::NotSupported;
                                    log!(
                                        &task.platform,
                                        Debug,
                                        "network",
                                        "discovered-address-dropped",
                                        chain = &task.network[chain_id].log_name,
                                        reason,
                                        peer_id,
                                        addr = &a,
                                        obtained_from = requestee_peer_id
                                    );
                                    task.metrics.discovery_addresses_dropped.inc(reason);
                                }
                            }
                            Err((error, addr)) => {
                                let reason = DiscoveredAddressDropReason::Invalid;
                                log!(
                                    &task.platform,
                                    Debug,
                                    "network",
                                    "discovered-address-dropped",
                                    chain = &task.network[chain_id].log_name,
                                    reason,
                                    peer_id,
                                    error,
                                    addr = hex::encode(&addr),
                                    obtained_from = requestee_peer_id
                                );
                                task.metrics.discovery_addresses_dropped.inc(reason);
                            }
                        }
                    }

                    if !valid_addrs.is_empty() {
                        // Note that we must call this function before `insert_address`,
                        // as documented in `basic_peering_strategy`.
                        let insert_outcome = task.peering_strategy.insert_chain_peer_filtered(
                            chain_id,
                            peer_id.clone(),
                            address_book_limit(&task.important_nodes, chain_id),
                            |p| !is_important_node(&task.important_nodes, chain_id, p),
                        );

                        if let basic_peering_strategy::InsertChainPeerResult::Inserted {
                            peer_removed,
                        } = insert_outcome
                        {
                            any_new_peer = true;
                            if let Some(peer_removed) = peer_removed {
                                log!(
                                    &task.platform,
                                    Debug,
                                    "network",
                                    "peer-purged-from-address-book",
                                    chain = &task.network[chain_id].log_name,
                                    peer_id = peer_removed,
                                );
                            }

                            log!(
                                &task.platform,
                                Debug,
                                "network",
                                "peer-discovered",
                                chain = &task.network[chain_id].log_name,
                                peer_id,
                                addrs = ?valid_addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(), // TODO: better formatting?
                                obtained_from = requestee_peer_id
                            );
                        }
                    }

                    if !valid_addrs.is_empty()
                        && let Some(peering) = &mut task.network[chain_id].statement_peering
                    {
                        peering.topology.on_peers_discovered(
                            [(
                                peer_id.clone(),
                                valid_addrs.iter().map(|addr| addr.clone().into_bytes()),
                            )],
                            &task.platform.now(),
                        );
                    }

                    for addr in valid_addrs {
                        let _insert_result =
                            task.peering_strategy
                                .insert_address(&peer_id, addr.into_bytes(), 10); // TODO: constant
                        debug_assert!(!matches!(
                            _insert_result,
                            basic_peering_strategy::InsertAddressResult::UnknownPeer
                        ));
                    }
                }

                // The steering refresh runs only while a statement subscription exists, so
                // discovery bounds the topology on its own.
                if let Some(peering) = &mut task.network[chain_id].statement_peering {
                    peering.topology.evict(&task.platform.now());
                }

                if any_new_peer {
                    task.network[chain_id].next_discovery_period = Duration::from_secs(2);
                }
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult {
                peer_id,
                chain_id,
                response: service::RequestResult::KademliaFindNode(Err(error)),
                ..
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "discovery-find-node-error",
                    chain = &task.network[chain_id].log_name,
                    ?error,
                    find_node_target = peer_id,
                );

                // No error is printed if the request fails due to a benign networking error such
                // as an unresponsive peer.
                match error {
                    service::KademliaFindNodeError::RequestFailed(err)
                        if !err.is_protocol_error() => {}

                    service::KademliaFindNodeError::RequestFailed(
                        service::RequestError::Substream(
                            connection::established::RequestError::ProtocolNotAvailable,
                        ),
                    ) => {
                        // TODO: remove this warning in a long time
                        log!(
                            &task.platform,
                            Warn,
                            "network",
                            format!(
                                "Problem during discovery on {}: protocol not available. \
                                This might indicate that the version of Substrate used by \
                                the chain doesn't include \
                                <https://github.com/paritytech/substrate/pull/12545>.",
                                &task.network[chain_id].log_name
                            )
                        );
                    }
                    _ => {
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            format!(
                                "Problem during discovery on {}: {}",
                                &task.network[chain_id].log_name, error
                            )
                        );
                    }
                }
            }
            WakeUpReason::NetworkEvent(service::Event::RequestResult { .. }) => {
                // We never start any other kind of requests.
                unreachable!()
            }
            WakeUpReason::NetworkEvent(service::Event::GossipInDesired {
                peer_id,
                chain_id,
                kind: service::GossipKind::ConsensusTransactions,
            }) => {
                // The networking state machine guarantees that `GossipInDesired`
                // can't happen if we are already opening an out slot, which we do
                // immediately.
                // TODO: add debug_assert! ^

                // Statement links also appear among the opened undesired links and must
                // not use up the inbound block announces slots.
                // A peer banned from the out slots, for example a bootnode freed by the
                // rotation, can't come back through an inbound link.
                let banned =
                    task.peering_strategy
                        .is_banned(&chain_id, &peer_id, &task.platform.now());
                if !banned
                    && task
                        .network
                        .opened_gossip_undesired_by_chain(chain_id)
                        .filter(|(_, kind)| *kind == service::GossipKind::ConsensusTransactions)
                        .count()
                        < 4
                {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "gossip-in-request",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        outcome = "accepted"
                    );
                    task.network
                        .gossip_open(
                            chain_id,
                            &peer_id,
                            service::GossipKind::ConsensusTransactions,
                        )
                        .unwrap();
                } else {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "gossip-in-request",
                        chain = &task.network[chain_id].log_name,
                        peer_id,
                        outcome = if banned {
                            "rejected-banned"
                        } else {
                            "rejected"
                        },
                    );
                    task.network
                        .gossip_close(
                            chain_id,
                            &peer_id,
                            service::GossipKind::ConsensusTransactions,
                        )
                        .unwrap();
                }
            }
            WakeUpReason::NetworkEvent(service::Event::GossipInDesiredCancel { .. }) => {
                // Can't happen as we already instantaneously accept or reject gossip in requests.
                unreachable!()
            }
            WakeUpReason::NetworkEvent(
                service::Event::GossipConnected {
                    kind: service::GossipKind::Statement,
                    ..
                }
                | service::Event::GossipOpenFailed {
                    kind: service::GossipKind::Statement,
                    ..
                }
                | service::Event::GossipDisconnected {
                    kind: service::GossipKind::Statement,
                    ..
                }
                | service::Event::GossipInDesired {
                    kind: service::GossipKind::Statement,
                    ..
                },
            ) => {
                // Can't happen as the statement kind reports through the `StatementProtocol*`
                // events, and inbound statement substreams are accepted or refused without
                // asking.
                unreachable!()
            }
            WakeUpReason::NetworkEvent(service::Event::IdentifyRequestIn {
                peer_id,
                substream_id,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "identify-request-received",
                    peer_id,
                );
                task.network
                    .respond_identify(substream_id, &task.identify_agent_version);
            }
            WakeUpReason::NetworkEvent(service::Event::BlocksRequestIn { .. }) => unreachable!(),
            WakeUpReason::NetworkEvent(service::Event::RequestInCancel { .. }) => {
                // All incoming requests are immediately answered.
                unreachable!()
            }
            WakeUpReason::NetworkEvent(service::Event::GrandpaNeighborPacket {
                chain_id,
                peer_id,
                state,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "grandpa-neighbor-packet-received",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    round_number = state.round_number,
                    set_id = state.set_id,
                    commit_finalized_height = state.commit_finalized_height,
                );

                task.open_gossip_links
                    .get_mut(&(chain_id, peer_id.clone()))
                    .unwrap()
                    .finalized_block_height = Some(state.commit_finalized_height);

                debug_assert!(task.events_pending_send.is_empty());
                task.events_pending_send.push_back((
                    chain_id,
                    Event::GrandpaNeighborPacket {
                        peer_id,
                        finalized_block_height: state.commit_finalized_height,
                    },
                ));
            }
            WakeUpReason::NetworkEvent(service::Event::GrandpaCommitMessage {
                chain_id,
                peer_id,
                message,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "grandpa-commit-message-received",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    target_block_hash = HashDisplay(message.decode().target_hash),
                );

                debug_assert!(task.events_pending_send.is_empty());
                task.events_pending_send
                    .push_back((chain_id, Event::GrandpaCommitMessage { peer_id, message }));
            }
            WakeUpReason::NetworkEvent(service::Event::StatementsNotification {
                chain_id,
                peer_id,
                statements,
            }) => {
                if statements.is_empty() {
                    continue;
                }

                task.network[chain_id]
                    .metrics
                    .statements_received
                    .add(u64::try_from(statements.len()).unwrap_or(u64::MAX));

                let num_full_subscribers = dispatch_statement_event(
                    &mut task.statement_event_senders,
                    chain_id,
                    StatementEvent::StatementsNotification {
                        peer_id,
                        statements,
                    },
                );
                if num_full_subscribers != 0 {
                    log!(
                        &task.platform,
                        Debug,
                        "network",
                        "statement-subscribers-closed",
                        chain = &task.network[chain_id].log_name,
                        num_full_subscribers,
                    );
                }
            }
            WakeUpReason::NetworkEvent(service::Event::StatementProtocolConnected {
                peer_id,
                chain_id,
                version,
            }) => {
                log!(
                    &task.platform,
                    Trace,
                    "network",
                    "statement-protocol-open-success",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?version,
                );

                if let Some(peering) = &mut task.network[chain_id].statement_peering {
                    peering.topology.on_substream_opened(
                        peer_id.clone(),
                        matches!(version, codec::StatementProtocolVersion::V3),
                        &task.platform.now(),
                    );
                    peering.steering.on_substream_opened(peer_id.clone());
                }

                if !matches!(version, codec::StatementProtocolVersion::V1) {
                    task.v2_statement_peers
                        .entry(chain_id)
                        .or_insert_with(|| {
                            HashSet::with_capacity_and_hasher(16, Default::default())
                        })
                        .insert(peer_id.clone());
                    if let Some(filter) = task.current_affinity_filter.get(&chain_id) {
                        if let Err(
                            SendTopicAffinityError::NoConnection
                            | SendTopicAffinityError::ProtocolV1,
                        ) = task.network.send_topic_affinity(&peer_id, chain_id, filter)
                        {
                            task.v2_statement_peers
                                .get_mut(&chain_id)
                                .unwrap()
                                .remove(&peer_id);
                        }
                    }
                }
            }
            WakeUpReason::NetworkEvent(service::Event::StatementProtocolOpenFailed {
                peer_id,
                chain_id,
                version,
                error,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "statement-protocol-open-error",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?error,
                );

                // A peer still desired under the statement kind would be opened again at
                // once. Whoever marks a peer as desired under that kind decides whether to
                // retry.
                task.network.gossip_remove_desired(
                    chain_id,
                    &peer_id,
                    service::GossipKind::Statement,
                );
                // A full node without statement-only slots refuses the link. The gossip
                // links keep serving statements in the meantime.
                if let Some(peering) = &mut task.network[chain_id].statement_peering {
                    // The topology counts a discovered peer as a statement peer until it
                    // answers that it lacks the oldest version of the protocol.
                    if matches!(version, codec::StatementProtocolVersion::V1)
                        && matches!(
                            error,
                            service::NotificationsOutErr::Substream(
                                connection::established::NotificationsOutErr::ProtocolNotAvailable
                            )
                        )
                    {
                        peering.topology.on_peer_identified(
                            peer_id.clone(),
                            false,
                            &task.platform.now(),
                        );
                    }
                    peering
                        .steering
                        .ban(peer_id, task.platform.now() + PEER_STEERING_RETRY_DELAY);
                }
            }
            WakeUpReason::NetworkEvent(service::Event::StatementProtocolDisconnected {
                peer_id,
                chain_id,
            }) => {
                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "statement-protocol-closed",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                );

                // A peer still desired under the statement kind would be opened again at
                // once, as after an open failure.
                task.network.gossip_remove_desired(
                    chain_id,
                    &peer_id,
                    service::GossipKind::Statement,
                );
                if let Some(peering) = &mut task.network[chain_id].statement_peering {
                    peering
                        .topology
                        .on_substream_closed(peer_id.clone(), &task.platform.now());
                    peering.steering.on_substream_closed(&peer_id);
                }

                if let Some(peers) = task.v2_statement_peers.get_mut(&chain_id) {
                    peers.remove(&peer_id);
                }
            }
            // TODO: we don't filter outbound statements yet
            WakeUpReason::NetworkEvent(service::Event::StatementTopicAffinityReceived {
                ..
            }) => {}
            WakeUpReason::NetworkEvent(service::Event::ProtocolError { peer_id, error }) => {
                // TODO: handle properly?
                log!(
                    &task.platform,
                    Warn,
                    "network",
                    "protocol-error",
                    peer_id,
                    ?error
                );

                // TODO: disconnect peer
            }
            WakeUpReason::PeerSteering => {
                let mut keep_steering = false;
                for chain_id in task.network.chains().collect::<Vec<_>>() {
                    let capable_peers = task
                        .network
                        .statement_capable_peers(chain_id)
                        .cloned()
                        .collect::<Vec<_>>();
                    // Only the steering desires peers under the statement kind.
                    let reserved = task
                        .network
                        .gossip_desired_iter(chain_id, service::GossipKind::Statement)
                        .cloned()
                        .collect::<Vec<_>>();
                    let Some(peering) = &mut task.network[chain_id].statement_peering else {
                        continue;
                    };
                    let now = task.platform.now();
                    peering.steering.update_reserved_peers(reserved);

                    // Identify answers are not reported as events, so the capable peers are
                    // picked up here.
                    for peer_id in capable_peers {
                        peering.topology.on_peer_identified(peer_id, true, &now);
                    }
                    peering.topology.evict(&now);

                    let has_topics = !peering.topics.is_empty();
                    let cover = peering.topology.peers_for_topics(
                        &peering.topics,
                        |peer| peering.steering.is_banned(peer, &now),
                        |peer| peering.steering.is_covering(peer),
                    );
                    peering.steering.update_peers_needing_connections(
                        cover,
                        peering.topology.statement_peers(),
                        has_topics,
                        &now,
                    );
                    let release = peering.steering.peers_to_release();
                    let reserve = peering
                        .steering
                        .peers_to_reserve()
                        .into_iter()
                        .map(|peer_id| {
                            let addresses = peering
                                .topology
                                .peer_addresses(&peer_id)
                                .map(<[u8]>::to_vec)
                                .collect::<Vec<_>>();
                            (peer_id, addresses)
                        })
                        .collect::<Vec<_>>();

                    let mut closed = Vec::new();
                    for peer_id in release {
                        task.network.gossip_remove_desired(
                            chain_id,
                            &peer_id,
                            service::GossipKind::Statement,
                        );
                        // A statement substream that has a block announces substream to
                        // follow stays open, so that the gossip peer keeps serving statements.
                        // Closing reports no event.
                        let follows_block_announces = task.network.gossip_is_connected(
                            chain_id,
                            &peer_id,
                            service::GossipKind::ConsensusTransactions,
                        );
                        if !follows_block_announces
                            && task
                                .network
                                .gossip_close(chain_id, &peer_id, service::GossipKind::Statement)
                                .is_ok()
                        {
                            if let Some(peers) = task.v2_statement_peers.get_mut(&chain_id) {
                                peers.remove(&peer_id);
                            }
                            closed.push(peer_id.clone());
                        }
                        log!(
                            &task.platform,
                            Debug,
                            "network",
                            "statement-link-released",
                            chain = &task.network[chain_id].log_name,
                            peer_id,
                            closed = !follows_block_announces
                        );
                    }

                    let mut unreachable = Vec::new();
                    for (peer_id, addresses) in reserve {
                        // A peer with an open statement substream, one that follows the block
                        // announces substream, needs no dial: marking it as desired turns the
                        // substream into the anchor of the link.
                        if !task.network.gossip_is_connected(
                            chain_id,
                            &peer_id,
                            service::GossipKind::Statement,
                        ) {
                            // The topology outlives the address book, so the addresses it
                            // remembers go back into the book before the dial. Note that we
                            // must call this function before `insert_address`, as documented
                            // in `basic_peering_strategy`.
                            if !addresses.is_empty() {
                                task.peering_strategy.insert_chain_peer_filtered(
                                    chain_id,
                                    peer_id.clone(),
                                    address_book_limit(&task.important_nodes, chain_id),
                                    |p| !is_important_node(&task.important_nodes, chain_id, p),
                                );
                                for address in addresses {
                                    let _ =
                                        task.peering_strategy.insert_address(&peer_id, address, 10); // TODO: constant
                                }
                            }
                            if task
                                .peering_strategy
                                .peer_addresses(&peer_id)
                                .next()
                                .is_none()
                            {
                                unreachable.push(peer_id);
                                continue;
                            }
                        }

                        if task.network.gossip_insert_desired(
                            chain_id,
                            peer_id.clone(),
                            service::GossipKind::Statement,
                        ) {
                            log!(
                                &task.platform,
                                Debug,
                                "network",
                                "statement-link-desired",
                                chain = &task.network[chain_id].log_name,
                                peer_id
                            );
                        }
                    }

                    // Links still desired, open or pending, need a refresh to be closed
                    // once the topics are gone.
                    keep_steering |= has_topics
                        || task
                            .network
                            .gossip_desired_num(chain_id, service::GossipKind::Statement)
                            > 0;

                    let peering = task.network[chain_id]
                        .statement_peering
                        .as_mut()
                        .expect("checked above; qed");
                    for peer_id in closed {
                        peering.topology.on_substream_closed(peer_id.clone(), &now);
                        peering.steering.on_substream_closed(&peer_id);
                    }
                    for peer_id in unreachable {
                        peering
                            .steering
                            .ban(peer_id, now.clone() + PEER_STEERING_RETRY_DELAY);
                    }
                }

                if keep_steering {
                    task.next_peer_steering =
                        Some(Box::pin(task.platform.sleep(PEER_STEERING_INTERVAL)));
                }
            }
            WakeUpReason::CanAssignSlot(peer_id, chain_id) => {
                task.peering_strategy.assign_slot(&chain_id, &peer_id);

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "slot-assigned",
                    chain = &task.network[chain_id].log_name,
                    peer_id
                );

                task.network.gossip_insert_desired(
                    chain_id,
                    peer_id,
                    service::GossipKind::ConsensusTransactions,
                );
            }
            WakeUpReason::CanAssignBitswapSlot(peer_id) => {
                task.bitswap_peering_strategy.assign_slot(&peer_id).unwrap();

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-slot-assigned",
                    peer_id
                );

                task.network.bitswap_insert_desired(peer_id);
            }
            WakeUpReason::NextRecentConnectionRestore => {
                task.num_recent_connection_opening =
                    task.num_recent_connection_opening.saturating_sub(1);
            }
            WakeUpReason::CanStartConnect(expected_peer_id) => {
                // An address the platform can't connect to right now is skipped but kept. An
                // address it doesn't support at all is picked, and removed below.
                let platform = &task.platform;
                let Some(multiaddr) = task
                    .peering_strategy
                    .pick_address_and_add_connection_filtered(&expected_peer_id, |multiaddr| {
                        let Ok(multiaddr) = multiaddr::Multiaddr::from_bytes(multiaddr.to_vec())
                        else {
                            return true;
                        };
                        let connection_type = match address_parse::multiaddr_to_address(&multiaddr)
                        {
                            Ok(address_parse::AddressOrMultiStreamAddress::Address(address)) => {
                                platform::ConnectionType::from(&address)
                            }
                            Ok(address_parse::AddressOrMultiStreamAddress::MultiStreamAddress(
                                address,
                            )) => platform::ConnectionType::from(&address),
                            Err(_) => return true,
                        };
                        !platform.supports_connection_type(connection_type)
                            || platform.can_connect_now(connection_type)
                    })
                else {
                    // There is no address for that peer in the address book, or none that can be
                    // connected to right now.
                    task.network.gossip_remove_desired_all(
                        &expected_peer_id,
                        service::GossipKind::ConsensusTransactions,
                    );
                    task.network.gossip_remove_desired_all(
                        &expected_peer_id,
                        service::GossipKind::Statement,
                    );
                    // The steering keeps a slot on a desired peer until it is banned, so a peer
                    // that can't be dialed is banned there as a failed dial is.
                    if task
                        .network
                        .num_potential_and_established_connections(&expected_peer_id)
                        == 0
                    {
                        for chain_id in task.network.chains().collect::<Vec<_>>() {
                            if let Some(peering) = &mut task.network[chain_id].statement_peering
                                && peering.steering.is_desired(&expected_peer_id)
                            {
                                peering.steering.ban(
                                    expected_peer_id.clone(),
                                    task.platform.now() + PEER_STEERING_RETRY_DELAY,
                                );
                            }
                        }
                    }
                    // A peer with addresses the platform can't connect to right now is retried
                    // soon, since the platform may be able to again within moments.
                    let (reason, ban_duration) = if task
                        .peering_strategy
                        .peer_addresses(&expected_peer_id)
                        .next()
                        .is_none()
                    {
                        ("no-address", Duration::from_secs(10))
                    } else {
                        ("no-address-connectable-now", Duration::from_secs(1))
                    };
                    for (&chain_id, what_happened) in task.peering_strategy.unassign_slots_and_ban(
                        &expected_peer_id,
                        task.platform.now() + ban_duration,
                    ) {
                        if matches!(
                            what_happened,
                            basic_peering_strategy::UnassignSlotsAndBan::Banned { had_slot: true }
                        ) {
                            log!(
                                &task.platform,
                                Debug,
                                "network",
                                "slot-unassigned",
                                chain = &task.network[chain_id].log_name,
                                peer_id = expected_peer_id,
                                ?ban_duration,
                                reason
                            );
                        }
                    }
                    continue;
                };

                let multiaddr = match multiaddr::Multiaddr::from_bytes(multiaddr.to_owned()) {
                    Ok(a) => a,
                    Err((multiaddr::FromBytesError, addr)) => {
                        // Address is in an invalid format.
                        let _was_in = task
                            .peering_strategy
                            .decrease_address_connections_and_remove_if_zero(
                                &expected_peer_id,
                                &addr,
                            );
                        debug_assert!(_was_in.is_ok());
                        continue;
                    }
                };

                let address = address_parse::multiaddr_to_address(&multiaddr)
                    .ok()
                    .filter(|addr| {
                        task.platform.supports_connection_type(match &addr {
                            address_parse::AddressOrMultiStreamAddress::Address(addr) => {
                                From::from(addr)
                            }
                            address_parse::AddressOrMultiStreamAddress::MultiStreamAddress(
                                addr,
                            ) => From::from(addr),
                        })
                    });

                let Some(address) = address else {
                    // Address is in an invalid format or isn't supported by the platform.
                    let _was_in = task
                        .peering_strategy
                        .decrease_address_connections_and_remove_if_zero(
                            &expected_peer_id,
                            multiaddr.as_ref(),
                        );
                    debug_assert!(_was_in.is_ok());
                    continue;
                };

                // Each connection has its own individual Noise key.
                let noise_key = {
                    let mut noise_static_key = zeroize::Zeroizing::new([0u8; 32]);
                    task.platform.fill_random_bytes(&mut *noise_static_key);
                    let mut libp2p_key = zeroize::Zeroizing::new([0u8; 32]);
                    task.platform.fill_random_bytes(&mut *libp2p_key);
                    connection::NoiseKey::new(&libp2p_key, &noise_static_key)
                };

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "connection-started",
                    expected_peer_id,
                    remote_addr = multiaddr,
                    local_peer_id =
                        peer_id::PublicKey::Ed25519(*noise_key.libp2p_public_ed25519_key())
                            .into_peer_id(),
                );

                task.num_recent_connection_opening += 1;
                task.metrics.connections_dialed.inc();

                let (coordinator_to_connection_tx, coordinator_to_connection_rx) =
                    async_channel::bounded(8);
                let task_name = format!("connection-{}", multiaddr);

                match address {
                    address_parse::AddressOrMultiStreamAddress::Address(address) => {
                        // As documented in the `PlatformRef` trait, `connect_stream` must
                        // return as soon as possible.
                        let connection = task.platform.connect_stream(address).await;

                        let (connection_id, connection_task) =
                            task.network.add_single_stream_connection(
                                task.platform.now(),
                                service::SingleStreamHandshakeKind::MultistreamSelectNoiseYamux {
                                    is_initiator: true,
                                    noise_key: &noise_key,
                                },
                                multiaddr.clone().into_bytes(),
                                Some(expected_peer_id.clone()),
                                coordinator_to_connection_tx,
                            );

                        task.platform.spawn_task(
                            task_name.into(),
                            tasks::single_stream_connection_task::<TPlat>(
                                connection,
                                multiaddr.to_string(),
                                task.platform.clone(),
                                connection_id,
                                connection_task,
                                coordinator_to_connection_rx,
                                task.tasks_messages_tx.clone(),
                            ),
                        );
                    }
                    address_parse::AddressOrMultiStreamAddress::MultiStreamAddress(address) => {
                        let remote_certificate_sha256 = match &address {
                            platform::MultiStreamAddress::WebRtc {
                                remote_certificate_sha256,
                                ..
                            }
                            | platform::MultiStreamAddress::WebRtcDns {
                                remote_certificate_sha256,
                                ..
                            } => *remote_certificate_sha256,
                        };

                        // We need to know the local TLS certificate in order to insert the
                        // connection, and as such we need to call `connect_multistream` here.
                        // As documented in the `PlatformRef` trait, `connect_multistream` must
                        // return as soon as possible.
                        let connection = task.platform.connect_multistream(address).await;

                        // Convert the SHA256 hashes into multihashes.
                        let local_tls_certificate_multihash = [18u8, 32]
                            .into_iter()
                            .chain(connection.local_tls_certificate_sha256.into_iter())
                            .collect();
                        let remote_tls_certificate_multihash = [18u8, 32]
                            .into_iter()
                            .chain(remote_certificate_sha256.iter().copied())
                            .collect();

                        let (connection_id, connection_task) =
                            task.network.add_multi_stream_connection(
                                task.platform.now(),
                                service::MultiStreamHandshakeKind::WebRtc {
                                    is_initiator: true,
                                    local_tls_certificate_multihash,
                                    remote_tls_certificate_multihash,
                                    noise_key: &noise_key,
                                },
                                multiaddr.clone().into_bytes(),
                                Some(expected_peer_id.clone()),
                                coordinator_to_connection_tx,
                            );

                        task.platform.spawn_task(
                            task_name.into(),
                            tasks::webrtc_multi_stream_connection_task::<TPlat>(
                                connection.connection,
                                multiaddr.to_string(),
                                task.platform.clone(),
                                connection_id,
                                connection_task,
                                coordinator_to_connection_rx,
                                task.tasks_messages_tx.clone(),
                            ),
                        );
                    }
                }
            }
            WakeUpReason::CanOpenGossip(peer_id, chain_id, kind) => {
                task.network.gossip_open(chain_id, &peer_id, kind).unwrap();

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "gossip-open-start",
                    chain = &task.network[chain_id].log_name,
                    peer_id,
                    ?kind,
                );
            }
            WakeUpReason::CanOpenBitswap(peer_id) => {
                task.network.bitswap_open(&peer_id).unwrap();

                log!(
                    &task.platform,
                    Debug,
                    "network",
                    "bitswap-open-start",
                    peer_id
                );
            }
            WakeUpReason::MessageToConnection {
                connection_id,
                message,
            } => {
                // Note that it is critical for the sending to not take too long here, in order to
                // not block the process of the network service.
                // In particular, if sending the message to the connection is blocked due to
                // sending a message on the connection-to-coordinator channel, this will result
                // in a deadlock.
                // For this reason, the connection task is always ready to immediately accept a
                // message on the coordinator-to-connection channel.
                let _send_result = task.network[connection_id].send(message).await;
                debug_assert!(_send_result.is_ok());
            }
        }
    }
}

/// Starts find-node requests against `candidates` until `max` have started, each with a fresh
/// random target key, and returns the `(request_target, requested_peer_id)` of each.
///
/// A `kademlia_capable_peers` candidate may have no usable connection (the flag outlives the
/// connection it was learned on); such a peer fails with `NoConnection` and is skipped without
/// counting towards `max`.
fn dispatch_find_node_requests<TChain, TConn, TNow>(
    network: &mut service::ChainNetwork<TChain, TConn, TNow>,
    randomness: &mut impl rand_chacha::rand_core::RngCore,
    chain_id: service::ChainId,
    candidates: &[PeerId],
    max: usize,
) -> Vec<(PeerId, PeerId)>
where
    TNow: Clone
        + core::ops::Add<Duration, Output = TNow>
        + core::ops::Sub<TNow, Output = Duration>
        + Ord,
{
    let mut started = Vec::with_capacity(max);

    for target in candidates {
        if started.len() >= max {
            break;
        }

        let random_peer_id = {
            let mut pub_key = [0; 32];
            randomness.fill_bytes(&mut pub_key);
            PeerId::from_public_key(&peer_id::PublicKey::Ed25519(pub_key))
        };

        match network.start_kademlia_find_node_request(
            target,
            chain_id,
            &random_peer_id,
            Duration::from_secs(20),
        ) {
            Ok(_) => started.push((target.clone(), random_peer_id)),
            Err(service::StartRequestError::NoConnection) => {}
        }
    }

    started
}

/// Pops a trailing `/p2p/<peer_id>` from `addr` if it matches `expected_peer`. Returns `false`
/// (caller must discard the address) on mismatch.
fn pop_p2p_if_matches(
    addr: &mut smoldot::libp2p::multiaddr::Multiaddr,
    expected_peer: &smoldot::libp2p::peer_id::PeerId,
) -> bool {
    use smoldot::libp2p::multiaddr::Protocol;
    match addr.iter().last() {
        Some(Protocol::P2p(mh)) => {
            if mh.into_bytes() == expected_peer.as_bytes() {
                addr.pop();
                true
            } else {
                false
            }
        }
        _ => true,
    }
}

/// Sends a statement event to the subscribers of the chain, and returns the number of
/// subscribers whose channel is full.
///
/// A subscriber with a full or closed channel is removed. Waiting for a full channel would
/// stall the events of every other protocol, and its closing tells the subscriber that it
/// missed statements, see [`NetworkServiceChain::subscribe_statements`].
fn dispatch_statement_event(
    senders: &mut Vec<(ChainId, async_channel::Sender<StatementEvent>)>,
    chain_id: ChainId,
    event: StatementEvent,
) -> usize {
    let mut num_full_subscribers = 0;
    senders.retain(|(sender_chain_id, sender)| {
        if *sender_chain_id != chain_id {
            return true;
        }
        match sender.try_send(event.clone()) {
            Ok(()) => true,
            Err(async_channel::TrySendError::Full(_)) => {
                num_full_subscribers += 1;
                false
            }
            Err(async_channel::TrySendError::Closed(_)) => false,
        }
    });
    num_full_subscribers
}

/// Closes the block announces link with the given peer, if it is open, and reports the
/// disconnection to the subscribers.
fn close_block_announces_link<TPlat: PlatformRef>(
    task: &mut BackgroundTask<TPlat>,
    chain_id: ChainId,
    peer_id: &PeerId,
) {
    if !task.network.gossip_is_connected(
        chain_id,
        peer_id,
        service::GossipKind::ConsensusTransactions,
    ) {
        return;
    }

    let _closed_result = task.network.gossip_close(
        chain_id,
        peer_id,
        service::GossipKind::ConsensusTransactions,
    );
    debug_assert!(_closed_result.is_ok());

    log!(
        &task.platform,
        Debug,
        "network",
        "gossip-closed",
        chain = &task.network[chain_id].log_name,
        peer_id,
    );

    let _was_in = task.open_gossip_links.remove(&(chain_id, peer_id.clone()));
    debug_assert!(_was_in.is_some());
    task.network[chain_id].metrics.gossip_peers_connected.dec();

    // This can run while another event is already queued, hence the push to a queue.
    task.events_pending_send.push_back((
        chain_id,
        Event::Disconnected {
            peer_id: peer_id.clone(),
        },
    ));
}

/// Returns the maximum number of peers of the chain in the address book: [`MAX_PEERS_PER_CHAIN`]
/// plus the important nodes of the chain.
fn address_book_limit(
    important_nodes: &HashMap<ChainId, HashSet<PeerId, fnv::FnvBuildHasher>, fnv::FnvBuildHasher>,
    chain_id: ChainId,
) -> usize {
    MAX_PEERS_PER_CHAIN
        + important_nodes
            .get(&chain_id)
            .map_or(0, |nodes| nodes.len())
}

/// Returns true if the peer is an important node (in practice a bootnode) of the chain. Important
/// nodes are never removed from the address book to make room for discovered peers.
fn is_important_node(
    important_nodes: &HashMap<ChainId, HashSet<PeerId, fnv::FnvBuildHasher>, fnv::FnvBuildHasher>,
    chain_id: ChainId,
    peer_id: &PeerId,
) -> bool {
    important_nodes
        .get(&chain_id)
        .is_some_and(|nodes| nodes.contains(peer_id))
}

/// Removes a peer from the statement bookkeeping (V2/V3 peers, topology, steering) after the
/// statement substream that follows its block announces substream may have gone, either because
/// the block announces substream closed or because a secondary substream closed. Does nothing
/// if the statement substream is still connected or if the peer is desired as a statement link.
fn forget_following_statement_substream<TPlat: PlatformRef>(
    task: &mut BackgroundTask<TPlat>,
    chain_id: ChainId,
    peer_id: &PeerId,
) {
    if task
        .network
        .gossip_is_connected(chain_id, peer_id, service::GossipKind::Statement)
        || task
            .network
            .gossip_desired_iter(chain_id, service::GossipKind::Statement)
            .any(|p| p == peer_id)
    {
        return;
    }

    if let Some(peers) = task.v2_statement_peers.get_mut(&chain_id) {
        peers.remove(peer_id);
    }
    if let Some(peering) = &mut task.network[chain_id].statement_peering {
        peering
            .topology
            .on_substream_closed(peer_id.clone(), &task.platform.now());
        peering.steering.on_substream_closed(peer_id);
    }
}

/// Returns true if `local_best` is at most [`BOOTNODE_ROTATION_SYNC_MARGIN`] blocks behind the
/// highest of `peers_best`. Returns false if there is no peer.
fn is_near_peers_best(local_best: u64, peers_best: impl Iterator<Item = u64>) -> bool {
    peers_best
        .max()
        .is_some_and(|max| local_best.saturating_add(BOOTNODE_ROTATION_SYNC_MARGIN) >= max)
}

/// Picks a bootnode among the peers that hold an out-slot, to free its slot. Returns `None` if
/// there is no such bootnode, if fewer than two slots are held, or if a slot doesn't have an open
/// link yet. The latter makes the rotation wait until the previous replacement works.
fn pick_bootnode_to_rotate<'a>(
    slot_peers: impl Iterator<Item = &'a PeerId>,
    is_bootnode: impl Fn(&PeerId) -> bool,
    is_open: impl Fn(&PeerId) -> bool,
) -> Option<&'a PeerId> {
    let slot_peers = slot_peers.collect::<Vec<_>>();
    if slot_peers.len() < 2 || !slot_peers.iter().all(|p| is_open(p)) {
        return None;
    }
    slot_peers.into_iter().find(|p| is_bootnode(p))
}

#[cfg(test)]
mod tests {
    use super::{
        Role, StatementEvent, TopicAffinity, TopicAffinityConfig, combined_topic_affinity,
        dispatch_find_node_requests, dispatch_statement_event, is_near_peers_best,
        pick_bootnode_to_rotate, pop_p2p_if_matches, service,
    };
    use core::time::Duration;
    use rand_chacha::rand_core::SeedableRng as _;
    use smoldot::libp2p::{multiaddr::Multiaddr, peer_id::PeerId};

    const AFFINITY_CONFIG: TopicAffinityConfig = TopicAffinityConfig {
        bloom_seed: 0x5EED_5EED_5EED_5EED_5EED_5EED_5EED_5EED,
        false_positive_rate: 0.01,
    };

    fn rotation_peers() -> [PeerId; 3] {
        [1u8, 2, 3].map(|n| {
            PeerId::from_public_key(&smoldot::libp2p::peer_id::PublicKey::Ed25519([n; 32]))
        })
    }

    #[test]
    fn rotate_picks_bootnode_when_another_link_is_open() {
        let [boot, other, _] = rotation_peers();
        let picked = pick_bootnode_to_rotate([&boot, &other].into_iter(), |p| *p == boot, |_| true);
        assert_eq!(picked, Some(&boot));
    }

    #[test]
    fn rotate_keeps_last_open_link() {
        let [boot, other, _] = rotation_peers();
        let picked =
            pick_bootnode_to_rotate([&boot, &other].into_iter(), |p| *p == boot, |p| *p == boot);
        assert_eq!(picked, None);
    }

    #[test]
    fn near_peers_best() {
        assert!(!is_near_peers_best(100, [].into_iter()));
        assert!(is_near_peers_best(100, [90, 104].into_iter()));
        assert!(!is_near_peers_best(100, [90, 105].into_iter()));
        assert!(is_near_peers_best(110, [100].into_iter()));
    }

    #[test]
    fn rotate_waits_for_pending_slot() {
        let [boot, other, pending] = rotation_peers();
        let picked = pick_bootnode_to_rotate(
            [&boot, &other, &pending].into_iter(),
            |p| *p == boot,
            |p| *p != pending,
        );
        assert_eq!(picked, None);
    }

    #[test]
    fn rotate_works_when_all_slots_are_bootnodes() {
        let [a, b, _] = rotation_peers();
        let picked = pick_bootnode_to_rotate([&a, &b].into_iter(), |_| true, |_| true);
        assert_eq!(picked, Some(&a));
    }

    #[test]
    fn rotate_nothing_without_bootnode_slot() {
        let [a, b, c] = rotation_peers();
        let picked = pick_bootnode_to_rotate([&a, &b].into_iter(), |p| *p == c, |_| true);
        assert_eq!(picked, None);
    }

    #[test]
    fn combined_topic_affinity_no_subscriber() {
        let (filter, topics) = combined_topic_affinity([].iter(), &AFFINITY_CONFIG);

        // Empty subscription set: no topics are ever in the filter.
        assert!(!filter.contains(&[1u8; 32]));
        assert!(topics.is_empty());
    }

    #[test]
    fn combined_topic_affinity_all_matches_everything() {
        let affinities = [TopicAffinity::Topics(vec![[1u8; 32]]), TopicAffinity::All];
        let (filter, topics) = combined_topic_affinity(affinities.iter(), &AFFINITY_CONFIG);

        // `TopicAffinity::All` returns the broadcast `match_all` filter: every topic matches,
        // and there is no topic to pick peers for.
        assert!(topics.is_empty());
        assert!(filter.contains(&[1u8; 32]));
        assert!(filter.contains(&[99u8; 32]));
        let t = [7u8; 32];
        assert!(filter.matches_statement(&[&t]));
    }

    // Two handles of the same chain subscribe to overlapping topics. The filter must hold both
    // topics, and only the topic of the first handle once the second one unsubscribes.
    #[test]
    fn combined_topic_affinity_covers_every_subscriber() {
        let t1 = [1u8; 32];
        let t2 = [2u8; 32];
        let mut affinities = vec![
            TopicAffinity::Topics(vec![t2]),
            TopicAffinity::Topics(vec![t1, t2]),
        ];

        let (filter, topics) = combined_topic_affinity(affinities.iter(), &AFFINITY_CONFIG);
        assert!(filter.contains(&t1));
        assert!(filter.contains(&t2));
        assert_eq!(topics, vec![t1, t2]);

        affinities.pop();
        let (filter, topics) = combined_topic_affinity(affinities.iter(), &AFFINITY_CONFIG);
        assert!(!filter.contains(&t1));
        assert!(filter.contains(&t2));
        assert_eq!(topics, vec![t2]);
    }

    // Two distinct, valid PeerIds. The first is reused from existing smoldot tests in
    // `lib/src/libp2p/multiaddr.rs:629`; the second is the bootnode peer-id observed in the
    // test environment that motivated this change.
    const PEER_A: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    const PEER_B: &str = "12D3KooWQk1yQtG1YugyKjiQf6KNk8VjGGAT5xy1FWcnRKN4yXYJ";

    fn peer(s: &str) -> PeerId {
        PeerId::from_bytes(bs58::decode(s).into_vec().unwrap()).unwrap()
    }

    #[test]
    fn no_suffix_passes_through_unchanged() {
        let mut addr: Multiaddr = "/ip4/127.0.0.1/tcp/30333/ws".parse().unwrap();
        let before = addr.clone();
        assert!(pop_p2p_if_matches(&mut addr, &peer(PEER_A)));
        assert_eq!(addr, before);
    }

    #[test]
    fn matching_suffix_is_stripped() {
        let mut addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/30333/ws/p2p/{PEER_A}")
            .parse()
            .unwrap();
        assert!(pop_p2p_if_matches(&mut addr, &peer(PEER_A)));
        let expected: Multiaddr = "/ip4/127.0.0.1/tcp/30333/ws".parse().unwrap();
        assert_eq!(addr, expected);
    }

    #[test]
    fn mismatched_suffix_rejects_and_keeps_addr() {
        let original: Multiaddr = format!("/ip4/127.0.0.1/tcp/30333/ws/p2p/{PEER_A}")
            .parse()
            .unwrap();
        let mut addr = original.clone();
        assert!(!pop_p2p_if_matches(&mut addr, &peer(PEER_B)));
        assert_eq!(addr, original);
    }

    fn empty_network() -> (service::ChainNetwork<(), (), Duration>, service::ChainId) {
        let mut network = service::ChainNetwork::new(service::Config {
            connections_capacity: 8,
            chains_capacity: 1,
            randomness_seed: [0; 32],
            handshake_timeout: Duration::from_secs(10),
        });
        let chain_id = network
            .add_chain(service::ChainConfig {
                user_data: (),
                genesis_hash: [0; 32],
                fork_id: None,
                block_number_bytes: 4,
                grandpa_protocol_config: None,
                allow_inbound_block_requests: false,
                best_hash: [0; 32],
                best_number: 0,
                role: Role::Light,
                enable_statement_protocol: false,
            })
            .unwrap();
        (network, chain_id)
    }

    #[test]
    fn statement_event_removes_full_and_closed_subscribers() {
        let (mut network, chain_id) = empty_network();
        let other_chain_id = network
            .add_chain(service::ChainConfig {
                user_data: (),
                genesis_hash: [1; 32],
                fork_id: None,
                block_number_bytes: 4,
                grandpa_protocol_config: None,
                allow_inbound_block_requests: false,
                best_hash: [1; 32],
                best_number: 0,
                role: Role::Light,
                enable_statement_protocol: false,
            })
            .unwrap();
        let event = StatementEvent::StatementsNotification {
            peer_id: peer(PEER_A),
            statements: Vec::new(),
        };

        let (full_tx, full_rx) = async_channel::bounded(1);
        let (free_tx, free_rx) = async_channel::bounded(1);
        let (closed_tx, closed_rx) = async_channel::bounded(1);
        drop(closed_rx);
        let (other_chain_tx, other_chain_rx) = async_channel::bounded(1);
        let mut senders = vec![
            (chain_id, full_tx),
            (chain_id, closed_tx),
            (chain_id, free_tx),
            (other_chain_id, other_chain_tx),
        ];

        assert_eq!(
            dispatch_statement_event(&mut senders, chain_id, event.clone()),
            0
        );
        assert_eq!(senders.len(), 3);
        free_rx.try_recv().unwrap();

        // The first subscriber never read its event. It keeps that event and loses its channel,
        // and only the second subscriber gets the next event.
        assert_eq!(dispatch_statement_event(&mut senders, chain_id, event), 1);
        assert_eq!(senders.len(), 2);
        full_rx.try_recv().unwrap();
        assert!(matches!(
            full_rx.try_recv(),
            Err(async_channel::TryRecvError::Closed)
        ));
        assert_eq!(free_rx.len(), 1);
        assert!(other_chain_rx.is_empty());
    }

    // With no connections every candidate returns `NoConnection`, so all are skipped and no
    // request is started. The dispatch loop must not treat that as unreachable.
    #[test]
    fn dispatch_skips_unreachable_candidates() {
        let (mut network, chain_id) = empty_network();
        let mut randomness = rand_chacha::ChaCha20Rng::from_seed([7; 32]);

        let candidates = [peer(PEER_A), peer(PEER_B)];
        let started =
            dispatch_find_node_requests(&mut network, &mut randomness, chain_id, &candidates, 3);

        assert!(started.is_empty());
    }
}
