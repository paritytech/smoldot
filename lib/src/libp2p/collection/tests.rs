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

#![cfg(test)]

use super::{
    Config, ConnectionId, Event, HandshakeError, InboundTy, MultiStreamConnectionTask,
    MultiStreamHandshakeKind, Network, NotificationsOutErr, RequestTimeout, ShutdownCause,
    SingleStreamConnectionTask, SingleStreamHandshakeKind, SubstreamFate, SubstreamId,
};
use crate::libp2p::{
    connection::{established, noise::NoiseKey},
    read_write::{IncomingBytesTakeLeb128Error, ReadWrite},
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::{cmp, iter, mem, time::Duration};

/// Maximum size of the byte pipe between the two connection tasks.
const BUF: usize = 65536;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Alice,
    Bob,
}

/// A single node: a coordinator (`Network`) plus its one connection task.
struct Node {
    network: Network<(), Duration>,
    task: Option<SingleStreamConnectionTask<Duration>>,
    conn_id: ConnectionId,
}

/// Two nodes (Alice, initiator; Bob, responder) connected by an encrypted byte pipe. Bytes
/// written by Alice's connection task are read by Bob's and vice versa.
struct Harness {
    alice: Node,
    bob: Node,
    /// Bytes written by Alice, waiting to be read by Bob.
    a2b: Vec<u8>,
    /// Bytes written by Bob, waiting to be read by Alice.
    b2a: Vec<u8>,
    now: Duration,
    /// Last `wake_up_after` requested by each side's connection task.
    wake_a: Option<Duration>,
    wake_b: Option<Duration>,
}

fn make_node(is_initiator: bool, noise_key: &NoiseKey, seed: [u8; 32]) -> Node {
    let mut network = Network::<(), Duration>::new(Config {
        randomness_seed: seed,
        capacity: 1,
        max_inbound_substreams: 64,
        max_protocol_name_len: 256,
        handshake_timeout: Duration::from_secs(10),
        ping_protocol: "/ping/1.0.0".to_string(),
    });

    let (conn_id, task) = network.insert_single_stream(
        Duration::ZERO,
        SingleStreamHandshakeKind::MultistreamSelectNoiseYamux {
            is_initiator,
            noise_key,
        },
        16,
        (),
    );

    Node {
        network,
        task: Some(task),
        conn_id,
    }
}

impl Harness {
    fn new() -> Self {
        let alice_key = NoiseKey::new(&[1; 32], &[2; 32]);
        let bob_key = NoiseKey::new(&[3; 32], &[4; 32]);
        Harness {
            alice: make_node(true, &alice_key, [7; 32]),
            bob: make_node(false, &bob_key, [9; 32]),
            a2b: Vec::new(),
            b2a: Vec::new(),
            now: Duration::ZERO,
            wake_a: None,
            wake_b: None,
        }
    }

    fn pass_time(&mut self, amount: Duration) {
        self.now += amount;
    }

    /// Delivers all pending coordinator-to-connection messages for the given side.
    fn deliver_coord_to_conn(&mut self, side: Side) -> bool {
        let mut progress = false;
        loop {
            let node = match side {
                Side::Alice => &mut self.alice,
                Side::Bob => &mut self.bob,
            };
            let Some((_cid, msg)) = node.network.pull_message_to_connection() else {
                break;
            };
            if let Some(task) = node.task.as_mut() {
                task.inject_coordinator_message(&self.now, msg);
            }
            progress = true;
        }
        progress
    }

    /// Pulls all connection-to-coordinator messages for the given side and injects them into its
    /// coordinator. Does not call `next_event`.
    fn drain_conn_to_coord(&mut self, side: Side) -> bool {
        let mut progress = false;
        loop {
            let node = match side {
                Side::Alice => &mut self.alice,
                Side::Bob => &mut self.bob,
            };
            let Some(task) = node.task.take() else {
                break;
            };
            let (task_back, msg) = task.pull_message_to_coordinator();
            node.task = task_back;
            match msg {
                Some(m) => {
                    node.network.inject_connection_message(node.conn_id, m);
                    progress = true;
                }
                None => break,
            }
            if node.task.is_none() {
                break;
            }
        }
        progress
    }

    fn read_write_alice(&mut self) -> bool {
        let Some(task) = self.alice.task.as_mut() else {
            return false;
        };
        let out_len_before = self.a2b.len();
        let mut rw = ReadWrite {
            now: self.now,
            incoming_buffer: mem::take(&mut self.b2a),
            expected_incoming_bytes: Some(0),
            read_bytes: 0,
            write_bytes_queued: self.a2b.len(),
            write_bytes_queueable: Some(BUF - self.a2b.len()),
            write_buffers: vec![mem::take(&mut self.a2b)],
            wake_up_after: self.wake_a,
        };
        task.read_write(&mut rw);
        let read = rw.read_bytes;
        self.wake_a = rw.wake_up_after;
        self.b2a = rw.incoming_buffer;
        self.a2b = rw.write_buffers.drain(..).flatten().collect();
        read != 0 || self.a2b.len() != out_len_before
    }

    fn read_write_bob(&mut self) -> bool {
        let Some(task) = self.bob.task.as_mut() else {
            return false;
        };
        let out_len_before = self.b2a.len();
        let mut rw = ReadWrite {
            now: self.now,
            incoming_buffer: mem::take(&mut self.a2b),
            expected_incoming_bytes: Some(0),
            read_bytes: 0,
            write_bytes_queued: self.b2a.len(),
            write_bytes_queueable: Some(BUF - self.b2a.len()),
            write_buffers: vec![mem::take(&mut self.b2a)],
            wake_up_after: self.wake_b,
        };
        task.read_write(&mut rw);
        let read = rw.read_bytes;
        self.wake_b = rw.wake_up_after;
        self.a2b = rw.incoming_buffer;
        self.b2a = rw.write_buffers.drain(..).flatten().collect();
        read != 0 || self.b2a.len() != out_len_before
    }

    /// Runs the system until nothing more happens. The `deliver_*` flags control whether pending
    /// coordinator-to-connection messages are delivered to each side; holding them back is what
    /// lets a test keep a message "in flight". Returns every event produced along the way.
    ///
    /// When neither side can make byte progress but a connection task has asked to be woken up
    /// (`wake_up_after`, e.g. a substream that wants to be re-polled), time is advanced to that
    /// instant, mirroring the driver loop in `established::tests`. Advancing is bounded so that
    /// idle-but-alive connections (which keep asking to be woken for pings) don't loop forever.
    fn pump(&mut self, deliver_alice: bool, deliver_bob: bool) -> Vec<(Side, Event<()>)> {
        let mut events = Vec::new();
        let ceiling = self.now + Duration::from_millis(100);
        // Number of consecutive time-advances that produced no progress. A connection task that
        // is idle-but-alive keeps asking to be re-polled "as soon as possible"; once a handful of
        // such advances change nothing, there is genuinely nothing left to do.
        let mut idle_advances = 0u32;
        loop {
            let mut progress = false;
            if deliver_alice {
                progress |= self.deliver_coord_to_conn(Side::Alice);
            }
            if deliver_bob {
                progress |= self.deliver_coord_to_conn(Side::Bob);
            }
            progress |= self.read_write_alice();
            progress |= self.read_write_bob();
            progress |= self.drain_conn_to_coord(Side::Alice);
            progress |= self.drain_conn_to_coord(Side::Bob);
            while let Some(e) = self.alice.network.next_event() {
                events.push((Side::Alice, e));
                progress = true;
            }
            while let Some(e) = self.bob.network.next_event() {
                events.push((Side::Bob, e));
                progress = true;
            }
            if progress {
                idle_advances = 0;
                continue;
            }

            // Stalled. Advance time to the earliest requested wake-up, so that connection tasks
            // that requested an immediate re-poll (`wake_up_asap`) can make progress. Give up once
            // we'd cross the ceiling (keeps future ping timers from looping forever) or once a
            // handful of advances in a row have changed nothing (idle-but-alive spinning).
            let next_wake = [self.wake_a, self.wake_b].into_iter().flatten().min();
            match next_wake {
                Some(w)
                    if idle_advances < 100
                        && cmp::max(self.now, w) + Duration::from_nanos(1) <= ceiling =>
                {
                    self.now = cmp::max(self.now, w) + Duration::from_nanos(1);
                    idle_advances += 1;
                }
                _ => break,
            }
        }
        events
    }
}

/// Reproduces issue #3304: a duplicate `RejectInNotifications` produced when the coordinator's
/// reject crosses a remote-initiated death of the inbound notifications substream.
///
/// Real-world sequence encoded here:
///  1. Bob opens an outbound notifications substream to Alice.
///  2. Alice negotiates it and reports `NotificationsInOpen` (substream in `NotificationsInWait`).
///  3. Alice's API rejects it, but the reject message is *not yet* delivered to Alice's task.
///  4. Bob's open handshake times out, so Bob resets the substream. Alice processes the reset,
///     removes the substream from its yamux, and reports `NotificationsInOpenCancel` (pushing one
///     ack entry into `notifications_in_close_acknowledgments`).
///  5. The held-back reject (msg #1) is delivered and consumes that single ack entry.
///  6. The coordinator processes the `NotificationsInOpenCancel`, finds its records already gone
///     (removed in step 3), and re-sends a second `RejectInNotifications` (msg #2).
///  7. Msg #2 finds the ack queue empty and calls `reject_in_notifications_substream` on a
///     substream that no longer exists in yamux, which panicked before the fix.
#[test]
fn reject_in_notifications_double_send_after_remote_reset() {
    let mut harness = Harness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );

    // Bob opens an outbound notifications substream. Its open handshake times out after 1s.
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(1),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice => {
                assert_eq!(protocol_name, "/test-notif/1.0.0");
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    let s: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Step 3: Alice rejects the substream. The reject message is now queued in Alice's coordinator
    // but is deliberately NOT delivered to Alice's connection task yet.
    harness.alice.network.reject_in_notifications(s);

    // Step 4: advance past Bob's 1s open-handshake timeout (but before the hardcoded first ping at
    // 2s) and let Bob reset the substream. Alice processes the reset and produces the outgoing
    // NotificationsInOpenCancel. Crucially, Alice's coordinator->connection messages (the held-back
    // reject #1) are NOT delivered during this phase.
    harness.pass_time(Duration::from_millis(1500));
    let events_reset = harness.pump(false, true);

    // Bob observes the failure of the substream he opened, since he reset it on timeout.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    // Steps 5-7: now deliver Alice's coordinator messages in order: reject #1 consumes the single
    // ack entry, then the re-sent reject #2 hits the already-removed substream.
    // Without the fix, this panics in `reject_in_notifications_substream` via yamux index_mut.
    let events_final = harness.pump(true, true);

    // The duplicate reject must be a silent no-op: the connection survives the crossing on both
    // sides rather than being torn down.
    assert!(
        !events_reset
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );
}

/// Same crossing as [`reject_in_notifications_double_send_after_remote_reset`], but with the
/// accept + close pair of messages instead of a duplicate reject.
///
/// Sequence:
///  1. Bob opens an outbound notifications substream to Alice.
///  2. Alice negotiates it and reports `NotificationsInOpen` (substream in `NotificationsInWait`).
///  3. Alice's API accepts the substream, then immediately requests its closing. Both the
///     `AcceptInNotifications` and `CloseInNotifications` messages are queued in Alice's
///     coordinator but *not yet* delivered to Alice's task.
///  4. Bob's open handshake times out, so Bob resets the substream. Alice processes the reset,
///     removes the substream from its yamux, and reports `NotificationsInOpenCancel` (pushing one
///     ack entry into `notifications_in_close_acknowledgments`).
///  5. The coordinator reinterprets the cancel as `NotificationsInClose` (state was
///     `RequestedClosing`) and sends no further message: two messages are in flight for a single
///     ack entry.
///  6. The held-back accept (msg #1) is delivered and consumes that single ack entry.
///  7. The held-back close (msg #2) finds the ack queue empty and calls
///     `close_in_notifications_substream` on a substream that no longer exists in yamux, which
///     panics.
#[test]
fn close_in_notifications_crossing_remote_reset() {
    let mut harness = Harness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );

    // Bob opens an outbound notifications substream. Its open handshake times out after 1s.
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(1),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice => {
                assert_eq!(protocol_name, "/test-notif/1.0.0");
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    let s: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Step 3: Alice accepts the substream and immediately requests its closing. Both messages are
    // now queued in Alice's coordinator but deliberately NOT delivered to Alice's task yet.
    harness
        .alice
        .network
        .accept_in_notifications(s, b"hi".to_vec(), 1024);
    harness
        .alice
        .network
        .start_close_in_notifications(s, Duration::from_secs(5));

    // Step 4: advance past Bob's 1s open-handshake timeout (but before the hardcoded first ping at
    // 2s) and let Bob reset the substream. Alice processes the reset and produces the outgoing
    // NotificationsInOpenCancel. Crucially, Alice's coordinator->connection messages (the held-back
    // accept and close) are NOT delivered during this phase.
    harness.pass_time(Duration::from_millis(1500));
    let events_reset = harness.pump(false, true);

    // Bob observes the failure of the substream he opened, since he reset it on timeout.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    // Step 5: the coordinator reinterprets the cancel as a NotificationsInClose event, since the
    // substream was already accepted.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Alice
        && matches!(
            ev,
            Event::NotificationsInClose { substream_id, .. } if *substream_id == s
        )));

    // Steps 6-7: now deliver Alice's coordinator messages in order: the accept consumes the single
    // ack entry, then the close hits the already-removed substream.
    // Without a guard, this panics in `close_in_notifications_substream`.
    let events_final = harness.pump(true, true);

    // The stale close must be a silent no-op: the connection survives the crossing on both sides
    // rather than being torn down.
    assert!(
        !events_reset
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );
}

/// A remote handshake whose length prefix exceeds the limit fails the outbound notifications
/// substream with a [`NotificationsOutErr`] and leaves the connection alive. The substream used
/// to report it as a request-response `Response`, which the coordinator has no record of.
#[test]
fn out_notifications_oversized_handshake_fails_cleanly() {
    let mut harness = Harness::new();
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );

    // Alice accepts a remote handshake of at most 32 bytes.
    let alice_sub = harness.alice.network.open_out_notifications(
        harness.alice.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(1),
        b"hello".to_vec(),
        32,
    );

    let events = harness.pump(true, true);
    let bob_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated { substream_id, .. } if *side == Side::Bob => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Bob should report InboundNegotiated");
    harness.bob.network.accept_inbound(
        bob_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    let events = harness.pump(true, true);
    let bob_sub = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Bob => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Bob should report NotificationsInOpen");

    // Bob answers with a 33-byte handshake.
    harness
        .bob
        .network
        .accept_in_notifications(bob_sub, vec![0; 33], 1024);

    let events = harness.pump(true, true);
    assert!(events.iter().any(|(side, ev)| *side == Side::Alice
        && matches!(
            ev,
            Event::NotificationsOutResult {
                substream_id,
                result: Err(NotificationsOutErr::Substream(
                    established::NotificationsOutErr::HandshakeRecvError(
                        IncomingBytesTakeLeb128Error::TooLarge
                    )
                )),
            } if *substream_id == alice_sub
        )));
    assert!(
        !events
            .iter()
            .any(|(_, ev)| matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }))
    );
}

/// A single node of the multi-stream (WebRTC-like) harness: a coordinator plus its one
/// multi-stream connection task.
struct MultiNode {
    network: Network<(), Duration>,
    task: Option<MultiStreamConnectionTask<Duration, u32>>,
    conn_id: ConnectionId,
}

/// A simulated WebRTC data channel: one byte buffer per direction, plus whether each side's
/// endpoint is still alive.
struct MultiChannel {
    /// Bytes written by Alice on this channel, waiting to be read by Bob.
    a2b: Vec<u8>,
    /// Bytes written by Bob on this channel, waiting to be read by Alice.
    b2a: Vec<u8>,
    alice_open: bool,
    bob_open: bool,
}

/// Two nodes connected by simulated WebRTC data channels. Contrary to the single-stream
/// [`Harness`], there is no single byte pipe: each substream is its own pair of byte buffers, and
/// the harness plays the role of the platform (opening channels on demand and propagating
/// resets).
struct MultiHarness {
    alice: MultiNode,
    bob: MultiNode,
    channels: BTreeMap<u32, MultiChannel>,
    next_channel_id: u32,
    now: Duration,
    wake_a: Option<Duration>,
    wake_b: Option<Duration>,
}

fn make_multi_node(
    is_initiator: bool,
    noise_key: &NoiseKey,
    seed: [u8; 32],
    local_tls_certificate_multihash: Vec<u8>,
    remote_tls_certificate_multihash: Vec<u8>,
) -> MultiNode {
    let mut network = Network::<(), Duration>::new(Config {
        randomness_seed: seed,
        capacity: 1,
        max_inbound_substreams: 64,
        max_protocol_name_len: 256,
        handshake_timeout: Duration::from_secs(10),
        ping_protocol: "/ping/1.0.0".to_string(),
    });

    let (conn_id, task) = network.insert_multi_stream(
        Duration::ZERO,
        MultiStreamHandshakeKind::WebRtc {
            is_initiator,
            noise_key,
            local_tls_certificate_multihash,
            remote_tls_certificate_multihash,
        },
        16,
        (),
    );

    MultiNode {
        network,
        task: Some(task),
        conn_id,
    }
}

impl MultiHarness {
    fn new() -> Self {
        let alice_key = NoiseKey::new(&[1; 32], &[2; 32]);
        let bob_key = NoiseKey::new(&[3; 32], &[4; 32]);
        // The TLS certificate fingerprints only feed the Noise prologue; any value works as long
        // as both sides agree on the pair. SHA-256 multihash format (0x12 0x20 + 32 bytes).
        let fp_alice = [&[0x12u8, 0x20][..], &[0xaa; 32][..]].concat();
        let fp_bob = [&[0x12u8, 0x20][..], &[0xbb; 32][..]].concat();

        let mut harness = MultiHarness {
            alice: make_multi_node(true, &alice_key, [7; 32], fp_alice.clone(), fp_bob.clone()),
            bob: make_multi_node(false, &bob_key, [9; 32], fp_bob, fp_alice),
            channels: BTreeMap::new(),
            next_channel_id: 0,
            now: Duration::ZERO,
            wake_a: None,
            wake_b: None,
        };

        // The Noise handshake runs over the substream that a side has itself opened (see
        // `opened_substream` in `collection/multi_stream.rs`). For the two state machines to talk
        // to each other, the harness registers one shared channel as locally-opened on both
        // sides, mimicking the negotiated handshake data channel of a real WebRTC connection.
        let id = harness.alloc_channel();
        harness.alice.task.as_mut().unwrap().add_substream(id, true);
        harness.bob.task.as_mut().unwrap().add_substream(id, true);

        harness
    }

    fn alloc_channel(&mut self) -> u32 {
        let id = self.next_channel_id;
        self.next_channel_id += 1;
        self.channels.insert(
            id,
            MultiChannel {
                a2b: Vec::new(),
                b2a: Vec::new(),
                alice_open: true,
                bob_open: true,
            },
        );
        id
    }

    /// Simulates the abrupt death of a data channel, e.g. the remote closing the
    /// `RTCDataChannel`: the platform on both sides observes the closure and notifies its state
    /// machine.
    fn kill_channel(&mut self, chan_id: u32) {
        assert!(self.channels.remove(&chan_id).is_some());
        if let Some(task) = self.alice.task.as_mut() {
            task.reset_substream(&chan_id);
        }
        if let Some(task) = self.bob.task.as_mut() {
            task.reset_substream(&chan_id);
        }
    }

    /// Delivers all pending coordinator-to-connection messages for the given side.
    fn deliver_coord_to_conn(&mut self, side: Side) -> bool {
        let mut progress = false;
        loop {
            let node = match side {
                Side::Alice => &mut self.alice,
                Side::Bob => &mut self.bob,
            };
            let Some((_cid, msg)) = node.network.pull_message_to_connection() else {
                break;
            };
            if let Some(task) = node.task.as_mut() {
                task.inject_coordinator_message(&self.now, msg);
            }
            progress = true;
        }
        progress
    }

    /// Pulls all connection-to-coordinator messages for the given side and injects them into its
    /// coordinator. Does not call `next_event`.
    fn drain_conn_to_coord(&mut self, side: Side) -> bool {
        let mut progress = false;
        loop {
            let node = match side {
                Side::Alice => &mut self.alice,
                Side::Bob => &mut self.bob,
            };
            let Some(task) = node.task.take() else {
                break;
            };
            let (task_back, msg) = task.pull_message_to_coordinator();
            node.task = task_back;
            match msg {
                Some(m) => {
                    node.network.inject_connection_message(node.conn_id, m);
                    progress = true;
                }
                None => break,
            }
            if node.task.is_none() {
                break;
            }
        }
        progress
    }

    /// Opens new channels for every outbound substream that either state machine desires,
    /// mirroring the platform opening WebRTC data channels on demand.
    fn open_desired_substreams(&mut self) -> bool {
        let mut progress = false;
        for side in [Side::Alice, Side::Bob] {
            loop {
                let (node, peer) = match side {
                    Side::Alice => (&mut self.alice, &mut self.bob),
                    Side::Bob => (&mut self.bob, &mut self.alice),
                };
                let (Some(task), Some(peer_task)) = (node.task.as_mut(), peer.task.as_mut()) else {
                    break;
                };
                if task.desired_outbound_substreams() == 0 {
                    break;
                }
                let id = self.next_channel_id;
                self.next_channel_id += 1;
                task.add_substream(id, true);
                peer_task.add_substream(id, false);
                self.channels.insert(
                    id,
                    MultiChannel {
                        a2b: Vec::new(),
                        b2a: Vec::new(),
                        alice_open: true,
                        bob_open: true,
                    },
                );
                progress = true;
            }
        }
        progress
    }

    /// Reads/writes one side's endpoint of one channel.
    fn channel_read_write(&mut self, side: Side, chan_id: u32) -> bool {
        let (node, wake) = match side {
            Side::Alice => (&mut self.alice, &mut self.wake_a),
            Side::Bob => (&mut self.bob, &mut self.wake_b),
        };
        let Some(task) = node.task.as_mut() else {
            return false;
        };
        let Some(chan) = self.channels.get_mut(&chan_id) else {
            return false;
        };
        let (open, incoming_buf, outgoing_buf) = match side {
            Side::Alice => (&mut chan.alice_open, &mut chan.b2a, &mut chan.a2b),
            Side::Bob => (&mut chan.bob_open, &mut chan.a2b, &mut chan.b2a),
        };
        if !*open {
            return false;
        }

        let out_len_before = outgoing_buf.len();
        let mut rw = ReadWrite {
            now: self.now,
            incoming_buffer: mem::take(incoming_buf),
            expected_incoming_bytes: Some(0),
            read_bytes: 0,
            write_bytes_queued: outgoing_buf.len(),
            write_bytes_queueable: Some(BUF - outgoing_buf.len()),
            write_buffers: vec![mem::take(outgoing_buf)],
            wake_up_after: *wake,
        };
        let fate = task.substream_read_write(&chan_id, &mut rw);
        let read = rw.read_bytes;
        *wake = rw.wake_up_after;
        *incoming_buf = rw.incoming_buffer;
        *outgoing_buf = rw.write_buffers.drain(..).flatten().collect();

        let mut progress = read != 0 || outgoing_buf.len() != out_len_before;
        if matches!(fate, SubstreamFate::Reset) {
            *open = false;
            progress = true;
        }
        progress
    }

    /// Propagates channel resets to the surviving side, mimicking the remote observing the death
    /// of a WebRTC data channel. The reset is only delivered once the survivor has consumed all
    /// the bytes that were in flight (e.g. the final Noise handshake message).
    fn propagate_resets(&mut self) -> bool {
        let mut progress = false;
        let mut to_remove = Vec::new();
        for (&id, chan) in self.channels.iter_mut() {
            match (chan.alice_open, chan.bob_open) {
                (false, false) => to_remove.push(id),
                (false, true) if chan.a2b.is_empty() => {
                    if let Some(task) = self.bob.task.as_mut() {
                        task.reset_substream(&id);
                    }
                    chan.bob_open = false;
                    to_remove.push(id);
                    progress = true;
                }
                (true, false) if chan.b2a.is_empty() => {
                    if let Some(task) = self.alice.task.as_mut() {
                        task.reset_substream(&id);
                    }
                    chan.alice_open = false;
                    to_remove.push(id);
                    progress = true;
                }
                _ => {}
            }
        }
        for id in to_remove {
            self.channels.remove(&id);
        }
        progress
    }

    /// Same as [`Harness::pump`], for the multi-stream harness.
    fn pump(&mut self, deliver_alice: bool, deliver_bob: bool) -> Vec<(Side, Event<()>)> {
        let mut events = Vec::new();
        let ceiling = self.now + Duration::from_millis(100);
        let mut idle_advances = 0u32;
        loop {
            let mut progress = false;
            if deliver_alice {
                progress |= self.deliver_coord_to_conn(Side::Alice);
            }
            if deliver_bob {
                progress |= self.deliver_coord_to_conn(Side::Bob);
            }
            progress |= self.open_desired_substreams();
            let chan_ids: Vec<u32> = self.channels.keys().copied().collect();
            for id in chan_ids {
                progress |= self.channel_read_write(Side::Alice, id);
                progress |= self.channel_read_write(Side::Bob, id);
            }
            progress |= self.propagate_resets();
            progress |= self.drain_conn_to_coord(Side::Alice);
            progress |= self.drain_conn_to_coord(Side::Bob);
            while let Some(e) = self.alice.network.next_event() {
                events.push((Side::Alice, e));
                progress = true;
            }
            while let Some(e) = self.bob.network.next_event() {
                events.push((Side::Bob, e));
                progress = true;
            }
            if progress {
                idle_advances = 0;
                continue;
            }

            let next_wake = [self.wake_a, self.wake_b].into_iter().flatten().min();
            match next_wake {
                Some(w)
                    if idle_advances < 100
                        && cmp::max(self.now, w) + Duration::from_nanos(1) <= ceiling =>
                {
                    self.now = cmp::max(self.now, w) + Duration::from_nanos(1);
                    idle_advances += 1;
                }
                _ => break,
            }
        }
        events
    }
}

/// Contrary to yamux connections, multi-stream connections open their ping substream eagerly,
/// and the inbound side surfaces its negotiation to the API like any other protocol.
fn accept_ping_inbounds(harness: &mut MultiHarness, events: &[(Side, Event<()>)]) {
    for (side, ev) in events {
        if let Event::InboundNegotiated {
            substream_id,
            protocol_name,
            ..
        } = ev
        {
            if protocol_name == "/ping/1.0.0" {
                let node = match side {
                    Side::Alice => &mut harness.alice,
                    Side::Bob => &mut harness.bob,
                };
                node.network.accept_inbound(*substream_id, InboundTy::Ping);
            }
        }
    }
}

/// Multi-stream (WebRTC) variant of
/// [`reject_in_notifications_double_send_after_remote_reset`]: the same coordinator crossing, but
/// the duplicate reject must hit `established::MultiStream::reject_in_notifications_substream`
/// after the substream has been removed from its maps by the reset.
///
/// Contrary to yamux, a remote-initiated substream death is not carried by the connection's byte
/// stream: it materializes as the platform observing the closure of the data channel and calling
/// `reset_substream`. A graceful `FIN` from the remote would reach the same
/// `NotificationsInOpenCancel`, as over yamux, since the WebRTC framing parses flag-only frames
/// in every state, even while an unaccepted notifications substream back-pressures its channel.
/// This test exercises the abrupt death.
#[test]
fn multi_stream_reject_in_notifications_double_send_after_remote_reset() {
    let mut harness = MultiHarness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens an outbound notifications substream. The data channel that will carry it is the
    // next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let s: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Alice rejects the substream. The reject message is now queued in Alice's coordinator but is
    // deliberately NOT delivered to Alice's connection task yet.
    harness.alice.network.reject_in_notifications(s);

    // The data channel carrying the substream abruptly dies (in the real world: the remote closes
    // or resets the `RTCDataChannel`). Alice's state machine removes the substream from its maps
    // and produces the outgoing NotificationsInOpenCancel. The held-back reject #1 is NOT
    // delivered during this phase.
    harness.kill_channel(notif_channel);
    let events_reset = harness.pump(false, true);

    // Bob observes the failure of the substream he opened, since its channel was killed.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    // Deliver Alice's coordinator messages in order: reject #1 consumes the single ack entry,
    // then the re-sent reject #2 hits the already-removed substream. Without the fix, this panics
    // in `MultiStream::reject_in_notifications_substream` when unwrapping the map lookup.
    let events_final = harness.pump(true, true);

    // The duplicate reject must be a silent no-op: the connection survives the crossing on both
    // sides rather than being torn down.
    assert!(
        !events_reset
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );
}

/// Same crossing as [`close_in_notifications_crossing_remote_reset`], on a multi-stream
/// connection: the accept + close pair of messages is in flight while the remote resets the
/// substream, so the single ack entry is consumed by the accept and the close hits a substream
/// that no longer exists in the state machine.
#[test]
fn multi_stream_close_in_notifications_crossing_remote_reset() {
    let mut harness = MultiHarness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens an outbound notifications substream. The data channel that will carry it is the
    // next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let s: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Alice accepts the substream and immediately requests its closing. Both messages are now
    // queued in Alice's coordinator but deliberately NOT delivered to Alice's task yet.
    harness
        .alice
        .network
        .accept_in_notifications(s, b"hi".to_vec(), 1024);
    harness
        .alice
        .network
        .start_close_in_notifications(s, Duration::from_secs(5));

    // The data channel carrying the substream abruptly dies. Alice's state machine removes the
    // substream from its maps and produces the outgoing NotificationsInOpenCancel. The held-back
    // accept and close are NOT delivered during this phase.
    harness.kill_channel(notif_channel);
    let events_reset = harness.pump(false, true);

    // Bob observes the failure of the substream he opened, since its channel was killed.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    // The coordinator reinterprets the cancel as a NotificationsInClose event, since the substream
    // was already accepted.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Alice
        && matches!(
            ev,
            Event::NotificationsInClose { substream_id, .. } if *substream_id == s
        )));

    // Deliver Alice's coordinator messages in order: the accept consumes the single ack entry,
    // then the close hits the already-removed substream. Without a guard, this panics in
    // `MultiStream::close_in_notifications_substream` when unwrapping the map lookup.
    let events_final = harness.pump(true, true);

    // The stale close must be a silent no-op: the connection survives the crossing on both sides
    // rather than being torn down.
    assert!(
        !events_reset
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );
}

/// The same crossing as [`multi_stream_close_in_notifications_crossing_remote_reset`], but on the
/// *outbound* side of a notifications substream: the API user requests the closing of a substream
/// it opened (in production, a peer ban) while the remote resets the data channel that carries it.
///
/// The connection task's own `outbound_substreams_map` still holds the entry, because the
/// `NotificationsOutReset` event that removes it has not been pulled out of the state machine yet.
/// The `CloseOutNotifications` message therefore passes the task's guard and reaches a state
/// machine that has already dropped the substream.
#[test]
fn multi_stream_close_out_notifications_crossing_remote_reset() {
    let mut harness = MultiHarness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens an outbound notifications substream. The data channel that will carry it is the
    // next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let alice_sub: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Alice accepts, which completes the opening of the substream on Bob's side.
    harness
        .alice
        .network
        .accept_in_notifications(alice_sub, b"hi".to_vec(), 1024);
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    assert!(events.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Ok(_) }
                if *substream_id == bob_sub
        )));

    // Bob requests the closing of the substream he opened. The message is now queued in Bob's
    // coordinator but deliberately NOT delivered to Bob's connection task yet.
    harness.bob.network.close_out_notifications(bob_sub);

    // The data channel carrying the substream abruptly dies. Bob's state machine removes the
    // substream from its maps and queues a `NotificationsOutReset` event that the task has not
    // pulled yet, so the task's `outbound_substreams_map` still holds the entry.
    harness.kill_channel(notif_channel);

    // Deliver the held-back close. It passes the task's guard and reaches a state machine that no
    // longer knows the substream. Without the fix, this panics in
    // `MultiStream::close_out_notifications_substream` when unwrapping the map lookup.
    let events_final = harness.pump(true, true);

    // The stale close must be a silent no-op: the connection survives the crossing on both sides
    // rather than being torn down.
    assert!(
        !events_final
            .iter()
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );

    // Bob destroyed the substream himself when closing it, so the reset that crossed the close is
    // swallowed by the coordinator instead of surfacing as an event.
    assert!(!events_final.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutReset { substream_id } if *substream_id == bob_sub
        )));
}

/// The same crossing as [`multi_stream_close_out_notifications_crossing_remote_reset`], with a
/// queued notification instead of a close: the API user queues a notification on a substream it
/// opened while the remote resets the data channel that carries it.
///
/// Contrary to the close, the coordinator keeps the substream alive here, so the notification must
/// be dropped and the reset must still be reported as a `NotificationsOutReset`.
#[test]
fn multi_stream_queue_notification_crossing_remote_reset() {
    let mut harness = MultiHarness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens an outbound notifications substream. The data channel that will carry it is the
    // next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and must accept the protocol name.
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // Alice reads Bob's handshake and reports the substream as open-in-wait.
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let alice_sub: SubstreamId = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Alice accepts, which completes the opening of the substream on Bob's side.
    harness
        .alice
        .network
        .accept_in_notifications(alice_sub, b"hi".to_vec(), 1024);
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    assert!(events.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Ok(_) }
                if *substream_id == bob_sub
        )));

    // Bob queues a notification on the substream he opened. The message is now queued in Bob's
    // coordinator but deliberately NOT delivered to Bob's connection task yet.
    harness
        .bob
        .network
        .queue_notification(bob_sub, b"notif".to_vec())
        .unwrap();

    // The data channel carrying the substream abruptly dies. Bob's state machine removes the
    // substream from its maps and queues a `NotificationsOutReset` event that the task has not
    // pulled yet, so the task's `outbound_substreams_map` still holds the entry.
    harness.kill_channel(notif_channel);

    // Deliver the held-back notification. It passes the task's guard and reaches a state machine
    // that no longer knows the substream. Without the fix, this panics in
    // `MultiStream::write_notification_unbounded` when unwrapping the map lookup.
    let events_final = harness.pump(true, true);

    // The notification must be silently discarded rather than tear down the connection.
    assert!(
        !events_final
            .iter()
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );

    // Bob never closed the substream himself, so the reset is still reported to him.
    assert!(events_final.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutReset { substream_id } if *substream_id == bob_sub
        )));
}

/// The remote resets the data channel that carries an inbound substream while the answer of the API
/// to `InboundNegotiated` is still in flight: the substream is still waiting for that answer
/// (`InboundNegotiatingApiWait`) when the reset reaches the state machine.
///
/// Only an accepted substream carries user data, so the state machine must report the reset as
/// `InboundNegotiatedCancel`. The connection task must then turn the late accept into an
/// `InboundAcceptedCancel` for the coordinator instead of accepting a substream that no longer
/// exists, and the connection must stay up on both sides.
#[test]
fn multi_stream_accept_inbound_crossing_remote_reset() {
    let mut harness = MultiHarness::new();

    // Complete the connection handshake on both sides.
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Alice && matches!(e, Event::HandshakeFinished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(s, e)| *s == Side::Bob && matches!(e, Event::HandshakeFinished { .. }))
    );
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens an outbound notifications substream. The data channel that will carry it is the
    // next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );

    // Alice negotiates the inbound substream and reports the protocol name to the API.
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");

    // Alice accepts the protocol. The accept message is now queued in Alice's coordinator but is
    // deliberately NOT delivered to Alice's connection task yet, so the substream stays in
    // `InboundNegotiatingApiWait`.
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );

    // The data channel carrying the substream abruptly dies. Alice's state machine must report
    // the reset as `InboundNegotiatedCancel`, since the substream has no user data yet. The
    // held-back accept is NOT delivered during this phase.
    harness.kill_channel(notif_channel);
    let events_reset = harness.pump(false, true);

    // Bob observes the failure of the substream he opened, since its channel was killed.
    assert!(events_reset.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    // Deliver the held-back accept. The task knows that the substream is gone and reports its
    // cancellation to the coordinator instead of accepting a substream that no longer exists.
    let events_final = harness.pump(true, true);
    assert!(events_final.iter().any(|(side, ev)| *side == Side::Alice
        && matches!(
            ev,
            Event::InboundAcceptedCancel { substream_id } if *substream_id == alice_inbound
        )));

    // The connection survives the crossing on both sides rather than being torn down.
    assert!(
        !events_reset
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| { matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }) })
    );
}

/// Completes the connection handshake, then opens a notifications substream from Bob to Alice
/// up to Alice reporting it as negotiated. Returns the data channel id, Bob's (outbound)
/// substream id and Alice's (inbound) substream id.
fn open_negotiated_notifications(harness: &mut MultiHarness) -> (u32, SubstreamId, SubstreamId) {
    let events = harness.pump(true, true);
    accept_ping_inbounds(harness, &events);

    // The data channel that will carry the substream is the next one that the harness allocates.
    let notif_channel = harness.next_channel_id;
    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );
    let events = harness.pump(true, true);
    assert_eq!(harness.next_channel_id, notif_channel + 1);
    accept_ping_inbounds(harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-notif/1.0.0" => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    (notif_channel, bob_sub, alice_inbound)
}

/// Same as [`open_negotiated_notifications`], then Alice accepts the substream and its
/// handshake, so that Bob sees it as open. Alice's returned substream id is the open one.
fn open_accepted_notifications(harness: &mut MultiHarness) -> (u32, SubstreamId, SubstreamId) {
    let (notif_channel, bob_sub, alice_inbound) = open_negotiated_notifications(harness);
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(harness, &events);
    let alice_sub = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");
    harness
        .alice
        .network
        .accept_in_notifications(alice_sub, b"hi".to_vec(), 1024);
    let events = harness.pump(true, true);
    accept_ping_inbounds(harness, &events);
    assert!(events.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Ok(_) }
                if *substream_id == bob_sub
        )));
    (notif_channel, bob_sub, alice_sub)
}

/// Reproduces issue #3412: the remote gracefully closes (`FIN`) an open notifications substream
/// that we opened. We must notice it (`NotificationsOutCloseDemanded`) and answer with `FIN_ACK`.
///
/// An open outbound notifications substream never reads any data, so this only works if the
/// WebRTC framing parses the remote's frames even when the substream doesn't ask for bytes.
#[test]
fn multi_stream_remote_graceful_close_of_open_out_notifications_is_noticed() {
    let mut harness = MultiHarness::new();
    let (_, bob_sub, alice_sub) = open_accepted_notifications(&mut harness);

    harness
        .alice
        .network
        .start_close_in_notifications(alice_sub, Duration::from_secs(5));
    let events = harness.pump(true, true);
    assert!(
        events.iter().any(|(side, ev)| *side == Side::Bob
            && matches!(
                ev,
                Event::NotificationsOutCloseDemanded { substream_id } if *substream_id == bob_sub
            )),
        "Bob was not told that Alice closed the substream"
    );
}

/// A `RESET_STREAM` frame arrives while an inbound substream waits for the API to accept or
/// refuse it. That state reads nothing, so the frame is only seen because frames are parsed in
/// every state. The substream has no user data yet, so the cancellation must be reported as on
/// a single-stream connection, and a late acceptance answered with `InboundAcceptedCancel`.
#[test]
fn multi_stream_reset_stream_frame_while_inbound_awaits_api() {
    let mut harness = MultiHarness::new();
    let (notif_channel, bob_sub, alice_inbound) = open_negotiated_notifications(&mut harness);

    // Length-prefixed `Message { flag: RESET_STREAM }`, as rust-libp2p sends when it drops a
    // stream.
    harness
        .channels
        .get_mut(&notif_channel)
        .unwrap()
        .b2a
        .extend_from_slice(&[0x02, 0x08, 0x02]);
    let events = harness.pump(true, true);
    assert!(
        !events.iter().any(|(side, _)| *side == Side::Alice),
        "unexpected events for Alice: {events:?}"
    );
    assert!(events.iter().any(|(side, ev)| *side == Side::Bob
        && matches!(
            ev,
            Event::NotificationsOutResult { substream_id, result: Err(_) }
                if *substream_id == bob_sub
        )));

    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    assert!(
        matches!(
            events.as_slice(),
            [(Side::Alice, Event::InboundAcceptedCancel { substream_id })]
                if *substream_id == alice_inbound
        ),
        "unexpected events after the late accept: {events:?}"
    );
}

#[test]
fn multi_stream_request_not_starved_by_ping_resets() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    harness.pump(true, true);
    for id in 1..harness.next_channel_id {
        harness.kill_channel(id);
    }

    let request = harness.alice.network.start_request(
        harness.alice.conn_id,
        "/test-req/1".into(),
        Some(b"req".to_vec()),
        RequestTimeout::fixed(Duration::from_secs(1)),
        64,
    );
    harness.deliver_coord_to_conn(Side::Alice);

    // The remote completes every opening, and resets the substream at once.
    let mut events = Vec::new();
    for _ in 0..5 {
        assert!(
            harness
                .alice
                .task
                .as_ref()
                .unwrap()
                .desired_outbound_substreams()
                >= 1
        );
        let id = harness.alloc_channel();
        harness.alice.task.as_mut().unwrap().add_substream(id, true);
        harness.channel_read_write(Side::Alice, id);
        harness.channels.remove(&id);
        harness.alice.task.as_mut().unwrap().reset_substream(&id);
        harness.drain_conn_to_coord(Side::Alice);
        while let Some(event) = harness.alice.network.next_event() {
            events.push(event);
        }
    }

    assert!(
        events.iter().any(
            |event| matches!(event, Event::Response { substream_id, .. } if *substream_id == request)
        ),
        "{events:?}"
    );
}

/// The remote resets a request substream after sending its request, and the response crosses
/// the reset. The response must be ignored, as it is on a single-stream connection.
#[test]
fn multi_stream_respond_in_request_crossing_remote_reset() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);

    let request_channel = harness.next_channel_id;
    harness.bob.network.start_request(
        harness.bob.conn_id,
        "/test-req/1.0.0".to_string(),
        Some(b"request".to_vec()),
        RequestTimeout::fixed(Duration::from_secs(10)),
        1024,
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated {
                substream_id,
                protocol_name,
                ..
            } if *side == Side::Alice && protocol_name == "/test-req/1.0.0" => Some(*substream_id),
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Request {
            request_max_size: Some(1024),
        },
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let request = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::RequestIn { substream_id, .. } if *side == Side::Alice => Some(*substream_id),
            _ => None,
        })
        .expect("Alice should report RequestIn");

    harness.kill_channel(request_channel);
    harness
        .alice
        .network
        .respond_in_request(request, Ok(b"response".to_vec()));
    let events = harness.pump(true, true);
    assert!(
        !events
            .iter()
            .any(|(_, ev)| matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }))
    );
}

#[test]
fn multi_stream_close_out_bitswap_before_open() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);

    // Bob closes a Bitswap substream that the platform hasn't opened yet.
    let substream_id = harness.bob.network.open_out_bitswap(harness.bob.conn_id);
    harness.deliver_coord_to_conn(Side::Bob);
    harness.bob.network.close_out_bitswap(substream_id);
    harness.deliver_coord_to_conn(Side::Bob);

    let events = harness.pump(true, true);
    assert!(
        !events.iter().any(|(_, ev)| matches!(
            ev,
            Event::BitswapOutOpenResult { .. }
                | Event::InboundNegotiated { .. }
                | Event::StartShutdown { .. }
                | Event::Shutdown { .. }
        )),
        "{events:?}"
    );
}

#[test]
fn multi_stream_close_out_notifications_before_open() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);

    // Bob closes a notifications substream that the platform hasn't opened yet. It must not be
    // negotiated once it opens, as nothing would ever close it.
    let substream_id = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );
    harness.deliver_coord_to_conn(Side::Bob);
    harness.bob.network.close_out_notifications(substream_id);
    harness.deliver_coord_to_conn(Side::Bob);

    let events = harness.pump(true, true);
    assert!(
        !events.iter().any(|(_, ev)| matches!(
            ev,
            Event::NotificationsOutResult { .. }
                | Event::InboundNegotiated { .. }
                | Event::StartShutdown { .. }
                | Event::Shutdown { .. }
        )),
        "{events:?}"
    );
}

#[test]
fn multi_stream_close_out_notifications_crossing_open_failure() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens a notifications substream, which Alice never accepts.
    let channel = harness.next_channel_id;
    let substream_id = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );
    harness.pump(true, true);
    assert_eq!(harness.next_channel_id, channel + 1);

    // The opening times out, and Bob closes the substream before having been told about it.
    harness.now += Duration::from_secs(11);
    harness.channel_read_write(Side::Bob, channel);
    harness.bob.network.close_out_notifications(substream_id);
    harness.deliver_coord_to_conn(Side::Bob);

    let events = harness.pump(true, true);
    assert!(
        !events.iter().any(|(side, ev)| *side == Side::Bob
            && matches!(
                ev,
                Event::NotificationsOutResult { .. }
                    | Event::StartShutdown { .. }
                    | Event::Shutdown { .. }
            )),
        "{events:?}"
    );
}

#[test]
fn multi_stream_close_out_bitswap_crossing_open_failure() {
    let mut harness = MultiHarness::new();
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);

    // Bob opens a Bitswap substream, which Alice rejects.
    let channel = harness.next_channel_id;
    let substream_id = harness.bob.network.open_out_bitswap(harness.bob.conn_id);
    let events = harness.pump(true, true);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.reject_inbound(alice_inbound);
    harness.deliver_coord_to_conn(Side::Alice);
    harness.channel_read_write(Side::Alice, channel);

    // The opening fails, and Bob closes the substream before having been told about it.
    harness.channel_read_write(Side::Bob, channel);
    harness.bob.network.close_out_bitswap(substream_id);
    harness.deliver_coord_to_conn(Side::Bob);

    let events = harness.pump(true, true);
    assert!(
        !events.iter().any(|(side, ev)| *side == Side::Bob
            && matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. })),
        "{events:?}"
    );
}

/// Same crossing as [`multi_stream_close_in_notifications_crossing_remote_reset`], but the remote
/// gracefully closes (`FIN`) the substream instead of resetting it. The substream then still
/// exists, refused, when the close that follows the dismissed accept reaches it: like
/// `light-base`'s connection task, the platform doesn't touch the substream again while the
/// cancellation is being sent, but delivers the coordinator's messages.
#[test]
fn multi_stream_close_in_notifications_crossing_remote_fin() {
    let mut harness = MultiHarness::new();
    let (notif_channel, _, alice_inbound) = open_negotiated_notifications(&mut harness);
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let s = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // Both messages stay queued in Alice's coordinator while the remote's `FIN` arrives.
    harness
        .alice
        .network
        .accept_in_notifications(s, b"hi".to_vec(), 1024);
    harness
        .alice
        .network
        .start_close_in_notifications(s, Duration::from_secs(5));
    harness
        .channels
        .get_mut(&notif_channel)
        .unwrap()
        .b2a
        .extend_from_slice(&[0x02, 0x08, 0x00]);
    harness.channel_read_write(Side::Alice, notif_channel);
    harness.drain_conn_to_coord(Side::Alice);
    let events_fin = iter::from_fn(|| harness.alice.network.next_event())
        .map(|ev| (Side::Alice, ev))
        .collect::<Vec<_>>();
    assert!(events_fin.iter().any(|(_, ev)| matches!(
        ev,
        Event::NotificationsInClose { substream_id, .. } if *substream_id == s
    )));

    let events_final = harness.pump(true, true);
    assert!(
        !events_fin
            .iter()
            .chain(&events_final)
            .any(|(_, ev)| matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }))
    );
}

/// Same crossing as [`multi_stream_reject_in_notifications_double_send_after_remote_reset`], but
/// the remote gracefully closes (`FIN`) the substream instead of resetting it. The rejection that
/// confirms the cancellation then reaches a substream that still exists, already refused.
#[test]
fn multi_stream_reject_in_notifications_double_send_after_remote_fin() {
    let mut harness = MultiHarness::new();
    let (notif_channel, _, alice_inbound) = open_negotiated_notifications(&mut harness);
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    let s = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");

    // The remote's `FIN` is read and the cancellation is pulled, but not yet sent, when Alice
    // rejects the substream.
    harness
        .channels
        .get_mut(&notif_channel)
        .unwrap()
        .b2a
        .extend_from_slice(&[0x02, 0x08, 0x00]);
    harness.channel_read_write(Side::Alice, notif_channel);
    let mut pulled = Vec::new();
    loop {
        let (task, message) = harness
            .alice
            .task
            .take()
            .unwrap()
            .pull_message_to_coordinator();
        harness.alice.task = task;
        match message {
            Some(m) => pulled.push(m),
            None => break,
        }
    }
    harness.alice.network.reject_in_notifications(s);
    harness.deliver_coord_to_conn(Side::Alice);

    // The cancellation reaches the coordinator, which confirms it with a second rejection.
    for message in pulled {
        harness
            .alice
            .network
            .inject_connection_message(harness.alice.conn_id, message);
    }
    let mut events_final = iter::from_fn(|| harness.alice.network.next_event())
        .map(|ev| (Side::Alice, ev))
        .collect::<Vec<_>>();
    harness.deliver_coord_to_conn(Side::Alice);
    events_final.extend(harness.pump(true, true));
    assert!(
        !events_final
            .iter()
            .any(|(_, ev)| matches!(ev, Event::StartShutdown { .. } | Event::Shutdown { .. }))
    );
}

#[test]
fn multi_stream_in_notifications_cancelled_before_answer_is_acknowledged() {
    let mut harness = MultiHarness::new();
    let (notif_channel, _, alice_inbound) = open_negotiated_notifications(&mut harness);
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    accept_ping_inbounds(&mut harness, &events);
    assert!(
        events
            .iter()
            .any(|(side, ev)| *side == Side::Alice
                && matches!(ev, Event::NotificationsInOpen { .. })),
        "{events:?}"
    );

    // The remote closes the substream before the API has answered.
    harness
        .channels
        .get_mut(&notif_channel)
        .unwrap()
        .b2a
        .extend_from_slice(&[0x02, 0x08, 0x00]);
    let events = harness.pump(true, true);
    assert!(
        events.iter().any(|(side, ev)| *side == Side::Alice
            && matches!(ev, Event::NotificationsInOpenCancel { .. })),
        "{events:?}"
    );

    assert_eq!(
        harness.alice.task.as_ref().unwrap().tracked_closes(),
        (0, 0)
    );
}

#[test]
fn multi_stream_in_notifications_closed_by_api_then_remote_is_forgotten() {
    let mut harness = MultiHarness::new();
    let (_, bob_sub, alice_sub) = open_accepted_notifications(&mut harness);

    // The API closes the substream, and the remote answers by closing it as well.
    harness
        .alice
        .network
        .start_close_in_notifications(alice_sub, Duration::from_secs(5));
    let events = harness.pump(true, true);
    assert!(
        events.iter().any(|(side, ev)| *side == Side::Bob
            && matches!(ev, Event::NotificationsOutCloseDemanded { .. })),
        "{events:?}"
    );
    assert_eq!(
        harness.alice.task.as_ref().unwrap().tracked_closes(),
        (0, 1)
    );
    harness.bob.network.close_out_notifications(bob_sub);
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(side, ev)| *side == Side::Alice
                && matches!(ev, Event::NotificationsInClose { .. })),
        "{events:?}"
    );

    assert_eq!(
        harness.alice.task.as_ref().unwrap().tracked_closes(),
        (0, 0)
    );
}

#[test]
fn in_notifications_closed_by_api_then_remote_is_forgotten() {
    let mut harness = Harness::new();
    harness.pump(true, true);

    let bob_sub = harness.bob.network.open_out_notifications(
        harness.bob.conn_id,
        "/test-notif/1.0.0".to_string(),
        Duration::from_secs(10),
        b"hello".to_vec(),
        1024,
    );
    let events = harness.pump(true, true);
    let alice_inbound = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::InboundNegotiated { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report InboundNegotiated");
    harness.alice.network.accept_inbound(
        alice_inbound,
        InboundTy::Notifications {
            max_handshake_size: 1024,
        },
    );
    let events = harness.pump(true, true);
    let alice_sub = events
        .iter()
        .find_map(|(side, ev)| match ev {
            Event::NotificationsInOpen { substream_id, .. } if *side == Side::Alice => {
                Some(*substream_id)
            }
            _ => None,
        })
        .expect("Alice should report NotificationsInOpen");
    harness
        .alice
        .network
        .accept_in_notifications(alice_sub, b"hi".to_vec(), 1024);
    harness.pump(true, true);

    // The API closes the substream, and the remote answers by closing it as well.
    harness
        .alice
        .network
        .start_close_in_notifications(alice_sub, Duration::from_secs(5));
    let events = harness.pump(true, true);
    assert!(
        events.iter().any(|(side, ev)| *side == Side::Bob
            && matches!(ev, Event::NotificationsOutCloseDemanded { .. })),
        "{events:?}"
    );
    assert_eq!(
        harness.alice.task.as_ref().unwrap().tracked_closes(),
        (0, 1)
    );
    harness.bob.network.close_out_notifications(bob_sub);
    let events = harness.pump(true, true);
    assert!(
        events
            .iter()
            .any(|(side, ev)| *side == Side::Alice
                && matches!(ev, Event::NotificationsInClose { .. })),
        "{events:?}"
    );

    assert_eq!(
        harness.alice.task.as_ref().unwrap().tracked_closes(),
        (0, 0)
    );
}

fn webrtc_read_write(incoming_buffer: Vec<u8>) -> ReadWrite<Duration> {
    ReadWrite {
        now: Duration::ZERO,
        incoming_buffer,
        expected_incoming_bytes: Some(0),
        read_bytes: 0,
        write_buffers: Vec::new(),
        write_bytes_queued: 0,
        write_bytes_queueable: Some(BUF),
        wake_up_after: None,
    }
}

/// Returns a WebRTC dialer whose Noise substream 0 opened at `opened_at`, and which has an inbound
/// substream 1. The dialer is the Noise responder, and waits for the first message of the remote.
fn webrtc_dialer_in_handshake(opened_at: Duration) -> MultiNode {
    let fingerprint = [&[0x12u8, 0x20][..], &[0xaa; 32][..]].concat();
    let mut node = make_multi_node(
        true,
        &NoiseKey::new(&[1; 32], &[2; 32]),
        [7; 32],
        fingerprint.clone(),
        fingerprint,
    );
    let task = node.task.as_mut().unwrap();

    // The remote opens substream 1 before the Noise substream is open, when the handshake timeout
    // hasn't started yet.
    task.add_substream(1, false);
    let mut rw = webrtc_read_write(Vec::new());
    rw.now = opened_at;
    assert!(matches!(
        task.substream_read_write(&1, &mut rw),
        SubstreamFate::Continue
    ));

    task.add_substream(0, true);
    let mut rw = webrtc_read_write(Vec::new());
    rw.now = opened_at;
    assert!(matches!(
        task.substream_read_write(&0, &mut rw),
        SubstreamFate::Continue
    ));
    node
}

/// Passes messages between the task and the coordinator until the task is gone, and returns the
/// events of the coordinator.
fn finish_multi_stream_shutdown(mut node: MultiNode) -> Vec<Event<()>> {
    let mut events = Vec::new();
    for _ in 0..100 {
        let mut task = node.task.take().unwrap();
        while let Some((_, message)) = node.network.pull_message_to_connection() {
            task.inject_coordinator_message(&Duration::ZERO, message);
        }
        let (task_update, message) = task.pull_message_to_coordinator();
        if let Some(message) = message {
            node.network
                .inject_connection_message(node.conn_id, message);
        }
        while let Some(event) = node.network.next_event() {
            events.push(event);
        }
        node.task = task_update;
        if node.task.is_none() {
            return events;
        }
    }
    panic!("the connection doesn't shut down: {events:?}")
}

/// A WebRTC frame carrying a Noise message of a single byte, which is not a valid first message.
const INVALID_NOISE_FRAME: [u8; 6] = [0x05, 0x12, 0x03, 0x00, 0x01, 0x00];

#[test]
fn multi_stream_failed_noise_handshake_shuts_down() {
    let mut node = webrtc_dialer_in_handshake(Duration::ZERO);
    let mut rw = webrtc_read_write(INVALID_NOISE_FRAME.to_vec());
    assert!(matches!(
        node.task
            .as_mut()
            .unwrap()
            .substream_read_write(&0, &mut rw),
        SubstreamFate::Reset
    ));

    let events = finish_multi_stream_shutdown(node);
    assert!(
        matches!(
            &events[..],
            [
                Event::StartShutdown {
                    reason: ShutdownCause::HandshakeError(HandshakeError::NoiseHandshake(_)),
                    ..
                },
                Event::Shutdown { .. }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn multi_stream_failed_handshake_crossing_local_shutdown() {
    let mut node = webrtc_dialer_in_handshake(Duration::ZERO);

    // The coordinator starts shutting the connection down while the remote sends garbage.
    node.network.start_shutdown(node.conn_id);
    let mut rw = webrtc_read_write(INVALID_NOISE_FRAME.to_vec());
    assert!(matches!(
        node.task
            .as_mut()
            .unwrap()
            .substream_read_write(&0, &mut rw),
        SubstreamFate::Reset
    ));

    let events = finish_multi_stream_shutdown(node);
    assert!(
        matches!(&events[..], [Event::Shutdown { .. }]),
        "{events:?}"
    );
}

#[test]
fn multi_stream_handshake_substream_reset_shuts_down() {
    let mut node = webrtc_dialer_in_handshake(Duration::ZERO);
    node.task.as_mut().unwrap().reset_substream(&0);

    let events = finish_multi_stream_shutdown(node);
    assert!(
        matches!(
            &events[..],
            [
                Event::StartShutdown {
                    reason: ShutdownCause::RemoteReset,
                    ..
                },
                Event::Shutdown { .. }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn multi_stream_handshake_substream_reset_frame_shuts_down() {
    let mut node = webrtc_dialer_in_handshake(Duration::ZERO);
    let mut rw = webrtc_read_write(vec![0x02, 0x08, 0x02]);
    assert!(matches!(
        node.task
            .as_mut()
            .unwrap()
            .substream_read_write(&0, &mut rw),
        SubstreamFate::Reset
    ));

    let events = finish_multi_stream_shutdown(node);
    assert!(
        matches!(
            &events[..],
            [
                Event::StartShutdown {
                    reason: ShutdownCause::RemoteReset,
                    ..
                },
                Event::Shutdown { .. }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn multi_stream_handshake_times_out() {
    // The timeout starts once the Noise substream is open, however long opening it took.
    let mut node = webrtc_dialer_in_handshake(Duration::from_secs(60));
    let task = node.task.as_mut().unwrap();

    // The remote never sends the first Noise message: every substream asks to be woken up at the
    // deadline.
    for substream in [0, 1] {
        let mut rw = webrtc_read_write(Vec::new());
        rw.now = Duration::from_secs(70);
        assert!(matches!(
            task.substream_read_write(&substream, &mut rw),
            SubstreamFate::Continue
        ));
        assert_eq!(rw.wake_up_after, Some(Duration::from_secs(70)));
    }

    let mut rw = webrtc_read_write(Vec::new());
    rw.now = Duration::from_secs(70) + Duration::from_millis(1);
    assert!(matches!(
        task.substream_read_write(&1, &mut rw),
        SubstreamFate::Reset
    ));

    let events = finish_multi_stream_shutdown(node);
    assert!(
        matches!(
            &events[..],
            [
                Event::StartShutdown {
                    reason: ShutdownCause::HandshakeTimeout,
                    ..
                },
                Event::Shutdown { .. }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn multi_stream_substream_opened_before_noise_substream_is_woken_up() {
    let fingerprint = [&[0x12u8, 0x20][..], &[0xaa; 32][..]].concat();
    let mut node = make_multi_node(
        true,
        &NoiseKey::new(&[1; 32], &[2; 32]),
        [7; 32],
        fingerprint.clone(),
        fingerprint,
    );

    // Substreams aren't processed during the handshake. Nothing would process the data that one
    // opened before the Noise substream has received once the handshake has finished, unless it
    // is woken up.
    let task = node.task.as_mut().unwrap();
    task.add_substream(1, false);
    let mut rw = webrtc_read_write(b"\x16\x12\x14\x13/multistream/1.0.0\n".to_vec());
    assert!(matches!(
        task.substream_read_write(&1, &mut rw),
        SubstreamFate::Continue
    ));
    assert_eq!(rw.read_bytes, 0);
    assert_eq!(rw.wake_up_after, Some(Duration::from_secs(10)));
}
