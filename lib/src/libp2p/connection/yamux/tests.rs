// Smoldot
// Copyright (C) 2023  Pierre Krieger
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

use super::{Config, DeadSubstreamTy, ReadWriteOutcome, Yamux};
use crate::libp2p::read_write::ReadWrite;
use alloc::{vec, vec::Vec};
use core::{num::NonZero, time::Duration};

const DATA: u8 = 0;
const WINDOW: u8 = 1;

const SYN: u16 = 0x1;
const FIN: u16 = 0x4;

fn new_yamux() -> Yamux<Duration, ()> {
    Yamux::new(Config {
        is_initiator: false,
        capacity: 0,
        randomness_seed: [0; 32],
        max_out_data_frame_size: NonZero::<u32>::new(8192).unwrap(),
        max_simultaneous_queued_pongs: NonZero::<usize>::new(4).unwrap(),
        max_simultaneous_rst_substreams: NonZero::<usize>::new(1024).unwrap(),
    })
}

fn frame(ty: u8, flags: u16, stream_id: u32) -> Vec<u8> {
    let mut out = vec![0, ty];
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// Feeds `incoming` to `yamux` and runs it until idle, closing the writing side of every
/// substream whose reading side is closed. Returns the number of substreams processed.
fn run(mut yamux: Yamux<Duration, ()>, incoming: Vec<u8>) -> (Yamux<Duration, ()>, usize) {
    let mut processed = 0;
    let mut rw = ReadWrite {
        now: Duration::ZERO,
        incoming_buffer: incoming,
        expected_incoming_bytes: Some(0),
        read_bytes: 0,
        write_buffers: Vec::new(),
        write_bytes_queued: 0,
        write_bytes_queueable: Some(1 << 20),
        wake_up_after: None,
    };
    for _ in 0..100 {
        rw.wake_up_after = None;
        let mut idle = false;
        yamux = match yamux.read_write(&mut rw).unwrap() {
            ReadWriteOutcome::Idle { yamux } => {
                idle = true;
                yamux
            }
            ReadWriteOutcome::IncomingSubstream { mut yamux } => {
                yamux.accept_pending_substream(()).unwrap();
                yamux
            }
            ReadWriteOutcome::ProcessSubstream {
                mut substream_read_write,
            } => {
                processed += 1;
                let inner = substream_read_write.read_write();
                if inner.expected_incoming_bytes.is_none() {
                    inner.write_bytes_queueable = None;
                }
                substream_read_write.finish()
            }
            _ => panic!(),
        };
        if idle && rw.wake_up_after.is_none() {
            return (yamux, processed);
        }
    }
    panic!("yamux didn't become idle")
}

#[test]
fn fin_wakes_substream_up() {
    for ty in [DATA, WINDOW] {
        let (yamux, _) = run(new_yamux(), frame(WINDOW, SYN, 1));
        assert_eq!(yamux.dead_substreams().count(), 0);

        let (yamux, processed) = run(yamux, frame(ty, FIN, 1));
        assert_ne!(processed, 0);
        let dead = yamux.dead_substreams().collect::<Vec<_>>();
        assert_eq!(dead.len(), 1);
        assert!(matches!(dead[0].1, DeadSubstreamTy::ClosedGracefully));
    }
}

#[test]
fn repeated_window_fin_does_not_wake_dead_substream_up() {
    let (yamux, _) = run(new_yamux(), frame(WINDOW, SYN, 1));
    let (yamux, _) = run(yamux, frame(WINDOW, FIN, 1));
    assert_eq!(yamux.dead_substreams().count(), 1);

    let (yamux, processed) = run(yamux, frame(WINDOW, FIN, 1));
    assert_eq!(processed, 0);
    assert_eq!(yamux.dead_substreams().count(), 1);
}
