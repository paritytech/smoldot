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

//! Host imports used by native stream tests. The platform normally runs in a single Wasm
//! instance, so tests that use its global network state must hold the guard from `enter`.

extern crate std;

use alloc::vec::Vec;
use core::cell::RefCell;
use std::sync::{Mutex, MutexGuard};

#[derive(Debug, PartialEq)]
pub(crate) enum Call {
    ResumeReading(u32, u32),
    ResetStream(u32, u32),
    ResetConnection(u32),
    CloseSend(u32, u32),
    Send(u32, u32, u32),
    StartTimer(f64),
}

std::thread_local! {
    static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn enter() -> MutexGuard<'static, ()> {
    static NETWORK_TESTS: Mutex<()> = Mutex::new(());
    let guard = NETWORK_TESTS.lock().unwrap_or_else(|err| err.into_inner());
    CALLS.with_borrow_mut(Vec::clear);
    guard
}

pub(crate) fn take_calls() -> Vec<Call> {
    CALLS.take()
}

#[unsafe(no_mangle)]
extern "C" fn monotonic_clock_us() -> u64 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn start_timer(milliseconds: f64) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::StartTimer(milliseconds)));
}

#[unsafe(no_mangle)]
extern "C" fn stream_resume_reading(connection: u32, stream: u32) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::ResumeReading(connection, stream)));
}

#[unsafe(no_mangle)]
extern "C" fn connection_stream_reset(connection: u32, stream: u32) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::ResetStream(connection, stream)));
}

#[unsafe(no_mangle)]
extern "C" fn reset_connection(connection: u32) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::ResetConnection(connection)));
}

#[unsafe(no_mangle)]
extern "C" fn stream_send_close(connection: u32, stream: u32) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::CloseSend(connection, stream)));
}

#[unsafe(no_mangle)]
extern "C" fn stream_send(connection: u32, stream: u32, _iov_ptr: u32, iov_len: u32) {
    CALLS.with_borrow_mut(|calls| calls.push(Call::Send(connection, stream, iov_len)));
}
