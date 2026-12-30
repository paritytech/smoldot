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

use crate::{bindings, timers::Delay};

use futures_lite::future::FutureExt as _;

use smoldot_light::platform::{
    MultiStreamConnection, MultiStreamHandshakeInfo, SubstreamDirection, read_write,
};

use alloc::{
    borrow::{Cow, ToOwned as _},
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString as _},
    vec::Vec,
};
use async_lock::Mutex;
use core::{
    fmt::{self, Write as _},
    future, iter, mem,
    net::IpAddr,
    ops, pin, str,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    task,
    time::Duration,
};

/// Total number of bytes that all the connections created through [`PlatformRef`] combined have
/// received.
pub static TOTAL_BYTES_RECEIVED: AtomicU64 = AtomicU64::new(0);
/// Total number of bytes that all the connections created through [`PlatformRef`] combined have
/// sent.
pub static TOTAL_BYTES_SENT: AtomicU64 = AtomicU64::new(0);
/// Total number of microseconds that all the tasks have spent executing. A `u64` will overflow
/// after 584 542 years.
pub static TOTAL_CPU_USAGE_US: AtomicU64 = AtomicU64::new(0);

pub(crate) const PLATFORM_REF: PlatformRef = PlatformRef {};

/// Log level above which log entries aren't emitted.
pub static MAX_LOG_LEVEL: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Copy, Clone)]
pub(crate) struct PlatformRef {}

// TODO: this trait implementation was written before GATs were stable in Rust; now that the associated types have lifetimes, it should be possible to considerably simplify this code
impl smoldot_light::platform::PlatformRef for PlatformRef {
    type Delay = Delay;
    type Instant = Duration;
    type MultiStream = MultiStreamWrapper; // Entry in the ̀`CONNECTIONS` map.
    type Stream = StreamWrapper; // Entry in the ̀`STREAMS` map and a read buffer.
    type StreamConnectFuture = future::Ready<Self::Stream>;
    type ReadWriteAccess<'a> = ReadWriteAccess<'a>;
    type StreamErrorRef<'a> = StreamError;
    type MultiStreamConnectFuture =
        pin::Pin<Box<dyn Future<Output = MultiStreamConnection<Self::MultiStream>> + Send>>;
    type StreamUpdateFuture<'a> = pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    type NextSubstreamFuture<'a> = pin::Pin<
        Box<
            dyn Future<Output = Option<(Self::Stream, smoldot_light::platform::SubstreamDirection)>>
                + Send
                + 'a,
        >,
    >;

    fn now_from_unix_epoch(&self) -> Duration {
        let microseconds = bindings::unix_timestamp_us();
        Duration::from_micros(microseconds)
    }

    fn now(&self) -> Self::Instant {
        let microseconds = bindings::monotonic_clock_us();
        Duration::from_micros(microseconds)
    }

    fn fill_random_bytes(&self, buffer: &mut [u8]) {
        unsafe {
            bindings::random_get(
                u32::try_from(buffer.as_mut_ptr().addr()).unwrap(),
                u32::try_from(buffer.len()).unwrap(),
            )
        }
    }

    fn sleep(&self, duration: Duration) -> Self::Delay {
        Delay::new(duration)
    }

    fn sleep_until(&self, when: Self::Instant) -> Self::Delay {
        Delay::new_at_monotonic_clock(when)
    }

    fn spawn_task(&self, task_name: Cow<str>, task: impl Future<Output = ()> + Send + 'static) {
        // The code below processes tasks that have names.
        #[pin_project::pin_project]
        struct FutureAdapter<F> {
            name: String,
            #[pin]
            future: F,
        }

        impl<F: Future> Future for FutureAdapter<F> {
            type Output = F::Output;
            fn poll(self: pin::Pin<&mut Self>, cx: &mut task::Context) -> task::Poll<Self::Output> {
                let this = self.project();
                bindings::current_task_entered(
                    u32::try_from(this.name.as_bytes().as_ptr().addr()).unwrap(),
                    u32::try_from(this.name.as_bytes().len()).unwrap(),
                );

                let before_polling = bindings::monotonic_clock_us();
                let out = this.future.poll(cx);
                let poll_duration =
                    Duration::from_micros(bindings::monotonic_clock_us() - before_polling);
                TOTAL_CPU_USAGE_US.fetch_add(
                    u64::try_from(poll_duration.as_micros()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );

                bindings::current_task_exit();

                // Print a warning if polling the task takes a long time.
                // It has been noticed that sometimes in Firefox polling a task takes a 16ms + a
                // small amount. This most likely indicates that Firefox does something like
                // freezing the JS/Wasm execution before resuming it at the next frame, thus adding
                // 16ms to the execution time.
                // For this reason, the threshold above which a task takes too long must be
                // above 16ms no matter what.
                if poll_duration.as_millis() >= 20 {
                    smoldot_light::platform::PlatformRef::log(
                        &PLATFORM_REF,
                        smoldot_light::platform::LogLevel::Debug,
                        "smoldot",
                        "task-too-long-time",
                        [
                            ("name", this.name as &dyn fmt::Display),
                            (
                                "poll_duration_ms",
                                &poll_duration.as_millis() as &dyn fmt::Display,
                            ),
                        ]
                        .into_iter(),
                    );
                }
                if poll_duration.as_millis() >= 150 {
                    smoldot_light::platform::PlatformRef::log(
                        &PLATFORM_REF,
                        smoldot_light::platform::LogLevel::Warn,
                        "smoldot",
                        &format!(
                            "The task named `{}` has occupied the CPU for an \
                            unreasonable amount of time ({}ms).",
                            this.name,
                            poll_duration.as_millis(),
                        ),
                        iter::empty(),
                    );
                }

                out
            }
        }

        let task = FutureAdapter {
            name: task_name.into_owned(),
            future: task,
        };

        let (runnable, task) = async_task::spawn(task, |runnable| {
            super::TASKS_QUEUE.push(runnable);
            bindings::advance_execution_ready();
        });

        task.detach();
        runnable.schedule();
    }

    fn log<'a>(
        &self,
        log_level: smoldot_light::platform::LogLevel,
        log_target: &'a str,
        message: &'a str,
        key_values: impl Iterator<Item = (&'a str, &'a dyn fmt::Display)>,
    ) {
        let log_level = match log_level {
            smoldot_light::platform::LogLevel::Error => 1,
            smoldot_light::platform::LogLevel::Warn => 2,
            smoldot_light::platform::LogLevel::Info => 3,
            smoldot_light::platform::LogLevel::Debug => 4,
            smoldot_light::platform::LogLevel::Trace => 5,
        };

        if log_level > MAX_LOG_LEVEL.load(Ordering::Relaxed) {
            return;
        }

        let mut key_values = key_values.peekable();

        if key_values.peek().is_none() {
            bindings::log(
                log_level,
                u32::try_from(log_target.as_bytes().as_ptr().addr()).unwrap(),
                u32::try_from(log_target.as_bytes().len()).unwrap(),
                u32::try_from(message.as_bytes().as_ptr().addr()).unwrap(),
                u32::try_from(message.as_bytes().len()).unwrap(),
            )
        } else {
            let mut message_build = String::with_capacity(128);
            message_build.push_str(message);
            let mut first = true;
            for (key, value) in key_values {
                if first {
                    let _ = write!(message_build, "; ");
                    first = false;
                } else {
                    let _ = write!(message_build, ", ");
                }
                let _ = write!(message_build, "{}={}", key, value);
            }

            bindings::log(
                log_level,
                u32::try_from(log_target.as_bytes().as_ptr().addr()).unwrap(),
                u32::try_from(log_target.as_bytes().len()).unwrap(),
                u32::try_from(message_build.as_bytes().as_ptr().addr()).unwrap(),
                u32::try_from(message_build.as_bytes().len()).unwrap(),
            )
        }
    }

    fn client_name(&'_ self) -> Cow<'_, str> {
        env!("CARGO_PKG_NAME").into()
    }

    fn client_version(&'_ self) -> Cow<'_, str> {
        env!("CARGO_PKG_VERSION").into()
    }

    fn supports_connection_type(
        &self,
        connection_type: smoldot_light::platform::ConnectionType,
    ) -> bool {
        let ty = match connection_type {
            smoldot_light::platform::ConnectionType::TcpIpv4 => 0,
            smoldot_light::platform::ConnectionType::TcpIpv6 => 1,
            smoldot_light::platform::ConnectionType::TcpDns => 2,
            smoldot_light::platform::ConnectionType::WebSocketIpv4 {
                remote_is_localhost: true,
                ..
            }
            | smoldot_light::platform::ConnectionType::WebSocketIpv6 {
                remote_is_localhost: true,
                ..
            }
            | smoldot_light::platform::ConnectionType::WebSocketDns {
                secure: false,
                remote_is_localhost: true,
            } => 7,
            smoldot_light::platform::ConnectionType::WebSocketIpv4 { .. } => 4,
            smoldot_light::platform::ConnectionType::WebSocketIpv6 { .. } => 5,
            smoldot_light::platform::ConnectionType::WebSocketDns { secure: false, .. } => 6,
            smoldot_light::platform::ConnectionType::WebSocketDns { secure: true, .. } => 14,
            smoldot_light::platform::ConnectionType::WebRtcIpv4 => 16,
            smoldot_light::platform::ConnectionType::WebRtcIpv6 => 17,
            smoldot_light::platform::ConnectionType::WebRtcDns => 18,
            smoldot_light::platform::ConnectionType::WebTransportIpv4 => 20,
            smoldot_light::platform::ConnectionType::WebTransportIpv6 => 21,
        };

        bindings::connection_type_supported(ty) != 0
    }

    fn connect_stream(
        &self,
        address: smoldot_light::platform::Address,
    ) -> Self::StreamConnectFuture {
        let mut lock = STATE.try_lock().unwrap();

        let connection_id = lock.next_connection_id;
        lock.next_connection_id += 1;

        let encoded_address: Vec<u8> = match address {
            smoldot_light::platform::Address::TcpIp {
                ip: IpAddr::V4(ip),
                port,
            } => iter::once(0u8)
                .chain(port.to_be_bytes())
                .chain(ip.to_string().bytes())
                .collect(),
            smoldot_light::platform::Address::TcpIp {
                ip: IpAddr::V6(ip),
                port,
            } => iter::once(1u8)
                .chain(port.to_be_bytes())
                .chain(ip.to_string().bytes())
                .collect(),
            smoldot_light::platform::Address::TcpDns { hostname, port } => iter::once(2u8)
                .chain(port.to_be_bytes())
                .chain(hostname.as_bytes().iter().copied())
                .collect(),
            smoldot_light::platform::Address::WebSocketIp {
                ip: IpAddr::V4(ip),
                port,
            } => iter::once(4u8)
                .chain(port.to_be_bytes())
                .chain(ip.to_string().bytes())
                .collect(),
            smoldot_light::platform::Address::WebSocketIp {
                ip: IpAddr::V6(ip),
                port,
            } => iter::once(5u8)
                .chain(port.to_be_bytes())
                .chain(ip.to_string().bytes())
                .collect(),
            smoldot_light::platform::Address::WebSocketDns {
                hostname,
                port,
                secure: false,
            } => iter::once(6u8)
                .chain(port.to_be_bytes())
                .chain(hostname.as_bytes().iter().copied())
                .collect(),
            smoldot_light::platform::Address::WebSocketDns {
                hostname,
                port,
                secure: true,
            } => iter::once(14u8)
                .chain(port.to_be_bytes())
                .chain(hostname.as_bytes().iter().copied())
                .collect(),
        };

        let write_closable = match address {
            smoldot_light::platform::Address::TcpIp { .. }
            | smoldot_light::platform::Address::TcpDns { .. } => true,
            smoldot_light::platform::Address::WebSocketIp { .. }
            | smoldot_light::platform::Address::WebSocketDns { .. } => false,
        };

        bindings::connection_new(
            connection_id,
            u32::try_from(encoded_address.as_ptr().addr()).unwrap(),
            u32::try_from(encoded_address.len()).unwrap(),
        );

        let _prev_value = lock.connections.insert(
            connection_id,
            Connection {
                inner: ConnectionInner::SingleStreamMsNoiseYamux,
                webtransport: false,
                accept_substreams: false,
                something_happened: event_listener::Event::new(),
            },
        );
        debug_assert!(_prev_value.is_none());

        let _prev_value = lock.streams.insert((connection_id, None), Stream::new());
        debug_assert!(_prev_value.is_none());

        future::ready(StreamWrapper {
            connection_id,
            stream_id: None,
            read_buffer: Vec::new(),
            read_closed: false,
            inner_expected_incoming_bytes: Some(1),
            is_reset: None,
            write_closable,
            when_wake_up: None,
        })
    }

    fn connect_multistream(
        &self,
        address: smoldot_light::platform::MultiStreamAddress,
    ) -> Self::MultiStreamConnectFuture {
        let mut lock = STATE.try_lock().unwrap();

        let connection_id = lock.next_connection_id;
        lock.next_connection_id += 1;

        let (webtransport, encoded_address): (bool, Vec<u8>) = match address {
            smoldot_light::platform::MultiStreamAddress::WebRtc {
                ip,
                port,
                remote_certificate_sha256,
            } => (
                false,
                iter::once(if ip.is_ipv4() { 16u8 } else { 17u8 })
                    .chain(port.to_be_bytes())
                    .chain(remote_certificate_sha256.iter().copied())
                    .chain(ip.to_string().bytes())
                    .collect(),
            ),
            smoldot_light::platform::MultiStreamAddress::WebRtcDns {
                hostname,
                family,
                port,
                remote_certificate_sha256,
            } => (
                false,
                iter::once(18u8)
                    .chain(port.to_be_bytes())
                    .chain(iter::once(match family {
                        smoldot_light::platform::DnsFamily::Any => 0u8,
                        smoldot_light::platform::DnsFamily::Ipv4 => 4u8,
                        smoldot_light::platform::DnsFamily::Ipv6 => 6u8,
                    }))
                    .chain(remote_certificate_sha256.iter().copied())
                    .chain(hostname.as_bytes().iter().copied())
                    .collect(),
            ),
            smoldot_light::platform::MultiStreamAddress::WebTransport {
                ip,
                port,
                path,
                cert_hashes,
            } => (
                true,
                encode_webtransport_address(ip, port, path, cert_hashes).unwrap_or_default(),
            ),
        };

        if !encoded_address.is_empty() {
            bindings::connection_new(
                connection_id,
                u32::try_from(encoded_address.as_ptr().addr()).unwrap(),
                u32::try_from(encoded_address.len()).unwrap(),
            );
        }

        let _prev_value = lock.connections.insert(
            connection_id,
            Connection {
                webtransport,
                accept_substreams: true,
                inner: if encoded_address.is_empty() {
                    ConnectionInner::Reset {
                        _message: "Invalid WebTransport path or certificate hash list".into(),
                        connection_handles_alive: 1,
                    }
                } else {
                    initial_multistream_state(webtransport)
                },
                something_happened: event_listener::Event::new(),
            },
        );
        debug_assert!(_prev_value.is_none());

        let connection_handle = MultiStreamWrapper(connection_id);
        Box::pin(async move {
            // WebRTC needs the local certificate hash before the Noise handshake can start.
            let mut lock = loop {
                let something_happened = {
                    let mut lock = STATE.try_lock().unwrap();
                    let connection = lock.connections.get_mut(&connection_id).unwrap();

                    if matches!(
                        connection.inner,
                        ConnectionInner::Reset { .. }
                            | ConnectionInner::MultiStream {
                                handshake_info: Some(_),
                                ..
                            }
                    ) {
                        break lock;
                    }

                    connection.something_happened.listen()
                };

                something_happened.await
            };
            let lock = &mut *lock;

            let connection = lock.connections.get_mut(&connection_id).unwrap();

            let handshake_info = match &connection.inner {
                ConnectionInner::SingleStreamMsNoiseYamux
                | ConnectionInner::MultiStream {
                    handshake_info: None,
                    ..
                } => {
                    unreachable!()
                }
                ConnectionInner::MultiStream {
                    handshake_info: Some(handshake_info),
                    ..
                } => *handshake_info,
                ConnectionInner::Reset { .. } if webtransport => {
                    MultiStreamHandshakeInfo::WebTransport
                }
                ConnectionInner::Reset { .. } => {
                    // A reset connection yields no substreams, so this hash is unused.
                    MultiStreamHandshakeInfo::WebRtc {
                        local_tls_certificate_sha256: [0; 32],
                    }
                }
            };
            MultiStreamConnection {
                connection: connection_handle,
                handshake_info,
            }
        })
    }

    fn next_substream<'a>(
        &self,
        MultiStreamWrapper(connection_id): &'a mut Self::MultiStream,
    ) -> Self::NextSubstreamFuture<'a> {
        let connection_id = *connection_id;

        Box::pin(async move {
            let (stream_id, direction, write_closable) = loop {
                let something_happened = {
                    let mut lock = STATE.try_lock().unwrap();
                    let connection = lock.connections.get_mut(&connection_id).unwrap();

                    match &mut connection.inner {
                        ConnectionInner::Reset { .. } => return None,
                        ConnectionInner::MultiStream {
                            opened_substreams_to_pick_up,
                            connection_handles_alive,
                            ..
                        } => {
                            if let Some((substream, direction)) =
                                opened_substreams_to_pick_up.pop_front()
                            {
                                *connection_handles_alive += 1;
                                break (substream, direction, connection.webtransport);
                            }
                        }
                        ConnectionInner::SingleStreamMsNoiseYamux { .. } => {
                            unreachable!()
                        }
                    }

                    connection.something_happened.listen()
                };

                something_happened.await
            };

            Some((
                StreamWrapper {
                    connection_id,
                    stream_id: Some(stream_id),
                    read_buffer: Vec::new(),
                    read_closed: false,
                    inner_expected_incoming_bytes: Some(1),
                    is_reset: None,
                    write_closable,
                    when_wake_up: None,
                },
                direction,
            ))
        })
    }

    fn open_out_substream(&self, MultiStreamWrapper(connection_id): &mut Self::MultiStream) {
        let open = match STATE
            .try_lock()
            .unwrap()
            .connections
            .get(connection_id)
            .unwrap()
            .inner
        {
            ConnectionInner::MultiStream { .. } => true,
            ConnectionInner::Reset { .. } => false,
            ConnectionInner::SingleStreamMsNoiseYamux { .. } => {
                unreachable!()
            }
        };

        // `STATE` is unlocked at this point, so that a host that reports a connection reset
        // from within this call doesn't find it locked.
        if open {
            bindings::connection_stream_open(*connection_id);
        }
    }

    fn wait_read_write_again<'a>(
        &self,
        stream: pin::Pin<&'a mut Self::Stream>,
    ) -> Self::StreamUpdateFuture<'a> {
        Box::pin(async move {
            let stream = stream.get_mut();

            if stream.is_reset.is_some() {
                future::pending::<()>().await;
            }

            loop {
                let (listener, resume_reading) = {
                    let mut lock = STATE.try_lock().unwrap();
                    let stream_inner = lock
                        .streams
                        .get_mut(&(stream.connection_id, stream.stream_id))
                        .unwrap();

                    if let Some(error) = &stream_inner.reset {
                        stream.is_reset = Some(error.clone());
                        stream.read_buffer = Vec::new();
                        return;
                    }

                    let mut shall_return = stream_inner.update_read_buffer(
                        &mut stream.read_buffer,
                        stream.inner_expected_incoming_bytes,
                        &mut stream.read_closed,
                    );
                    let resume_reading = stream_inner.update_read_window(
                        stream.read_buffer.len(),
                        stream.inner_expected_incoming_bytes,
                    );
                    shall_return |= mem::take(&mut stream_inner.writability_changed);

                    let listener =
                        (!shall_return).then(|| stream_inner.something_happened.listen());
                    (listener, resume_reading)
                };

                // `STATE` is unlocked at this point, as for the other calls into the host.
                if resume_reading {
                    bindings::stream_resume_reading(
                        stream.connection_id,
                        stream.stream_id.unwrap_or(0),
                    );
                }

                let Some(listener) = listener else {
                    return;
                };

                let timer_stop = async move {
                    listener.await;
                    false
                }
                .or(async {
                    if let Some(when_wake_up) = stream.when_wake_up.as_mut() {
                        when_wake_up.await;
                        stream.when_wake_up = None;
                        true
                    } else {
                        future::pending().await
                    }
                })
                .await;

                if timer_stop {
                    return;
                }
            }
        })
    }

    fn read_write_access<'a>(
        &self,
        stream: pin::Pin<&'a mut Self::Stream>,
    ) -> Result<Self::ReadWriteAccess<'a>, Self::StreamErrorRef<'a>> {
        let stream = stream.get_mut();

        if let Some(error) = &stream.is_reset {
            return Err(error.clone());
        }

        let write_bytes_queueable = {
            let mut lock = STATE.try_lock().unwrap();
            let inner = lock
                .streams
                .get_mut(&(stream.connection_id, stream.stream_id))
                .unwrap();
            inner.writability_changed = false;
            inner.writable_bytes
        };
        Ok(ReadWriteAccess {
            read_write: read_write::ReadWrite {
                now: Duration::from_micros(bindings::monotonic_clock_us()),
                incoming_buffer: mem::take(&mut stream.read_buffer),
                expected_incoming_bytes: if stream.read_closed { None } else { Some(0) },
                read_bytes: 0,
                write_buffers: Vec::new(),
                write_bytes_queued: 0,
                write_bytes_queueable,
                wake_up_after: None,
            },
            stream,
        })
    }
}

pub(crate) struct ReadWriteAccess<'a> {
    read_write: read_write::ReadWrite<Duration>,
    stream: &'a mut StreamWrapper,
}

impl<'a> ops::Deref for ReadWriteAccess<'a> {
    type Target = read_write::ReadWrite<Duration>;

    fn deref(&self) -> &Self::Target {
        &self.read_write
    }
}

impl<'a> ops::DerefMut for ReadWriteAccess<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.read_write
    }
}

impl<'a> Drop for ReadWriteAccess<'a> {
    fn drop(&mut self) {
        let mut lock = STATE.try_lock().unwrap();

        let stream_inner = lock
            .streams
            .get_mut(&(self.stream.connection_id, self.stream.stream_id))
            .unwrap();

        // After a read, the protocol may have enough buffered data for its next step or
        // need to send a reply after FIN. A paused or closed reader won't wake it again.
        if (self.read_write.read_bytes != 0
            && self
                .read_write
                .expected_incoming_bytes
                .is_none_or(|expected| expected <= self.read_write.incoming_buffer.len()))
            || (self.read_write.write_bytes_queued != 0
                && self.read_write.write_bytes_queueable.is_some())
        {
            self.read_write.wake_up_asap();
        }

        self.stream.when_wake_up = self
            .read_write
            .wake_up_after
            .map(Delay::new_at_monotonic_clock);

        self.stream.read_buffer = mem::take(&mut self.read_write.incoming_buffer);
        // Only reclaim memory when most of the allocation is unused. Shrinking on every access
        // would cause a reallocation and a copy each time more data arrives.
        if self.stream.stream_id.is_some()
            && self.stream.write_closable
            && self.stream.read_buffer.capacity() / 2 > self.stream.read_buffer.len() + 64 * 1024
        {
            self.stream.read_buffer.shrink_to_fit();
        }

        self.stream.inner_expected_incoming_bytes = self.read_write.expected_incoming_bytes;

        if !self.read_write.write_buffers.is_empty()
            && stream_inner.reset.is_none()
            && let Some(writable_bytes) = &mut stream_inner.writable_bytes
        {
            let mut io_vectors = Vec::with_capacity(self.read_write.write_buffers.len());
            let mut total_length = 0;

            for buffer in &self.read_write.write_buffers {
                io_vectors.push(bindings::StreamSendIoVector {
                    ptr: u32::try_from(buffer.as_ptr().addr()).unwrap(),
                    len: u32::try_from(buffer.len()).unwrap(),
                });
                total_length += buffer.len();
            }

            assert!(total_length <= *writable_bytes);
            *writable_bytes -= total_length;

            // `unwrap()` is ok as there's no way that `buffer.len()` doesn't fit in a `u64`.
            TOTAL_BYTES_SENT.fetch_add(u64::try_from(total_length).unwrap(), Ordering::Relaxed);

            bindings::stream_send(
                self.stream.connection_id,
                self.stream.stream_id.unwrap_or(0),
                u32::try_from(io_vectors.as_ptr().addr()).unwrap(),
                u32::try_from(io_vectors.len()).unwrap(),
            );

            self.read_write.write_buffers.clear();
        }

        if self.read_write.write_bytes_queueable.is_none()
            && stream_inner.writable_bytes.take().is_some()
            && stream_inner.reset.is_none()
            && self.stream.write_closable
        {
            bindings::stream_send_close(
                self.stream.connection_id,
                self.stream.stream_id.unwrap_or(0),
            );
        }
    }
}

pub(crate) struct StreamWrapper {
    connection_id: u32,
    stream_id: Option<u32>,
    read_buffer: Vec<u8>,
    read_closed: bool,
    inner_expected_incoming_bytes: Option<usize>,
    /// `Some` if the remote has reset the stream and `update_stream` has since then been called.
    is_reset: Option<StreamError>,
    write_closable: bool,
    /// The stream should wake up after this delay.
    when_wake_up: Option<Delay>,
}

impl Drop for StreamWrapper {
    fn drop(&mut self) {
        let mut lock = STATE.try_lock().unwrap();
        let lock = &mut *lock;

        let connection = lock.connections.get_mut(&self.connection_id).unwrap();
        let removed_stream = lock
            .streams
            .remove(&(self.connection_id, self.stream_id))
            .unwrap();

        let remove_connection = match &mut connection.inner {
            ConnectionInner::SingleStreamMsNoiseYamux { .. } => {
                if removed_stream.reset.is_none() {
                    bindings::reset_connection(self.connection_id);
                }

                debug_assert!(self.stream_id.is_none());
                true
            }
            ConnectionInner::MultiStream {
                connection_handles_alive,
                inbound_webtransport_streams,
                ..
            } => {
                inbound_webtransport_streams.remove(&self.stream_id.unwrap());
                if removed_stream.reset.is_none() {
                    bindings::connection_stream_reset(self.connection_id, self.stream_id.unwrap());
                }
                *connection_handles_alive -= 1;
                let remove_connection = *connection_handles_alive == 0;
                if remove_connection {
                    bindings::reset_connection(self.connection_id);
                }
                remove_connection
            }
            ConnectionInner::Reset {
                connection_handles_alive,
                ..
            } => {
                *connection_handles_alive -= 1;
                *connection_handles_alive == 0
            }
        };

        if remove_connection {
            lock.connections.remove(&self.connection_id).unwrap();
        }
    }
}

pub(crate) struct MultiStreamWrapper(u32);

fn encode_webtransport_address(
    ip: IpAddr,
    port: u16,
    path: &str,
    hashes: &[[u8; 32]],
) -> Option<Vec<u8>> {
    // The host appends the path to the scheme, address and port. Without the leading `/`, the
    // path could change which host the URL designates.
    if hashes.is_empty() || !path.starts_with('/') {
        return None;
    }
    let count = u32::try_from(hashes.len()).ok()?;
    let path_len = u32::try_from(path.len()).ok()?;
    Some(
        iter::once(if ip.is_ipv4() { 20 } else { 21 })
            .chain(port.to_be_bytes())
            .chain(count.to_le_bytes())
            .chain(hashes.iter().flatten().copied())
            .chain(path_len.to_le_bytes())
            .chain(path.bytes())
            .chain(ip.to_string().bytes())
            .collect(),
    )
}

impl Drop for MultiStreamWrapper {
    fn drop(&mut self) {
        let mut lock = STATE.try_lock().unwrap();

        let connection = lock.connections.get_mut(&self.0).unwrap();
        connection.accept_substreams = false;
        let pending = match &mut connection.inner {
            ConnectionInner::MultiStream {
                opened_substreams_to_pick_up,
                inbound_webtransport_streams,
                ..
            } => {
                // This connection no longer accepts new streams.
                inbound_webtransport_streams.clear();
                mem::take(opened_substreams_to_pick_up)
            }
            _ => VecDeque::new(),
        };
        let (remove_connection, reset_connection) = match &mut connection.inner {
            ConnectionInner::SingleStreamMsNoiseYamux { .. } => {
                unreachable!()
            }
            ConnectionInner::MultiStream {
                connection_handles_alive,
                ..
            } => {
                *connection_handles_alive -= 1;
                let v = *connection_handles_alive == 0;
                (v, v)
            }
            ConnectionInner::Reset {
                connection_handles_alive,
                ..
            } => {
                *connection_handles_alive -= 1;
                (*connection_handles_alive == 0, false)
            }
        };

        remove_pending_streams(&mut lock.streams, self.0, pending, |stream_id| {
            bindings::connection_stream_reset(self.0, stream_id);
        });

        if remove_connection {
            lock.connections.remove(&self.0).unwrap();
        }
        if reset_connection {
            bindings::reset_connection(self.0);
        }
    }
}

fn remove_pending_streams(
    streams: &mut BTreeMap<(u32, Option<u32>), Stream>,
    connection_id: u32,
    pending: VecDeque<(u32, SubstreamDirection)>,
    mut reset: impl FnMut(u32),
) {
    // Notify the host even when the connection is about to be dropped. Otherwise an
    // unclaimed stream still looks live there and prevents graceful retirement of
    // another stream's queued response and FIN.
    for (stream_id, _) in pending {
        if let Some(stream) = streams.remove(&(connection_id, Some(stream_id)))
            && stream.reset.is_none()
        {
            reset(stream_id);
        }
    }
}

#[derive(Debug, derive_more::Display, derive_more::Error, Clone)]
#[display("{message}")]
pub(crate) struct StreamError {
    message: String,
    code: Option<u32>,
}

impl smoldot_light::platform::StreamError for StreamError {
    /// For WebTransport, this is the stream error code of `RESET_STREAM`. Some browsers don't
    /// report it, in which case this returns `None`.
    fn remote_reset_code(&self) -> Option<u32> {
        self.code
    }
}

static STATE: Mutex<NetworkState> = Mutex::new(NetworkState {
    next_connection_id: 0,
    connections: hashbrown::HashMap::with_hasher(FnvBuildHasher),
    streams: BTreeMap::new(),
});

// TODO: we use a custom `FnvBuildHasher` because it's not possible to create `fnv::FnvBuildHasher` in a `const` context
struct FnvBuildHasher;
impl core::hash::BuildHasher for FnvBuildHasher {
    type Hasher = fnv::FnvHasher;
    fn build_hasher(&self) -> fnv::FnvHasher {
        fnv::FnvHasher::default()
    }
}

/// All the connections and streams that are alive.
///
/// Single-stream connections have one entry in `connections` and one entry in `streams` (with
/// a `stream_id` always equal to `None`).
/// Multi-stream connections have one entry in `connections` and zero or more entries in `streams`.
struct NetworkState {
    next_connection_id: u32,
    connections: hashbrown::HashMap<u32, Connection, FnvBuildHasher>,
    streams: BTreeMap<(u32, Option<u32>), Stream>,
}

struct Connection {
    /// Cleared when the connection handle is dropped, even if stream handles remain.
    accept_substreams: bool,
    /// Raw WebTransport streams support independent read and write FIN.
    webtransport: bool,
    /// Type of connection and extra fields that depend on the type.
    inner: ConnectionInner,
    /// Event notified whenever one of the fields above is modified.
    something_happened: event_listener::Event,
}

impl Connection {
    /// Reserves a slot for a peer-opened WebTransport stream and queues accepted streams
    /// for the next call to `next_substream`.
    fn queue_opened_substream(&mut self, stream_id: u32, direction: SubstreamDirection) -> bool {
        // Stream handles can outlive the connection handle that accepts new streams.
        if !self.accept_substreams {
            return false;
        }
        let ConnectionInner::MultiStream {
            opened_substreams_to_pick_up,
            inbound_webtransport_streams,
            handshake_info: Some(_),
            ..
        } = &mut self.inner
        else {
            unreachable!();
        };
        if self.webtransport && matches!(direction, SubstreamDirection::Inbound) {
            if inbound_webtransport_streams.len() >= WEBTRANSPORT_MAX_INBOUND_STREAMS {
                return false;
            }
            inbound_webtransport_streams.insert(stream_id);
        }
        opened_substreams_to_pick_up.push_back((stream_id, direction));
        self.something_happened.notify(usize::MAX);
        true
    }
}

fn initial_multistream_state(webtransport: bool) -> ConnectionInner {
    ConnectionInner::MultiStream {
        opened_substreams_to_pick_up: VecDeque::new(),
        inbound_webtransport_streams: BTreeSet::new(),
        connection_handles_alive: 1,
        handshake_info: webtransport.then_some(MultiStreamHandshakeInfo::WebTransport),
    }
}

enum ConnectionInner {
    SingleStreamMsNoiseYamux,
    MultiStream {
        /// List of substreams that the host (i.e. JavaScript side) has reported have been opened,
        /// but that haven't been reported through
        /// [`smoldot_light::platform::PlatformRef::next_substream`] yet.
        opened_substreams_to_pick_up: VecDeque<(u32, SubstreamDirection)>,
        /// Peer-opened WebTransport streams, including ones waiting to be picked up.
        inbound_webtransport_streams: BTreeSet<u32>,
        /// Number of objects (connections and streams) in the [`PlatformRef`] API that reference
        /// this connection. If it switches from 1 to 0, the connection must be removed.
        connection_handles_alive: u32,
        /// `None` until the host provides the local WebRTC certificate hash.
        handshake_info: Option<MultiStreamHandshakeInfo>,
    },
    /// [`bindings::connection_reset`] has been called
    Reset {
        /// Message given by the bindings to justify the closure.
        // TODO: why is this unused? shouldn't it be not unused?
        _message: String,
        /// Number of objects (connections and streams) in the [`PlatformRef`] API that reference
        /// this connection. If it switches from 1 to 0, the connection must be removed.
        connection_handles_alive: u32,
    },
}

struct Stream {
    /// Remote FIN received. Queued bytes remain readable before EOF.
    read_closed: bool,
    /// WebTransport only: the host has been asked to stop reading the stream until
    /// [`bindings::stream_resume_reading`] is called.
    read_paused: bool,
    /// Byte allowance for the WebTransport queue after accounting for the wrapper's unread data.
    queue_byte_limit: usize,
    /// Error that reset the stream or its connection, if any.
    reset: Option<StreamError>,
    /// Remaining send credit. Either the protocol or a WebTransport `STOP_SENDING` can close it.
    writable_bytes: Option<usize>,
    /// Wakes the protocol when credit arrives or the peer closes the send half.
    writability_changed: bool,
    /// List of messages received through [`bindings::stream_message`]. Must never contain
    /// empty messages.
    messages_queue: VecDeque<Box<[u8]>>,
    /// Total size of all the messages stored in [`Stream::messages_queue`].
    messages_queue_total_size: usize,
    /// Event notified whenever one of the fields above is modified, such as a new message being
    /// queued.
    something_happened: event_listener::Event,
}

/// Maximum number of streams opened by the remote that a WebTransport connection holds at once.
/// A stream counts from the moment the host reports it until its handle is dropped. Streams
/// over the limit are reset.
const WEBTRANSPORT_MAX_INBOUND_STREAMS: usize = 64;

/// Size of the host's reads of a WebTransport stream, and so the largest message it delivers.
const WEBTRANSPORT_MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Pause threshold for unsolicited read-ahead, including unread bytes in the wrapper.
/// The last read can cross the threshold. The protocol may request a larger frame.
const WEBTRANSPORT_PAUSE_BYTES: usize = 64 * 1024;
const WEBTRANSPORT_PAUSE_MESSAGES: usize = 64;

impl Stream {
    fn new() -> Self {
        Self {
            read_closed: false,
            read_paused: false,
            queue_byte_limit: WEBTRANSPORT_PAUSE_BYTES,
            reset: None,
            writable_bytes: Some(0),
            writability_changed: false,
            messages_queue: VecDeque::with_capacity(8),
            messages_queue_total_size: 0,
            something_happened: event_listener::Event::new(),
        }
    }

    fn discard_received(&mut self) {
        self.messages_queue = VecDeque::new();
        self.messages_queue_total_size = 0;
        // A reset stream is never read again.
        self.read_paused = false;
    }

    fn webtransport_queue_full(&self) -> bool {
        self.messages_queue_total_size >= self.queue_byte_limit
            || self.messages_queue.len() >= WEBTRANSPORT_PAUSE_MESSAGES
    }

    /// Queues a received WebTransport message. Returns `true` if the host must stop reading.
    fn queue_webtransport_message(&mut self, message: Box<[u8]>) -> bool {
        self.messages_queue_total_size += message.len();
        self.messages_queue.push_back(message);
        self.read_paused = self.webtransport_queue_full();
        self.read_paused
    }

    /// Moving bytes into the wrapper doesn't consume them. Allow enough room for an explicitly
    /// requested frame, while applying the usual pause threshold to the queue.
    /// Returns `true` if the host should resume a previously paused reader.
    fn update_read_window(&mut self, buffered: usize, expected: Option<usize>) -> bool {
        self.queue_byte_limit = WEBTRANSPORT_PAUSE_BYTES
            .max(expected.unwrap_or(0))
            .saturating_sub(buffered)
            .min(WEBTRANSPORT_PAUSE_BYTES);
        if !self.read_paused || self.webtransport_queue_full() {
            return false;
        }
        self.read_paused = false;
        true
    }
    fn update_read_buffer(
        &mut self,
        buffer: &mut Vec<u8>,
        expected: Option<usize>,
        closed: &mut bool,
    ) -> bool {
        let mut wake = false;
        buffer.reserve(self.messages_queue_total_size);
        while let Some(msg) = self.messages_queue.pop_front() {
            self.messages_queue_total_size -= msg.len();
            buffer.extend_from_slice(&msg);
            if expected.is_some_and(|expected| expected <= buffer.len()) {
                wake = true;
                break;
            }
        }
        // EOF must follow all queued data, even if the consumer requested fewer bytes.
        if self.read_closed && self.messages_queue.is_empty() && !*closed {
            *closed = true;
            wake = true;
        }
        wake
    }
}

pub(crate) fn connection_multi_stream_set_handshake_info(
    connection_id: u32,
    handshake_ty: Box<[u8]>,
) {
    // On invalid metadata, the host is told to close the connection before it is marked as
    // reset, so that it stops calling back into a connection that Rust no longer uses.
    let Some(handshake_info) = decode_multistream_handshake_info(&handshake_ty) else {
        bindings::reset_connection(connection_id);
        connection_reset(
            connection_id,
            Box::from(&b"Invalid multistream metadata"[..]),
        );
        return;
    };

    let mut lock = STATE.try_lock().unwrap();
    let connection = lock.connections.get_mut(&connection_id).unwrap();
    let ConnectionInner::MultiStream {
        handshake_info: current,
        ..
    } = &mut connection.inner
    else {
        unreachable!();
    };
    // Only WebRTC waits for host metadata. A WebTransport connection is initialized when it is
    // created, and the host must not call this function for it.
    assert!(current.is_none());
    *current = Some(handshake_info);
    connection.something_happened.notify(usize::MAX);
}

fn decode_multistream_handshake_info(bytes: &[u8]) -> Option<MultiStreamHandshakeInfo> {
    match bytes {
        [0, hash @ ..] => Some(MultiStreamHandshakeInfo::WebRtc {
            local_tls_certificate_sha256: hash.try_into().ok()?,
        }),
        _ => None,
    }
}

pub(crate) fn stream_writable_bytes(connection_id: u32, stream_id: u32, bytes: u32) {
    let mut lock = STATE.try_lock().unwrap();

    let connection = lock.connections.get_mut(&connection_id).unwrap();

    // For single stream connections, the docs of this function mentions that `stream_id` can be
    // any value.
    let actual_stream_id = match connection.inner {
        ConnectionInner::MultiStream { .. } => Some(stream_id),
        ConnectionInner::SingleStreamMsNoiseYamux { .. } => None,
        ConnectionInner::Reset { .. } => unreachable!(),
    };

    let stream = lock
        .streams
        .get_mut(&(connection_id, actual_stream_id))
        .unwrap();
    debug_assert!(stream.reset.is_none());

    // As documented, the number of writable bytes must never become exceedingly large (a few
    // megabytes). As such, this can't overflow unless there is a bug on the JavaScript side.
    if let Some(credit) = &mut stream.writable_bytes
        && bytes != 0
    {
        *credit += usize::try_from(bytes).unwrap();
        stream.writability_changed = true;
        stream.something_happened.notify(usize::MAX);
    }
}

pub(crate) fn stream_send_closed(connection_id: u32, stream_id: u32) {
    let mut lock = STATE.try_lock().unwrap();
    let stream = lock
        .streams
        .get_mut(&(connection_id, Some(stream_id)))
        .unwrap();
    if stream.writable_bytes.take().is_some() {
        stream.writability_changed = true;
        stream.something_happened.notify(usize::MAX);
    }
}

/// Returns `true` if the host must stop reading the stream until
/// [`bindings::stream_resume_reading`] is called. Only WebTransport streams are ever paused.
pub(crate) fn stream_message(connection_id: u32, stream_id: u32, message: Box<[u8]>) -> bool {
    let mut lock = STATE.try_lock().unwrap();

    let connection = lock.connections.get_mut(&connection_id).unwrap();
    let webtransport = connection.webtransport;

    // For single stream connections, the docs of this function mentions that `stream_id` can be
    // any value.
    let actual_stream_id = match connection.inner {
        ConnectionInner::MultiStream { .. } => Some(stream_id),
        ConnectionInner::SingleStreamMsNoiseYamux { .. } => None,
        ConnectionInner::Reset { .. } => unreachable!(),
    };

    let stream = lock
        .streams
        .get_mut(&(connection_id, actual_stream_id))
        .unwrap();
    debug_assert!(stream.reset.is_none());

    TOTAL_BYTES_RECEIVED.fetch_add(u64::try_from(message.len()).unwrap(), Ordering::Relaxed);

    // Only raw WebTransport reserves an empty message for a remote FIN.
    if message.is_empty() {
        if webtransport {
            stream.read_closed = true;
            stream.something_happened.notify(usize::MAX);
        }
        return false;
    }

    if webtransport {
        if stream.read_closed {
            return false;
        }

        // A host that stops reading when asked to never delivers more than one read past the
        // pause threshold, so this only catches a host that ignores the pause.
        if stream.read_paused || message.len() > WEBTRANSPORT_MAX_MESSAGE_BYTES {
            stream.reset = Some(StreamError {
                message: "WebTransport receive buffer limit exceeded".into(),
                code: None,
            });
            stream.discard_received();
            stream.something_happened.notify(usize::MAX);
            bindings::connection_stream_reset(connection_id, stream_id);
            return false;
        }

        let pause = stream.queue_webtransport_message(message);
        stream.something_happened.notify(usize::MAX);
        return pause;
    }

    // There is unfortunately no way to instruct the browser to back-pressure connections to
    // remotes.
    //
    // In order to avoid DoS attacks, we refuse to buffer more than a certain amount of data per
    // connection. This limit is completely arbitrary, and this is in no way a robust solution
    // because this limit isn't in sync with any other part of the code. In other words, it could
    // be legitimate for the remote to buffer a large amount of data.
    //
    // This corner case is handled by discarding the messages that would go over the limit. While
    // this is not a great solution, going over that limit can be considered as a fault from the
    // remote, the same way as it would be a fault from the remote to forget to send some bytes,
    // and thus should be handled in a similar way by the higher level code.
    //
    // A better way to handle this would be to kill the connection abruptly. However, this would
    // add a lot of complex code in this module, and the effort is clearly not worth it for this
    // niche situation.
    //
    // While this problem is specific to browsers (Deno and NodeJS have ways to back-pressure
    // connections), we add this hack for all platforms, for consistency. If this limit is ever
    // reached, we want to be sure to detect it, even when testing on NodeJS or Deno.
    //
    // See <https://github.com/smol-dot/smoldot/issues/109>.
    // TODO: do this properly eventually ^
    if stream.messages_queue_total_size >= 25 * 1024 * 1024 {
        return false;
    }

    stream.messages_queue_total_size += message.len();
    stream.messages_queue.push_back(message);
    stream.something_happened.notify(usize::MAX);
    false
}

pub(crate) fn connection_stream_opened(connection_id: u32, stream_id: u32, outbound: u32) {
    let mut lock = STATE.try_lock().unwrap();
    let connection = lock.connections.get_mut(&connection_id).unwrap();
    let direction = if outbound == 0 {
        SubstreamDirection::Inbound
    } else {
        SubstreamDirection::Outbound
    };
    if !connection.queue_opened_substream(stream_id, direction) {
        drop(lock);
        bindings::connection_stream_reset(connection_id, stream_id);
        return;
    }
    if lock
        .streams
        .insert((connection_id, Some(stream_id)), Stream::new())
        .is_some()
    {
        panic!("same stream_id used multiple times in connection_stream_opened")
    }
}

pub(crate) fn connection_reset(connection_id: u32, message: Box<[u8]>) {
    let message = str::from_utf8(&message)
        .unwrap_or_else(|_| panic!("non-UTF-8 message"))
        .to_owned();

    let mut lock = STATE.try_lock().unwrap();
    let connection = lock.connections.get_mut(&connection_id).unwrap();

    let pending = match &mut connection.inner {
        ConnectionInner::MultiStream {
            opened_substreams_to_pick_up,
            ..
        } => mem::take(opened_substreams_to_pick_up),
        _ => VecDeque::new(),
    };

    let connection_handles_alive = match &connection.inner {
        ConnectionInner::SingleStreamMsNoiseYamux { .. } => 1, // TODO: I believe that this is correct but a bit confusing; might be helpful to refactor with an enum or something
        ConnectionInner::MultiStream {
            connection_handles_alive,
            ..
        } => *connection_handles_alive,
        ConnectionInner::Reset { .. } => unreachable!(),
    };

    connection.inner = ConnectionInner::Reset {
        connection_handles_alive,
        _message: message.clone(),
    };

    connection.something_happened.notify(usize::MAX);

    for (stream_id, _) in pending {
        lock.streams.remove(&(connection_id, Some(stream_id)));
    }

    for ((_, _), stream) in lock
        .streams
        .range_mut((connection_id, Some(u32::MIN))..=(connection_id, Some(u32::MAX)))
    {
        stream.reset.get_or_insert_with(|| StreamError {
            message: message.clone(),
            code: None,
        });
        stream.discard_received();
        stream.something_happened.notify(usize::MAX);
    }
    if let Some(stream) = lock.streams.get_mut(&(connection_id, None)) {
        stream.reset.get_or_insert(StreamError {
            message,
            code: None,
        });
        stream.discard_received();
        stream.something_happened.notify(usize::MAX);
    }
}

pub(crate) fn stream_reset(
    connection_id: u32,
    stream_id: u32,
    message: Box<[u8]>,
    code: Option<u32>,
) {
    let message: String = str::from_utf8(&message)
        .unwrap_or_else(|_| panic!("non-UTF-8 message"))
        .to_owned();

    // Note that, as documented, it is illegal to call this function on single-stream substreams.
    // We can thus assume that the `stream_id` is valid.
    let mut lock = STATE.try_lock().unwrap();
    let stream = lock
        .streams
        .get_mut(&(connection_id, Some(stream_id)))
        .unwrap();
    stream.reset = Some(StreamError { message, code });
    stream.discard_received();
    stream.something_happened.notify(usize::MAX);
}

#[cfg(test)]
mod webtransport_tests {
    use super::*;
    use crate::bindings::test_host::{self, Call};
    use alloc::vec;
    use futures_util::FutureExt as _;
    use smoldot_light::platform::PlatformRef as _;

    fn open_test_stream(stream_id: u32) -> (MultiStreamWrapper, StreamWrapper) {
        let mut state = STATE.try_lock().unwrap();
        let id = state.next_connection_id;
        state.next_connection_id += 1;
        state.connections.insert(
            id,
            Connection {
                accept_substreams: true,
                webtransport: true,
                inner: initial_multistream_state(true),
                something_happened: event_listener::Event::new(),
            },
        );
        drop(state);

        let mut connection = MultiStreamWrapper(id);
        connection_stream_opened(id, stream_id, 0);
        let Some(Some((stream, SubstreamDirection::Inbound))) =
            PLATFORM_REF.next_substream(&mut connection).now_or_never()
        else {
            panic!("expected the newly opened stream");
        };
        (connection, stream)
    }

    fn stream_update_ready(stream: &mut StreamWrapper) -> bool {
        PLATFORM_REF
            .wait_read_write_again(pin::Pin::new(stream))
            .now_or_never()
            .is_some()
    }

    #[test]
    fn address_abi_vectors() {
        // Keep these vectors in sync with javascript/test/webtransport.mjs.
        for (ip, tag) in [("127.0.0.1", 20), ("::1", 21)] {
            let encoded = encode_webtransport_address(
                ip.parse().unwrap(),
                40000,
                "/a?b",
                &[[7; 32], [9; 32]],
            )
            .unwrap();
            let mut expected = vec![tag, 0x9c, 0x40, 2, 0, 0, 0];
            expected.extend([7; 32]);
            expected.extend([9; 32]);
            expected.extend([4, 0, 0, 0]);
            expected.extend(b"/a?b");
            expected.extend(ip.bytes());
            assert_eq!(encoded, expected);
        }
        let ip = "::1".parse().unwrap();
        assert!(encode_webtransport_address(ip, 40000, "/", &[]).is_none());
        for path in ["", "a", "@example.org/"] {
            assert!(encode_webtransport_address(ip, 40000, path, &[[7; 32]]).is_none());
        }
    }

    #[test]
    fn handshake_info_abi_vectors() {
        let mut rtc = vec![0];
        rtc.extend([7; 32]);
        assert_eq!(
            decode_multistream_handshake_info(&rtc),
            Some(MultiStreamHandshakeInfo::WebRtc {
                local_tls_certificate_sha256: [7; 32],
            })
        );
        for invalid in [vec![], vec![0], vec![1], vec![2], vec![0; 34]] {
            assert_eq!(decode_multistream_handshake_info(&invalid), None);
        }
    }

    #[test]
    fn buffered_bytes_precede_fin_and_fin_wakes_once() {
        let mut stream = Stream {
            read_closed: true,
            writable_bytes: Some(42),
            messages_queue: VecDeque::from([Box::from(&b"abc"[..]), Box::from(&b"def"[..])]),
            messages_queue_total_size: 6,
            ..Stream::new()
        };
        let mut buffer = Vec::new();
        let mut eof = false;
        assert!(stream.update_read_buffer(&mut buffer, Some(1), &mut eof));
        assert_eq!(buffer, b"abc");
        assert!(!eof);
        assert!(stream.update_read_buffer(&mut buffer, Some(100), &mut eof));
        assert_eq!(buffer, b"abcdef");
        assert!(eof);
        assert_eq!(stream.messages_queue_total_size, 0);
        assert_eq!(stream.writable_bytes, Some(42));
        assert!(stream.reset.is_none());
        assert!(!stream.update_read_buffer(&mut buffer, Some(100), &mut eof));
    }

    #[test]
    fn consuming_the_last_bytes_after_fin_wakes_the_protocol_once() {
        let _host = test_host::enter();
        let stream_id = 0;
        let (connection, mut stream) = open_test_stream(stream_id);
        let id = connection.0;
        stream_writable_bytes(id, stream_id, 32);
        assert!(!stream_message(id, stream_id, Box::new([42; 32])));
        assert!(!stream_message(id, stream_id, Box::new([]))); // FIN
        assert!(stream_update_ready(&mut stream));

        {
            let mut io = PLATFORM_REF
                .read_write_access(pin::Pin::new(&mut stream))
                .unwrap();
            assert!(io.expected_incoming_bytes.is_none());
            assert_eq!(
                io.incoming_bytes_take_array::<32>().unwrap(),
                Some([42; 32])
            );
        }

        // A protocol can consume the request on one poll and send its reply on the next.
        assert!(stream_update_ready(&mut stream));
        {
            let io = PLATFORM_REF
                .read_write_access(pin::Pin::new(&mut stream))
                .unwrap();
            assert_eq!(io.write_bytes_queueable, Some(32));
        }
        // An idle poll after FIN must not schedule another wake-up.
        assert!(!stream_update_ready(&mut stream));
    }

    fn full_read() -> Box<[u8]> {
        vec![0; WEBTRANSPORT_MAX_MESSAGE_BYTES].into_boxed_slice()
    }

    #[test]
    fn consuming_buffered_data_resumes_the_host_and_wakes_the_protocol_once() {
        let _host = test_host::enter();
        let stream_id = 7;
        let (connection, mut stream) = open_test_stream(stream_id);
        let id = connection.0;
        let almost_full = vec![0; WEBTRANSPORT_PAUSE_BYTES - 1].into_boxed_slice();
        assert!(!stream_message(id, stream_id, almost_full));
        assert!(stream_update_ready(&mut stream));
        assert!(stream_message(id, stream_id, Box::from(&[0][..])));
        assert!(stream_update_ready(&mut stream));
        assert!(test_host::take_calls().is_empty());

        {
            let mut io = PLATFORM_REF
                .read_write_access(pin::Pin::new(&mut stream))
                .unwrap();
            assert_eq!(io.incoming_bytes_take_array::<1>().unwrap(), Some([0]));
            io.expected_incoming_bytes = Some(4);
        }
        // The next four bytes are already buffered. Rust must wake without another host message.
        assert!(stream_update_ready(&mut stream));
        assert_eq!(
            test_host::take_calls(),
            [Call::ResumeReading(id, stream_id)]
        );

        {
            let mut io = PLATFORM_REF
                .read_write_access(pin::Pin::new(&mut stream))
                .unwrap();
            io.expected_incoming_bytes = Some(4);
            io.close_write();
        }
        // Leaving those bytes untouched doesn't schedule another wake or another resume.
        assert!(!stream_update_ready(&mut stream));
        assert_eq!(test_host::take_calls(), [Call::CloseSend(id, stream_id)]);
        drop(stream);
        drop(connection);
        assert_eq!(
            test_host::take_calls(),
            [Call::ResetStream(id, stream_id), Call::ResetConnection(id)]
        );
    }

    #[test]
    fn exceeding_the_receive_limit_resets_the_stream_once() {
        let _host = test_host::enter();
        let stream_id = 9;
        for (pause_first, message) in [
            (
                false,
                vec![0; WEBTRANSPORT_MAX_MESSAGE_BYTES + 1].into_boxed_slice(),
            ),
            (true, Box::from(&b"x"[..])),
        ] {
            let (connection, mut stream) = open_test_stream(stream_id);
            let id = connection.0;
            if pause_first {
                assert!(stream_message(id, stream_id, full_read()));
            }
            assert!(!stream_message(id, stream_id, message));
            assert_eq!(test_host::take_calls(), [Call::ResetStream(id, stream_id)]);

            assert!(stream_update_ready(&mut stream));
            let Err(error) = PLATFORM_REF.read_write_access(pin::Pin::new(&mut stream)) else {
                panic!("expected a receive limit error");
            };
            assert_eq!(
                error.to_string(),
                "WebTransport receive buffer limit exceeded"
            );
            drop(stream);
            drop(connection);
            assert_eq!(test_host::take_calls(), [Call::ResetConnection(id)]);
        }
    }

    #[test]
    fn unread_wrapper_bytes_keep_the_reader_paused_until_consumed() {
        let mut stream = Stream::new();
        assert!(stream.queue_webtransport_message(full_read()));
        assert!(!stream.update_read_window(0, Some(1)));

        let mut buffer = Vec::new();
        stream.update_read_buffer(&mut buffer, Some(1), &mut false);
        assert_eq!(buffer.len(), WEBTRANSPORT_MAX_MESSAGE_BYTES);
        // Polling for writes without consuming bytes leaves the window full.
        assert!(!stream.update_read_window(buffer.len(), Some(0)));
        stream.update_read_buffer(&mut buffer, Some(0), &mut false);
        assert!(!stream.update_read_window(buffer.len(), Some(0)));

        buffer.pop();
        assert!(stream.update_read_window(buffer.len(), Some(0)));
        assert!(!stream.update_read_window(buffer.len(), Some(0)));
        assert!(stream.queue_webtransport_message(Box::from(&b"x"[..])));
    }

    #[test]
    fn many_small_messages_pause_reading() {
        let mut stream = Stream::new();
        for _ in 1..WEBTRANSPORT_PAUSE_MESSAGES {
            assert!(!stream.queue_webtransport_message(Box::from(&b"x"[..])));
        }
        assert!(stream.queue_webtransport_message(Box::from(&b"x"[..])));
    }

    #[test]
    fn data_the_consumer_waits_for_never_holds_back_reading() {
        // A consumer waiting for a frame larger than the pause threshold gets the whole queue
        // on every update, so reading resumes until the frame is complete.
        let frame = 5 * 1024 * 1024;
        let mut stream = Stream::new();
        let mut buffer = Vec::new();
        while buffer.len() < frame {
            while !stream.queue_webtransport_message(full_read()) {}
            stream.update_read_buffer(&mut buffer, Some(frame), &mut false);
            assert_eq!(
                stream.update_read_window(buffer.len(), Some(frame)),
                buffer.len() < frame
            );
        }
    }

    #[test]
    fn discarding_received_data_frees_the_queue_without_resuming() {
        let mut stream = Stream::new();
        while !stream.queue_webtransport_message(full_read()) {}
        stream.discard_received();
        assert_eq!(stream.messages_queue_total_size, 0);
        assert_eq!(stream.messages_queue.capacity(), 0);
        assert!(!stream.update_read_window(0, Some(1)));
    }

    #[test]
    fn removing_pending_streams_resets_only_live_unclaimed_streams() {
        let _host = test_host::enter();
        let (connection, claimed) = open_test_stream(3);
        let id = connection.0;
        connection_stream_opened(id, 1, 0);
        connection_stream_opened(id, 2, 0);
        stream_reset(id, 2, Box::from(&b"peer reset"[..]), None);
        drop(connection);
        assert_eq!(test_host::take_calls(), [Call::ResetStream(id, 1)]);
        {
            let state = STATE.try_lock().unwrap();
            assert!(!state.streams.contains_key(&(id, Some(1))));
            assert!(!state.streams.contains_key(&(id, Some(2))));
            assert!(state.streams.contains_key(&(id, Some(3))));
        }
        drop(claimed);
        assert_eq!(
            test_host::take_calls(),
            [Call::ResetStream(id, 3), Call::ResetConnection(id)]
        );
    }

    #[test]
    fn only_inbound_streams_use_the_inbound_allowance() {
        let mut connection = Connection {
            accept_substreams: true,
            webtransport: true,
            inner: initial_multistream_state(true),
            something_happened: event_listener::Event::new(),
        };
        let limit = u32::try_from(WEBTRANSPORT_MAX_INBOUND_STREAMS).unwrap();
        for id in 0..limit {
            assert!(connection.queue_opened_substream(id, SubstreamDirection::Outbound));
            assert!(connection.queue_opened_substream(limit + id, SubstreamDirection::Inbound));
        }
        assert!(!connection.queue_opened_substream(2 * limit, SubstreamDirection::Inbound));
        assert!(connection.queue_opened_substream(2 * limit + 1, SubstreamDirection::Outbound));
    }

    #[test]
    fn stopping_the_send_half_preserves_a_later_receive_reset() {
        let _host = test_host::enter();
        for (stream_id, code) in [(1, Some(6)), (2, Some(u32::MAX)), (3, None)] {
            let (connection, mut stream) = open_test_stream(stream_id);
            let id = connection.0;
            stream_writable_bytes(id, stream_id, 42);
            assert!(stream_update_ready(&mut stream));
            {
                let io = PLATFORM_REF
                    .read_write_access(pin::Pin::new(&mut stream))
                    .unwrap();
                assert_eq!(io.write_bytes_queueable, Some(42));
            }
            stream_send_closed(id, stream_id);
            // An in-flight credit notification cannot reopen the send half.
            stream_writable_bytes(id, stream_id, 1);
            assert!(stream_update_ready(&mut stream));
            {
                let io = PLATFORM_REF
                    .read_write_access(pin::Pin::new(&mut stream))
                    .unwrap();
                assert!(io.write_bytes_queueable.is_none());
                assert!(io.expected_incoming_bytes.is_some());
            }
            stream_reset(id, stream_id, Box::from(&b"reset by peer"[..]), code);
            connection_reset(id, Box::from(&b"session closed"[..]));
            assert!(stream_update_ready(&mut stream));
            let Err(error) = PLATFORM_REF.read_write_access(pin::Pin::new(&mut stream)) else {
                panic!("expected the peer's stream reset");
            };
            assert_eq!(error.to_string(), "reset by peer");
            assert_eq!(
                smoldot_light::platform::StreamError::remote_reset_code(&error),
                code
            );
            drop(stream);
            drop(connection);
            assert!(test_host::take_calls().is_empty());
        }
    }
}
