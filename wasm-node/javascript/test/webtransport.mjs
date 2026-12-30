// Smoldot
// Copyright (C) 2019-2026  Parity Technologies (UK) Ltd.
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

import test from 'ava';
import { connect } from '../dist/mjs/internals/browser-connect.js';
import { start as startClient } from '../dist/mjs/internals/client.js';
import { connectToInstanceServer, startInstanceServer } from '../dist/mjs/internals/remote-instance.js';
import { decodeWebTransportAddress, encodeMultistreamHandshakeInfo, startLocalInstance } from '../dist/mjs/internals/local-instance.js';

const tick = () => new Promise(resolve => setImmediate(resolve));

function deferred() {
    let resolve, reject;
    const promise = new Promise((a, b) => {
        resolve = a;
        reject = b;
    });
    return { promise, resolve, reject };
}

function rawStream(write = () => { }) {
    const events = [];
    let controller, writerController;
    const stream = {
        readable: new ReadableStream({
            type: 'bytes',
            start(c) {
                controller = {
                    enqueue(bytes) { c.enqueue(bytes); },
                    close() {
                        c.close();
                        c.byobRequest?.respond(0);
                    },
                    error(error) { c.error(error); },
                };
            },
            cancel() { events.push('cancel'); },
        }),
        writable: new WritableStream({
            start(c) { writerController = c; },
            write(bytes) {
                events.push([...bytes]);
                return write(bytes);
            },
            close() { events.push('fin'); },
            abort() { events.push('abort'); },
        }),
    };
    return { stream, events, controller, writerController };
}

function config() {
    const events = [];
    return {
        events,
        address: { ty: 'webtransport', ip: '127.0.0.1', port: 40000, path: '/', certHashes: [new Uint8Array(32).fill(7)] },
        onMultistreamHandshakeInfo: info => events.push(['handshake-info', info]),
        onConnectionReset: reason => events.push(['reset', reason]),
        onStreamOpened: (id, direction) => events.push(['open', id, direction]),
        onStreamReset: (id, reason, code) => events.push(['stream-reset', id, reason, code]),
        onStreamSendClosed: id => events.push(['send-closed', id]),
        onWritableBytes: (bytes, id) => events.push(['credit', bytes, id]),
        onMessage: (bytes, id) => events.push(['data', [...bytes], id]),
    };
}

function mockWebTransport(t) {
    const original = globalThis.WebTransport;
    const sessions = [];
    globalThis.WebTransport = class {
        constructor(url, options) {
            this.url = url;
            this.options = options;
            this.readyControl = deferred();
            this.ready = this.readyControl.promise;
            this.closedControl = deferred();
            this.closed = this.closedControl.promise;
            this.incomingBidirectionalStreams = new ReadableStream({ start: c => { this.incoming = c; } });
            this.created = [];
            sessions.push(this);
        }
        createBidirectionalStream() {
            const pending = deferred();
            this.created.push(pending);
            return pending.promise;
        }
        close() { this.closedControl.resolve(); }
    };
    t.teardown(() => { globalThis.WebTransport = original; });
    return sessions;
}

function start(t, cfg = config()) {
    const sessions = mockWebTransport(t);
    const connection = connect(cfg);
    t.teardown(() => connection.reset());
    return { cfg, connection, sessions };
}

async function setup(t) {
    const { cfg, connection, sessions } = start(t);
    await tick();
    const session = sessions[0];
    session.readyControl.resolve();
    await tick();
    return { cfg, connection, session };
}

async function open(connection, session, raw) {
    connection.openOutSubstream();
    await tick();
    session.created.at(-1).resolve(raw.stream);
    await tick();
}

// A WebTransport address in the Rust ABI: tag, port 40000, one 32-byte hash per fill byte,
// path, IP.
function encodeWebTransportAddress(ip = '127.0.0.1', tag = 20, fills = [7], path = '/') {
    const count = [fills.length, 0, 0, 0];
    const pathBytes = new TextEncoder().encode(path);
    return new Uint8Array([
        tag, 0x9c, 0x40, ...count, ...fills.flatMap(fill => new Array(32).fill(fill)),
        pathBytes.length, 0, 0, 0, ...pathBytes, ...new TextEncoder().encode(ip),
    ]);
}

const instanceConfig = { maxLogLevel: 0, cpuRateLimit: 1, performanceNow: () => 0 };

// Stubs `WebAssembly.instantiate` with `exports`; `wasm.bindings` are the instance's imports.
function fakeWasm(t, exports = {}) {
    const original = WebAssembly.instantiate;
    const memory = new WebAssembly.Memory({ initial: 1 });
    const wasm = { memory, bindings: undefined };
    WebAssembly.instantiate = async (module, imports) => {
        // Node itself also instantiates modules lazily (undici's HTTP parser on Node 22).
        if (!imports?.smoldot)
            return original.call(WebAssembly, module, imports);
        wasm.bindings = imports.smoldot;
        return { exports: { memory, init() { }, advance_execution() { }, ...exports } };
    };
    t.teardown(() => { WebAssembly.instantiate = original; });
    return wasm;
}

function newConnection({ memory, bindings }, id, bytes, offset) {
    new Uint8Array(memory.buffer).set(bytes, offset);
    bindings.connection_new(id, offset, bytes.length);
}

async function startInstance(t, wasm, worker, eventCallback) {
    const configuration = { ...instanceConfig, envVars: [], getRandomValues() { } };
    if (!worker) {
        const instance = await startLocalInstance(configuration, {}, eventCallback);
        t.teardown(() => instance.shutdownExecutor());
        return instance;
    }
    const { port1, port2 } = new MessageChannel();
    const server = startInstanceServer(configuration, port2);
    const instance = await connectToInstanceServer({
        ...configuration, wasmModule: Promise.resolve({}), portToServer: port1, eventCallback,
    });
    while (!wasm.bindings) await tick();
    t.teardown(async () => {
        instance.shutdownExecutor();
        await server;
        port1.close();
        port2.close();
    });
    return instance;
}

test('address decoding copies certificate hashes; handshake tags match Rust', t => {
    for (const [ip, tag] of [['127.0.0.1', 20], ['::1', 21]]) {
        // Keep these vectors in sync with `address_abi_vectors` in rust/src/platform.rs.
        const bytes = encodeWebTransportAddress(ip, tag, [7, 9], '/a?b');
        t.deepEqual([...bytes.subarray(71)], [4, 0, 0, 0, ...new TextEncoder().encode('/a?b' + ip)]);
        const decoded = decodeWebTransportAddress(bytes);
        t.deepEqual(decoded, { ty: 'webtransport', ip, port: 40000, path: '/a?b', certHashes: [new Uint8Array(32).fill(7), new Uint8Array(32).fill(9)] });
        bytes.fill(0);
        t.is(decoded.certHashes[0][0], 7);
    }
    t.deepEqual([...encodeMultistreamHandshakeInfo({ handshake: 'webtransport' })], [2]);
    t.deepEqual([...encodeMultistreamHandshakeInfo({ handshake: 'webrtc', localTlsCertificateSha256: new Uint8Array(32).fill(7) })], [0, ...new Array(32).fill(7)]);
});

test('rejects malformed WebTransport addresses and handshake metadata', t => {
    const valid = encodeWebTransportAddress();
    for (let length = 0; length < valid.length; length++)
        t.throws(() => decodeWebTransportAddress(valid.slice(0, length)));
    // The path is appended to the host and port, and must not be able to replace them.
    for (const path of ['', 'a', '@example.org/'])
        t.throws(() => decodeWebTransportAddress(encodeWebTransportAddress('127.0.0.1', 20, [7], path)));
    const pathTooLong = valid.slice();
    new DataView(pathTooLong.buffer).setUint32(39, 0xffffffff, true);
    t.throws(() => decodeWebTransportAddress(pathTooLong));
    for (const count of [0, 2, 0xffffffff]) {
        const invalid = valid.slice();
        new DataView(invalid.buffer).setUint32(3, count, true);
        t.throws(() => decodeWebTransportAddress(invalid));
    }
    for (const [tag, ip] of [[20, 'localhost'], [20, '999.0.0.1'], [20, '127.1'], [21, '::gg'], [21, '::::'], [21, '::1/path'], [21, '[::1]']])
        t.throws(() => decodeWebTransportAddress(encodeWebTransportAddress(ip, tag)));
    t.throws(() => encodeMultistreamHandshakeInfo({ handshake: 'webrtc', localTlsCertificateSha256: new Uint8Array(31) }));
});

test.serial('passes certificate hashes, path and IPv6 URL; remote FIN leaves sending open', async t => {
    const cfg = config();
    cfg.address.ip = '::1';
    cfg.address.path = '/.well-known/libp2p-webtransport?type=noise';
    const { connection, sessions } = start(t, cfg);
    await tick();
    const session = sessions[0];
    t.deepEqual(cfg.events, [['handshake-info', { handshake: 'webtransport' }]]);
    t.is(session.url, 'https://[::1]:40000/.well-known/libp2p-webtransport?type=noise');
    t.is(session.options.serverCertificateHashes[0].algorithm, 'sha-256');
    t.deepEqual(new Uint8Array(session.options.serverCertificateHashes[0].value), cfg.address.certHashes[0]);
    session.readyControl.resolve();
    await tick();
    const raw = rawStream();
    session.incoming.enqueue(raw.stream);
    await tick();
    raw.controller.enqueue(new Uint8Array([1, 2]));
    raw.controller.close();
    await tick();
    t.deepEqual(cfg.events.filter(e => e[0] === 'data'), [['data', [1, 2], 0], ['data', [], 0]]);
    t.deepEqual(cfg.events[1], ['open', 0, 'inbound']);
    connection.send([new Uint8Array([3])], 0);
    await tick();
    t.deepEqual(raw.events, [[3]]);
    t.false(cfg.events.some(e => e[0].includes('reset')));
});

test.serial('write backpressure copies data and FIN follows pending writes without new credit', async t => {
    const { cfg, connection, session } = await setup(t);
    const writing = deferred();
    const raw = rawStream(() => writing.promise);
    await open(connection, session, raw);
    const bytes = new Uint8Array([8, 9]);
    connection.send([bytes], 0);
    bytes.fill(0);
    await tick();
    t.deepEqual(raw.events, [[8, 9]]);
    t.deepEqual(cfg.events.filter(e => e[0] === 'credit'), [['credit', 65536, 0]]);
    connection.closeSend(0);
    await tick();
    t.false(raw.events.includes('fin'));
    writing.resolve();
    await tick();
    t.deepEqual(raw.events, [[8, 9], 'fin']);
    t.deepEqual(cfg.events.filter(e => e[0] === 'credit'), [['credit', 65536, 0]]);
    raw.controller.enqueue(new Uint8Array([4]));
    await tick();
    t.true(cfg.events.some(e => e[0] === 'data' && e[1][0] === 4));
});

test.serial('completed writes return exact credit and excessive writes reset only the stream', async t => {
    const { cfg, connection, session } = await setup(t);
    const raw = rawStream();
    await open(connection, session, raw);
    connection.send([new Uint8Array([1, 2]), new Uint8Array([3])], 0);
    await tick();
    t.deepEqual(cfg.events.filter(e => e[0] === 'credit'), [['credit', 65536, 0], ['credit', 3, 0]]);
    connection.send([new Uint8Array(65537)], 0);
    // `send` is called by Rust, which must not be re-entered.
    t.false(cfg.events.some(e => e[0] === 'stream-reset'));
    await tick();
    t.is(cfg.events.filter(e => e[0] === 'stream-reset').length, 1);
    t.false(cfg.events.some(e => e[0] === 'reset'));
    t.true(raw.events.includes('cancel'));
    t.true(raw.events.includes('abort'));
});

test.serial('local reset suppresses callbacks, including streams created after reset', async t => {
    const { cfg, connection, session } = await setup(t);
    const raw = rawStream();
    await open(connection, session, raw);
    const before = cfg.events.length;
    connection.reset(0);
    await tick();
    t.is(cfg.events.length, before);
    t.deepEqual(raw.events.sort(), ['abort', 'cancel']);
    connection.openOutSubstream();
    await tick();
    connection.reset();
    const late = rawStream();
    session.created.at(-1).resolve(late.stream);
    await tick();
    t.deepEqual(late.events.sort(), ['abort', 'cancel']);
    t.is(cfg.events.length, before);
});

const transportError = (message, fields) => Object.assign(new Error(message), fields);

for (const [name, error, reason, code] of [
    ['application code', transportError('no data', { source: 'stream', streamErrorCode: 6 }), 'no data', 6],
    ['no source', transportError('busy', { streamErrorCode: 2 }), 'busy', 2],
    ['code 0', transportError('zero', { source: 'stream', streamErrorCode: 0 }), 'zero', 0],
    ['largest code', transportError('largest', { source: 'stream', streamErrorCode: 0xffffffff }), 'largest', 0xffffffff],
    ['plain', new Error('plain reset'), 'plain reset', undefined],
    // Firefox fails the read with a plain TypeError and no code.
    ['TypeError without a code', new TypeError('Error in input stream'), 'Error in input stream', undefined],
    ['session', transportError('session reset', { source: 'session', streamErrorCode: 6 }), 'session reset', undefined],
]) {
    test.serial(`reader reset reports ${name} error once`, async t => {
        const { cfg, connection, session } = await setup(t);
        const raw = rawStream();
        await open(connection, session, raw);
        raw.controller.error(error);
        await tick();
        await tick();
        t.deepEqual(cfg.events.filter(e => e[0] === 'stream-reset'), [['stream-reset', 0, reason, code]]);
        t.false(cfg.events.some(e => e[0] === 'reset'));
        t.true(raw.events.includes('abort'));
    });
}

test.serial('STOP_SENDING ends only the sending half', async t => {
    const { cfg, connection, session } = await setup(t);
    const ack = deferred();
    const delivered = [];
    cfg.onMessage = bytes => {
        delivered.push([...bytes]);
        return delivered.length === 1 ? ack.promise : undefined;
    };
    const raw = rawStream();
    await open(connection, session, raw);
    // The response and FIN are queued, and the first chunk is still being delivered.
    raw.controller.enqueue(new Uint8Array([1]));
    await tick();
    raw.controller.enqueue(new Uint8Array([2, 3]));
    raw.controller.close();
    raw.writerController.error(transportError('STOP_SENDING', { source: 'stream', streamErrorCode: 0 }));
    await tick();
    ack.resolve();
    await tick();
    t.deepEqual(delivered, [[1], [2, 3], []]);
    t.false(cfg.events.some(e => e[0].includes('reset')));
    // A write already in transit from a worker can arrive after the closure notification.
    connection.send([new Uint8Array([4])], 0);
    await tick();
    t.false(raw.events.some(Array.isArray));
    t.deepEqual(cfg.events.filter(e => e[0] === 'send-closed'), [['send-closed', 0]]);
    t.deepEqual(cfg.events.filter(e => e[0] === 'credit'), [['credit', 65536, 0]]);
});

test.serial('a failed write reports send closure once and still allows a receive reset', async t => {
    const { cfg, connection, session } = await setup(t);
    const raw = rawStream(() => Promise.reject(transportError('STOP_SENDING', { source: 'stream', streamErrorCode: 0 })));
    await open(connection, session, raw);
    connection.send([new Uint8Array([1])], 0);
    await tick();
    t.deepEqual(cfg.events.filter(e => e[0] === 'send-closed'), [['send-closed', 0]]);
    raw.controller.error(transportError('no data', { source: 'stream', streamErrorCode: 6 }));
    await tick();
    await tick();
    t.deepEqual(cfg.events.filter(e => e[0] === 'stream-reset'), [['stream-reset', 0, 'no data', 6]]);
});

test.serial('invalid application error codes are omitted', async t => {
    const { cfg, connection, session } = await setup(t);
    const errors = [null, '6', 6.5, -1, 2 ** 32].map(streamErrorCode =>
        Object.assign(new Error('peer reset'), { source: 'stream', streamErrorCode }));
    errors.push(null);
    for (const error of errors) {
        const raw = rawStream();
        await open(connection, session, raw);
        raw.controller.error(error);
        await tick();
    }
    t.deepEqual(cfg.events.filter(event => event[0] === 'stream-reset'),
        errors.map((error, id) => ['stream-reset', id, error?.message ?? 'null', undefined]));
});

test.serial('failed stream creation and duplicate session failures report one connection reset', async t => {
    const { cfg, connection, session } = await setup(t);
    connection.openOutSubstream();
    await tick();
    session.created[0].reject(new Error('stream limit'));
    session.closedControl.reject(new Error('closed'));
    await tick();
    t.is(cfg.events.filter(e => e[0] === 'reset').length, 1);
});

test.serial('connection setup errors are reported asynchronously', async t => {
    const { cfg, sessions } = start(t);
    await tick();
    sessions[0].readyControl.reject(new Error('certificate rejected'));
    sessions[0].closedControl.reject(new Error('session failed'));
    await tick();
    t.is(cfg.events.filter(e => e[0] === 'reset').length, 1);
    for (const ctor of [undefined, class { constructor() { throw new Error('constructor'); } }]) {
        globalThis.WebTransport = ctor;
        const cfg = config();
        connect(cfg);
        t.deepEqual(cfg.events, []);
        await tick();
        t.is(cfg.events.filter(e => e[0] === 'reset').length, 1);
        const cancelled = config();
        const connection = connect(cancelled);
        connection.reset();
        await tick();
        t.deepEqual(cancelled.events, []);
    }
});

test.serial('local instance decodes transport tags, handshake metadata and FIN', async t => {
    const calls = [];
    const events = [];
    const readBuffer = index => {
        const length = wasm.bindings.buffer_size(index);
        wasm.bindings.buffer_copy(index, 0);
        return [...new Uint8Array(wasm.memory.buffer, 0, length)];
    };
    const wasm = fakeWasm(t, {
        connection_multi_stream_set_handshake_info(id, index) { calls.push(['metadata', id, readBuffer(index)]); },
        stream_message(id, stream, index) { calls.push(['message', id, stream, readBuffer(index)]); },
    });
    const instance = await startLocalInstance({ ...instanceConfig, forbidWebRtc: true }, {}, event => events.push(event));
    t.teardown(() => instance.shutdownExecutor());
    for (const tag of [16, 17, 18]) t.is(wasm.bindings.connection_type_supported(tag), 0);
    for (const tag of [20, 21]) t.is(wasm.bindings.connection_type_supported(tag), 1);
    const dns = new Uint8Array([18, 0x9c, 0x40, 4, ...new Array(32).fill(7), ...new TextEncoder().encode('example.com')]);
    newConnection(wasm, 1, dns, 100);
    newConnection(wasm, 5, encodeWebTransportAddress(), 200);
    t.deepEqual(events.filter(event => event.ty === 'new-connection'), [
        { ty: 'new-connection', connectionId: 1, address: { ty: 'webrtc', targetPort: 40000, hostname: 'example.com', family: 4, remoteTlsCertificateSha256: new Uint8Array(32).fill(7) } },
        { ty: 'new-connection', connectionId: 5, address: { ty: 'webtransport', ip: '127.0.0.1', port: 40000, path: '/', certHashes: [new Uint8Array(32).fill(7)] } },
    ]);
    t.throws(() => decodeWebTransportAddress(dns));
    instance.connectionMultiStreamSetHandshakeInfo(5, { handshake: 'webtransport' });
    instance.streamMessage(5, new Uint8Array([9]), 0);
    instance.streamMessage(5, new Uint8Array(0), 0);
    t.deepEqual(calls, [['metadata', 5, [2]], ['message', 5, 0, [9]], ['message', 5, 0, []]]);
    const forbidding = await startLocalInstance({ ...instanceConfig, forbidWebTransport: true }, {}, () => { });
    t.teardown(() => forbidding.shutdownExecutor());
    for (const tag of [20, 21]) t.is(wasm.bindings.connection_type_supported(tag), 0);
});

test.serial('reports handshake metadata before the session is ready', async t => {
    const { cfg, connection, sessions } = start(t);
    connection.openOutSubstream();
    await tick();
    t.deepEqual(cfg.events, [['handshake-info', { handshake: 'webtransport' }]]);
    t.is(sessions[0].created.length, 0);
    sessions[0].readyControl.resolve();
    await tick();
    t.is(sessions[0].created.length, 1);
    connection.reset();
    const raw = rawStream();
    sessions[0].created[0].resolve(raw.stream);
    await tick();
});

test.serial('WebRTC grants no credit when an opened stream is rejected', async t => {
    const original = globalThis.RTCPeerConnection;
    let pc;
    globalThis.RTCPeerConnection = class {
        static async generateCertificate() { return { getFingerprints: () => [{ algorithm: 'sha-256', value: new Array(32).fill('07').join(':') }] }; }
        constructor() { pc = this; }
        close() { }
    };
    t.teardown(() => { globalThis.RTCPeerConnection = original; });
    const cfg = config();
    cfg.address = { ty: 'webrtc', targetIp: '192.0.2.1', targetPort: 1, ipVersion: 4, remoteTlsCertificateSha256: new Uint8Array(32) };
    let connection;
    cfg.onStreamOpened = id => connection.reset(id);
    connection = connect(cfg);
    t.teardown(() => connection.reset());
    await tick();
    const channel = { close() { } };
    pc.ondatachannel({ channel });
    channel.onopen();
    t.false(cfg.events.some(event => event[0] === 'credit'));
});

for (const worker of [false, true]) for (const { name, blocked, unclaimed, paused, beforeFin } of [
    { name: 'response', blocked: false, unclaimed: false },
    { name: 'blocked response', blocked: true, unclaimed: false },
    { name: 'blocked response before the remote FIN', blocked: true, beforeFin: true },
    { name: 'blocked response after FIN during a read pause', blocked: true, paused: true },
    { name: 'response with an unclaimed stream', blocked: false, unclaimed: true },
    { name: 'blocked response with an unclaimed stream', blocked: true, unclaimed: true },
]) {
    test.serial(`${worker ? 'worker' : 'local'} graceful reset drains ${name} without callbacks to dropped handles`, async t => {
        const sessions = mockWebTransport(t);
        let connection, instance;
        const callbacksAfterDrop = [];
        const openedStreams = new Set();
        const droppedStreams = new Set();
        const requestReceived = deferred();
        let dropped = false;
        function respondAndDrop(id, stream) {
            const { bindings, memory } = wasm;
            new Uint8Array(memory.buffer)[200] = 42;
            new DataView(memory.buffer).setUint32(100, 200, true);
            new DataView(memory.buffer).setUint32(104, 1, true);
            bindings.stream_send(id, stream, 100, 1);
            bindings.stream_send_close(id, stream);
            droppedStreams.add(stream);
            bindings.connection_stream_reset(id, stream);
            if (!unclaimed) {
                dropped = true;
                bindings.reset_connection(id);
            }
        }
        const wasm = fakeWasm(t, {
            connection_multi_stream_set_handshake_info() { },
            connection_stream_opened(_, stream) { openedStreams.add(stream); },
            stream_reset(_, stream) { if (dropped || droppedStreams.has(stream)) callbacksAfterDrop.push('reset'); },
            stream_writable_bytes(_, stream) { if (dropped || droppedStreams.has(stream)) callbacksAfterDrop.push('credit'); },
            stream_message(id, stream, index) {
                if (dropped || droppedStreams.has(stream)) callbacksAfterDrop.push('message');
                if (paused) {
                    t.is(wasm.bindings.buffer_size(index), 65536);
                    requestReceived.resolve();
                    return 1;
                }
                // Either the peer's FIN ends the request, or the peer keeps its sending half
                // open until it has read the response.
                if ((wasm.bindings.buffer_size(index) === 0) === !beforeFin) respondAndDrop(id, stream);
            },
        });
        t.teardown(() => connection?.reset());
        const events = [];
        const eventCallback = event => {
            events.push(event);
            if (event.ty === 'new-connection') {
                connection = connect({
                    address: event.address,
                    onMultistreamHandshakeInfo: info => instance.connectionMultiStreamSetHandshakeInfo(1, info),
                    onStreamOpened: (id, direction) => instance.streamOpened(1, id, direction),
                    onMessage: (data, id) => instance.streamMessage(1, data, id),
                    onWritableBytes: (bytes, id) => instance.streamWritableBytes(1, bytes, id),
                    onStreamReset: (id, reason, code) => instance.streamReset(1, id, reason, code),
                    onConnectionReset: () => { if (dropped) callbacksAfterDrop.push('connection-reset'); },
                });
            } else if (event.ty === 'stream-send') connection.send(event.data, event.streamId);
            else if (event.ty === 'stream-send-close') connection.closeSend(event.streamId);
            else if (event.ty === 'connection-stream-reset') connection.reset(event.streamId);
            else if (event.ty === 'connection-reset') connection.reset(undefined, true);
        };
        instance = await startInstance(t, wasm, worker, eventCallback);
        newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
        while (!sessions.length) await tick();
        sessions[0].readyControl.resolve();
        await tick();
        const write = deferred();
        const raw = rawStream(() => blocked ? write.promise : undefined);
        sessions[0].incoming.enqueue(raw.stream);
        await tick();
        if (paused) {
            raw.controller.enqueue(new Uint8Array(65536));
            await requestReceived.promise;
        }
        if (beforeFin) raw.controller.enqueue(new Uint8Array([1]));
        else raw.controller.close();
        if (paused) {
            // The browser sees FIN while Rust has paused the reader at the receive window.
            // Rust consumes the request, replies and drops both handles without another poll.
            await tick();
            respondAndDrop(1, 0);
        }
        let unclaimedStream;
        if (unclaimed) {
            while (!events.some(event => event.ty === 'connection-stream-reset' && event.streamId === 0)) await tick();
            unclaimedStream = rawStream();
            sessions[0].incoming.enqueue(unclaimedStream.stream);
            while (!openedStreams.has(1)) await tick();
            // Simulate dropping an unclaimed stream and then the connection in Rust.
            droppedStreams.add(1);
            wasm.bindings.connection_stream_reset(1, 1);
            dropped = true;
            wasm.bindings.reset_connection(1);
        }
        while (!events.some(event => event.ty === 'connection-reset')) await tick();
        await tick();
        t.deepEqual(raw.events.filter(Array.isArray), [[42]]);
        if (blocked) t.false(raw.events.includes('fin'));
        write.resolve();
        await tick();
        // Without the remote FIN, the peer is also told to stop sending.
        t.deepEqual(raw.events.filter(event => event !== 'cancel'), [[42], 'fin']);
        t.is(raw.events.includes('cancel'), !!beforeFin);
        t.false(raw.stream.readable.locked);
        if (unclaimed) {
            t.true(unclaimedStream.events.includes('abort'));
            t.true(unclaimedStream.events.includes('cancel'));
            t.false(unclaimedStream.events.includes('fin'));
            const drops = events.filter(event => event.ty === 'connection-stream-reset' || event.ty === 'connection-reset');
            t.deepEqual(drops.map(event => event.streamId), [0, 1, undefined]);
        }
        t.deepEqual(callbacksAfterDrop, []);
    });
}

test.serial('worker drains a stream dropped after the page reads FIN but before the worker gets it', async t => {
    const sessions = mockWebTransport(t);
    let connection, instance;
    const finPosted = deferred(), finalDrop = deferred(), writeStarted = deferred();
    let finSeenByRust = false;
    const wasm = fakeWasm(t, {
        connection_multi_stream_set_handshake_info() { },
        connection_stream_opened() { },
        stream_reset() { },
        stream_writable_bytes() { },
        stream_message(id, stream, index) {
            const { bindings, memory } = wasm;
            if (bindings.buffer_size(index) === 0) {
                finSeenByRust = true;
                return 0;
            }
            new Uint8Array(memory.buffer)[200] = 42;
            new DataView(memory.buffer).setUint32(100, 200, true);
            new DataView(memory.buffer).setUint32(104, 1, true);
            bindings.stream_send(id, stream, 100, 1);
            bindings.stream_send_close(id, stream);
            return 0;
        },
    });
    t.teardown(() => connection?.reset());
    const eventCallback = event => {
        if (event.ty === 'new-connection') {
            connection = connect({
                address: event.address,
                onMultistreamHandshakeInfo: info => instance.connectionMultiStreamSetHandshakeInfo(1, info),
                onStreamOpened: (id, direction) => instance.streamOpened(1, id, direction),
                onMessage: (data, id) => {
                    const delivered = instance.streamMessage(1, data, id);
                    if (data.length === 0) finPosted.resolve();
                    return delivered;
                },
                onWritableBytes: (bytes, id) => instance.streamWritableBytes(1, bytes, id),
                onStreamSendClosed: () => { },
                onStreamReset: (id, reason, code) => instance.streamReset(1, id, reason, code),
                onConnectionReset: () => { },
            });
        } else if (event.ty === 'stream-send') connection.send(event.data, event.streamId);
        else if (event.ty === 'stream-send-close') connection.closeSend(event.streamId);
        else if (event.ty === 'connection-stream-reset') connection.reset(event.streamId);
        else if (event.ty === 'connection-reset') {
            connection.reset(undefined, true);
            finalDrop.resolve();
        }
    };
    instance = await startInstance(t, wasm, true, eventCallback);
    newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
    while (!sessions.length) await tick();
    sessions[0].readyControl.resolve();
    await tick();
    const write = deferred();
    const raw = rawStream(() => { writeStarted.resolve(); return write.promise; });
    sessions[0].incoming.enqueue(raw.stream);
    raw.controller.enqueue(new Uint8Array([1]));
    await writeStarted.promise;
    raw.controller.close();
    await finPosted.promise;
    t.false(finSeenByRust);
    wasm.bindings.connection_stream_reset(1, 0);
    wasm.bindings.reset_connection(1);
    await finalDrop.promise;
    write.resolve();
    await sessions[0].closed;
    t.deepEqual(raw.events, [[42], 'fin']);
});

for (const worker of [false, true]) {
    test.serial(`${worker ? 'worker' : 'local'} preserves optional reset codes across the Wasm ABI`, async t => {
        const sessions = mockWebTransport(t);
        const resets = [];
        const wasm = fakeWasm(t, {
            connection_multi_stream_set_handshake_info() { },
            connection_stream_opened() { },
            stream_writable_bytes() { },
            stream_reset(id, stream, index, hasCode, code) {
                const length = wasm.bindings.buffer_size(index);
                wasm.bindings.buffer_copy(index, 0);
                const message = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, 0, length));
                resets.push([id, stream, message, hasCode, code]);
            },
        });
        let connection, instance;
        const eventCallback = event => {
            if (event.ty !== 'new-connection') return;
            connection = connect({
                address: event.address,
                onMultistreamHandshakeInfo: info => instance.connectionMultiStreamSetHandshakeInfo(1, info),
                onStreamOpened: (id, direction) => instance.streamOpened(1, id, direction),
                onMessage: (data, id) => instance.streamMessage(1, data, id),
                onWritableBytes: (bytes, id) => instance.streamWritableBytes(1, bytes, id),
                onStreamReset: (id, reason, code) => instance.streamReset(1, id, reason, code),
                onConnectionReset: () => { },
            });
        };
        t.teardown(() => connection?.reset());
        instance = await startInstance(t, wasm, worker, eventCallback);
        newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
        while (!sessions.length) await tick();
        sessions[0].readyControl.resolve();
        await tick();
        const streamWithCode = rawStream();
        const streamWithoutCode = rawStream();
        sessions[0].incoming.enqueue(streamWithCode.stream);
        await tick();
        sessions[0].incoming.enqueue(streamWithoutCode.stream);
        await tick();
        streamWithCode.controller.error(Object.assign(new Error('Received RESET_STREAM.'), { source: 'stream', streamErrorCode: 6 }));
        while (resets.length < 1) await tick();
        streamWithoutCode.controller.error(new TypeError('Error in input stream'));
        while (resets.length < 2) await tick();
        t.deepEqual(resets, [[1, 0, 'Received RESET_STREAM.', 1, 6], [1, 1, 'Error in input stream', 0, 0]]);
    });
}

for (const worker of [false, true]) {
    test.serial(`${worker ? 'worker' : 'local'} an inbound stream that Rust refuses is aborted alone`, async t => {
        const sessions = mockWebTransport(t);
        const opened = [], credited = [];
        const wasm = fakeWasm(t, {
            connection_multi_stream_set_handshake_info() { },
            connection_stream_opened(id, stream) {
                opened.push(stream);
                // Rust refuses a stream over its inbound limit before this call returns.
                if (stream === 1) wasm.bindings.connection_stream_reset(id, stream);
            },
            stream_writable_bytes(_, stream) { credited.push(stream); },
            stream_reset() { t.fail('no stream was reset by the peer'); },
        });
        let connection, instance, connectionReset = false;
        const eventCallback = event => {
            if (event.ty === 'new-connection') {
                connection = connect({
                    address: event.address,
                    onMultistreamHandshakeInfo: info => instance.connectionMultiStreamSetHandshakeInfo(1, info),
                    onStreamOpened: (id, direction) => instance.streamOpened(1, id, direction),
                    onMessage: (data, id) => instance.streamMessage(1, data, id),
                    onWritableBytes: (bytes, id) => instance.streamWritableBytes(1, bytes, id),
                    onStreamReset: (id, reason, code) => instance.streamReset(1, id, reason, code),
                    onConnectionReset: () => { connectionReset = true; },
                });
            } else if (event.ty === 'connection-stream-reset') connection.reset(event.streamId);
        };
        t.teardown(() => connection?.reset());
        instance = await startInstance(t, wasm, worker, eventCallback);
        newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
        while (!sessions.length) await tick();
        sessions[0].readyControl.resolve();
        await tick();
        const raws = [rawStream(), rawStream(), rawStream()];
        for (const raw of raws) sessions[0].incoming.enqueue(raw.stream);
        while (credited.length < 2) await tick();
        await tick();
        t.deepEqual(opened, [0, 1, 2]);
        t.deepEqual(credited, [0, 2]);
        t.deepEqual(raws.map(raw => raw.events.slice().sort()), [[], ['abort', 'cancel'], []]);
        t.false(connectionReset);
    });
}

for (const worker of [false, true]) {
    test.serial(`${worker ? 'worker' : 'local'} paused reads handle resume, send closure and receive reset`, async t => {
        const sessions = mockWebTransport(t);
        const received = [];
        const stopped = deferred(), reset = deferred();
        const wasm = fakeWasm(t, {
            connection_multi_stream_set_handshake_info() { },
            connection_stream_opened() { },
            stream_writable_bytes() { },
            stream_send_closed(id, stream) { stopped.resolve([id, stream]); },
            stream_reset(id, stream, _, hasCode, code) { reset.resolve([id, stream, hasCode, code]); },
            stream_message(_, __, index) {
                const length = wasm.bindings.buffer_size(index);
                wasm.bindings.buffer_copy(index, 0);
                received.push([...new Uint8Array(wasm.memory.buffer, 0, length)]);
                return 1;
            },
        });
        let connection, instance;
        const eventCallback = event => {
            if (event.ty !== 'new-connection') return;
            connection = connect({
                address: event.address,
                onMultistreamHandshakeInfo: info => instance.connectionMultiStreamSetHandshakeInfo(1, info),
                onStreamOpened: (id, direction) => instance.streamOpened(1, id, direction),
                onMessage: (data, id) => instance.streamMessage(1, data, id),
                onWritableBytes: (bytes, id) => instance.streamWritableBytes(1, bytes, id),
                onStreamSendClosed: id => instance.streamSendClosed(1, id),
                onStreamReset: (id, reason, code) => instance.streamReset(1, id, reason, code),
                onConnectionReset: () => { },
            });
        };
        t.teardown(() => connection?.reset());
        instance = await startInstance(t, wasm, worker, eventCallback);
        newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
        while (!sessions.length) await tick();
        sessions[0].readyControl.resolve();
        await tick();
        const raw = rawStream();
        sessions[0].incoming.enqueue(raw.stream);
        await tick();
        raw.controller.enqueue(new Uint8Array([1]));
        while (received.length < 1) await tick();
        raw.controller.enqueue(new Uint8Array([2]));
        for (let i = 0; i < 5; ++i) await tick();
        t.deepEqual(received, [[1]]);
        wasm.bindings.stream_resume_reading(1, 0);
        while (received.length < 2) await tick();
        t.deepEqual(received, [[1], [2]]);
        // The second read is paused too. Both notifications must arrive without another resume.
        raw.writerController.error(new Error('STOP_SENDING'));
        t.deepEqual(await stopped.promise, [1, 0]);
        raw.controller.error(transportError('receive reset', { source: 'stream', streamErrorCode: 7 }));
        t.deepEqual(await reset.promise, [1, 0, 1, 7]);
    });
}

test.serial('FIN waits for the last paused delivery before reaching Rust', async t => {
    const { cfg, connection, session } = await setup(t);
    const ack = deferred();
    const lengths = [];
    cfg.onMessage = bytes => {
        lengths.push(bytes.length);
        if (bytes.length) return ack.promise;
    };
    const raw = rawStream();
    await open(connection, session, raw);
    raw.controller.enqueue(new Uint8Array(65536));
    await tick();
    raw.controller.close();
    await tick();
    t.deepEqual(lengths, [65536]);
    ack.resolve();
    await tick();
    t.deepEqual(lengths, [65536, 0]);
    t.false(raw.stream.readable.locked);
});

test.serial('receiving waits for delivery acknowledgement', async t => {
    const { cfg, connection, session } = await setup(t);
    const ack = deferred();
    const received = [];
    cfg.onMessage = bytes => {
        received.push([...bytes]);
        return ack.promise;
    };
    const raw = rawStream();
    await open(connection, session, raw);
    for (let i = 0; i < 10; ++i) raw.controller.enqueue(new Uint8Array([i]));
    await tick();
    t.deepEqual(received, [[0]]);
    connection.reset();
    ack.resolve();
    await tick();
    t.deepEqual(received, [[0]]);
});

test.serial('BYOB bounds each read even when the peer writes a larger buffer', async t => {
    const { cfg, connection, session } = await setup(t);
    const chunks = [];
    cfg.onMessage = bytes => { chunks.push(bytes.slice()); };
    const raw = rawStream();
    await open(connection, session, raw);
    // Every read after the first reuses the buffer of the previous one.
    const sent = Uint8Array.from({ length: 131073 }, (_, i) => i % 251);
    raw.controller.enqueue(sent.slice());
    await tick();
    t.deepEqual(chunks.map(chunk => chunk.length), [65536, 65536, 1]);
    t.deepEqual(new Uint8Array(chunks.flatMap(chunk => [...chunk])), sent);
    t.false(cfg.events.some(event => event[0].includes('reset')));
});

test.serial('write failure after dropping handles closes the session without callbacks', async t => {
    const { cfg, connection, session } = await setup(t);
    const writing = deferred();
    const raw = rawStream(() => writing.promise);
    await open(connection, session, raw);
    raw.controller.close();
    await tick();
    connection.send([new Uint8Array([42])], 0);
    connection.closeSend(0);
    connection.reset(0);
    connection.reset(undefined, true);
    const count = cfg.events.length;
    writing.reject(new Error('peer stopped receiving'));
    await session.closed;
    await tick();
    t.is(cfg.events.length, count);
});

test.serial('a stream dropped after closeSend sends its reply before the remote FIN', async t => {
    const { cfg, connection, session } = await setup(t);
    const writing = deferred();
    const raw = rawStream(() => writing.promise);
    await open(connection, session, raw);
    // The peer waits for the reply before it sends its FIN.
    connection.send([new Uint8Array([42])], 0);
    connection.closeSend(0);
    connection.reset(0);
    await tick();
    t.deepEqual(raw.events.filter(Array.isArray), [[42]]);
    // Nobody reads the stream anymore, so the peer is told to stop sending.
    t.true(raw.events.includes('cancel'));
    t.false(raw.events.includes('abort'));
    const count = cfg.events.length;
    writing.resolve();
    await tick();
    t.is(raw.events.at(-1), 'fin');
    t.false(raw.events.includes('abort'));
    t.false(raw.stream.readable.locked);
    t.is(cfg.events.length, count);
});

test.serial('a stream dropped without closeSend aborts its queued writes', async t => {
    const { cfg, connection, session } = await setup(t);
    const writing = deferred();
    const raw = rawStream(() => writing.promise);
    await open(connection, session, raw);
    raw.controller.close();
    await tick();
    connection.send([new Uint8Array([42])], 0);
    connection.reset(0);
    await tick();
    writing.resolve();
    await tick();
    t.true(raw.events.includes('abort'));
    t.false(raw.events.includes('fin'));
    t.false(cfg.events.some(event => event[0].includes('reset')));
});

for (const name of ['QuotaExceededError', 'NetworkError']) {
    test.serial(`outbound opens wait for credit and retry ${name} without losing a stream`, async t => {
        const { cfg, connection, session } = await setup(t);
        const existing = rawStream();
        await open(connection, session, existing);
        const opened = deferred();
        let attempts = 0, opens = 0;
        cfg.onStreamOpened = () => { if (++opens === 2) opened.resolve(); };
        session.createBidirectionalStream = async options => {
            t.true(options.waitUntilAvailable);
            if (++attempts <= 2) throw new DOMException('no stream credit', name);
            return rawStream().stream;
        };
        connection.openOutSubstream();
        connection.openOutSubstream();
        await opened.promise;
        connection.send([new Uint8Array([1])], 0);
        await tick();
        t.deepEqual(existing.events, [[1]]);
        t.is(attempts, 4);
        t.false(cfg.events.some(event => event[0] === 'reset'));
    });
}

test.serial('consecutive NetworkErrors expire while explicit quota waits get a fresh deadline', async t => {
    const { cfg, connection, session } = await setup(t);
    const originalNow = Object.getOwnPropertyDescriptor(performance, 'now');
    let now = 0;
    Object.defineProperty(performance, 'now', { configurable: true, value: () => now });
    t.teardown(() => {
        if (originalNow) Object.defineProperty(performance, 'now', originalNow);
        else delete performance.now;
    });
    const failures = [
        [0, 'NetworkError'],
        [30_000, 'QuotaExceededError'],
        [60_000, 'NetworkError'],
        [79_999, 'NetworkError'],
        [80_000, 'NetworkError'],
    ];
    let attempts = 0;
    session.createBidirectionalStream = async () => {
        const [time, name] = failures[attempts++];
        now = time;
        throw new DOMException('stream creation failed', name);
    };
    connection.openOutSubstream();
    await session.closed;
    await tick();
    t.is(attempts, failures.length);
    t.deepEqual(cfg.events.filter(e => e[0] === 'reset'), [['reset', 'stream creation failed']]);
});

test.serial('NetworkErrors only expire while no stream is open', async t => {
    const { cfg, connection, session } = await setup(t);
    await open(connection, session, rawStream());
    const originalNow = Object.getOwnPropertyDescriptor(performance, 'now');
    let now = 0;
    Object.defineProperty(performance, 'now', { configurable: true, value: () => now });
    t.teardown(() => {
        if (originalNow) Object.defineProperty(performance, 'now', originalNow);
        else delete performance.now;
    });
    // The peer's stream limit can keep an open failing for longer than the deadline.
    const times = [0, 30_000, 40_000, 59_999, 60_000];
    let attempts = 0;
    session.createBidirectionalStream = async () => {
        // Once the last stream is gone, the deadline starts from the next failure.
        if (attempts === 2) connection.reset(0);
        now = times[attempts++];
        throw new DOMException('stream creation failed', 'NetworkError');
    };
    connection.openOutSubstream();
    await session.closed;
    await tick();
    t.is(attempts, times.length);
    t.deepEqual(cfg.events.filter(e => e[0] === 'reset'), [['reset', 'stream creation failed']]);
});

for (const dropFinalHandle of [false, true]) {
    test.serial(`forced shutdown cancels a blocked drain (final handle dropped: ${dropFinalHandle})`, async t => {
        const { cfg, connection, session } = await setup(t);
        const drainWrite = deferred(), liveWrite = deferred();
        const draining = rawStream(() => drainWrite.promise), live = rawStream(() => liveWrite.promise);
        await open(connection, session, draining);
        await open(connection, session, live);
        draining.controller.close();
        await tick();
        connection.send([Uint8Array.of(42)], 0);
        connection.closeSend(0);
        connection.reset(0);
        connection.send([Uint8Array.of(1)], 1);
        await tick();
        t.deepEqual(draining.events, [[42]]);
        t.deepEqual(live.events, [[1]]);
        const before = cfg.events.length;
        if (dropFinalHandle) connection.reset(undefined, true);
        connection.reset();
        await session.closed;
        drainWrite.resolve();
        liveWrite.resolve();
        await tick();
        t.deepEqual(draining.events, [[42], 'abort']);
        t.is(cfg.events.length, before);
    });
}

test.serial('client termination aborts outstanding drains and skips completed ones', async t => {
    const wasm = fakeWasm(t);
    const drains = [deferred(), deferred()];
    const resets = [];
    const client = startClient({}, { wasm: {} }, {
        performanceNow: () => 0,
        getRandomValues() { },
        connect() {
            const id = resets.length;
            resets.push([]);
            return {
                reset(_streamId, drain) {
                    resets[id].push(drain ? 'drain' : 'abort');
                    if (drain) return drains[id].promise;
                    drains[id].resolve();
                },
            };
        },
    });
    await tick();
    for (let id = 0; id < drains.length; ++id) {
        newConnection(wasm, id, encodeWebTransportAddress(), 1000);
        wasm.bindings.reset_connection(id);
    }
    drains[0].resolve();
    await tick();
    await client.terminate();
    t.deepEqual(resets, [['drain'], ['drain', 'abort']]);
});

test.serial('dropping the connection cancels a pending reset report', async t => {
    const { cfg, connection, session } = await setup(t);
    // Rust drops the connection after the session has failed, but before the failure has
    // been reported.
    void session.closed.catch(() => connection.reset());
    session.closedControl.reject(new Error('session failed'));
    await tick();
    t.false(cfg.events.some(event => event[0] === 'reset'));
});

test.serial('dropping a stream cancels its pending reset report', async t => {
    const { cfg, connection, session } = await setup(t);
    const raw = rawStream();
    await open(connection, session, raw);
    connection.send([new Uint8Array(65537)], 0);
    connection.reset(0);
    await tick();
    t.false(cfg.events.some(event => event[0] === 'stream-reset'));
    t.true(raw.events.includes('abort'));
});

test.serial('graceful drops have a separate, reusable drain budget', async t => {
    const { cfg, connection, session } = await setup(t);
    const writing = deferred();
    const retire = async (id, write) => {
        const raw = rawStream(write);
        session.incoming.enqueue(raw.stream);
        raw.controller.close();
        await tick();
        connection.send([new Uint8Array([1])], id);
        connection.closeSend(id);
        connection.reset(id);
        await tick();
        return raw.events;
    };
    const draining = [];
    for (let i = 0; i < 64; ++i)
        draining.push(await retire(i, () => writing.promise));
    t.deepEqual(await retire(64), ['abort']);
    writing.resolve();
    await tick();
    t.true(draining.every(events => events.includes('fin')));
    t.deepEqual(await retire(65), [[1], 'fin']);
    t.false(cfg.events.some(event => event[0].includes('reset')));
});

for (const { name, release } of [
    { name: 'Rust allows reading again', release: ({ wasm }) => wasm.bindings.stream_resume_reading(1, 0) },
    { name: 'Rust drops the stream', release: ({ wasm }) => wasm.bindings.connection_stream_reset(1, 0) },
    { name: 'Rust drops the connection', release: ({ wasm }) => wasm.bindings.reset_connection(1) },
    { name: 'the peer resets the stream', release: ({ instance }) => { void instance.streamReset(1, 0, 'peer reset'); } },
    { name: 'the connection fails', release: ({ instance }) => instance.connectionReset(1, 'session closed') },
    { name: 'the executor shuts down', release: ({ instance }) => instance.shutdownExecutor() },
    { name: 'Rust panics', release: ({ t, wasm }) => { t.throws(() => wasm.bindings.panic(0, 0)); } },
]) {
    test.serial(`worker acknowledges a paused read once ${name}`, async t => {
        const received = [];
        const wasm = fakeWasm(t, {
            connection_stream_opened() { },
            connection_reset() { },
            stream_reset() { },
            // Rust pauses stream 0 and keeps reading stream 1.
            stream_message(_, stream) {
                received.push(stream);
                return stream === 0 ? 1 : 0;
            },
        });
        let connected = false;
        const instance = await startInstance(t, wasm, true, event => { connected ||= event.ty === 'new-connection'; });
        newConnection(wasm, 1, encodeWebTransportAddress(), 1000);
        while (!connected) await tick();
        await instance.streamOpened(1, 0, 'inbound');
        await instance.streamOpened(1, 1, 'inbound');
        let acknowledged = false;
        const paused = instance.streamMessage(1, new Uint8Array(65536), 0).then(() => { acknowledged = true; });
        while (received.length < 1) await tick();
        // A paused stream holds back neither the other streams nor its own acknowledgement.
        for (let i = 0; i < 100; ++i) await instance.streamMessage(1, new Uint8Array(65536), 1);
        t.is(received.length, 101);
        t.false(acknowledged);
        release({ t, wasm, instance });
        await paused;
        t.true(acknowledged);
    });
}

test.serial('worker delivery posts only the bytes of a view', async t => {
    const { port1, port2 } = new MessageChannel();
    const pending = connectToInstanceServer({ wasmModule: Promise.resolve({}), portToServer: port1, eventCallback() {} });
    const server = await new Promise(resolve => { port2.onmessage = event => resolve(event.data.serverToClient); });
    const instance = await pending;
    const messages = [];
    server.onmessage = event => messages.push(event.data);
    t.teardown(() => {
        port1.close();
        port2.close();
        server.close();
    });
    server.postMessage({ ty: 'new-connection', connectionId: 1, address: config().address });
    await tick();
    await tick();
    // A read returns a view on its whole 64 KiB buffer, which posting would clone.
    const buffer = new Uint8Array(65536);
    buffer.set([1, 2, 3], 10);
    const delivery = instance.streamMessage(1, buffer.subarray(10, 13), 0);
    while (messages.length < 1) await tick();
    t.deepEqual([...messages[0].message], [1, 2, 3]);
    t.is(messages[0].message.buffer.byteLength, 3);
    server.postMessage({ ty: 'transport-delivered', deliveryId: messages[0].deliveryId });
    await delivery;
});
