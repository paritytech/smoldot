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

// Contains an implementation of `Instance` that is remote.
//
// In terms of implementation, the logic is pretty straight forward, with two exceptions:
//
// - Connections are tracked on both sides in order to handle situations where one side has
//   reset a connection or stream but the other is sending messages about this connection/stream.
//
// - JSON-RPC requests aren't sent back lazily one at a time. Instead, the client indicates that it
//   is ready to accept more JSON-RPC responses, after which the server can send responses at any
//   time and the client queues them locally.

import * as instance from './local-instance.js';

export interface ConnectConfig {
    wasmModule: Promise<WebAssembly.Module>,
    forbidTcp: boolean,
    forbidWs: boolean,
    forbidNonLocalWs: boolean,
    forbidWss: boolean,
    forbidWebRtc: boolean,
    forbidWebTransport: boolean,
    maxLogLevel: number,
    cpuRateLimit: number,
    portToServer: MessagePort,
    eventCallback: (event: instance.Event) => void
}

// Implementation note: it is unclear even in the official specification
// (https://html.spec.whatwg.org/multipage/web-messaging.html) whether both sides of a
// `MessagePort` should be closed, or if one is enough.
//
// It has been noticed that doing `port.postMessage(...); port.close();` doesn't deliver the
// message on Firefox (but it does on Chrome). The code below takes note of this, and only closes
// a port upon *receiving* the last possible message. It therefore assumes that closing only one
// side is enough. It is unclear whether this causes any memory leak.

export async function connectToInstanceServer(config: ConnectConfig): Promise<instance.Instance> {
    // Send the wasm module and configuration to the server.
    // Note that we await the `wasmModule` `Promise` here.
    // If instead we used `wasmModule.then(...)`, the user would be able to start using the
    // returned instance before the module has been sent to the server.
    // In order to simplify the implementation, we create new ports and send one of them to
    // the server. This is necessary so that the server can pause receiving messages while the
    // instance is being initialized.
    const { port1: portToServer, port2: serverToClient } = new MessageChannel();
    const initialPort = config.portToServer;
    const initialMessage: InitialMessage = {
        wasmModule: await config.wasmModule,
        serverToClient,
        maxLogLevel: config.maxLogLevel,
        cpuRateLimit: config.cpuRateLimit,
        forbidWs: config.forbidWs,
        forbidWss: config.forbidWss,
        forbidNonLocalWs: config.forbidNonLocalWs,
        forbidTcp: config.forbidTcp,
        forbidWebRtc: config.forbidWebRtc,
        forbidWebTransport: config.forbidWebTransport
    };
    initialPort.postMessage(initialMessage, [serverToClient]);
    // Note that closing `initialPort` here will lead to the message not being delivered on Firefox
    // for some reason. It is therefore closed only on shutdown.

    const state = {
        jsonRpcResponses: new Map<number, string[]>(),
        connections: new Map<number, { ty: "single-stream" } | { ty: "multi-stream", liveStreams: Set<number> }>(),
    };
    const webTransportConnections = new Set<number>();
    let nextDeliveryId = 0;
    let pendingDeliveryBytes = 0;
    const pendingDeliveries = new Map<number, {
        bytes: number,
        connectionId: number,
        pausableStream?: number,
        resolve: (resumed: void | Promise<void>) => void,
    }>();
    const capacityWaiters = new Set<() => void>();
    const wakeCapacityWaiters = () => {
        for (const wake of Array.from(capacityWaiters)) wake();
        capacityWaiters.clear();
    };
    // Reads of WebTransport streams that the worker has paused, by connection and stream.
    const pausedReads = new Map<number, Map<number, () => void>>();
    const resumeReads = (connectionId?: number, streamId?: number) => {
        for (const [id, streams] of Array.from(pausedReads)) {
            if (connectionId !== undefined && id !== connectionId)
                continue;
            for (const [sid, resume] of Array.from(streams)) {
                if (streamId !== undefined && sid !== streamId)
                    continue;
                streams.delete(sid);
                resume();
            }
            if (streams.size === 0)
                pausedReads.delete(id);
        }
    };
    const deliver = async (message: ClientToServer & { connectionId: number }, bytes = 0, pausableStream?: number) => {
        if (bytes > 65536) throw new Error('WebTransport delivery chunk exceeds limit');
        // Acknowledgement means delivered (or discarded) by the worker, not consumed by the
        // Rust protocol. If Rust has paused the stream, the returned promise also waits until
        // the worker allows reading it again.
        while (webTransportConnections.has(message.connectionId) &&
            (pendingDeliveries.size >= 256 || pendingDeliveryBytes + bytes > 4 * 1024 * 1024))
            await new Promise<void>(resolve => capacityWaiters.add(resolve));
        if (!webTransportConnections.has(message.connectionId)) return;
        const deliveryId = nextDeliveryId++;
        await new Promise<void>(resolve => {
            pendingDeliveries.set(deliveryId, { bytes, connectionId: message.connectionId, pausableStream, resolve });
            pendingDeliveryBytes += bytes;
            portToServer.postMessage({ ...message, deliveryId });
        });
    };

    portToServer.onmessage = (messageEvent) => {
        const message = messageEvent.data as ServerToClient;

        // Update some local state.
        switch (message.ty) {
            case 'transport-delivered': {
                const delivery = pendingDeliveries.get(message.deliveryId);
                if (delivery) {
                    pendingDeliveries.delete(message.deliveryId);
                    pendingDeliveryBytes -= delivery.bytes;
                    // Registered here, before the worker's `stream-resume` can arrive.
                    const stream = delivery.pausableStream;
                    if (message.readPaused && stream !== undefined && webTransportConnections.has(delivery.connectionId)) {
                        const streams = pausedReads.get(delivery.connectionId) ?? new Map<number, () => void>();
                        pausedReads.set(delivery.connectionId, streams);
                        delivery.resolve(new Promise<void>(resolve => { streams.set(stream, resolve); }));
                    } else {
                        delivery.resolve();
                    }
                    wakeCapacityWaiters();
                }
                return;
            }
            case 'stream-resume': {
                resumeReads(message.connectionId, message.streamId);
                return;
            }
            case "wasm-panic":
            case "executor-shutdown": {
                webTransportConnections.clear();
                for (const delivery of Array.from(pendingDeliveries.values())) delivery.resolve();
                pendingDeliveries.clear();
                pendingDeliveryBytes = 0;
                resumeReads();
                wakeCapacityWaiters();
                portToServer.close();
                initialPort.close();
                break;
            }
            case "add-chain-result": {
                if (message.success) {
                    state.jsonRpcResponses.set(message.chainId, new Array);
                    const moreAccepted: ClientToServer = { ty: "accept-more-json-rpc-answers", chainId: message.chainId }
                    for (let i = 0; i < 10; ++i)
                    portToServer.postMessage(moreAccepted);
                }
                break;
            }
            case "new-connection": {
                if (message.address.ty === 'webtransport') webTransportConnections.add(message.connectionId);
                state.connections.set(message.connectionId, message.address.ty === "webrtc" || message.address.ty === "webtransport"
                    ? { ty: "multi-stream", liveStreams: new Set() }
                    : { ty: "single-stream" });
                break;
            }
            case "connection-reset": {
                webTransportConnections.delete(message.connectionId);
                resumeReads(message.connectionId);
                wakeCapacityWaiters();
                // The connection might have been reset locally in the past.
                if (!state.connections.has(message.connectionId))
                    return;
                state.connections.delete(message.connectionId);
                break;
            }
            case "connection-stream-open": {
                // The connection might have been reset locally in the past.
                if (!state.connections.has(message.connectionId))
                    return;
                break;
            }
            case "connection-stream-reset": {
                resumeReads(message.connectionId, message.streamId);
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // The stream might have been reset locally in the past. This message is only
                // ever sent for multi-stream connections.
                if (connection.ty !== "multi-stream" || !connection.liveStreams.has(message.streamId))
                    return;
                connection.liveStreams.delete(message.streamId);
                break;
            }
            case "stream-send": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // The stream might have been reset locally in the past. Single-stream
                // connections have no substream, so there is nothing to check: the liveness of
                // the connection itself, checked above, is the only thing that matters.
                if (connection.ty === "multi-stream" && !connection.liveStreams.has(message.streamId!))
                    return;
                break;
            }
            case "stream-send-close": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // Same as for `stream-send` above.
                if (connection.ty === "multi-stream" && !connection.liveStreams.has(message.streamId!))
                    return;
                break;
            }
            case "json-rpc-response": {
                const queue = state.jsonRpcResponses.get(message.chainId);
                // The chain might have been removed locally in the past.
                if (queue) {
                    queue.push(message.response);
                    config.eventCallback({ ty: "json-rpc-responses-non-empty", chainId: message.chainId })
                }
                return;
            }
        }

        config.eventCallback(message);
    };

    return {
        async addChain(chainSpec, databaseContent, potentialRelayChains, disableJsonRpc, jsonRpcMaxPendingRequests, jsonRpcMaxSubscriptions, statementStoreMaxSeenStatements, statementStoreFalsePositiveRate, statementStoreAffinityUpdateIntervalMs, maxPendingTransactions) {
            const msg: ClientToServer = { ty: "add-chain", chainSpec, databaseContent, potentialRelayChains, disableJsonRpc, jsonRpcMaxPendingRequests, jsonRpcMaxSubscriptions, statementStoreMaxSeenStatements, statementStoreFalsePositiveRate, statementStoreAffinityUpdateIntervalMs, maxPendingTransactions };
            portToServer.postMessage(msg);
        },

        removeChain(chainId) {
            state.jsonRpcResponses.delete(chainId);
            const msg: ClientToServer = { ty: "remove-chain", chainId };
            portToServer.postMessage(msg);
        },

        request(request, chainId) {
            const msg: ClientToServer = { ty: "request", chainId, request };
            portToServer.postMessage(msg);
            return 0; // TODO: wrong return value
        },

        peekJsonRpcResponse(chainId) {
            const item = state.jsonRpcResponses.get(chainId)!.shift();
            if (!item)
                return null;
            const msg: ClientToServer = { ty: "accept-more-json-rpc-answers", chainId };
            portToServer.postMessage(msg);
            return item;
        },

        shutdownExecutor() {
            const msg: ClientToServer = { ty: "shutdown" };
            portToServer.postMessage(msg);
        },

        connectionReset(connectionId, message) {
            webTransportConnections.delete(connectionId);
            resumeReads(connectionId);
            wakeCapacityWaiters();
            state.connections.delete(connectionId);
            const msg: ClientToServer = { ty: "connection-reset", connectionId, message };
            portToServer.postMessage(msg);
        },

        connectionMultiStreamSetHandshakeInfo(connectionId, info) {
            const msg: ClientToServer = { ty: "connection-multistream-set-info", connectionId, info };
            portToServer.postMessage(msg);
        },

        streamMessage(connectionId, message, streamId) {
            // Posting a view clones its whole buffer, and the caller may reuse that buffer.
            const bytes = message.byteOffset === 0 && message.byteLength === message.buffer.byteLength
                ? message
                : message.slice();
            const msg: ClientToServer = { ty: "stream-message", connectionId, message: bytes, streamId };
            if (webTransportConnections.has(connectionId)) return deliver(msg, message.length, streamId);
            return portToServer.postMessage(msg);
        },

        streamOpened(connectionId, streamId, direction) {
            const connection = state.connections.get(connectionId)!;
            // Only multi-stream connections ever open substreams.
            if (connection.ty === "multi-stream")
                connection.liveStreams.add(streamId);
            const msg: ClientToServer = { ty: "stream-opened", connectionId, streamId, direction };
            if (webTransportConnections.has(connectionId)) return deliver(msg);
            return portToServer.postMessage(msg);
        },

        streamWritableBytes(connectionId, numExtra, streamId) {
            const msg: ClientToServer = { ty: "stream-writable-bytes", connectionId, numExtra, streamId };
            portToServer.postMessage(msg);
        },

        streamSendClosed(connectionId, streamId) {
            const msg: ClientToServer = { ty: "stream-send-closed", connectionId, streamId };
            portToServer.postMessage(msg);
        },

        streamReset(connectionId, streamId, message, code) {
            resumeReads(connectionId, streamId);
            const connection = state.connections.get(connectionId)!;
            if (connection.ty === "multi-stream")
                connection.liveStreams.delete(streamId);
            const msg: ClientToServer = { ty: "stream-reset", connectionId, streamId, message, code };
            if (webTransportConnections.has(connectionId)) return deliver(msg);
            return portToServer.postMessage(msg);
        },
    };
}

/**
 * Configuration for {@link startInstanceServer}.
 */
export interface ServerConfig {
    /**
     * Environment variables that the instance can pull.
     */
    envVars: string[],

    /**
     * Returns the number of milliseconds since an arbitrary epoch.
     */
    performanceNow: () => number,

    /**
     * Fills the given buffer with randomly-generated bytes.
     */
    getRandomValues: (buffer: Uint8Array) => void,
}

/**
 * Returns a `Promise` that resolves when the instance shuts down. Since the function is also
 * an asynchronous function, the actual return type is `Promise<Promise<void>>`. That is, the
 * outer `Promise` yields once the instance starts, and the inner `Promise` yields once the
 * instance shuts down.
 */
export async function startInstanceServer(config: ServerConfig, initPortToClient: MessagePort): Promise<Promise<void>> {
    const { serverToClient: portToClient, wasmModule, maxLogLevel, cpuRateLimit, forbidTcp, forbidWs, forbidWss, forbidNonLocalWs, forbidWebRtc, forbidWebTransport } =
        await new Promise<InitialMessage>((resolve) => {
            initPortToClient.onmessage = (event) => resolve(event.data);
        });
    initPortToClient.close();

    const state: {
        // Always set except at the very beginning.
        instance: instance.Instance | null,
        connections: Map<number, { ty: "single-stream" } | { ty: "multi-stream", liveStreams: Set<number> }>,
        acceptedJsonRpcResponses: Map<number, number>,
        onExecutorShutdownOrWasmPanic?: (() => void),
    } = {
        instance: null,
        connections: new Map(),
        acceptedJsonRpcResponses: new Map(),
    };

    const eventsCallback = (event: instance.Event) => {
        switch (event.ty) {
            case "add-chain-result": {
                if (event.success) {
                    state.acceptedJsonRpcResponses.set(event.chainId, 0);
                }
                break;
            }
            case "executor-shutdown":
            case "wasm-panic": {
                if (state.onExecutorShutdownOrWasmPanic) {
                    const cb = state.onExecutorShutdownOrWasmPanic;
                    delete state.onExecutorShutdownOrWasmPanic
                    cb();
                }
                break;
            }
            case "json-rpc-responses-non-empty": {
                // Process this event asynchronously because we can't call into `instance`
                // from within the events callback itself.
                // TODO: do better than setTimeout?
                setTimeout(() => {
                    const numAccepted = state.acceptedJsonRpcResponses.get(event.chainId);
                    if (numAccepted === undefined || numAccepted === 0)
                        return;
                    const response = state.instance!.peekJsonRpcResponse(event.chainId);
                    if (response) {
                        state.acceptedJsonRpcResponses.set(event.chainId, numAccepted - 1);
                        const msg: ServerToClient = { ty: "json-rpc-response", chainId: event.chainId, response };
                        portToClient.postMessage(msg);
                    }
                }, 0);
                return;
            }
            case "new-connection": {
                state.connections.set(event.connectionId, event.address.ty === "webrtc" || event.address.ty === "webtransport"
                    ? { ty: "multi-stream", liveStreams: new Set() }
                    : { ty: "single-stream" });
                break;
            }
            case "connection-reset": {
                state.connections.delete(event.connectionId);
                break;
            }
            case "connection-stream-reset": {
                const connection = state.connections.get(event.connectionId)!;
                if (connection.ty === "multi-stream")
                    connection.liveStreams.delete(event.streamId);
                break;
            }
        }

        const ev: ServerToClient = event;
        portToClient.postMessage(ev);
    };

    // We create the `Promise` ahead of time in order to potentially catch potential `wasm-panic`
    // events as early as during initialization.
    const execFinishedPromise = new Promise<void>((resolve) => state.onExecutorShutdownOrWasmPanic = resolve);

    state.instance = await instance.startLocalInstance({
        forbidTcp,
        forbidWs,
        forbidNonLocalWs,
        forbidWss,
        forbidWebRtc,
        forbidWebTransport,
        cpuRateLimit,
        maxLogLevel,
        ...config
    }, wasmModule, eventsCallback);

    const handleMessage = (message: ClientToServer) => {
        switch (message.ty) {
            case "add-chain": {
                state.instance!.addChain(message.chainSpec, message.databaseContent, message.potentialRelayChains, message.disableJsonRpc, message.jsonRpcMaxPendingRequests, message.jsonRpcMaxSubscriptions, message.statementStoreMaxSeenStatements, message.statementStoreFalsePositiveRate, message.statementStoreAffinityUpdateIntervalMs, message.maxPendingTransactions);
                break;
            }
            case "remove-chain": {
                state.acceptedJsonRpcResponses.delete(message.chainId);
                state.instance!.removeChain(message.chainId);
                break;
            }
            case "request": {
                state.instance!.request(message.request, message.chainId); // TODO: return value unused
                break;
            }
            case "accept-more-json-rpc-answers": {
                const response = state.instance!.peekJsonRpcResponse(message.chainId);
                if (response) {
                    const msg: ServerToClient = { ty: "json-rpc-response", chainId: message.chainId, response };
                    portToClient.postMessage(msg);
                } else {
                    const numAccepted = state.acceptedJsonRpcResponses.get(message.chainId)!;
                    state.acceptedJsonRpcResponses.set(message.chainId, numAccepted + 1);
                }
                break;
            }
            case "shutdown": {
                state.instance!.shutdownExecutor();
                break;
            }
            case "connection-reset": {
                // The connection might have been reset locally in the past.
                if (!state.connections.has(message.connectionId))
                    return;
                state.connections.delete(message.connectionId);
                state.instance!.connectionReset(message.connectionId, message.message);
                break;
            }
            case "connection-multistream-set-info": {
                // The connection might have been reset locally in the past.
                if (!state.connections.has(message.connectionId))
                    return;
                state.instance!.connectionMultiStreamSetHandshakeInfo(message.connectionId, message.info);
                break;
            }
            case "stream-message": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // The stream might have been reset locally in the past. Single-stream
                // connections have no substream, so only the connection's own liveness,
                // checked above, matters.
                if (connection.ty === "multi-stream" && !connection.liveStreams.has(message.streamId!))
                    return;
                // A promise means that Rust has paused reading the stream until it resolves.
                return state.instance!.streamMessage(message.connectionId, message.message, message.streamId);
            }
            case "stream-opened": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // Only multi-stream connections ever open substreams.
                if (connection.ty === "multi-stream")
                    connection.liveStreams.add(message.streamId);
                state.instance!.streamOpened(message.connectionId, message.streamId, message.direction);
                break;
            }
            case "stream-writable-bytes": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // Same as for `stream-message` above.
                if (connection.ty === "multi-stream" && !connection.liveStreams.has(message.streamId!))
                    return;
                state.instance!.streamWritableBytes(message.connectionId, message.numExtra, message.streamId);
                break;
            }
            case "stream-send-closed": {
                const connection = state.connections.get(message.connectionId);
                if (connection?.ty === "multi-stream" && connection.liveStreams.has(message.streamId))
                    state.instance!.streamSendClosed(message.connectionId, message.streamId);
                break;
            }
            case "stream-reset": {
                // The connection might have been reset locally in the past.
                const connection = state.connections.get(message.connectionId);
                if (!connection)
                    return;
                // The stream might have been reset locally in the past. This message is only
                // ever sent for multi-stream connections.
                if (connection.ty !== "multi-stream" || !connection.liveStreams.has(message.streamId))
                    return;
                connection.liveStreams.delete(message.streamId);
                state.instance!.streamReset(message.connectionId, message.streamId, message.message, message.code);
                break;
            }
        }
    };

    portToClient.onmessage = (messageEvent) => {
        const message = messageEvent.data as ClientToServer;
        let paused: Promise<void> | undefined;
        try {
            const result = handleMessage(message);
            if (result instanceof Promise)
                paused = result;
        } finally {
            if (message.deliveryId !== undefined) {
                const ack: ServerToClient = { ty: 'transport-delivered', deliveryId: message.deliveryId, ...(paused ? { readPaused: true } : {}) };
                portToClient.postMessage(ack);
            }
        }
        if (paused && message.ty === "stream-message" && message.streamId !== undefined) {
            const resume: ServerToClient = { ty: 'stream-resume', connectionId: message.connectionId, streamId: message.streamId };
            void paused.then(() => portToClient.postMessage(resume));
        }
    };

    return execFinishedPromise;
}

type InitialMessage = {
    serverToClient: MessagePort,
    wasmModule: WebAssembly.Module,
    forbidTcp: boolean,
    forbidWs: boolean,
    forbidNonLocalWs: boolean,
    forbidWss: boolean,
    forbidWebRtc: boolean,
    forbidWebTransport: boolean,
    maxLogLevel: number,
    cpuRateLimit: number,
};

type ServerToClient = Exclude<instance.Event, { ty: "json-rpc-responses-non-empty", chainId: number }> |
{ ty: 'transport-delivered', deliveryId: number, readPaused?: boolean } |
{ ty: 'stream-resume', connectionId: number, streamId: number } |
{ ty: "json-rpc-response", chainId: number, response: string };

type ClientToServer = { deliveryId?: number } & (
    { ty: "add-chain", chainSpec: string, databaseContent: string, potentialRelayChains: number[], disableJsonRpc: boolean, jsonRpcMaxPendingRequests: number, jsonRpcMaxSubscriptions: number, statementStoreMaxSeenStatements: number, statementStoreFalsePositiveRate: number, statementStoreAffinityUpdateIntervalMs: number, maxPendingTransactions: number } |
    { ty: "remove-chain", chainId: number } |
    { ty: "request", chainId: number, request: string } |
    { ty: "accept-more-json-rpc-answers", chainId: number } |
    { ty: "shutdown" } |
    { ty: "connection-reset", connectionId: number, message: string } |
    { ty: "connection-multistream-set-info", connectionId: number, info: instance.MultistreamHandshakeInfo } |
    { ty: "stream-message", connectionId: number, streamId?: number, message: Uint8Array } |
    { ty: "stream-opened", connectionId: number, streamId: number, direction: "inbound" | "outbound" } |
    { ty: "stream-writable-bytes", connectionId: number, streamId?: number, numExtra: number } |
    { ty: "stream-send-closed", connectionId: number, streamId: number } |
    { ty: "stream-reset", connectionId: number, streamId: number, message: string, code?: number });
