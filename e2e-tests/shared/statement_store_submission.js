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

// Statement-store submission test body — runs on either host via the ctx
// abstraction. Submits a pre-signed statement and asserts smoldot accepts it
// as new, then checks `numStatementPeers` in the lifecycle state and the
// statement submit metrics. Gossip to the collators happens asynchronously after the body
// returns; the runner awaits `ctx.cleanup()` (→ `client.terminate()`), which
// keeps smoldot alive long enough for that propagation — the Rust side
// asserts on the statement reaching the full nodes.

import { createRpc } from "./rpc.js";

export const fileInputs = ["RELAY_CHAIN_SPEC", "PARA_CHAIN_SPEC"];
export const envInputs = ["STATEMENT_HEX"];

// Wait for smoldot to establish peer connections before submitting.
// statement_submit is a pure gossip operation — no chain sync needed.
const PEER_SETTLE_MS = 10_000;
const MAX_RETRIES = 10;

export default async function statementStoreSubmission(ctx) {
  const { report, env, files } = ctx;
  const rpc = createRpc(ctx.client);

  const statementHex = env.STATEMENT_HEX;
  if (!files.RELAY_CHAIN_SPEC || !files.PARA_CHAIN_SPEC || !statementHex) {
    throw new Error("Required env vars: RELAY_CHAIN_SPEC, PARA_CHAIN_SPEC, STATEMENT_HEX");
  }

  const relay = await rpc.addChain({ chainSpec: files.RELAY_CHAIN_SPEC });
  report("addChain relay", true);

  const para = await rpc.addChain({
    chainSpec: files.PARA_CHAIN_SPEC,
    statementStore: {},
    potentialRelayChains: [relay],
  });
  report("addChain parachain with statementStore", true);

  await new Promise((r) => setTimeout(r, PEER_SETTLE_MS));

  let submitResult;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
    try {
      submitResult = await rpc.sendRpcAndWait(para, "statement_submit", [statementHex]);
    } catch (error) {
      // A statement that reached no peer is answered with a JSON-RPC error. While gossip peers are
      // still settling that is an expected answer, so it retries like any other non-`new` one.
      if (!error.rpcError) throw error;
      submitResult = error.rpcError;
    }

    // Smoldot returns {"status":"new"} on success
    if (submitResult?.status === "new") break;
    if (attempt < MAX_RETRIES - 1) {
      ctx.log(
        `statement_submit attempt ${attempt + 1} returned: ${JSON.stringify(submitResult)}, retrying in 5s...`,
      );
      await new Promise((r) => setTimeout(r, 5000));
    }
  }

  const ok = submitResult?.status === "new";
  report("statement_submit accepted", ok, JSON.stringify(submitResult));
  if (!ok) {
    throw new Error(`statement_submit never returned status "new": ${JSON.stringify(submitResult)}`);
  }

  await checkStatementPeers(rpc, report, para);
  await checkSubmitMetrics(rpc, report, para);
}

// The lifecycle state is only refreshed while it has a subscriber, so the first notification can
// still carry the initial value.
async function checkStatementPeers(rpc, report, chain) {
  const subId = await rpc.sendRpcAndWait(chain, "lifecycle_unstable_follow", [], 30_000);
  let last;
  const found = await rpc.readJsonRpcUntil(
    chain,
    (msg) => {
      if (msg.method !== "lifecycle_unstable_followEvent") return undefined;
      if (msg.params?.subscription !== subId) return undefined;
      last = msg.params.result;
      return last.numStatementPeers > 0 ? last : undefined;
    },
    Date.now() + 30_000,
  );
  report(
    "lifecycle reports statement peers",
    found !== undefined,
    `numPeers=${last?.numPeers} numStatementPeers=${last?.numStatementPeers}`,
  );
  await rpc.sendRpcAndWait(chain, "lifecycle_unstable_unfollow", [subId], 30_000);
}

async function checkSubmitMetrics(rpc, report, chain) {
  const { metrics } = await rpc.sendRpcAndWait(chain, "sudo_unstable_metrics", [], 30_000);
  const metric = (name) => {
    const m = metrics.find((m) => m.name === name);
    if (!m) throw new Error(`${name} missing from sudo_unstable_metrics`);
    return m;
  };
  const sent =
    metric("statementsSubmittedTotal").entries.find((e) => e.labels.outcome === "sent")?.value ?? 0;
  const recipients = metric("statementSubmitRecipientsTotal").entries[0].value;
  report("statementsSubmittedTotal counts the submit", sent >= 1, `sent=${sent}`);
  report(
    "statementSubmitRecipientsTotal counts the peers",
    recipients >= sent,
    `recipients=${recipients} sent=${sent}`,
  );
}
