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

// Statement-store reception test body — runs on either host via the ctx
// abstraction. Subscribes with a topic filter and asserts that during the
// listen window smoldot receives the matching statement exactly once, the
// non-matching one never, and nothing stray. Then unsubscribes, subscribes
// again with the same filter, and asserts that the matching statement arrives
// once more.

import { createRpc } from "./rpc.js";

export const fileInputs = ["RELAY_CHAIN_SPEC", "PARA_CHAIN_SPEC"];
export const envInputs = ["TOPIC_A", "STATEMENT_A_HEX", "STATEMENT_B_HEX", "LISTEN_MS"];

export default async function statementStoreReception(ctx) {
  const { report, env, files } = ctx;
  const rpc = createRpc(ctx.client);

  const topicAHex = env.TOPIC_A;
  const stmtAHex = env.STATEMENT_A_HEX;
  const stmtBHex = env.STATEMENT_B_HEX;
  const listenMs = Number.parseInt(env.LISTEN_MS || "10000", 10);

  if (!files.RELAY_CHAIN_SPEC || !files.PARA_CHAIN_SPEC || !topicAHex || !stmtAHex || !stmtBHex) {
    throw new Error(
      "Required env vars: RELAY_CHAIN_SPEC, PARA_CHAIN_SPEC, TOPIC_A, STATEMENT_A_HEX, STATEMENT_B_HEX",
    );
  }

  const relay = await rpc.addChain({ chainSpec: files.RELAY_CHAIN_SPEC });
  report("addChain relay", true);

  // A handle without the statement store starts the services of the parachain and finds a
  // peer. The handle added after it must still receive statements.
  const paraPlain = await rpc.addChain({
    chainSpec: files.PARA_CHAIN_SPEC,
    potentialRelayChains: [relay],
  });
  const peeredDeadline = Date.now() + 120_000;
  while ((await rpc.sendRpcAndWait(paraPlain, "system_health")).peers === 0) {
    if (Date.now() >= peeredDeadline) throw new Error("the plain parachain handle found no peer");
    await new Promise((r) => setTimeout(r, 1000));
  }
  report("addChain parachain without statementStore, peered", true);

  const para = await rpc.addChain({
    chainSpec: files.PARA_CHAIN_SPEC,
    statementStore: {},
    potentialRelayChains: [relay],
  });
  report("addChain parachain with statementStore", true);

  const subReqId = rpc
    .sendRpc(para, "statement_subscribeStatement", [{ matchAny: [topicAHex] }])
    .toString();

  const subId = await rpc.readJsonRpcUntil(
    para,
    (msg) => {
      if (msg.id === subReqId) {
        if (msg.error)
          throw new Error(`statement_subscribeStatement failed: ${JSON.stringify(msg.error)}`);
        return msg.result;
      }
      return undefined;
    },
    Date.now() + 20_000,
  );
  if (typeof subId !== "string" || subId.length === 0) {
    throw new Error(`Unexpected subscription id: ${JSON.stringify(subId)}`);
  }
  report("statement_subscribeStatement accepted", true, `subId=${subId}`);

  // The first notification must be the empty initial batch, the only one with `remaining`.
  const initialBatch = await rpc.readJsonRpcUntil(
    para,
    (msg) => {
      if (msg.method !== "statement_statement") return undefined;
      if (msg.params?.subscription !== subId) return undefined;
      return msg.params.result;
    },
    Date.now() + 20_000,
  );
  const initialOk =
    initialBatch?.event === "newStatements" &&
    Array.isArray(initialBatch.data?.statements) &&
    initialBatch.data.statements.length === 0 &&
    initialBatch.data.remaining === 0;
  const initialDetail = JSON.stringify(initialBatch);
  report("initial batch: empty newStatements with remaining 0", initialOk, initialDetail);
  if (!initialOk) throw new Error(`unexpected initial batch: ${initialDetail}`);

  // A second handle of the same parachain subscribes to an unrelated topic. Both handles share
  // one topic filter, which must keep the topic of the first handle.
  const paraAgain = await rpc.addChain({
    chainSpec: files.PARA_CHAIN_SPEC,
    statementStore: {},
    potentialRelayChains: [relay],
  });
  await rpc.sendRpcAndWait(paraAgain, "statement_subscribeStatement", [
    { matchAny: [`0x${"ee".repeat(32)}`] },
  ]);
  report("second handle of the parachain subscribed to another topic", true);

  // Block until Rust signals that smoldot is peered with both collators at
  // the statement-store level. The listen window below only makes sense
  // after that point: both peers push stmt_A during their initial sync.
  await ctx.waitSync("READY");
  report("Rust signalled READY", true);

  let countA = 0;
  let countB = 0;
  let countOther = 0;
  let firstAms = null;
  let firstBms = null;
  let firstOtherMs = null;
  const listenStart = Date.now();
  const listenDeadline = listenStart + listenMs;

  await rpc.readJsonRpcUntil(
    para,
    (msg) => {
      if (msg.method !== "statement_statement") return undefined;
      if (msg.params?.subscription !== subId) return undefined;
      const result = msg.params.result;
      if (result?.event !== "newStatements") return undefined;
      const stmts = result.data?.statements ?? [];
      const elapsed = Date.now() - listenStart;
      for (const s of stmts) {
        if (s === stmtAHex) {
          countA += 1;
          if (firstAms === null) firstAms = elapsed;
        } else if (s === stmtBHex) {
          countB += 1;
          if (firstBms === null) firstBms = elapsed;
        } else {
          countOther += 1;
          if (firstOtherMs === null) firstOtherMs = elapsed;
        }
      }
      return undefined;
    },
    listenDeadline,
  );

  const ok = countA === 1 && countB === 0 && countOther === 0;
  const detail =
    `stmt_A first=${firstAms}ms count=${countA} | ` +
    `stmt_B first=${firstBms}ms count=${countB} | ` +
    `other first=${firstOtherMs}ms count=${countOther}`;
  report("reception: stmt_A received exactly once, stmt_B never, no stray statements", ok, detail);

  const { metrics } = await rpc.sendRpcAndWait(para, "sudo_unstable_metrics", [], 30_000);
  const received = metrics.find((m) => m.name === "statementsReceivedTotal")?.entries[0].value;
  report(
    "statementsReceivedTotal counts the received statements",
    received >= countA && received >= 1,
    `received=${received} countA=${countA}`,
  );

  // `true` for an active subscription, `false` for one already gone or never issued.
  const unsubscribe = (id) => rpc.sendRpcAndWait(para, "statement_unsubscribeStatement", [id]);
  const unsubAnswers = [
    await unsubscribe(subId),
    await unsubscribe(subId),
    await unsubscribe("never-issued"),
  ];
  const unsubOk =
    unsubAnswers[0] === true && unsubAnswers[1] === false && unsubAnswers[2] === false;
  const unsubDetail = `answers=${JSON.stringify(unsubAnswers)} expected=[true,false,false]`;
  report(
    "statement_unsubscribeStatement: true for the active subscription, false once gone or unknown",
    unsubOk,
    unsubDetail,
  );

  if (!ok) throw new Error(`reception assertion failed: ${detail}`);
  if (!unsubOk) throw new Error(`unsubscribe assertion failed: ${unsubDetail}`);

  // A second subscription with the same filter must receive stmt_A again. The collators sent it
  // to the first subscription already, so only a replay on their side can deliver it.
  const resubId = await rpc.sendRpcAndWait(para, "statement_subscribeStatement", [
    { matchAny: [topicAHex] },
  ]);
  report("statement_subscribeStatement accepted again", true, `subId=${resubId}`);

  let recountA = 0;
  let recountUnexpected = 0;
  await rpc.readJsonRpcUntil(
    para,
    (msg) => {
      if (msg.method !== "statement_statement") return undefined;
      if (msg.params?.subscription !== resubId) return undefined;
      const result = msg.params.result;
      if (result?.event !== "newStatements") return undefined;
      for (const s of result.data?.statements ?? []) {
        if (s === stmtAHex) recountA += 1;
        else recountUnexpected += 1;
      }
      return undefined;
    },
    Date.now() + listenMs,
  );

  const resubOk = recountA === 1 && recountUnexpected === 0;
  const resubDetail = `stmt_A count=${recountA} | unexpected count=${recountUnexpected}`;
  report("resubscription: stmt_A received exactly once again, nothing else", resubOk, resubDetail);
  if (!resubOk) throw new Error(`resubscription assertion failed: ${resubDetail}`);
}
