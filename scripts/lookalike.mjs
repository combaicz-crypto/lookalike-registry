#!/usr/bin/env node
// Command-line helper for the Lookalike Registry on GenLayer Studionet (chain ID 61999).
//
//   cd scripts && npm install                 # once: genlayer-js 2.2.0
//   node lookalike.mjs --init-key             # creates a NEW throwaway test key file (mode 600), prints only the address
//   node lookalike.mjs --deploy               # deploys ../contracts/lookalike_registry.py, prints the contract address
//   node lookalike.mjs --register <id> <project> <official_url> <candidate_url>
//   node lookalike.mjs --run <id>             # sends ONE run_check transaction and waits for consensus
//   node lookalike.mjs --read <id>            # keyless: print the stored result
//   node lookalike.mjs --list                 # keyless: list all checks
//   node lookalike.mjs --domains <project> <official_url> <candidate_url>   # keyless deterministic domain preview
//   node lookalike.mjs --tx <hash>            # keyless: transaction status
//
// Contract: LOOKALIKE_CONTRACT env var or the address in ../ui/config.js.
// Key: LOOKALIKE_TEST_KEY_FILE (default: a key file outside the repository), never printed and never stored in the repository.
// Dedicated throwaway testnet key only. Studionet has no real value. No mainnet, no personal wallets.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient, createAccount, generatePrivateKey } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
import { TransactionHashVariant } from "genlayer-js/types";

const here = path.dirname(fileURLToPath(import.meta.url));
const keyFile = process.env.LOOKALIKE_TEST_KEY_FILE || path.join(os.homedir(), ".config", "lookalike", "test-key");
const RPC = studionet.rpcUrls.default.http[0];

function contractAddress() {
  if (process.env.LOOKALIKE_CONTRACT) return process.env.LOOKALIKE_CONTRACT;
  const cfg = fs.readFileSync(path.join(here, "..", "ui", "config.js"), "utf8");
  const m = cfg.match(/address:\s*"(0x[0-9a-fA-F]{40})"/);
  if (!m) throw new Error("No contract address: set LOOKALIKE_CONTRACT or ui/config.js");
  return m[1];
}
const loadAccount = () => createAccount(fs.readFileSync(keyFile, "utf8").trim());
async function rpc(method, params) {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  return await r.json();
}
const parse = (raw) => { if (typeof raw === "string") { try { return JSON.parse(raw); } catch { return raw; } } return raw; };
async function readView(address, functionName, args) {
  const reader = createClient({ chain: studionet });
  try {
    return parse(await reader.readContract({ address, functionName, args, transactionHashVariant: TransactionHashVariant.LATEST_FINAL }));
  } catch {
    return parse(await reader.readContract({ address, functionName, args, transactionHashVariant: TransactionHashVariant.LATEST_NONFINAL }));
  }
}
async function waitDecided(client, hash) {
  const t0 = Date.now();
  const receipt = await client.waitForTransactionReceipt({ hash, waitUntil: "decided", retries: 200, interval: 3000 });
  console.log(`consensus reached after ${Math.round((Date.now() - t0) / 1000)}s (status ${receipt.statusName || receipt.status})`);
  return receipt;
}
function execResult(tx) {
  const r = tx?.consensus_data?.leader_receipt?.[0] ?? tx?.consensus_data?.leader_receipt ?? {};
  return { execution: r?.execution_result ?? tx?.txExecutionResultName ?? "?", };
}

const [cmd, ...args] = process.argv.slice(2);
if (cmd === "--init-key") {
  if (fs.existsSync(keyFile)) console.log("key file exists:", keyFile);
  else {
    fs.mkdirSync(path.dirname(keyFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(keyFile, generatePrivateKey() + "\n", { mode: 0o600 });
    console.log("created a new test key file:", keyFile);
  }
  console.log("test account address:", loadAccount().address);
  process.exit(0);
}

async function signer() {
  const account = loadAccount();
  const client = createClient({ chain: studionet, account });
  console.log("signing with throwaway test account", account.address);
  const balance = BigInt((await rpc("eth_getBalance", [account.address, "latest"])).result || "0x0");
  console.log("balance:", (Number(balance) / 1e18).toFixed(6), "GEN (testnet)");
  if (balance < 10n ** 15n) {
    console.log("low balance: asking the Studio built-in faucet (sim_fundAccount) once");
    const r = await rpc("sim_fundAccount", [account.address, 10 ** 17]);
    if (r.error) console.log("faucet: " + JSON.stringify(r.error));
    await new Promise((res) => setTimeout(res, 4000));
  }
  return client;
}

if (cmd === "--deploy") {
  const client = await signer();
  const code = fs.readFileSync(process.env.LOOKALIKE_CONTRACT_FILE || path.join(here, "..", "contracts", "lookalike_registry.py"), "utf8");
  const est = await client.estimateTransactionFees({});
  console.log("fee deposit GEN:", (Number(est.feeValue) / 1e18).toFixed(6));
  const hash = await client.deployContract({ code, args: [], fees: { distribution: est.distribution, feeValue: est.feeValue } });
  console.log("deploy tx:", hash);
  const receipt = await waitDecided(client, hash);
  const tx = await client.getTransaction({ hash });
  const addr = tx?.txDataDecoded?.contractAddress ?? tx?.recipient ?? receipt?.data?.contract_address ?? receipt?.contractAddress ?? tx?.to;
  console.log("contract address:", addr);
  if (!addr) console.log(JSON.stringify({ receiptKeys: Object.keys(receipt || {}), txKeys: Object.keys(tx || {}) }));
} else if (cmd === "--register" || cmd === "--run") {
  const address = contractAddress();
  const client = await signer();
  const functionName = cmd === "--run" ? "run_check" : "register_check";
  console.log(`contract ${address}  > ${functionName}(${JSON.stringify(args)})`);
  const est = await client.estimateTransactionFeesForWrite({ address, functionName, args });
  console.log(`fee deposit ≈ ${(Number(est.feeValue) / 1e18).toFixed(6)} GEN (testnet)`);
  const hash = await client.writeContract({ address, functionName, args, value: 0n, fees: { distribution: est.distribution, messageAllocations: est.messageAllocations, feeValue: est.feeValue } });
  console.log("tx hash:", hash);
  await waitDecided(client, hash);
  const tx = await client.getTransaction({ hash });
  console.log("execution:", JSON.stringify(execResult(tx)));
  if (cmd === "--run") console.log(JSON.stringify(await readView(address, "get_check", [args[0]]), null, 1));
} else if (cmd === "--read") {
  console.log(JSON.stringify(await readView(contractAddress(), "get_check", [args[0]]), null, 1));
} else if (cmd === "--list") {
  console.log(JSON.stringify(await readView(contractAddress(), "list_checks", []), null, 1));
} else if (cmd === "--domains") {
  console.log(JSON.stringify(await readView(contractAddress(), "analyze_domains", args), null, 1));
} else if (cmd === "--view") {
  console.log(JSON.stringify(await readView(contractAddress(), args[0], args.slice(1)), null, 1));
} else if (cmd === "--tx") {
  const tx = await createClient({ chain: studionet }).getTransaction({ hash: args[0] });
  console.log(JSON.stringify({ status: tx.statusName ?? tx.status, exec: execResult(tx), to: tx.to ?? tx.recipient }, null, 1));
} else {
  console.log("usage: lookalike.mjs --init-key | --deploy | --register <id> <project> <official> <candidate> | --run <id> | --read <id> | --list | --domains <project> <official> <candidate> | --tx <hash>");
  process.exit(2);
}
