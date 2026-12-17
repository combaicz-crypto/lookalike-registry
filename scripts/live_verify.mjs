#!/usr/bin/env node
// Keyless live check of the deployed contract's domain layer against the adversarial vectors.
//   python3 -c "import json,sys; sys.path.insert(0,'tests/direct'); import adversarial_vectors as a; print(json.dumps(a.ALL))" > /tmp/vectors.json
//   node scripts/live_verify.mjs /tmp/vectors.json [--psl]
// Uses only gen_call views (no key, no fees). REJECT_REGISTER vectors are checked with a fee estimate of
// register_check, which simulates the write and must revert (nothing is sent).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient, createAccount, generatePrivateKey } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
import { TransactionHashVariant } from "genlayer-js/types";

const here = path.dirname(fileURLToPath(import.meta.url));
const cfg = fs.readFileSync(path.join(here, "..", "ui", "config.js"), "utf8");
const address = process.env.LOOKALIKE_CONTRACT || cfg.match(/address:\s*"(0x[0-9a-fA-F]{40})"/)[1];
const reader = createClient({ chain: studionet });
const est = createClient({ chain: studionet, account: createAccount(generatePrivateKey()) }); // ephemeral, never funded
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const limited = (e) => /rate limit|429|fetch failed|timeout/i.test(String(e?.message || e) + String(e?.details || ""));
async function retry(f) {
  for (let i = 0; ; i++) {
    await sleep(2200); // Studionet allows ~30 requests per minute
    try { return await f(); } catch (e) { if (limited(e) && i < 6) { await sleep(15000); continue; } throw e; }
  }
}
const view0 = async (fn, args) => JSON.parse(await reader.readContract({ address, functionName: fn, args, transactionHashVariant: TransactionHashVariant.LATEST_NONFINAL }));
const view = (fn, args) => retry(() => view0(fn, args));
const vectors = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
let pass = 0; const fails = [];
console.log("contract", address);
if (process.argv.includes("--psl")) console.log("psl", JSON.stringify(await view("get_psl_info", [])));
for (const [id, project, official, candidate, exp] of vectors) {
  let ok = false, note = "";
  if (exp === "REJECT" || exp === "REJECT_REGISTER") {
    try {
      if (exp === "REJECT") await view("analyze_domains", [project, official, candidate]);
      else await retry(() => est.estimateTransactionFeesForWrite({ address, functionName: "register_check", args: ["live-" + id, project, official, candidate] }));
      note = "accepted";
    } catch (e) { if (limited(e)) note = "rate limited"; else ok = true; }
  } else {
    try {
      const got = await view("analyze_domains", [project, official, candidate]);
      const want = typeof exp === "string" ? { relation: exp } : exp;
      ok = true;
      for (const [k, v] of Object.entries(want)) {
        if (k === "relation" && v === "NOT_SAME") { if (["SAME_HOST", "SAME_SITE"].includes(got.relation)) { ok = false; note = got.relation; } }
        else if (JSON.stringify(got[k]) !== JSON.stringify(v)) { ok = false; note += k + "=" + JSON.stringify(got[k]) + " "; }
      }
    } catch (e) { note = "raised " + String(e.message || e).slice(0, 80); }
  }
  if (ok) pass++; else fails.push(id + ": " + note);
}
console.log("live vectors: " + pass + "/" + vectors.length + " passed");
for (const f of fails) console.log("FAIL " + f);
process.exit(fails.length ? 1 : 0);
