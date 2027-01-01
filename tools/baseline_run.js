// Regression-baseline battery runner (TypeScript/JavaScript).
//
// Mirrors tools/baseline_run.py statement for statement. Run against the
// compiled dist of the TypeScript implementation:
//   node tools/baseline_run.js > output.json
// The runner imports from ../ts/dist/src (built with npm run build in ts/)
// or, when BASELINE_TS_DIST is set, from that directory instead, so the
// capture tool can point it at the published npm artifact.

import path from "node:path";

const distRoot = process.env.BASELINE_TS_DIST ?? "../ts/dist/src";
const imp = async (rel) => import(path.resolve(new URL(".", import.meta.url).pathname, distRoot, rel));

const { enforce, claim, settle, void_, refund, dispute, resolveDispute, revalidate, confirm } = await imp("enforce.js");
const { Mandate, Bounds } = await imp("models.js");
const { EvidenceLog } = await imp("evidence.js");
const { InMemoryStore } = await imp("state.js");
const { InMemoryRegistry } = await imp("revocation.js");
const { delegate } = await imp("delegation.js");
const { toMinor, fromMinor } = await imp("money.js");
const { issueCredential, verifyCredential } = await imp("credentials.js");
const { signRevalidation } = await imp("revalidation.js");
const { privateKeyFromSeedHex, publicKeyHex } = await imp("ed25519.js");

const SEED_HEX = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("hex");
const PRINCIPAL_HEX = publicKeyHex(privateKeyFromSeedHex(SEED_HEX));

const out = { implementation: "typescript", sections: {} };

function recordDecision(section, label, d) {
  out.sections[section].push({
    op: label,
    allowed: d.allowed,
    check: d.check,
    status: d.status,
    replayed: d.replayed,
    clamped: d.clamped ?? null,
  });
}

function recordLifecycle(section, label, fn) {
  try {
    const rec = fn();
    const entry = { op: label, result: "ok" };
    if (rec !== null && rec !== undefined) entry.status = rec.status;
    out.sections[section].push(entry);
  } catch (e) {
    out.sections[section].push({ op: label, result: e.constructor.name });
  }
}

// ---------------------------------------------------------------- money ----
const sec = out.sections.money = [];
const MONEY_INPUTS = [
  "0", "0.00", "1", "1.00", "49.99", "100.00", "0.01", "999999999.99",
  "1e2", "1E2", "1e-2", "0.1e3", "+5", "-5", "007", "1_000", " 100", "100 ",
  "١٢٣", "１２３", "1.5e1", "12345678901234567890", "0.0001", "5.",
  ".5", "1.0000000000000000001", "1e1000", "1e-1000", "9".repeat(2000),
];
for (const raw of MONEY_INPUTS) {
  try {
    sec.push({ input: raw, result: "ok", minor: toMinor(raw, "USD") });
  } catch (e) {
    sec.push({ input: raw, result: e.constructor.name });
  }
}
for (const [badType, rep] of [[1.5, "float-frac"], [100.0, "float-int"], [true, "bool"], [null, "null"], [[1], "list"], [{ a: 1 }, "dict"]]) {
  try {
    sec.push({ input: rep, result: "ok", minor: toMinor(badType, "USD") });
  } catch (e) {
    sec.push({ input: rep, result: e.constructor.name });
  }
}
sec.push({ input: "int-large", result: "ok", minor: toMinor(10 ** 12, "USD") });
sec.push({ input: "roundtrip", result: fromMinor(4999, "USD") });
sec.push({ input: "JPY-zero-decimals", result: "ok", minor: toMinor("1000", "JPY") });
try {
  sec.push({ input: "JPY-fractional", result: "ok", minor: toMinor("1000.5", "JPY") });
} catch (e) {
  sec.push({ input: "JPY-fractional", result: e.constructor.name });
}

// ------------------------------------------------------------ enforcement ----
out.sections.enforcement = [];
const log = new EvidenceLog();
const store = new InMemoryStore();
const mandate = new Mandate("user:baseline", "agent:baseline", new Bounds({
  maxAmount: 50000, currency: "GBP", allowedPayees: ["shop", "mum", "utilities"],
  expiresInDays: 30, velocityLimit: 3, totalBudget: 120000, budgetWindowDays: 30,
}), { mandateId: "bl-mandate-1", issuedAt: 1000.0 });

const steps = [
  ["enforce-allow", { payee: "shop", amount: 4999, txId: "bl-t01", at: 2000.0 }],
  ["enforce-cap-deny", { payee: "shop", amount: 60000, txId: "bl-t02", at: 2001.0 }],
  ["enforce-payee-deny", { payee: "evil", amount: 100, txId: "bl-t03", at: 2002.0 }],
  ["enforce-second-allow", { payee: "mum", amount: 1000, txId: "bl-t04", at: 2003.0 }],
  ["enforce-replay", { payee: "shop", amount: 4999, txId: "bl-t01", at: 2004.0 }],
  ["enforce-conflict", { payee: "shop", amount: 5000, txId: "bl-t01", at: 2005.0 }],
  ["enforce-velocity-3", { payee: "shop", amount: 100, txId: "bl-t05", at: 2006.0 }],
  ["enforce-velocity-4", { payee: "shop", amount: 100, txId: "bl-t06", at: 2007.0 }],
];
for (const [label, kw] of steps) {
  const d = enforce(mandate, kw.payee, kw.amount, {
    currency: "GBP", txId: kw.txId, at: kw.at, evidenceLog: log, store,
  });
  recordDecision("enforcement", label, d);
}

recordLifecycle("enforcement", "claim-t01", () => claim(mandate, "bl-t01", "shop", 4999, "GBP", { evidenceLog: log, store, at: 2100.0 }));
recordLifecycle("enforcement", "settle-t01", () => settle(mandate, "bl-t01", { evidenceLog: log, store, at: 2101.0 }));
recordLifecycle("enforcement", "settle-t01-again", () => settle(mandate, "bl-t01", { evidenceLog: log, store, at: 2102.0 }));
recordLifecycle("enforcement", "void-t04", () => void_(mandate, "bl-t04", { evidenceLog: log, store, at: 2103.0 }));
recordLifecycle("enforcement", "settle-voided", () => settle(mandate, "bl-t04", { evidenceLog: log, store, at: 2104.0 }));
recordLifecycle("enforcement", "claim-unknown", () => claim(mandate, "bl-t99", "shop", 100, "GBP", { evidenceLog: log, store, at: 2105.0 }));

{
  const d = enforce(mandate, "utilities", 45000, { currency: "GBP", txId: "bl-t07", at: 2200.0, evidenceLog: log, store });
  recordDecision("enforcement", "enforce-big-allow", d);
}
recordLifecycle("enforcement", "claim-t07", () => claim(mandate, "bl-t07", "utilities", 45000, "GBP", { evidenceLog: log, store, at: 2201.0 }));
recordLifecycle("enforcement", "settle-t07", () => settle(mandate, "bl-t07", { evidenceLog: log, store, at: 2202.0 }));
{
  const d = enforce(mandate, "utilities", 40000, { currency: "GBP", txId: "bl-t08", at: 2203.0, evidenceLog: log, store });
  recordDecision("enforcement", "enforce-budget-edge", d);
}

recordLifecycle("enforcement", "refund-t01", () => refund(mandate, "bl-t01", 4999, "", { evidenceLog: log, store, at: 2300.0 }));
recordLifecycle("enforcement", "dispute-t07", () => dispute(mandate, "bl-t07", "", { evidenceLog: log, store, at: 2301.0 }));
recordLifecycle("enforcement", "resolve-t07", () => resolveDispute(mandate, "bl-t07", "", { evidenceLog: log, store, at: 2302.0 }));

{
  const d = enforce(mandate, "shop", 100, { currency: "GBP", txId: "bl-t09", at: 1000.0 + 31 * 86400, evidenceLog: log, store });
  recordDecision("enforcement", "enforce-expired", d);
}

// ------------------------------------------------- delegation + revocation ----
out.sections.delegation = [];
const log2 = new EvidenceLog();
const store2 = new InMemoryStore();
const parent = new Mandate("user:baseline", "agent:parent", new Bounds({
  maxAmount: 50000, currency: "GBP", allowedPayees: ["shop", "mum"], expiresInDays: 30,
}), { mandateId: "bl-parent", issuedAt: 1000.0 });
const child = delegate(parent, "agent:child", new Bounds({
  maxAmount: 10000, currency: "GBP", allowedPayees: ["shop"], expiresInDays: 30,
}), 1500.0);
child.mandateId = "bl-child";
{
  let d = enforce(child, "shop", 9000, { currency: "GBP", txId: "bl-d01", at: 2500.0, evidenceLog: log2, store: store2 });
  recordDecision("delegation", "child-within", d);
  d = enforce(child, "shop", 11000, { currency: "GBP", txId: "bl-d02", at: 2501.0, evidenceLog: log2, store: store2 });
  recordDecision("delegation", "child-exceeds-narrowed", d);
  d = enforce(child, "mum", 1000, { currency: "GBP", txId: "bl-d03", at: 2502.0, evidenceLog: log2, store: store2 });
  recordDecision("delegation", "child-payee-not-narrowed-in", d);
  parent.revoke();
  d = enforce(child, "shop", 1000, { currency: "GBP", txId: "bl-d04", at: 2503.0, evidenceLog: log2, store: store2 });
  recordDecision("delegation", "child-after-parent-revoked", d);
}

const reg = new InMemoryRegistry();
const fresh = new Mandate("user:baseline", "agent:r", new Bounds({
  maxAmount: 1000, currency: "GBP", expiresInDays: 30,
}), { mandateId: "bl-rev", issuedAt: 1000.0 });
{
  let d = enforce(fresh, "any", 100, { currency: "GBP", txId: "bl-r01", at: 2600.0, evidenceLog: log2, store: store2, registry: reg });
  recordDecision("delegation", "registry-pre-revocation", d);
  reg.revoke("bl-rev");
  d = enforce(fresh, "any", 100, { currency: "GBP", txId: "bl-r02", at: 2601.0, evidenceLog: log2, store: store2, registry: reg });
  recordDecision("delegation", "registry-post-revocation", d);
}

// -------------------------------------------------------------- credentials ----
out.sections.credentials = [];
const credMandate = new Mandate("user:baseline", "agent:cred", new Bounds({
  maxAmount: 5000, currency: "GBP", expiresInDays: 30,
}), { mandateId: "bl-cred-mandate", issuedAt: 1000.0 });
const cred = issueCredential(credMandate, SEED_HEX);
out.sections.credentials.push({
  op: "issue", signature: cred.signature, public_key: cred.publicKey,
  bounds_hash: cred.boundsHash, expires_at_ms: cred.expiresAtMs,
});
{
  let [ok, detail] = verifyCredential(cred, credMandate, PRINCIPAL_HEX, 1500.0);
  out.sections.credentials.push({ op: "verify-honest", valid: ok, detail });
  [ok, detail] = verifyCredential(cred, credMandate, PRINCIPAL_HEX, 1500.0 + 31 * 86400);
  out.sections.credentials.push({ op: "verify-expired", valid: ok, detail });
  const WRONG_HEX = publicKeyHex(privateKeyFromSeedHex(Buffer.from(Array.from({ length: 32 }, (_, i) => 31 - i)).toString("hex")));
  [ok, detail] = verifyCredential(cred, credMandate, WRONG_HEX, 1500.0);
  out.sections.credentials.push({ op: "verify-wrong-key", valid: ok, detail });
}
const otherMandate = new Mandate("user:baseline", "agent:cred", new Bounds({
  maxAmount: 9999, currency: "GBP", expiresInDays: 30,
}), { mandateId: "bl-cred-other", issuedAt: 1000.0 });
{
  const [ok, detail] = verifyCredential(cred, otherMandate, PRINCIPAL_HEX, 1500.0);
  out.sections.credentials.push({ op: "verify-wrong-mandate", valid: ok, detail });
}

const log3 = new EvidenceLog();
const store3 = new InMemoryStore();
{
  const d = enforce(credMandate, "x", 100, {
    currency: "GBP", txId: "bl-c01", at: 3000.0, evidenceLog: log3, store: store3,
    credential: cred, principalKey: PRINCIPAL_HEX,
  });
  recordDecision("credentials", "enforce-credentialed", d);
}

// -------------------------------------------------------------- revalidation ----
out.sections.revalidation = [];
const revalMandate = new Mandate("user:baseline", "agent:reval", new Bounds({
  maxAmount: 1000, currency: "GBP", expiresInDays: 90, revalidateAfterDays: 7,
}), { mandateId: "bl-reval", issuedAt: 1000.0 });
const log4 = new EvidenceLog();
const store4 = new InMemoryStore();
{
  let d = enforce(revalMandate, "x", 100, { currency: "GBP", txId: "bl-v01", at: 1000.0 + 6 * 86400, evidenceLog: log4, store: store4 });
  recordDecision("revalidation", "within-window", d);
  d = enforce(revalMandate, "x", 100, { currency: "GBP", txId: "bl-v02", at: 1000.0 + 8 * 86400, evidenceLog: log4, store: store4 });
  recordDecision("revalidation", "past-window", d);
}
const instr = signRevalidation("bl-reval", "user:baseline", 1000.0 + 8 * 86400 + 100, 1000.0 + 9 * 86400, SEED_HEX);
recordLifecycle("revalidation", "revalidate", () => revalidate(revalMandate, instr, { expectedPublicKey: PRINCIPAL_HEX, evidenceLog: log4, at: 1000.0 + 8 * 86400 + 100 }));
{
  const d = enforce(revalMandate, "x", 100, { currency: "GBP", txId: "bl-v03", at: 1000.0 + 8 * 86400 + 200, evidenceLog: log4, store: store4 });
  recordDecision("revalidation", "after-revalidation", d);
}

// ------------------------------------------------------------------- scope ----
out.sections.scope = [];
const scoped = new Mandate("user:baseline", "agent:scope", new Bounds({
  maxAmount: 1000, currency: "GBP", expiresInDays: 30,
  merchantCategories: ["5411"], geoScope: ["GB"], actionKinds: ["purchase"],
}), { mandateId: "bl-scope", issuedAt: 1000.0 });
const log5 = new EvidenceLog();
const store5 = new InMemoryStore();
const scopeCases = [
  ["scope-honest", { merchantCategory: "5411", merchantGeo: "GB", actionKind: "purchase" }],
  ["scope-wrong-mcc", { merchantCategory: "5999", merchantGeo: "GB", actionKind: "purchase" }],
  ["scope-wrong-geo", { merchantCategory: "5411", merchantGeo: "US", actionKind: "purchase" }],
  ["scope-wrong-action", { merchantCategory: "5411", merchantGeo: "GB", actionKind: "transfer" }],
  ["scope-missing-context", {}],
];
for (const [label, extra] of scopeCases) {
  const i = scopeCases.indexOf(scopeCases.find((c) => c[0] === label));
  const d = enforce(scoped, "x", 100, {
    currency: "GBP", txId: `bl-s${String(i).padStart(2, "0")}`, at: 4000.0 + i,
    evidenceLog: log5, store: store5, ...extra,
  });
  recordDecision("scope", label, d);
}

// ------------------------------------------------------------ chain heads ----
const recs = (l) => l.records;
out.chain_heads = {
  enforcement: log.records.length ? log.records[log.records.length - 1].hash : null,
  delegation: log2.records.length ? log2.records[log2.records.length - 1].hash : null,
  credential_enforcement: log3.records.length ? log3.records[log3.records.length - 1].hash : null,
  revalidation: log4.records.length ? log4.records[log4.records.length - 1].hash : null,
  scope: log5.records.length ? log5.records[log5.records.length - 1].hash : null,
};
out.record_counts = {
  enforcement: log.records.length, delegation: log2.records.length,
  credential_enforcement: log3.records.length, revalidation: log4.records.length,
  scope: log5.records.length,
};
out.enforcement_chain = log.records.map((r) => ({
  tx_id: r.txId, event: r.event, check: r.check, status: r.status, hash: r.hash,
}));

// deterministic serialization: sorted keys, matching the Python runner's shape
function stable(v) {
  if (Array.isArray(v)) return v.map(stable);
  if (v !== null && typeof v === "object") {
    return Object.fromEntries(Object.keys(v).sort().map((k) => [k, stable(v[k])]));
  }
  return v;
}
process.stdout.write(JSON.stringify(stable(out), null, 1) + "\n");
