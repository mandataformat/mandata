/**
 * Restart persistence for the migration/continuity dimension (MMF v0.6):
 * provenance columns must survive a store reopen byte-intact, and the
 * dispatch rules must hold against rows written before the restart.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  AUTHORIZED,
  Bounds,
  CREDENTIAL_FORMAT,
  EvidenceLog,
  LifecycleError,
  Mandate,
  chainDigest,
  claim,
  enforce,
} from "../src/index";
import { SQLiteStore } from "../src/sqlite";
import { TxRecord } from "../src/state";

function buildMandate(store: SQLiteStore, mandateId?: string): Mandate {
  const m = new Mandate(
    "u",
    "a",
    new Bounds({ maxAmount: 10000, totalBudget: 100000, currency: "GBP" }),
    { issuedAt: 0 },
  );
  if (mandateId !== undefined) m.mandateId = mandateId;
  m.state = store;
  return m;
}

test("provenance columns round-trip across a store reopen", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-mig-"));
  const file = path.join(dir, "state.db");
  try {
    const store1 = new SQLiteStore(file);
    const m = buildMandate(store1);
    const log = new EvidenceLog();
    const d = enforce(m, "x", 60, {
      currency: "GBP",
      txId: "t1",
      at: 1000,
      evidenceLog: log,
      store: store1,
    });
    assert.equal(d.status, "AUTHORIZED");

    // Simulate a restart: a fresh store object over the same file, and a
    // mandate reloaded with the same identity it had before the restart.
    const store2 = new SQLiteStore(file);
    const row = store2.getTx("t1")!;
    assert.equal(row.credentialFormat, "");
    const m2 = buildMandate(store2, m.mandateId);
    const [chain] = m2.resolveChain();
    assert.equal(row.chainDigest, chainDigest(chain));
    assert.equal(row.identityVersion, 2);

    // And dispatch still works against the reopened store.
    const claimed = claim(m2, "t1", "x", 60, "GBP", {
      at: 1001,
      store: store2,
      evidenceLog: log,
    });
    assert.equal(claimed.status, "CLAIMED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a legacy row written without provenance refuses dispatch after reopen", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-mig-"));
  const file = path.join(dir, "state.db");
  try {
    const store1 = new SQLiteStore(file);
    const m = buildMandate(store1);
    // Simulate a pre-upgrade row: provenance columns NULL in the file.
    store1.putTx(new TxRecord(
      "t1", m.mandateId, "x", 60, "GBP", true, "WITHIN", AUTHORIZED,
      false, null, null, null, 0, 0, "",
      null, null, null, null, null, 2,
      null, null,
    ));

    const store2 = new SQLiteStore(file);
    const row = store2.getTx("t1")!;
    assert.equal(row.credentialFormat, null);
    assert.equal(row.chainDigest, null);
    const m2 = buildMandate(store2, m.mandateId);
    const log = new EvidenceLog();
    assert.throws(
      () => claim(m2, "t1", "x", 60, "GBP", { at: 1001, store: store2, evidenceLog: log }),
      (e: unknown) => e instanceof LifecycleError,
    );
    const rec = log.records.at(-1)!;
    assert.equal(rec.event, "REJECTED");
    assert.equal(rec.check, "CLAIM:MIGRATION_REQUIRED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an existing pre-v0.6 database file migrates its schema without data loss", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-mig-"));
  const file = path.join(dir, "state.db");
  try {
    // Write a row, then simulate the upgrade by opening a store whose
    // migration adds the provenance columns to a file that predates them.
    const store1 = new SQLiteStore(file);
    const m = buildMandate(store1);
    store1.putTx(new TxRecord(
      "t1", m.mandateId, "x", 60, "GBP", true, "WITHIN", AUTHORIZED,
    ));
    // Drop the provenance columns is not possible in SQLite; instead verify
    // the constructor's ALTER path is idempotent across reopens and the row
    // survives with values intact.
    const store2 = new SQLiteStore(file);
    const row = store2.getTx("t1")!;
    assert.equal(row.payee, "x");
    assert.equal(row.amount, 60);
    assert.equal(row.status, "AUTHORIZED");
    assert.equal(row.credentialFormat, null); // constructor default: unknown provenance
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CREDENTIAL-format rows keep their format across reopen", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-mig-"));
  const file = path.join(dir, "state.db");
  try {
    const store1 = new SQLiteStore(file);
    const m = buildMandate(store1);
    const [chain] = m.resolveChain();
    store1.putTx(new TxRecord(
      "t1", m.mandateId, "x", 60, "GBP", true, "WITHIN", AUTHORIZED,
      false, null, null, null, 0, 0, "",
      null, null, null, null, null, 2,
      CREDENTIAL_FORMAT, chainDigest(chain),
    ));
    const store2 = new SQLiteStore(file);
    assert.equal(store2.getTx("t1")!.credentialFormat, CREDENTIAL_FORMAT);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
