/**
 * Shared SQLite open discipline for the experimental reference backings
 * (EXPERIMENTAL). Established by direct cross-process measurement, not by
 * assumption: once the connection is open, busy_timeout is connection-local
 * state that never touches the file, so installing it as the very first
 * statement covers everything after. The open itself is the one operation
 * no busy timeout can ever cover, because nothing can be installed before
 * the database is open: a process opening a WAL database while another
 * connection checkpoints on close can surface SQLITE_BUSY at open time,
 * however the pragmas are ordered. SQLite's own guidance for shapes the
 * busy handler cannot cover is application-layer retry, and open is
 * precisely safe to retry: it is stateless and idempotent, nothing has
 * happened yet, and the retry merely waits out the checkpointing closer.
 */

import { DatabaseSync } from "node:sqlite";

export function openSqliteDatabase(path: string): DatabaseSync {
  let conn: DatabaseSync | null = null;
  let lastOpenError: unknown = null;
  for (let attempt = 0; attempt < 100 && conn === null; attempt++) {
    try {
      conn = new DatabaseSync(path, { timeout: 30_000 });
    } catch (exc) {
      if (!(exc instanceof Error) || !exc.message.includes("database is locked")) {
        throw exc;
      }
      lastOpenError = exc;
      // Synchronous backoff: a checkpointing close completes in
      // microseconds to milliseconds, so short waits converge quickly.
      const shared = new Int32Array(new SharedArrayBuffer(4));
      Atomics.wait(shared, 0, 0, 5 + attempt * 5);
    }
  }
  if (conn === null) {
    throw lastOpenError;
  }
  conn.exec("PRAGMA busy_timeout=30000");
  return conn;
}
