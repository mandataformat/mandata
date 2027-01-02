/**
 * P6 trust chain performance benchmark (not a correctness gate), mirroring
 * tools/bench_trustchain.py. Run: npx tsx bench/trustchain.ts
 * Measures and reports; asserts nothing beyond correctness sanity.
 */

import { chainHead, verifyExtension, type ChainEventLike } from "../src/experimental/trustchain";

const DOMAIN = "bench-domain";

function makeEvents(count: number): readonly ChainEventLike[] {
  const events: ChainEventLike[] = [];
  for (let p = 1; p <= count; p++) {
    events.push({
      position: p,
      eventBytes: Buffer.concat([Buffer.from("bench-event-"), Buffer.alloc(4, p)]),
      proofs: { control: Buffer.concat([Buffer.from("bench-proof-"), Buffer.alloc(4, p)]) },
      appliedAtMs: 1700000000000 + p,
    });
  }
  return events;
}

function bench(count: number): void {
  const events = makeEvents(count);
  let start = performance.now();
  chainHead(events, DOMAIN);
  const fullMs = performance.now() - start;
  const half = Math.floor(count / 2);
  const prefixHead = chainHead(events.slice(0, half), DOMAIN);
  start = performance.now();
  const ok = verifyExtension(events, DOMAIN, half, prefixHead);
  const extMs = performance.now() - start;
  if (!ok) throw new Error("benchmark sanity: extension should verify");
  console.log(
    `${count} events: full chain ${fullMs.toFixed(1)}ms, extension over half ${extMs.toFixed(1)}ms, ratio ${(extMs / Math.max(fullMs, 0.001)).toFixed(2)}`,
  );
}

for (const count of [500, 1000, 2000, 4000]) bench(count);
console.log("scaling is linear if doubling the input roughly doubles the cost");
