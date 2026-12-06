// ─────────────────────────────────────────────────────────────
//  IN-PROCESS TOKEN BUCKET
//
//  Socket rate limiting is inherently per-connection state. Sending
//  every socket event to Redis (Upstash) added a network round-trip
//  to the message hot path and burned the free 10k commands/day.
//  A local token bucket is both faster and cheaper. Redis is now used
//  only for the Socket.IO adapter (cross-instance fan-out).
// ─────────────────────────────────────────────────────────────

const buckets = new Map();
let lastSweep = Date.now();

export function checkRate(key, { rate = 60, burst = 120 } = {}) {
  const now = Date.now();
  let bucket = buckets.get(key);

  if (!bucket) {
    bucket = { tokens: burst, last: now };
    buckets.set(key, bucket);
  }

  // Refill based on elapsed time
  const elapsedSec = Math.max(0, (now - bucket.last) / 1000);
  bucket.tokens = Math.min(burst, bucket.tokens + elapsedSec * rate);
  bucket.last = now;

  // Periodic cleanup so a long-running process does not leak keys
  if (now - lastSweep > 60_000) {
    lastSweep = now;
    for (const [k, v] of buckets) {
      if (now - v.last > 5 * 60_000) buckets.delete(k);
    }
  }

  if (bucket.tokens < 1) return false;
  bucket.tokens -= 1;
  return true;
}

export function clearRate(key) {
  buckets.delete(key);
}

// Exposed for tests only
export function _resetBuckets() {
  buckets.clear();
  lastSweep = Date.now();
}
