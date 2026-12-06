import Redis from "ioredis";
import { config } from "../config/index.js";
import { logger } from "../config/logger.js";

// ─────────────────────────────────────────────────────────────
//  CONNECTION  (two clients: pub + sub for the Socket.IO adapter)
// ─────────────────────────────────────────────────────────────
const redisOptions = {
  maxRetriesPerRequest: 1,
  connectTimeout: 5000,
  retryStrategy: (times) => (times > 5 ? null : Math.min(times * 200, 2000)),
  enableOfflineQueue: false,
  lazyConnect: true,
};

export const redis = new Redis(config.redis.url, redisOptions);
export const redisSub = new Redis(config.redis.url, redisOptions);

// ioredis emits "error" events; without a listener Node prints an
// "Unhandled error event" warning. Redis is optional here, so log and move on.
redis.on("error", (err) => logger.debug({ err: err.message }, "Redis client error"));
redisSub.on("error", (err) => logger.debug({ err: err.message }, "Redis subscriber error"));

// Never let a dead Redis instance hang startup (Render cold starts)
function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export async function connectRedis() {
  try {
    await withTimeout(
      Promise.all([redis.connect(), redisSub.connect()]),
      6000,
      "Redis connect"
    );
    await withTimeout(redis.ping(), 3000, "Redis ping");
    logger.info("Redis connected");
    return true;
  } catch (err) {
    logger.warn(
      { err: err.message },
      "Redis unavailable — running without the Redis adapter (single instance only)"
    );
    redis.disconnect();
    redisSub.disconnect();
    return false;
  }
}

export function disconnectRedis() {
  try { redis.disconnect(); } catch { /* ignore */ }
  try { redisSub.disconnect(); } catch { /* ignore */ }
}
