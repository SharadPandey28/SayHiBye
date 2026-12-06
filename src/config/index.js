import "dotenv/config";

const nodeEnv = process.env.NODE_ENV || "development";
// Treat "test" like development so unit tests can use dev defaults.
const isProd = nodeEnv === "production";
const isDev = !isProd;

// ─────────────────────────────────────────────────────────────
//  FAIL FAST ON INSECURE PRODUCTION CONFIG
//  A missing JWT secret means anyone can forge an admin token.
//  A missing Mongo URI silently falls back to localhost and the
//  process exits on Render anyway — make the error explicit.
// ─────────────────────────────────────────────────────────────
if (isProd) {
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET === "dev_secret_change_in_production") {
    throw new Error("JWT_SECRET must be set to a strong random value in production");
  }
  if (!process.env.MONGO_URI) {
    throw new Error("MONGO_URI is required in production");
  }
  if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === "admin123") {
    throw new Error("ADMIN_PASSWORD must be set to a strong value in production");
  }
}

// ─────────────────────────────────────────────────────────────
//  CORS ORIGINS
//  ALLOWED_ORIGIN accepts a comma-separated list. Render exposes
//  RENDER_EXTERNAL_URL automatically, so a forgotten env var does
//  not break Socket.IO on the deployed service.
// ─────────────────────────────────────────────────────────────
const configuredOrigins = (process.env.ALLOWED_ORIGIN || "http://localhost:3001")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const renderOrigins = [
  process.env.RENDER_EXTERNAL_URL,
  process.env.RENDER_EXTERNAL_HOSTNAME
    ? `https://${process.env.RENDER_EXTERNAL_HOSTNAME}`
    : null,
].filter(Boolean);

const origins = [...new Set([...configuredOrigins, ...renderOrigins])];

export const config = {
  port: parseInt(process.env.PORT || "3001", 10),
  nodeEnv,
  isDev,

  mongo: {
    uri: process.env.MONGO_URI || "mongodb://localhost:27017/dhsecurechat",
  },

  redis: {
    url: process.env.REDIS_URL || "redis://localhost:6379",
  },

  jwt: {
    secret: process.env.JWT_SECRET || "dev_secret_change_in_production",
    expiresIn: process.env.JWT_EXPIRES_IN || "7d",
  },

  admin: {
    password: process.env.ADMIN_PASSWORD || "admin123",
  },

  cors: {
    origins,
    origin: origins[0],
  },

  rateLimit: {
    windowMs: 15 * 60 * 1000, // 15 minutes
    apiMax: 300,
    authMax: 30,
    adminMax: 1200, // admin dashboard polls every 10s
    socketEventsPerSec: 60,
    socketBurst: 120,
  },

  rooms: {
    maxRooms: 100,
    maxPendingPerRoom: 10,
    // How long an empty room is kept so a dropped client can rejoin
    emptyGraceMs: 2 * 60 * 1000,
    cleanupIntervalMs: 30 * 1000,
  },
};
