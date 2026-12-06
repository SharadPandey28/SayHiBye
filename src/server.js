import "dotenv/config";
import express from "express";
import { createServer } from "http";
import { Server } from "socket.io";
import { createAdapter } from "@socket.io/redis-adapter";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import morgan from "morgan";
import mongoose from "mongoose";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

import { config } from "./config/index.js";
import { logger } from "./config/logger.js";
import { connectMongo } from "./db/mongo.js";
import { connectRedis, disconnectRedis, redis, redisSub } from "./db/redis.js";
import { socketAuth } from "./middleware/auth.js";
import { registerHandlers } from "./socket/handlers.js";
import { AuditLog, Room } from "./db/mongo.js";
import { SocketStore } from "./socket/store.js";

import authRoutes from "./routes/auth.js";
import adminRoutes from "./routes/admin.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

// ─────────────────────────────────────────────────────────────
//  EXPRESS APP
// ─────────────────────────────────────────────────────────────
const app = express();
const httpServer = createServer(app);

// Render (and most PaaS) sit behind a reverse proxy. Without this,
// express-rate-limit sees the proxy IP and limits every user with a
// single shared bucket — e.g. 30 logins per 15 minutes for the whole site.
if (!config.isDev) app.set("trust proxy", 1);

// ── Security middleware ───────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      // Scripts are external files; inline event handlers are gone.
      scriptSrc: ["'self'"],
      scriptSrcAttr: ["'none'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'", "ws:", "wss:"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      // Do not force HTTPS upgrades here: local Docker/production-mode
      // runs over http://localhost and would break its own subresources.
      // Render terminates TLS at the edge.
      upgradeInsecureRequests: null,
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(cors({
  origin: config.cors.origins,
  credentials: true,
}));

app.use(express.json({ limit: "10kb" }));

// ── Request logging ───────────────────────────────────────────
if (config.isDev) {
  app.use(morgan("dev"));
} else {
  app.use(morgan("combined", { stream: { write: (msg) => logger.info(msg.trim()) } }));
}

// ── REST rate limiting ────────────────────────────────────────
const apiLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.apiMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: config.rateLimit.authMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many auth attempts. Please wait 15 minutes." },
});

// The admin dashboard polls every 10s, so it gets a separate budget.
const adminLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.adminMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Admin rate limit exceeded." },
});

// ── Static files ──────────────────────────────────────────────
app.use(express.static(join(__dirname, "../public"), {
  setHeaders(res, filePath) {
    if (filePath.endsWith(".html")) {
      res.setHeader("Cache-Control", "no-cache");
    }
  },
}));

// ── API Routes ────────────────────────────────────────────────
app.use("/api/auth", authLimiter, authRoutes);
app.use("/api/admin", adminLimiter, adminRoutes);
app.use("/api", apiLimiter);

// ── Health checks ─────────────────────────────────────────────
// Liveness: is the process up? Used by Render.
app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    uptime: process.uptime(),
    env: config.nodeEnv,
    rooms: SocketStore.activeRoomCount(),
  });
});

// Readiness: can we actually serve? Used by uptime monitors / deploys.
app.get("/ready", (_req, res) => {
  const mongoReady = mongoose.connection.readyState === 1;
  const redisReady = redis.status === "ready";
  res.status(mongoReady ? 200 : 503).json({
    status: mongoReady ? "ready" : "not-ready",
    mongo: mongoReady,
    redis: redisReady,
    uptime: process.uptime(),
  });
});

// ── 404 handler ───────────────────────────────────────────────
app.use((req, res) => {
  if (req.path.startsWith("/api")) return res.status(404).json({ error: "Not found" });
  // SPA fallback — serve index.html for all non-API routes
  res.sendFile(join(__dirname, "../public/index.html"));
});

// ── Global error handler ──────────────────────────────────────
app.use((err, _req, res, _next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Invalid JSON body" });
  }
  logger.error({ err }, "Unhandled error");
  res.status(500).json({ error: config.isDev ? err.message : "Internal server error" });
});

// ─────────────────────────────────────────────────────────────
//  SOCKET.IO
// ─────────────────────────────────────────────────────────────
const io = new Server(httpServer, {
  cors: {
    origin: config.cors.origins,
    methods: ["GET", "POST"],
    credentials: true,
  },
  transports: ["websocket", "polling"],
  pingTimeout: 30000,
  pingInterval: 10000,
  maxHttpBufferSize: 1e5,
});

// Auth middleware — runs before any socket connects
io.use(socketAuth);

io.on("connection", (socket) => {
  SocketStore.recordConnection();
  logger.debug({ socketId: socket.id, user: socket.user?.username }, "Socket connected");
  registerHandlers(io, socket);
});

// ─────────────────────────────────────────────────────────────
//  STARTUP
// ─────────────────────────────────────────────────────────────
async function start() {
  // 1. Connect MongoDB (required)
  await connectMongo();

  // 2. Connect Redis (optional — graceful degradation if unavailable)
  const hasRedis = await connectRedis();

  // 3. Wire the Socket.IO Redis adapter if Redis is available
  if (hasRedis && redis.status === "ready") {
    io.adapter(createAdapter(redis, redisSub));
    logger.info("Socket.IO Redis adapter active");
  }

  // 4. Reconcile stale rooms.
  //    Live state is in memory, so any "active" row from a previous
  //    process is a ghost. (Single-instance setup; with multiple
  //    instances, move SocketStore into Redis instead.)
  const reconciled = await Room.updateMany(
    { status: "active" },
    { status: "closed", closedAt: new Date() }
  );
  if (reconciled.modifiedCount) {
    logger.info(`Closed ${reconciled.modifiedCount} stale room(s) from a previous process`);
    try {
      await AuditLog.create({
        event: "SERVER_RESTART",
        roomId: "global",
        detail: `closed ${reconciled.modifiedCount} stale room(s)`,
      });
    } catch { /* non-fatal */ }
  }

  // 5. Remove empty rooms after a short grace period
  setInterval(async () => {
    const deleted = SocketStore.deleteEmptyRooms(config.rooms.emptyGraceMs);
    for (const roomId of deleted) {
      await Room.updateOne(
        { roomId },
        { status: "closed", closedAt: new Date() }
      ).catch(() => {});
    }
    if (deleted.length) logger.info(`Cleaned ${deleted.length} expired room(s)`);
  }, config.rooms.cleanupIntervalMs).unref();

  // 6. Expire pending join requests the client abandoned
  setInterval(() => {
    const expired = SocketStore.expirePending(60 * 1000);
    for (const { room, req } of expired) {
      const s = io.sockets.sockets.get(req.socketId);
      if (s) s.emit("request_rejected", {
        roomId: room.roomId,
        reason: "Join request expired.",
      });
    }
  }, 30 * 1000).unref();

  // 7. Start server
  httpServer.listen(config.port, () => {
    logger.info(`🔐 DH Secure Chat running on port ${config.port}`);
    logger.info(`🌍 ${config.isDev ? `http://localhost:${config.port}` : "Production mode"}`);
    logger.info("📊 Admin: /admin.html");
  });
}

// ─────────────────────────────────────────────────────────────
//  GRACEFUL SHUTDOWN (Render sends SIGTERM on every deploy)
// ─────────────────────────────────────────────────────────────
let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, "Shutting down");

  io.close();
  httpServer.close(async () => {
    try { await mongoose.connection.close(); } catch { /* ignore */ }
    disconnectRedis();
    process.exit(0);
  });

  // Do not hang forever if a connection refuses to close
  setTimeout(() => process.exit(0), 10_000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("unhandledRejection", (err) => {
  logger.error({ err }, "Unhandled promise rejection");
});
process.on("uncaughtException", (err) => {
  logger.fatal({ err }, "Uncaught exception");
  shutdown("uncaughtException");
});

start().catch((err) => {
  logger.error({ err }, "Fatal startup error");
  process.exit(1);
});
