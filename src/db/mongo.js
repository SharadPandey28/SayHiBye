import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { config } from "../config/index.js";
import { logger } from "../config/logger.js";

// ─────────────────────────────────────────────────────────────
//  CONNECTION
// ─────────────────────────────────────────────────────────────
export async function connectMongo() {
  try {
    await mongoose.connect(config.mongo.uri, {
      serverSelectionTimeoutMS: 10000,
      maxPoolSize: 10,
    });
    logger.info("MongoDB connected");
    await backfillUsernames();
    await seedAdmin();
  } catch (err) {
    logger.error({ err }, "MongoDB connection failed");
    process.exit(1);
  }
}

// ─────────────────────────────────────────────────────────────
//  SCHEMAS & MODELS
// ─────────────────────────────────────────────────────────────

// ── User ──────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    trim: true,
    minlength: 1,
    maxlength: 20,
    match: /^[a-zA-Z0-9\-_]+$/,
  },
  // Normalized copy so uniqueness is case-insensitive and enforced
  // by the database, not by a racy findOne() in application code.
  usernameLower: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
  },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["user", "admin"], default: "user" },
  createdAt: { type: Date, default: Date.now },
  lastSeen: { type: Date, default: Date.now },
  isBlocked: { type: Boolean, default: false },
  blockReason: { type: String, default: "" },
}, { versionKey: false });

export const User = mongoose.model("User", userSchema);

// ── Room ──────────────────────────────────────────────────────
const roomSchema = new mongoose.Schema({
  roomId: { type: String, required: true, unique: true, trim: true },
  type: { type: String, enum: ["direct", "group"], default: "group" },
  hostUsername: { type: String, required: true },
  maxMembers: { type: Number, default: 2, min: 2, max: 10 },
  status: { type: String, enum: ["active", "closed"], default: "active" },
  memberCount: { type: Number, default: 1 },
  messageCount: { type: Number, default: 0 },
  createdAt: { type: Date, default: Date.now },
  closedAt: { type: Date, default: null },
  lastActivity: { type: Date, default: Date.now },
}, { versionKey: false });

roomSchema.index({ status: 1, lastActivity: -1 });
export const Room = mongoose.model("Room", roomSchema);

// ── Session (who was in which room) ──────────────────────────
const sessionSchema = new mongoose.Schema({
  username: { type: String, required: true },
  roomId: { type: String, required: true },
  joinedAt: { type: Date, default: Date.now },
  leftAt: { type: Date, default: null },
  socketId: { type: String },
}, { versionKey: false });

// TTL index: auto-delete sessions older than 30 days
sessionSchema.index({ joinedAt: 1 }, { expireAfterSeconds: 30 * 24 * 60 * 60 });
sessionSchema.index({ roomId: 1, username: 1 });
export const Session = mongoose.model("Session", sessionSchema);

// ── Audit Log ────────────────────────────────────────────────
const auditSchema = new mongoose.Schema({
  time: { type: Date, default: Date.now },
  event: { type: String, required: true },
  roomId: { type: String, default: "global" },
  detail: { type: String, default: "" },
  username: { type: String, default: "" },
}, { versionKey: false });

auditSchema.index({ time: -1 });
auditSchema.index({ roomId: 1, time: -1 });
// TTL: auto-delete audit logs older than 90 days
auditSchema.index({ time: 1 }, { expireAfterSeconds: 90 * 24 * 60 * 60 });
export const AuditLog = mongoose.model("AuditLog", auditSchema);

// ─────────────────────────────────────────────────────────────
//  MIGRATIONS (safe to run on every boot)
// ─────────────────────────────────────────────────────────────
async function backfillUsernames() {
  // Older rows predate usernameLower; populate them before creating
  // the unique index. If two legacy users differ only by case, the
  // index creation fails and is logged rather than crashing the app.
  const missing = await User.find({ usernameLower: { $exists: false } })
    .select("username")
    .lean();

  for (const user of missing) {
    try {
      await User.updateOne(
        { _id: user._id },
        { $set: { usernameLower: user.username.toLowerCase() } }
      );
    } catch (err) {
      logger.warn({ username: user.username, err: err.message }, "Username backfill failed");
    }
  }

  try {
    await User.createIndexes();
  } catch (err) {
    logger.warn({ err: err.message }, "Could not create the case-insensitive username index");
  }
}

async function seedAdmin() {
  const exists = await User.findOne({ role: "admin" });
  if (exists) return;

  const passwordHash = await bcrypt.hash(config.admin.password, 12);
  await User.create({
    username: "admin",
    usernameLower: "admin",
    passwordHash,
    role: "admin",
  });
  logger.info("Admin user created — change the password from the admin dashboard");
}
