import { Router } from "express";
import mongoose from "mongoose";
import { requireAdmin } from "../middleware/auth.js";
import { Room, User, AuditLog } from "../db/mongo.js";
import { SocketStore } from "../socket/store.js";

const router = Router();

// All admin routes require an admin JWT role
router.use(requireAdmin);

// ── GET /api/admin/stats ──────────────────────────────────────
router.get("/stats", async (_req, res) => {
  try {
    const [totalUsers, totalRooms, recentEvents, messageAgg] = await Promise.all([
      User.countDocuments(),
      Room.countDocuments(),
      AuditLog.find().sort({ time: -1 }).limit(50).lean(),
      Room.aggregate([{ $group: { _id: null, total: { $sum: "$messageCount" } } }]),
    ]);

    const liveRooms = SocketStore.getAllRooms();
    const liveById = new Map(liveRooms.map((r) => [r.roomId, r]));

    // Show both live and historical rooms, enriched with live state
    const rooms = await Room.find()
      .sort({ lastActivity: -1 })
      .limit(50)
      .lean();

    const enriched = rooms.map((r) => {
      const live = liveById.get(r.roomId);
      return {
        id: r.roomId,
        type: r.type,
        host: live?.hostName || r.hostUsername,
        maxMembers: live?.maxMembers ?? r.maxMembers,
        memberCount: live?.members.length ?? 0,
        pendingCount: live?.pendingRequests.length ?? 0,
        members: live?.members.map((m) => m.name) ?? [],
        messageCount: r.messageCount,
        startTime: r.createdAt,
        lastActivity: r.lastActivity,
        status: live ? "active" : r.status,
      };
    });

    const totalMembers = SocketStore.totalMemberCount();

    res.json({
      totalUsers,
      totalConnections: SocketStore.getTotalConnections(),
      activeSessions: totalMembers,
      activeRooms: liveRooms.filter((r) => r.members.length > 0).length,
      totalRooms,
      totalMessages: messageAgg[0]?.total || 0,
      rooms: enriched,
      recentEvents: recentEvents.map((e) => ({
        time: e.time,
        event: e.event,
        roomId: e.roomId,
        detail: e.detail,
      })),
    });
  } catch {
    res.status(500).json({ error: "Failed to load stats" });
  }
});

// ── GET /api/admin/users ──────────────────────────────────────
router.get("/users", async (_req, res) => {
  try {
    const users = await User.find()
      .select("-passwordHash")
      .sort({ createdAt: -1 })
      .limit(100)
      .lean();
    res.json(users);
  } catch {
    res.status(500).json({ error: "Failed to load users" });
  }
});

// ── POST /api/admin/users/:id/block ──────────────────────────
router.post("/users/:id/block", async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(400).json({ error: "Invalid user id" });
  }
  // Do not let an admin lock themselves out
  if (req.params.id === req.user.userId) {
    return res.status(400).json({ error: "You cannot block your own account" });
  }

  const { reason = "Blocked by admin" } = req.body || {};
  await User.updateOne(
    { _id: req.params.id },
    { isBlocked: true, blockReason: String(reason).slice(0, 200) }
  );
  res.json({ ok: true });
});

// ── POST /api/admin/users/:id/unblock ────────────────────────
router.post("/users/:id/unblock", async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(400).json({ error: "Invalid user id" });
  }
  await User.updateOne(
    { _id: req.params.id },
    { isBlocked: false, blockReason: "" }
  );
  res.json({ ok: true });
});

// ── GET /api/admin/rooms ──────────────────────────────────────
router.get("/rooms", async (_req, res) => {
  try {
    const rooms = await Room.find()
      .sort({ createdAt: -1 })
      .limit(100)
      .lean();
    res.json(rooms);
  } catch {
    res.status(500).json({ error: "Failed to load rooms" });
  }
});

// ── DELETE /api/admin/rooms/:roomId ──────────────────────────
router.delete("/rooms/:roomId", async (req, res) => {
  const roomId = String(req.params.roomId || "").toLowerCase();
  await Room.updateOne(
    { roomId },
    { status: "closed", closedAt: new Date() }
  );
  SocketStore.deleteRoom(roomId);
  res.json({ ok: true });
});

export default router;
