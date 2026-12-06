import { randomUUID } from "node:crypto";
import { SocketStore } from "./store.js";
import { Room, AuditLog, Session } from "../db/mongo.js";
import { checkRate, clearRate } from "../utils/rateLimit.js";
import { sanitizeRoom, sanitizeName } from "../utils/sanitize.js";
import { config } from "../config/index.js";
import { logger } from "../config/logger.js";

const { maxRooms, maxPendingPerRoom, emptyGraceMs } = config.rooms;

// ─────────────────────────────────────────────────────────────
//  AUDIT HELPER
// ─────────────────────────────────────────────────────────────
async function audit(event, roomId, detail = "", username = "") {
  logger.info({ event, roomId, detail, username });
  try {
    await AuditLog.create({ event, roomId: roomId || "global", detail, username });
  } catch { /* never crash on audit failure */ }
}

// ─────────────────────────────────────────────────────────────
//  REGISTER ALL SOCKET HANDLERS
// ─────────────────────────────────────────────────────────────
export function registerHandlers(io, socket) {
  // Identity comes from the JWT verified in socketAuth middleware.
  // Never trust a username supplied by the client.
  const authUser = socket.user;

  // ── Per-socket token bucket ────────────────────────────────
  socket.use((_packet, next) => {
    const ok = checkRate(socket.id, {
      rate: config.rateLimit.socketEventsPerSec,
      burst: config.rateLimit.socketBurst,
    });
    if (!ok) {
      socket.emit("error_notice", "Rate limit exceeded. Slow down.");
      return; // do not call next()
    }
    next();
  });

  // ══════════════════════════════════════════════════════════
  //  CREATE ROOM
  // ══════════════════════════════════════════════════════════
  socket.on("create_room", async (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    const username = authUser.username;

    if (!roomId) return socket.emit("create_error", "Invalid room name.");
    if (SocketStore.activeRoomCount() >= maxRooms) {
      return socket.emit("create_error", "Server at room capacity. Try again later.");
    }

    const existing = SocketStore.getRoom(roomId);
    if (existing && existing.members.length > 0) {
      return socket.emit("create_error", `Room "${roomId}" is already active.`);
    }

    const type = payload.type === "direct" ? "direct" : "group";
    const maxMembers = type === "direct"
      ? 2
      : Math.min(Math.max(parseInt(payload.maxMembers, 10) || 2, 2), 10);

    SocketStore.createRoom(roomId, {
      hostId: socket.id,
      hostName: username,
      maxMembers,
      type,
    });

    _joinRoom(socket, roomId, username);

    // Persist metadata (never message content)
    await Room.findOneAndUpdate(
      { roomId },
      {
        roomId,
        type,
        hostUsername: username,
        maxMembers,
        status: "active",
        memberCount: 1,
        messageCount: 0,
        createdAt: new Date(),
        closedAt: null,
        lastActivity: new Date(),
      },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    await audit("ROOM_CREATED", roomId, `host=${username} max=${maxMembers} type=${type}`, username);

    socket.emit("room_created", { roomId, maxMembers, type, isHost: true });
  });

  // ══════════════════════════════════════════════════════════
  //  CHECK ROOM
  // ══════════════════════════════════════════════════════════
  socket.on("check_room", (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    const room = SocketStore.getRoom(roomId);

    if (!room) {
      return socket.emit("room_check_result", {
        ok: false,
        reason: `Room "${roomId}" does not exist.`,
      });
    }
    if (room.members.length === 0) {
      return socket.emit("room_check_result", {
        ok: false,
        reason: `Room "${roomId}" has no active host.`,
      });
    }
    if (room.members.length >= room.maxMembers) {
      return socket.emit("room_check_result", {
        ok: false,
        reason: `Room is full (${room.members.length}/${room.maxMembers}).`,
      });
    }

    socket.emit("room_check_result", {
      ok: true,
      roomId,
      type: room.type,
      maxMembers: room.maxMembers,
      currentMembers: room.members.length,
      hostName: room.hostName,
    });
  });

  // ══════════════════════════════════════════════════════════
  //  REQUEST JOIN
  // ══════════════════════════════════════════════════════════
  socket.on("request_join", async (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    const username = authUser.username;
    const room = SocketStore.getRoom(roomId);

    if (!room) return socket.emit("join_error", "Room not found.");
    if (room.members.length >= room.maxMembers) return socket.emit("join_error", "Room is now full.");
    if (SocketStore.isNameTaken(roomId, username)) return socket.emit("name_taken");
    if (SocketStore.getPendingCount(roomId) >= maxPendingPerRoom) {
      return socket.emit("join_error", "Request queue is full. Try again shortly.");
    }

    // Do not allow the same socket to queue twice
    if (room.pendingRequests.some((r) => r.socketId === socket.id)) {
      return socket.emit("request_pending", { roomId, hostName: room.hostName });
    }

    const reqId = randomUUID();
    SocketStore.addPendingRequest(roomId, { reqId, socketId: socket.id, name: username });
    socket.data.pendingRoomId = roomId;

    await audit("JOIN_REQUEST", roomId, `from=${username}`, username);

    socket.emit("request_pending", { roomId, hostName: room.hostName });

    const hostSocket = io.sockets.sockets.get(room.hostId);
    if (hostSocket) {
      hostSocket.emit("join_request", { reqId, username, socketId: socket.id });
    } else {
      SocketStore.removePendingRequest(roomId, reqId);
      socket.emit("join_error", "Host is no longer connected.");
    }
  });

  // ══════════════════════════════════════════════════════════
  //  CANCEL REQUEST
  // ══════════════════════════════════════════════════════════
  socket.on("cancel_request", async (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    const room = SocketStore.getRoom(roomId);
    if (!room) return;

    const req = room.pendingRequests.find((r) => r.socketId === socket.id);
    if (!req) return;

    SocketStore.removePendingRequest(roomId, req.reqId);
    socket.data.pendingRoomId = null;
    await audit("REQUEST_CANCELLED", roomId, `by=${authUser.username}`, authUser.username);

    const hostSocket = io.sockets.sockets.get(room.hostId);
    if (hostSocket) {
      hostSocket.emit("request_cancelled", {
        socketId: socket.id,
        username: authUser.username,
      });
    }
  });

  // ══════════════════════════════════════════════════════════
  //  APPROVE REQUEST
  // ══════════════════════════════════════════════════════════
  socket.on("approve_request", async (payload = {}) => {
    const roomId = socket.data.roomId;
    const room = SocketStore.getRoom(roomId);
    if (!room || room.hostId !== socket.id) return;

    const req = SocketStore.removePendingRequest(roomId, payload.reqId);
    if (!req) return;

    if (SocketStore.isNameTaken(roomId, req.name)) {
      const joiner = io.sockets.sockets.get(req.socketId);
      if (joiner) {
        joiner.emit("join_error", "Your username is now taken. Please rejoin with a different name.");
      }
      return;
    }

    if (room.members.length >= room.maxMembers) {
      const joiner = io.sockets.sockets.get(req.socketId);
      if (joiner) joiner.emit("join_error", "Room became full before you were approved.");
      return;
    }

    const joiner = io.sockets.sockets.get(req.socketId);
    if (!joiner) return;

    _joinRoom(joiner, roomId, req.name);
    await audit("APPROVED", roomId, `user=${req.name}`, authUser.username);

    await Room.updateOne(
      { roomId },
      {
        memberCount: SocketStore.getMemberCount(roomId),
        status: "active",
        closedAt: null,
        lastActivity: new Date(),
      }
    );
    try {
      await Session.create({ username: req.name, roomId, socketId: joiner.id });
    } catch { /* non-fatal */ }

    joiner.emit("request_approved", {
      roomId,
      type: room.type,
      maxMembers: room.maxMembers,
      currentMembers: SocketStore.getMemberCount(roomId),
      memberNames: SocketStore.getMemberNames(roomId),
    });

    // Give the new member every existing public key
    for (const [sid, { key, name }] of SocketStore.getPublicKeys(roomId)) {
      if (sid !== joiner.id) joiner.emit("peer_key", { key, username: name });
    }

    // Tell existing members to (re)send their keys to the newcomer
    joiner.to(roomId).emit("peer_joined", {
      username: req.name,
      currentMembers: SocketStore.getMemberCount(roomId),
      maxMembers: room.maxMembers,
    });

    if (SocketStore.getMemberCount(roomId) >= room.maxMembers) {
      io.to(roomId).emit("room_full", {
        memberNames: SocketStore.getMemberNames(roomId),
      });
    }
  });

  // ══════════════════════════════════════════════════════════
  //  REJECT REQUEST
  // ══════════════════════════════════════════════════════════
  socket.on("reject_request", async (payload = {}) => {
    const roomId = socket.data.roomId;
    const room = SocketStore.getRoom(roomId);
    if (!room || room.hostId !== socket.id) return;

    const req = SocketStore.removePendingRequest(roomId, payload.reqId);
    if (!req) return;

    await audit("REJECTED", roomId, `user=${req.name}`, authUser.username);

    const joiner = io.sockets.sockets.get(req.socketId);
    if (joiner) {
      joiner.emit("request_rejected", {
        roomId,
        hostName: room.hostName,
        reason: `Host rejected your request to join "${roomId}".`,
      });
    }
  });

  // ══════════════════════════════════════════════════════════
  //  REJOIN (after a network drop / socket reconnect)
  //  The client reconnects with a NEW socket ID, so the server
  //  must re-attach it to the room. Without this, every message
  //  was silently dropped after a reconnect.
  // ══════════════════════════════════════════════════════════
  socket.on("rejoin_room", async (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    const username = authUser.username;
    const room = SocketStore.getRoom(roomId);

    if (!room) {
      return socket.emit("rejoin_failed", "This room expired. Please join it again.");
    }
    if (room.members.length === 0 && room.emptySince &&
        Date.now() - room.emptySince > emptyGraceMs) {
      return socket.emit("rejoin_failed", "This room expired. Please join it again.");
    }

    const old = SocketStore.getMemberByName(roomId, username);
    const isFormer = !old && SocketStore.wasFormerMember(roomId, username, emptyGraceMs);

    // Only a current member or a recent member may rejoin. Without this,
    // anyone who guessed a room code could bypass host approval.
    if (!old && !isFormer) {
      return socket.emit("rejoin_failed", "Session expired. Please join the room again.");
    }

    if (!old && room.members.length >= room.maxMembers) {
      return socket.emit("rejoin_failed", "Room is full.");
    }

    const wasHost = Boolean(
      (old && room.hostId === old.id) ||
      (!old && room.members.length === 0 && room.hostName === username)
    );

    if (old && old.id !== socket.id) {
      // The old connection is stale (or a duplicate tab). Remove it
      // and stop it from reconnecting over this session.
      SocketStore.removeMember(roomId, old.id);
      const stale = io.sockets.sockets.get(old.id);
      if (stale) {
        stale.emit("session_replaced");
        stale.disconnect(true);
      }
    } else if (old && old.id === socket.id) {
      SocketStore.removeMember(roomId, socket.id);
    }

    _joinRoom(socket, roomId, username);
    if (wasHost) {
      room.hostId = socket.id;
      room.hostName = username;
    }

    await Room.updateOne(
      { roomId },
      {
        memberCount: SocketStore.getMemberCount(roomId),
        status: "active",
        closedAt: null,
        lastActivity: new Date(),
      }
    );

    await audit("REJOINED", roomId, `user=${username}`, username);

    socket.emit("rejoined", {
      roomId,
      type: room.type,
      maxMembers: room.maxMembers,
      currentMembers: SocketStore.getMemberCount(roomId),
      memberNames: SocketStore.getMemberNames(roomId),
      isHost: wasHost,
    });

    // Ask the other members to send fresh keys to this socket
    socket.to(roomId).emit("peer_joined", {
      username,
      currentMembers: SocketStore.getMemberCount(roomId),
      maxMembers: room.maxMembers,
    });

    // And give this socket everyone else's current key
    for (const [sid, { key, name }] of SocketStore.getPublicKeys(roomId)) {
      if (sid !== socket.id) socket.emit("peer_key", { key, username: name });
    }
  });

  // ══════════════════════════════════════════════════════════
  //  PUBLIC KEY (key exchange)
  // ══════════════════════════════════════════════════════════
  socket.on("public_key", (key) => {
    const roomId = socket.data.roomId;
    if (!roomId) return;
    if (typeof key !== "string" || key.length === 0 || key.length > 4096) return;

    SocketStore.storePublicKey(roomId, socket.id, key, authUser.username);
    socket.to(roomId).emit("peer_key", { key, username: authUser.username });
  });

  // ══════════════════════════════════════════════════════════
  //  MESSAGE RELAY (server never sees plaintext)
  //  The client encrypts once per recipient, so group rooms work
  //  instead of every member fighting over a single "aesKey".
  // ══════════════════════════════════════════════════════════
  socket.on("message", async (data = {}) => {
    const roomId = socket.data.roomId;
    if (!roomId) return;

    const to = sanitizeName(data.to);
    if (!to || to === authUser.username) return;

    const ivOk =
      Array.isArray(data.iv) &&
      data.iv.length === 12 &&
      data.iv.every((n) => Number.isInteger(n) && n >= 0 && n <= 255);

    const dataOk =
      Array.isArray(data.data) &&
      data.data.length >= 16 && // AES-GCM tag is 16 bytes
      data.data.length <= 8192 &&
      data.data.every((n) => Number.isInteger(n) && n >= 0 && n <= 255);

    if (!ivOk || !dataOk) return;

    const targetId = SocketStore.getMemberSocketId(roomId, to);
    if (!targetId) return;

    io.to(targetId).emit("message", {
      iv: data.iv,
      data: data.data,
      senderName: authUser.username,
    });

    // Only a counter is stored — never message content
    try {
      await Room.updateOne(
        { roomId },
        { $inc: { messageCount: 1 }, lastActivity: new Date() }
      );
    } catch { /* non-fatal */ }
  });

  // ══════════════════════════════════════════════════════════
  //  TYPING INDICATOR
  // ══════════════════════════════════════════════════════════
  socket.on("typing", (payload = {}) => {
    const roomId = sanitizeRoom(payload.roomId);
    if (socket.data.roomId !== roomId) return;
    socket.to(roomId).emit("typing", { username: authUser.username });
  });

  // ══════════════════════════════════════════════════════════
  //  DISCONNECT
  // ══════════════════════════════════════════════════════════
  socket.on("disconnect", async () => {
    clearRate(socket.id);

    const roomId = socket.data.roomId;
    const room = SocketStore.getRoom(roomId);
    socket.data.roomId = null;

    if (roomId && room) {
      SocketStore.removeMember(roomId, socket.id);
      const memberCount = SocketStore.getMemberCount(roomId);

      // socket.to() no longer targets a disconnected socket's rooms,
      // so broadcast through io to the room instead.
      io.to(roomId).emit("peer_left", {
        username: authUser.username,
        currentMembers: memberCount,
        maxMembers: room.maxMembers,
      });

      try {
        await Session.updateOne(
          { username: authUser.username, roomId, leftAt: null },
          { leftAt: new Date() }
        );
      } catch { /* non-fatal */ }

      await Room.updateOne(
        { roomId },
        { memberCount, lastActivity: new Date() }
      );

      if (room.hostId === socket.id) {
        if (memberCount > 0) {
          const result = SocketStore.transferHost(roomId);
          if (result) {
            io.to(roomId).emit("host_changed", { newHost: result.newHost.name });
            result.oldPending.forEach((req) => {
              const s = io.sockets.sockets.get(req.socketId);
              if (s) {
                s.emit("request_rejected", {
                  roomId,
                  reason: "Host disconnected. Please send a new request.",
                });
              }
            });
            await audit("HOST_TRANSFERRED", roomId, `→${result.newHost.name}`, authUser.username);
          }
        } else {
          _rejectAllPending(io, room, roomId);
          await Room.updateOne({ roomId }, { status: "closed", closedAt: new Date() });
          await audit("ROOM_CLOSED", roomId, "all members left");
        }
      } else if (memberCount === 0) {
        _rejectAllPending(io, room, roomId);
        await Room.updateOne({ roomId }, { status: "closed", closedAt: new Date() });
        await audit("ROOM_CLOSED", roomId, "all members left");
      }
    }

    // Clean up pending requests from this socket in all rooms
    const affected = SocketStore.removePendingBySocket(socket.id);
    for (const { roomId: rId, req } of affected) {
      const hostSocket = io.sockets.sockets.get(SocketStore.getHostId(rId));
      if (hostSocket) {
        hostSocket.emit("request_cancelled", {
          socketId: socket.id,
          username: req.name,
        });
      }
    }

    await audit("DISCONNECT", roomId || null, `user=${authUser.username}`, authUser.username);
  });

  // ── Internal helpers ───────────────────────────────────────
  function _joinRoom(sock, rId, uname) {
    sock.join(rId);
    sock.data.roomId = rId;
    SocketStore.addMember(rId, sock.id, uname);
  }
}

function _rejectAllPending(io, room, roomId) {
  for (const req of [...room.pendingRequests]) {
    const s = io.sockets.sockets.get(req.socketId);
    if (s) {
      s.emit("request_rejected", {
        roomId,
        reason: "The room closed before your request was approved.",
      });
    }
  }
  room.pendingRequests = [];
}
