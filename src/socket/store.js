// ─────────────────────────────────────────────────────────────
//  SOCKET STORE — in-memory live state for active rooms
//
//  This holds data that is only meaningful while the server is
//  running: pending requests, public keys, member socket IDs.
//
//  Durable metadata (room rows, audit logs) goes to MongoDB.
//  This store is intentionally wiped on restart, but empty rooms
//  are kept for a short grace period so a dropped client can rejoin.
// ─────────────────────────────────────────────────────────────

const store = new Map();
let totalConnections = 0;

export const SocketStore = {
  // ── Connection counter (survives room churn) ───────────────
  recordConnection() { totalConnections += 1; },
  getTotalConnections() { return totalConnections; },

  // ── Room lifecycle ─────────────────────────────────────────
  createRoom(roomId, { hostId, hostName, maxMembers, type }) {
    store.set(roomId, {
      roomId,
      hostId,
      hostName,
      maxMembers,
      type,
      members: [],          // [{ id: socketId, name: username }]
      pendingRequests: [],  // [{ reqId, socketId, name, createdAt }]
      publicKeys: {},       // socketId → { key, name }
      formerMembers: {},    // nameLower → { name, leftAt } (reconnect grace)
      emptySince: null,     // timestamp when the last member left
      createdAt: Date.now(),
    });
  },

  getRoom(roomId) { return store.get(roomId) || null; },

  deleteRoom(roomId) { store.delete(roomId); },

  // Rooms that can currently be joined (have at least one member)
  activeRoomCount() {
    let n = 0;
    for (const room of store.values()) if (room.members.length > 0) n++;
    return n;
  },

  // Remove empty rooms after a grace period. Returns deleted roomIds
  // so the caller can close their MongoDB rows.
  deleteEmptyRooms(graceMs) {
    const now = Date.now();
    const deleted = [];
    for (const [roomId, room] of store) {
      if (room.members.length === 0 && room.emptySince && now - room.emptySince >= graceMs) {
        store.delete(roomId);
        deleted.push(roomId);
      }
    }
    return deleted;
  },

  // ── Members ────────────────────────────────────────────────
  addMember(roomId, socketId, username) {
    const room = store.get(roomId);
    if (!room) return false;
    if (!room.members.find((m) => m.id === socketId)) {
      room.members.push({ id: socketId, name: username });
    }
    delete room.formerMembers[username.toLowerCase()];
    room.emptySince = null;
    return true;
  },

  removeMember(roomId, socketId) {
    const room = store.get(roomId);
    if (!room) return 0;
    const removed = room.members.find((m) => m.id === socketId);
    room.members = room.members.filter((m) => m.id !== socketId);
    delete room.publicKeys[socketId];
    if (removed) {
      room.formerMembers[removed.name.toLowerCase()] = {
        name: removed.name,
        leftAt: Date.now(),
      };
    }
    if (room.members.length === 0) room.emptySince = Date.now();
    return room.members.length;
  },

  // A member who dropped can reconnect without a new host approval,
  // but a stranger who guessed the room code cannot.
  wasFormerMember(roomId, username, graceMs) {
    const rec = store.get(roomId)?.formerMembers[String(username || "").toLowerCase()];
    return Boolean(rec && Date.now() - rec.leftAt <= graceMs);
  },

  getMemberNames(roomId) {
    return (store.get(roomId)?.members || []).map((m) => m.name);
  },

  getMemberByName(roomId, username) {
    const wanted = String(username || "").toLowerCase();
    return (store.get(roomId)?.members || []).find(
      (m) => m.name.toLowerCase() === wanted
    ) || null;
  },

  getMemberSocketId(roomId, username) {
    return this.getMemberByName(roomId, username)?.id || null;
  },

  getMemberCount(roomId) {
    return store.get(roomId)?.members.length || 0;
  },

  totalMemberCount() {
    let n = 0;
    for (const room of store.values()) n += room.members.length;
    return n;
  },

  isNameTaken(roomId, username) {
    return Boolean(this.getMemberByName(roomId, username));
  },

  // ── Public keys ────────────────────────────────────────────
  storePublicKey(roomId, socketId, key, username) {
    const room = store.get(roomId);
    if (!room) return;
    room.publicKeys[socketId] = { key, name: username };
  },

  getPublicKeys(roomId) {
    return Object.entries(store.get(roomId)?.publicKeys || {});
  },

  // ── Pending requests ───────────────────────────────────────
  addPendingRequest(roomId, req) {
    const room = store.get(roomId);
    if (!room) return;
    room.pendingRequests.push({ ...req, createdAt: Date.now() });
  },

  removePendingRequest(roomId, reqId) {
    const room = store.get(roomId);
    if (!room) return null;
    const req = room.pendingRequests.find((r) => r.reqId === reqId);
    room.pendingRequests = room.pendingRequests.filter((r) => r.reqId !== reqId);
    return req || null;
  },

  getPendingRequest(roomId, reqId) {
    return store.get(roomId)?.pendingRequests.find((r) => r.reqId === reqId) || null;
  },

  removePendingBySocket(socketId) {
    // Remove pending requests from any room when the requester disconnects
    const affected = [];
    for (const [roomId, room] of store) {
      const req = room.pendingRequests.find((r) => r.socketId === socketId);
      if (req) {
        room.pendingRequests = room.pendingRequests.filter((r) => r.socketId !== socketId);
        affected.push({ roomId, req });
      }
    }
    return affected;
  },

  getPendingCount(roomId) {
    return store.get(roomId)?.pendingRequests.length || 0;
  },

  getPendingRequests(roomId) {
    return store.get(roomId)?.pendingRequests || [];
  },

  // Drop requests older than maxAgeMs and return them so the caller
  // can notify the waiting sockets.
  expirePending(maxAgeMs) {
    const now = Date.now();
    const expired = [];
    for (const room of store.values()) {
      const keep = [];
      for (const req of room.pendingRequests) {
        if (now - (req.createdAt || 0) > maxAgeMs) expired.push({ room, req });
        else keep.push(req);
      }
      room.pendingRequests = keep;
    }
    return expired;
  },

  // ── Host management ────────────────────────────────────────
  transferHost(roomId) {
    const room = store.get(roomId);
    if (!room || room.members.length === 0) return null;
    const newHost = room.members[0];
    room.hostId = newHost.id;
    room.hostName = newHost.name;
    // Clear pending requests — the new host will receive fresh ones
    const oldPending = [...room.pendingRequests];
    room.pendingRequests = [];
    return { newHost, oldPending };
  },

  // ── Helpers ────────────────────────────────────────────────
  getHostId(roomId) { return store.get(roomId)?.hostId || null; },

  getAllRooms() { return [...store.values()]; },

  roomCount() { return store.size; },

  // Test-only reset
  _reset() { store.clear(); totalConnections = 0; },
};
