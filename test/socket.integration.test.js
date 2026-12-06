import { describe, it, expect, beforeEach, vi } from "vitest";

// ── Mock persistence so the socket layer can be tested without MongoDB ──
const db = vi.hoisted(() => ({
  Room: {
    findOneAndUpdate: vi.fn(async () => ({})),
    updateOne: vi.fn(async () => ({})),
    updateMany: vi.fn(async () => ({})),
    find: vi.fn(),
    countDocuments: vi.fn(),
  },
  AuditLog: { create: vi.fn(async () => ({})) },
  Session: { create: vi.fn(async () => ({})), updateOne: vi.fn(async () => ({})) },
}));

vi.mock("../src/db/mongo.js", () => db);
vi.mock("../src/config/logger.js", () => ({
  logger: { info() {}, debug() {}, warn() {}, error() {}, fatal() {} },
}));

const { registerHandlers } = await import("../src/socket/handlers.js");
const { SocketStore } = await import("../src/socket/store.js");

// ── Minimal Socket.IO harness ─────────────────────────────────
function createHarness() {
  const sockets = new Map();
  const rooms = new Map();

  function deliver(socket, event, payload) {
    socket.received.push({ event, payload });
  }

  function broadcast(target, event, payload, exceptId) {
    if (sockets.has(target)) {
      const s = sockets.get(target);
      if (s.id !== exceptId) deliver(s, event, payload);
      return;
    }
    for (const id of rooms.get(target) || []) {
      if (id === exceptId) continue;
      const s = sockets.get(id);
      if (s) deliver(s, event, payload);
    }
  }

  const io = {
    sockets: { sockets },
    to(target) {
      return { emit: (event, payload) => broadcast(target, event, payload, null) };
    },
  };

  function makeSocket(id, username) {
    const handlers = {};
    const socket = {
      id,
      user: { userId: id, username, role: "user" },
      data: {},
      received: [],
      handlers,
      emit(event, payload) { deliver(socket, event, payload); },
      on(event, fn) { handlers[event] = fn; },
      use() {},
      join(roomId) {
        if (!rooms.has(roomId)) rooms.set(roomId, new Set());
        rooms.get(roomId).add(socket.id);
      },
      to(target) {
        return { emit: (event, payload) => broadcast(target, event, payload, socket.id) };
      },
      disconnect() {
        sockets.delete(socket.id);
        for (const set of rooms.values()) set.delete(socket.id);
        handlers.disconnect?.();
      },
    };
    sockets.set(id, socket);
    rooms.set(id, new Set()); // not used; just keeps ids distinct from room names
    registerHandlers(io, socket);
    return socket;
  }

  return { io, sockets, rooms, makeSocket };
}

function last(socket) {
  return socket.received[socket.received.length - 1];
}

function events(socket, name) {
  return socket.received.filter((r) => r.event === name);
}

const CIPHERTEXT = {
  iv: Array.from({ length: 12 }, (_, i) => i),
  data: Array.from({ length: 32 }, (_, i) => i),
};

describe("socket handlers", () => {
  let h, alice, bob, carol;

  beforeEach(() => {
    SocketStore._reset();
    vi.clearAllMocks();
    h = createHarness();
    alice = h.makeSocket("s-alice", "alice");
    bob = h.makeSocket("s-bob", "bob");
    carol = h.makeSocket("s-carol", "carol");
  });

  async function createRoom() {
    await alice.handlers.create_room({ roomId: "Room-1", type: "group", maxMembers: 4 });
    expect(last(alice).event).toBe("room_created");
  }

  async function join(socket) {
    await socket.handlers.request_join({ roomId: "room-1" });
    const req = last(alice).payload; // host receives join_request
    expect(last(alice).event).toBe("join_request");
    await alice.handlers.approve_request({ reqId: req.reqId });
    return req;
  }

  it("creates a room and joins the host", async () => {
    await createRoom();
    expect(SocketStore.getRoom("room-1").hostName).toBe("alice");
    expect(SocketStore.getMemberCount("room-1")).toBe(1);
    expect(db.Room.findOneAndUpdate).toHaveBeenCalled();
  });

  it("requires host approval before a member joins", async () => {
    await createRoom();
    await bob.handlers.request_join({ roomId: "room-1" });

    expect(SocketStore.getMemberCount("room-1")).toBe(1);
    expect(last(bob).event).toBe("request_pending");
    expect(last(alice).event).toBe("join_request");

    const reqId = last(alice).payload.reqId;
    await alice.handlers.approve_request({ reqId });

    expect(SocketStore.getMemberCount("room-1")).toBe(2);
    expect(last(bob).event).toBe("request_approved");
    expect(last(alice).event).toBe("peer_joined");
  });

  it("rejects a join request from a non-host", async () => {
    await createRoom();
    await join(bob);

    // Bob is a member, not the host; a third request cannot be approved by him.
    await carol.handlers.request_join({ roomId: "room-1" });
    const reqId = last(alice).payload.reqId;

    await bob.handlers.approve_request({ reqId });
    expect(SocketStore.getMemberCount("room-1")).toBe(2);
  });

  it("broadcasts peer public keys", async () => {
    await createRoom();
    await join(bob);

    alice.handlers.public_key("ALICE_PUBLIC_KEY");
    expect(last(bob).payload).toEqual({ key: "ALICE_PUBLIC_KEY", username: "alice" });

    bob.handlers.public_key("BOB_PUBLIC_KEY");
    expect(last(alice).payload).toEqual({ key: "BOB_PUBLIC_KEY", username: "bob" });
  });

  it("routes encrypted messages to the addressed recipient only", async () => {
    await createRoom();
    await join(bob);
    await join(carol);

    bob.handlers.public_key("BOB_KEY");
    carol.handlers.public_key("CAROL_KEY");

    const beforeCarol = carol.received.length;

    await alice.handlers.message({ ...CIPHERTEXT, to: "bob" });

    const msg = last(bob);
    expect(msg.event).toBe("message");
    expect(msg.payload.senderName).toBe("alice");
    expect(msg.payload.iv).toEqual(CIPHERTEXT.iv);
    expect(carol.received.length).toBe(beforeCarol); // not broadcast to everyone
  });

  it("drops malformed ciphertext and unknown recipients", async () => {
    await createRoom();
    await join(bob);

    const before = bob.received.length;

    await alice.handlers.message({ ...CIPHERTEXT, to: "bob", iv: [1, 2, 3] }); // bad IV
    await alice.handlers.message({ ...CIPHERTEXT, to: "bob", data: [1, 2, 3] }); // too short
    await alice.handlers.message({ ...CIPHERTEXT, to: "nobody" });               // not a member
    await alice.handlers.message({ ...CIPHERTEXT, to: "alice" });                // self

    expect(bob.received.length).toBe(before);
  });

  it("re-attaches a reconnected socket with its new id and restores keys", async () => {
    await createRoom();
    await join(bob);
    alice.handlers.public_key("ALICE_KEY");

    // Bob drops; the room still has Alice, so it stays alive.
    await bob.handlers.disconnect();
    expect(SocketStore.getMemberCount("room-1")).toBe(1);
    expect(last(alice).event).toBe("peer_left");

    // New socket, same JWT identity
    const bob2 = h.makeSocket("s-bob-2", "bob");
    await bob2.handlers.rejoin_room({ roomId: "room-1" });

    expect(SocketStore.getMemberCount("room-1")).toBe(2);
    expect(events(bob2, "rejoined")).toHaveLength(1);
    expect(bob2.data.roomId).toBe("room-1");
    expect(events(bob2, "peer_key").at(-1).payload).toEqual({
      key: "ALICE_KEY",
      username: "alice",
    });
    expect(last(alice).event).toBe("peer_joined");
  });

  it("transfers host when the host disconnects", async () => {
    await createRoom();
    await join(bob);
    await join(carol);

    await alice.handlers.disconnect();

    expect(SocketStore.getHostId("room-1")).toBe("s-bob");
    expect(events(bob, "host_changed").at(-1).payload.newHost).toBe("bob");
  });

  it("refuses to rejoin with a different identity", async () => {
    await createRoom();
    await join(bob);

    // Carol was never in this room. The server must not let her bypass
    // host approval just by calling rejoin_room.
    const carol2 = h.makeSocket("s-carol-2", "carol");
    await carol2.handlers.rejoin_room({ roomId: "room-1" });

    expect(events(carol2, "rejoin_failed")).toHaveLength(1);
    expect(SocketStore.getMemberByName("room-1", "carol")).toBeNull();
    expect(SocketStore.getMemberByName("room-1", "bob").id).toBe("s-bob");
  });

  it("restores host status when a solo host reconnects within the grace period", async () => {
    await createRoom();
    await alice.handlers.disconnect();
    expect(SocketStore.getRoom("room-1").hostId).toBe("s-alice");

    const alice2 = h.makeSocket("s-alice-2", "alice");
    await alice2.handlers.rejoin_room({ roomId: "room-1" });

    expect(events(alice2, "rejoined")).toHaveLength(1);
    expect(events(alice2, "rejoined").at(-1).payload.isHost).toBe(true);
    expect(SocketStore.getHostId("room-1")).toBe("s-alice-2");
  });

  it("keeps an empty room during the grace period and expires it after", async () => {
    await createRoom();
    await alice.handlers.disconnect();

    expect(SocketStore.getRoom("room-1")).not.toBeNull();
    expect(SocketStore.getMemberCount("room-1")).toBe(0);
    expect(SocketStore.activeRoomCount()).toBe(0);

    // Not deletable before the grace period
    expect(SocketStore.deleteEmptyRooms(60_000)).toEqual([]);

    // ...but is after it
    expect(SocketStore.deleteEmptyRooms(0)).toEqual(["room-1"]);
    expect(SocketStore.getRoom("room-1")).toBeNull();
  });
});
