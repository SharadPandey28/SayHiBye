import jwt from "jsonwebtoken";
import { config } from "../config/index.js";
import { User } from "../db/mongo.js";

// ─── REST route middleware ─────────────────────────────────────
export function verifyToken(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) {
    return res.status(401).json({ error: "No token provided" });
  }
  const token = header.slice(7);
  try {
    req.user = jwt.verify(token, config.jwt.secret);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ─── Admin-only middleware ─────────────────────────────────────
// Re-check the database so a blocked user or a demoted admin cannot
// keep using an old token until it expires.
export async function requireAdmin(req, res, next) {
  verifyToken(req, res, async () => {
    try {
      const user = await User.findById(req.user.userId).select("role isBlocked").lean();
      if (!user || user.isBlocked || user.role !== "admin") {
        return res.status(403).json({ error: "Admin access required" });
      }
      req.user.role = user.role;
      next();
    } catch {
      return res.status(403).json({ error: "Admin access required" });
    }
  });
}

// ─── Socket.io handshake auth ─────────────────────────────────
// Used in: io.use(socketAuth)
// After this, socket.user = { userId, username, role }
export async function socketAuth(socket, next) {
  const token = socket.handshake.auth?.token;

  // Allow unauthenticated connections in dev (guest mode)
  if (!token && config.isDev) {
    socket.user = { userId: socket.id, username: "guest_" + socket.id.slice(0, 5), role: "user" };
    return next();
  }

  if (!token) return next(new Error("Authentication required"));

  try {
    const payload = jwt.verify(token, config.jwt.secret);

    // A valid token is not enough: a blocked user must not connect,
    // and the role comes from the database, not a stale JWT claim.
    const user = await User.findById(payload.userId).select("isBlocked role").lean();
    if (!user) return next(new Error("Invalid token"));
    if (user.isBlocked) return next(new Error("Account suspended"));

    socket.user = { ...payload, role: user.role };
    next();
  } catch {
    next(new Error("Invalid token"));
  }
}

// ─── JWT generator ────────────────────────────────────────────
export function signToken(payload) {
  return jwt.sign(payload, config.jwt.secret, { expiresIn: config.jwt.expiresIn });
}
