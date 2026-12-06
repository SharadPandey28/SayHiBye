import { Router } from "express";
import bcrypt from "bcryptjs";
import { body, validationResult } from "express-validator";
import { User } from "../db/mongo.js";
import { signToken, verifyToken } from "../middleware/auth.js";

const router = Router();

// ── Validation rules ──────────────────────────────────────────
const nameRules = body("username")
  .trim()
  .isLength({ min: 1, max: 20 })
  .matches(/^[a-zA-Z0-9\-_]+$/)
  .withMessage("Username: 1-20 chars, letters/numbers/hyphens only");

const registerPassRules = body("password")
  .isLength({ min: 8, max: 100 })
  .withMessage("Password must be 8-100 characters");

// Login accepts shorter legacy passwords so existing accounts keep working
const loginPassRules = body("password")
  .isLength({ min: 1, max: 100 })
  .withMessage("Password is required");

function validate(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
  next();
}

// ── POST /api/auth/register ───────────────────────────────────
router.post("/register", [nameRules, registerPassRules, validate], async (req, res) => {
  try {
    const { username, password } = req.body;
    const usernameLower = username.toLowerCase();

    const exists = await User.findOne({ usernameLower }).lean();
    if (exists) return res.status(409).json({ error: "Username already taken" });

    const passwordHash = await bcrypt.hash(password, 12);
    const user = await User.create({ username, usernameLower, passwordHash });

    const token = signToken({
      userId: user._id.toString(),
      username: user.username,
      role: user.role,
    });

    res.status(201).json({ token, username: user.username, role: user.role });
  } catch (err) {
    // Unique index is the real guard against the register race
    if (err?.code === 11000) {
      return res.status(409).json({ error: "Username already taken" });
    }
    res.status(500).json({ error: "Registration failed" });
  }
});

// ── POST /api/auth/login ──────────────────────────────────────
router.post("/login", [nameRules, loginPassRules, validate], async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await User.findOne({ usernameLower: username.toLowerCase() });
    if (!user) return res.status(401).json({ error: "Invalid username or password" });

    if (user.isBlocked) return res.status(403).json({ error: "Account suspended" });

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: "Invalid username or password" });

    await User.updateOne({ _id: user._id }, { lastSeen: new Date() });

    const token = signToken({
      userId: user._id.toString(),
      username: user.username,
      role: user.role,
    });

    res.json({ token, username: user.username, role: user.role });
  } catch {
    res.status(500).json({ error: "Login failed" });
  }
});

// ── POST /api/auth/change-password ────────────────────────────
router.post(
  "/change-password",
  verifyToken,
  [
    body("oldPassword").isLength({ min: 1, max: 100 }),
    body("newPassword")
      .isLength({ min: 8, max: 100 })
      .withMessage("New password must be at least 8 characters"),
    validate,
  ],
  async (req, res) => {
    try {
      const { oldPassword, newPassword } = req.body;
      const user = await User.findById(req.user.userId);
      if (!user) return res.status(404).json({ error: "User not found" });

      const valid = await bcrypt.compare(oldPassword, user.passwordHash);
      if (!valid) return res.status(401).json({ error: "Current password is incorrect" });

      user.passwordHash = await bcrypt.hash(newPassword, 12);
      await user.save();

      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: "Could not change password" });
    }
  }
);

// ── GET /api/auth/me ──────────────────────────────────────────
router.get("/me", verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select("-passwordHash");
    if (!user) return res.status(404).json({ error: "User not found" });
    res.json({
      username: user.username,
      role: user.role,
      createdAt: user.createdAt,
    });
  } catch {
    res.status(500).json({ error: "Could not load user" });
  }
});

export default router;
