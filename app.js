require("dotenv").config();
const express = require("express");
const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const ExcelJS = require("exceljs");
const crypto = require("crypto");

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret";
const JWT_EXPIRES_DAYS = Number(process.env.JWT_EXPIRES_DAYS || 7);
const OTP_FIXED = process.env.OTP_FIXED || "123456";

const pool = mysql.createPool({
  host: process.env.DB_HOST || "127.0.0.1",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASS || "",
  database: process.env.DB_NAME || "attendance_db",
  waitForConnections: true,
  connectionLimit: 10,
});

// =========================================================
// HELPERS
// =========================================================
const q = async (sql, params = []) => {
  const [rows] = await pool.query(sql, params);
  return rows;
};

const nowSql = () => new Date();

function maskIp(ip) {
  if (!ip) return "***.***.***.***";
  const clean = String(ip).replace(/^::ffff:/, "");
  const parts = clean.split(".");
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.x.x`;
  return "***";
}

function clientIp(req) {
  return (
    req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
    req.socket?.remoteAddress ||
    "127.0.0.1"
  );
}

function haversineMeters(lat1, lon1, lat2, lon2) {
  const R = 6371000;
  const rad = (x) => (x * Math.PI) / 180;
  const dLat = rad(lat2 - lat1);
  const dLon = rad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(dLon / 2) ** 2;
  return Math.round(2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a)));
}

function todayInTz(tz = "Asia/Bangkok") {
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: tz,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(new Date());
  } catch {
    return new Date().toISOString().slice(0, 10);
  }
}

function signToken(user, sessionRowId) {
  return jwt.sign(
    { sub: user.id, role: user.role, sid: sessionRowId },
    JWT_SECRET,
    { expiresIn: `${JWT_EXPIRES_DAYS}d` },
  );
}

function currentQrToken(session, offsetWindow = 0) {
  const rot = Math.max(5, Number(session.qr_rotation_sec || 120));
  const windowIndex = Math.floor(Date.now() / (rot * 1000)) - offsetWindow;
  return crypto
    .createHmac("sha256", session.qr_secret)
    .update(String(windowIndex))
    .digest("hex")
    .slice(0, 24);
}

// =========================================================
// MIDDLEWARE
// =========================================================
async function requireUser(req, res, next) {
  try {
    let token = null;
    const h = req.headers.authorization || "";
    if (h.toLowerCase().startsWith("bearer ")) token = h.slice(7).trim();
    if (!token && req.cookies?.session) token = req.cookies.session;
    if (!token) return res.status(401).json({ error: "Unauthorized" });

    let payload;
    try {
      payload = jwt.verify(token, JWT_SECRET);
    } catch {
      return res.status(401).json({ error: "Invalid token" });
    }

    const sessRows = await q(
      "SELECT id, is_revoked FROM user_sessions WHERE id = ? AND user_id = ?",
      [payload.sid, payload.sub],
    );
    if (!sessRows.length || sessRows[0].is_revoked) {
      return res.status(401).json({ error: "Session revoked" });
    }

    const users = await q(
      "SELECT id, full_name, email, role, is_active, is_email_verified FROM users WHERE id = ?",
      [payload.sub],
    );
    if (!users.length) return res.status(401).json({ error: "User not found" });
    const u = users[0];
    if (!u.is_active)
      return res.status(403).json({ error: "Account disabled" });

    req.user = u;
    req.token = token;
    req.sessionId = payload.sid;
    next();
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
}

async function loadRoomOr404(roomId, res) {
  const rooms = await q("SELECT * FROM rooms WHERE id = ?", [roomId]);
  if (!rooms.length) {
    res.status(404).json({ error: "Room not found" });
    return null;
  }
  return rooms[0];
}

async function requireOwner(req, res, next) {
  try {
    const room = await loadRoomOr404(req.params.id, res);
    if (!room) return;
    if (room.creator_id !== req.user.id) {
      return res.status(403).json({ error: "Owner only" });
    }
    req.room = room;
    next();
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
}

async function requireMember(req, res, next) {
  try {
    const room = await loadRoomOr404(req.params.id, res);
    if (!room) return;
    const rows = await q(
      `SELECT * FROM room_enrollments
       WHERE room_id = ? AND member_id = ? AND status = 'active' AND removed_at IS NULL LIMIT 1`,
      [room.id, req.user.id],
    );
    if (!rows.length) {
      return res.status(403).json({ error: "Active member only" });
    }
    req.room = room;
    req.enrollment = rows[0];
    next();
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin only" });
  }
  next();
}

const publicLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
});
const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
});

// =========================================================
// 0. HEALTH
// =========================================================
app.get("/api/health", publicLimiter, async (_req, res) => {
  try {
    await q("SELECT 1");
    res.json({ ok: true, db: "ok", time: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ ok: false, db: "error", error: err.message });
  }
});

// =========================================================
// 1. AUTH
// =========================================================
app.post("/api/auth/register", publicLimiter, async (req, res) => {
  try {
    const { fullName, email, password } = req.body;
    if (!fullName || !email || !password) {
      return res
        .status(422)
        .json({ error: "fullName, email, password required" });
    }
    const normEmail = String(email).trim().toLowerCase();
    const existing = await q("SELECT id FROM users WHERE email = ?", [
      normEmail,
    ]);
    if (existing.length)
      return res.status(409).json({ error: "Email already registered" });

    const hash = await bcrypt.hash(String(password), 10);
    const role = normEmail === "admin@test.com" ? "admin" : "student";
    const result = await q(
      `INSERT INTO users (full_name, email, password_hash, is_email_verified, is_active, role)
       VALUES (?, ?, ?, 0, 1, ?)`,
      [fullName.trim(), normEmail, hash, role],
    );
    await q(
      `INSERT INTO otp_tokens (email, otp_code, purpose, expires_at, is_used, attempts)
       VALUES (?, ?, 'verify', DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, 0)`,
      [normEmail, OTP_FIXED],
    );
    res.status(201).json({
      message: "Registered. OTP sent.",
      otp: OTP_FIXED,
      user: {
        id: result.insertId,
        fullName: fullName.trim(),
        email: normEmail,
        role,
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/verify-otp", publicLimiter, async (req, res) => {
  try {
    const { email, otp } = req.body;
    const normEmail = String(email || "")
      .trim()
      .toLowerCase();
    const users = await q("SELECT * FROM users WHERE email = ?", [normEmail]);
    if (!users.length) return res.status(404).json({ error: "User not found" });

    const otps = await q(
      `SELECT * FROM otp_tokens
       WHERE email = ? AND purpose = 'verify' AND is_used = 0 AND expires_at > NOW()
       ORDER BY id DESC LIMIT 1`,
      [normEmail],
    );
    if (!otps.length) return res.status(400).json({ error: "No valid OTP" });
    if (String(otp) !== otps[0].otp_code) {
      await q("UPDATE otp_tokens SET attempts = attempts + 1 WHERE id = ?", [
        otps[0].id,
      ]);
      return res.status(400).json({ error: "Invalid OTP" });
    }

    await q("UPDATE otp_tokens SET is_used = 1 WHERE id = ?", [otps[0].id]);
    await q("UPDATE users SET is_email_verified = 1 WHERE id = ?", [
      users[0].id,
    ]);

    const tokenId = crypto.randomBytes(16).toString("hex");
    const sessRes = await q(
      `INSERT INTO user_sessions (user_id, device_info, masked_ip, token_id, expires_at)
       VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? DAY))`,
      [
        users[0].id,
        req.headers["user-agent"] || "unknown",
        maskIp(clientIp(req)),
        tokenId,
        JWT_EXPIRES_DAYS,
      ],
    );
    const token = signToken(users[0], sessRes.insertId);
    res.cookie("session", token, {
      httpOnly: true,
      sameSite: "lax",
      maxAge: JWT_EXPIRES_DAYS * 24 * 60 * 60 * 1000,
    });
    res.json({
      message: "Verified",
      token,
      accessToken: token,
      user: {
        id: users[0].id,
        fullName: users[0].full_name,
        email: users[0].email,
        role: users[0].role,
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/resend-otp", publicLimiter, async (req, res) => {
  try {
    const normEmail = String(req.body.email || "")
      .trim()
      .toLowerCase();
    const users = await q("SELECT id FROM users WHERE email = ?", [normEmail]);
    if (!users.length) return res.status(404).json({ error: "User not found" });
    await q(
      `INSERT INTO otp_tokens (email, otp_code, purpose, expires_at, is_used, attempts)
       VALUES (?, ?, 'verify', DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, 0)`,
      [normEmail, OTP_FIXED],
    );
    res.json({ message: "OTP resent", otp: OTP_FIXED });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/login", publicLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    const normEmail = String(email || "")
      .trim()
      .toLowerCase();
    const users = await q("SELECT * FROM users WHERE email = ?", [normEmail]);
    if (!users.length)
      return res.status(401).json({ error: "Invalid credentials" });
    const u = users[0];
    const ok = await bcrypt.compare(String(password || ""), u.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });
    if (!u.is_active)
      return res.status(403).json({ error: "Account disabled" });
    if (!u.is_email_verified)
      return res.status(403).json({ error: "Account not verified" });

    const tokenId = crypto.randomBytes(16).toString("hex");
    const sessRes = await q(
      `INSERT INTO user_sessions (user_id, device_info, masked_ip, token_id, expires_at)
       VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? DAY))`,
      [
        u.id,
        req.headers["user-agent"] || "unknown",
        maskIp(clientIp(req)),
        tokenId,
        JWT_EXPIRES_DAYS,
      ],
    );
    const token = signToken(u, sessRes.insertId);
    res.cookie("session", token, {
      httpOnly: true,
      sameSite: "lax",
      maxAge: JWT_EXPIRES_DAYS * 24 * 60 * 60 * 1000,
    });
    res.json({
      message: "Logged in",
      token,
      accessToken: token,
      user: { id: u.id, fullName: u.full_name, email: u.email, role: u.role },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/logout", requireUser, async (req, res) => {
  await q("UPDATE user_sessions SET is_revoked = 1 WHERE id = ?", [
    req.sessionId,
  ]);
  res.clearCookie("session");
  res.json({ message: "Logged out" });
});

app.post("/api/auth/forgot-password", publicLimiter, async (req, res) => {
  const normEmail = String(req.body.email || "")
    .trim()
    .toLowerCase();
  const users = await q("SELECT id FROM users WHERE email = ?", [normEmail]);
  if (users.length) {
    await q(
      `INSERT INTO otp_tokens (email, otp_code, purpose, expires_at, is_used, attempts)
       VALUES (?, ?, 'reset', DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, 0)`,
      [normEmail, OTP_FIXED],
    );
  }
  res.json({
    message: "If that email exists, a reset OTP was sent.",
    otp: users.length ? OTP_FIXED : undefined,
  });
});

app.post("/api/auth/reset-password", publicLimiter, async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;
    const normEmail = String(email || "")
      .trim()
      .toLowerCase();
    if (!newPassword || String(newPassword).length < 6) {
      return res
        .status(422)
        .json({ error: "newPassword must be at least 6 characters" });
    }
    const users = await q("SELECT * FROM users WHERE email = ?", [normEmail]);
    if (!users.length) return res.status(404).json({ error: "User not found" });
    const otps = await q(
      `SELECT * FROM otp_tokens
       WHERE email = ? AND purpose = 'reset' AND is_used = 0 AND expires_at > NOW()
       ORDER BY id DESC LIMIT 1`,
      [normEmail],
    );
    if (!otps.length)
      return res.status(400).json({ error: "No reset OTP requested" });
    if (String(otp) !== otps[0].otp_code)
      return res.status(400).json({ error: "Invalid OTP" });

    const hash = await bcrypt.hash(String(newPassword), 10);
    await q("UPDATE otp_tokens SET is_used = 1 WHERE id = ?", [otps[0].id]);
    await q("UPDATE users SET password_hash = ? WHERE id = ?", [
      hash,
      users[0].id,
    ]);
    await q("UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ?", [
      users[0].id,
    ]);
    res.json({ message: "Password reset" });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.get("/api/auth/me", requireUser, (req, res) => {
  res.json({
    id: req.user.id,
    fullName: req.user.full_name,
    email: req.user.email,
    role: req.user.role,
    isActive: !!req.user.is_active,
    isVerified: !!req.user.is_email_verified,
  });
});

app.patch("/api/auth/me", requireUser, async (req, res) => {
  if (req.body.fullName !== undefined) {
    if (!String(req.body.fullName).trim()) {
      return res.status(422).json({ error: "fullName cannot be empty" });
    }
    await q("UPDATE users SET full_name = ? WHERE id = ?", [
      String(req.body.fullName).trim(),
      req.user.id,
    ]);
  }
  const users = await q("SELECT * FROM users WHERE id = ?", [req.user.id]);
  const u = users[0];
  res.json({ id: u.id, fullName: u.full_name, email: u.email });
});

app.post("/api/auth/change-password", requireUser, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!newPassword || String(newPassword).length < 6) {
    return res
      .status(422)
      .json({ error: "newPassword must be at least 6 characters" });
  }
  const users = await q("SELECT * FROM users WHERE id = ?", [req.user.id]);
  const ok = await bcrypt.compare(
    String(oldPassword || ""),
    users[0].password_hash,
  );
  if (!ok) return res.status(400).json({ error: "Old password incorrect" });
  const hash = await bcrypt.hash(String(newPassword), 10);
  await q("UPDATE users SET password_hash = ? WHERE id = ?", [
    hash,
    req.user.id,
  ]);
  res.json({ message: "Password changed" });
});

app.get("/api/auth/sessions", requireUser, async (req, res) => {
  const rows = await q(
    `SELECT id, device_info, masked_ip, logged_in_at, is_revoked
     FROM user_sessions WHERE user_id = ? ORDER BY id DESC`,
    [req.user.id],
  );
  res.json(rows);
});

// =========================================================
// 2. ROOMS / JOIN / ROSTER
// =========================================================
function genClassCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

app.post("/api/rooms", requireUser, async (req, res) => {
  try {
    const {
      name,
      lecturerName,
      subject,
      timezone,
      radiusMeters,
      excuseMode,
      requireApproval,
      scoreRules,
    } = req.body;
    if (!name) return res.status(422).json({ error: "Room name is required" });
    const code = genClassCode();
    const rules = Object.assign(
      { present: 1, late: 0.5, excused: 0, unexcused: 0 },
      scoreRules || {},
    );
    const result = await q(
      `INSERT INTO rooms
        (name, lecturer_name, subject, class_code, creator_id, code_disabled, timezone,
         radius_meters, excuse_mode, require_approval,
         score_present, score_late, score_excused, score_unexcused)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        name.trim(),
        lecturerName || req.user.full_name,
        subject || "",
        code,
        req.user.id,
        timezone || "Asia/Bangkok",
        Number(radiusMeters || 50),
        excuseMode || "excused",
        requireApproval === true ? 0 : 1,
        rules.present,
        rules.late,
        rules.excused,
        rules.unexcused,
      ],
    );
    const room = (
      await q("SELECT * FROM rooms WHERE id = ?", [result.insertId])
    )[0];
    res
      .status(201)
      .json({ ...room, roomId: room.id, joinCode: room.class_code });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.get("/api/rooms/teaching", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM rooms WHERE creator_id = ?", [
    req.user.id,
  ]);
  res.json(rows);
});

app.get("/api/rooms/joined", requireUser, async (req, res) => {
  const rows = await q(
    `SELECT r.* FROM rooms r
     JOIN room_enrollments e ON e.room_id = r.id
     WHERE e.member_id = ? AND e.status = 'active' AND e.removed_at IS NULL`,
    [req.user.id],
  );
  res.json(rows);
});

app.get("/api/rooms/:id", requireUser, async (req, res) => {
  const room = await loadRoomOr404(req.params.id, res);
  if (!room) return;
  const isOwner = room.creator_id === req.user.id;
  if (!isOwner) {
    const mem = await q(
      `SELECT id FROM room_enrollments
       WHERE room_id = ? AND member_id = ? AND status = 'active' AND removed_at IS NULL`,
      [room.id, req.user.id],
    );
    if (!mem.length)
      return res.status(403).json({ error: "Owner or member only" });
  }
  res.json({ ...room, role: isOwner ? "OWNER" : "MEMBER" });
});

app.patch("/api/rooms/:id", requireUser, requireOwner, async (req, res) => {
  const editable = [
    "name",
    "lecturer_name",
    "subject",
    "timezone",
    "radius_meters",
    "excuse_mode",
    "require_approval",
    "score_present",
    "score_late",
    "score_excused",
    "score_unexcused",
  ];
  const updates = [];
  const values = [];
  for (const k of editable) {
    const bodyKey = k.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
    if (req.body[bodyKey] !== undefined) {
      updates.push(`${k} = ?`);
      values.push(req.body[bodyKey]);
    }
  }
  if (updates.length) {
    values.push(req.params.id);
    await q(`UPDATE rooms SET ${updates.join(", ")} WHERE id = ?`, values);
  }
  const room = (
    await q("SELECT * FROM rooms WHERE id = ?", [req.params.id])
  )[0];
  res.json(room);
});

app.post(
  "/api/rooms/:id/code/toggle",
  requireUser,
  requireOwner,
  async (req, res) => {
    const newVal = req.room.code_disabled ? 0 : 1;
    await q("UPDATE rooms SET code_disabled = ? WHERE id = ?", [
      newVal,
      req.room.id,
    ]);
    res.json({
      codeEnabled: !newVal,
      codeDisabled: !!newVal,
      code: req.room.class_code,
    });
  },
);

app.post(
  "/api/rooms/:id/code/regenerate",
  requireUser,
  requireOwner,
  async (req, res) => {
    const code = genClassCode();
    await q("UPDATE rooms SET class_code = ? WHERE id = ?", [
      code,
      req.room.id,
    ]);
    res.json({ code, joinCode: code });
  },
);

app.get("/api/join/:code", requireUser, async (req, res) => {
  const rooms = await q("SELECT * FROM rooms WHERE class_code = ?", [
    req.params.code,
  ]);
  if (!rooms.length) return res.status(404).json({ error: "Invalid code" });
  const r = rooms[0];
  if (r.code_disabled) return res.status(403).json({ error: "Code disabled" });
  res.json({
    id: r.id,
    roomId: r.id,
    name: r.name,
    lecturerName: r.lecturer_name,
    subject: r.subject,
    timezone: r.timezone,
    requireApproval: !!r.require_approval,
  });
});

app.post("/api/join/:code", requireUser, async (req, res) => {
  try {
    const rooms = await q("SELECT * FROM rooms WHERE class_code = ?", [
      req.params.code,
    ]);
    if (!rooms.length) return res.status(404).json({ error: "Invalid code" });
    const r = rooms[0];
    if (r.code_disabled)
      return res.status(403).json({ error: "Code disabled" });
    if (r.creator_id === req.user.id) {
      return res
        .status(400)
        .json({ error: "Room owner cannot join as student" });
    }

    const existing = await q(
      "SELECT * FROM room_enrollments WHERE room_id = ? AND member_id = ? AND removed_at IS NULL",
      [r.id, req.user.id],
    );
    if (existing.length) {
      return res.status(409).json({
        error: "Already joined",
        status: existing[0].status,
        memberId: existing[0].id,
      });
    }
    if (!req.body.studentId || !req.body.name) {
      return res.status(422).json({ error: "name and studentId are required" });
    }
    const dupCode = await q(
      "SELECT id FROM room_enrollments WHERE room_id = ? AND student_code = ? AND removed_at IS NULL",
      [r.id, String(req.body.studentId).trim()],
    );
    if (dupCode.length) {
      return res
        .status(409)
        .json({ error: "studentId already used in this room" });
    }

    const status = r.require_approval ? "pending" : "active";
    const result = await q(
      `INSERT INTO room_enrollments
        (room_id, member_id, student_name, student_code, gender, join_method, status, approved_at, joined_at)
       VALUES (?, ?, ?, ?, ?, 'code', ?, ?, NOW())`,
      [
        r.id,
        req.user.id,
        String(req.body.name).trim(),
        String(req.body.studentId).trim(),
        req.body.gender || "other",
        status,
        status === "active" ? nowSql() : null,
      ],
    );
    const mem = (
      await q("SELECT * FROM room_enrollments WHERE id = ?", [result.insertId])
    )[0];
    res.status(201).json({ ...mem, memberId: mem.id });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

app.delete(
  "/api/rooms/:id/membership",
  requireUser,
  requireMember,
  async (req, res) => {
    await q("UPDATE room_enrollments SET removed_at = NOW() WHERE id = ?", [
      req.enrollment.id,
    ]);
    res.json({ message: "Left room" });
  },
);

app.get(
  "/api/rooms/:id/students",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE room_id = ? AND removed_at IS NULL",
      [req.room.id],
    );
    res.json(rows);
  },
);

app.get(
  "/api/rooms/:id/students/:memberId",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE id = ? AND room_id = ? AND removed_at IS NULL",
      [req.params.memberId, req.room.id],
    );
    if (!rows.length)
      return res.status(404).json({ error: "Member not found" });
    res.json(rows[0]);
  },
);

app.patch(
  "/api/rooms/:id/students/:memberId",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE id = ? AND room_id = ? AND removed_at IS NULL",
      [req.params.memberId, req.room.id],
    );
    if (!rows.length)
      return res.status(404).json({ error: "Member not found" });
    const updates = [];
    const vals = [];
    if (req.body.name !== undefined) {
      updates.push("student_name = ?");
      vals.push(req.body.name);
    }
    if (req.body.studentId !== undefined) {
      updates.push("student_code = ?");
      vals.push(req.body.studentId);
    }
    if (req.body.gender !== undefined) {
      updates.push("gender = ?");
      vals.push(req.body.gender);
    }
    if (updates.length) {
      vals.push(req.params.memberId);
      await q(
        `UPDATE room_enrollments SET ${updates.join(", ")} WHERE id = ?`,
        vals,
      );
    }
    const updated = (
      await q("SELECT * FROM room_enrollments WHERE id = ?", [
        req.params.memberId,
      ])
    )[0];
    res.json(updated);
  },
);

app.delete(
  "/api/rooms/:id/students/:memberId",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT id FROM room_enrollments WHERE id = ? AND room_id = ? AND removed_at IS NULL",
      [req.params.memberId, req.room.id],
    );
    if (!rows.length)
      return res.status(404).json({ error: "Member not found" });
    await q("UPDATE room_enrollments SET removed_at = NOW() WHERE id = ?", [
      req.params.memberId,
    ]);
    res.json({ message: "Student removed" });
  },
);

app.get(
  "/api/rooms/:id/pending",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE room_id = ? AND status = 'pending' AND removed_at IS NULL",
      [req.room.id],
    );
    res.json(rows);
  },
);

app.post(
  "/api/rooms/:id/students/:memberId/approve",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE id = ? AND room_id = ? AND removed_at IS NULL",
      [req.params.memberId, req.room.id],
    );
    if (!rows.length)
      return res.status(404).json({ error: "Member not found" });
    if (rows[0].status !== "pending")
      return res.status(409).json({ error: "Not pending" });
    await q(
      "UPDATE room_enrollments SET status = 'active', approved_at = NOW(), joined_at = NOW() WHERE id = ?",
      [req.params.memberId],
    );
    const updated = (
      await q("SELECT * FROM room_enrollments WHERE id = ?", [
        req.params.memberId,
      ])
    )[0];
    res.json(updated);
  },
);

app.post(
  "/api/rooms/:id/students/:memberId/reject",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM room_enrollments WHERE id = ? AND room_id = ? AND removed_at IS NULL",
      [req.params.memberId, req.room.id],
    );
    if (!rows.length)
      return res.status(404).json({ error: "Member not found" });
    if (rows[0].status !== "pending")
      return res.status(409).json({ error: "Not pending" });
    await q("UPDATE room_enrollments SET status = 'rejected' WHERE id = ?", [
      req.params.memberId,
    ]);
    const updated = (
      await q("SELECT * FROM room_enrollments WHERE id = ?", [
        req.params.memberId,
      ])
    )[0];
    res.json(updated);
  },
);

// =========================================================
// 3. SESSIONS & QR SCAN
// =========================================================
app.post(
  "/api/rooms/:id/sessions",
  requireUser,
  requireOwner,
  async (req, res) => {
    try {
      const active = await q(
        "SELECT id FROM sessions WHERE room_id = ? AND status = 'active' LIMIT 1",
        [req.room.id],
      );
      if (active.length) {
        return res.status(409).json({
          error: "Active session already exists",
          sessionId: active[0].id,
        });
      }
      const rot = Number(req.body.qrRotateSeconds || 120);
      const qrSecret = crypto.randomBytes(24).toString("hex");
      const sessionDate = req.body.sessionDate || todayInTz(req.room.timezone);
      const result = await q(
        `INSERT INTO sessions
        (room_id, week_number, session_date, session_label, qr_secret, qr_rotation_sec,
         qr_started_at, status, latitude, longitude, auto_close_at)
       VALUES (?, ?, ?, ?, ?, ?, NOW(), 'active', ?, ?, ?)`,
        [
          req.room.id,
          Number(req.body.weekNumber || 1),
          sessionDate,
          req.body.sessionLabel || "lecture",
          qrSecret,
          rot,
          req.body.latitude ?? null,
          req.body.longitude ?? null,
          req.body.durationMinutes
            ? new Date(Date.now() + Number(req.body.durationMinutes) * 60000)
            : null,
        ],
      );
      const s = (
        await q("SELECT * FROM sessions WHERE id = ?", [result.insertId])
      )[0];
      res.status(201).json({ ...s, sessionId: s.id });
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Server error" });
    }
  },
);

app.get(
  "/api/rooms/:id/sessions",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM sessions WHERE room_id = ? ORDER BY id DESC",
      [req.room.id],
    );
    res.json(rows);
  },
);

app.get("/api/sessions/:id", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: "Session not found" });
  const s = rows[0];
  const room = await loadRoomOr404(s.room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id) {
    const mem = await q(
      "SELECT id FROM room_enrollments WHERE room_id = ? AND member_id = ? AND status = 'active' AND removed_at IS NULL",
      [room.id, req.user.id],
    );
    if (!mem.length) return res.status(403).json({ error: "Forbidden" });
  }
  res.json(s);
});

app.get("/api/sessions/:id/qr", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: "Session not found" });
  const s = rows[0];
  const room = await loadRoomOr404(s.room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  if (s.status !== "active")
    return res.status(409).json({ error: "Session closed" });
  const token = currentQrToken(s, 0);
  res.json({ token, qrToken: token, rotateSeconds: s.qr_rotation_sec });
});

app.get("/api/sessions/:id/live", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: "Session not found" });
  const s = rows[0];
  const room = await loadRoomOr404(s.room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });

  const members = await q(
    "SELECT * FROM room_enrollments WHERE room_id = ? AND status = 'active' AND removed_at IS NULL",
    [room.id],
  );
  const records = await q(
    "SELECT * FROM attendance_records WHERE session_id = ?",
    [s.id],
  );
  const grid = members.map((m) => {
    const rec = records.find((r) => r.student_id === m.id);
    return {
      memberId: m.id,
      name: m.student_name,
      studentId: m.student_code,
      status: rec ? rec.status : null,
      flag: rec ? rec.flag : null,
      scannedAt: rec ? rec.checked_in_at : null,
    };
  });
  res.json({
    session: s,
    totalMembers: members.length,
    scanned: records.length,
    grid,
    records,
  });
});

async function closeSession(sessionId) {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [sessionId]);
  if (!rows.length) return null;
  const s = rows[0];
  if (s.status === "closed") return s;
  const room = (await q("SELECT * FROM rooms WHERE id = ?", [s.room_id]))[0];

  await q(
    "UPDATE sessions SET status = 'closed', ended_at = NOW() WHERE id = ?",
    [s.id],
  );

  const members = await q(
    "SELECT * FROM room_enrollments WHERE room_id = ? AND status = 'active' AND removed_at IS NULL",
    [room.id],
  );
  const sessionDate = s.session_date;

  for (const m of members) {
    if (m.joined_at && new Date(m.joined_at) > new Date(s.created_at)) continue;
    const existing = await q(
      "SELECT id FROM attendance_records WHERE session_id = ? AND student_id = ?",
      [s.id, m.id],
    );
    if (existing.length) continue;

    const leave = await q(
      `SELECT id FROM leave_requests
       WHERE room_id = ? AND student_id = ? AND session_date = ? AND status = 'approved' LIMIT 1`,
      [room.id, m.id, sessionDate],
    );
    const status = leave.length
      ? room.excuse_mode === "unexcused"
        ? "U"
        : "E"
      : "U";
    await q(
      `INSERT INTO attendance_records
        (session_id, student_id, status, check_in_method, is_auto)
       VALUES (?, ?, ?, 'auto', 1)`,
      [s.id, m.id, status],
    );
  }
  return (await q("SELECT * FROM sessions WHERE id = ?", [s.id]))[0];
}

app.post("/api/sessions/:id/end", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: "Session not found" });
  const room = await loadRoomOr404(rows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  const closed = await closeSession(req.params.id);
  res.json(closed);
});

app.post(
  "/api/sessions/:id/scan",
  scanLimiter,
  requireUser,
  async (req, res) => {
    try {
      const rows = await q("SELECT * FROM sessions WHERE id = ?", [
        req.params.id,
      ]);
      if (!rows.length)
        return res.status(404).json({ error: "Session not found" });
      const s = rows[0];
      if (s.status !== "active")
        return res.status(409).json({ error: "Session closed" });
      const room = await loadRoomOr404(s.room_id, res);
      if (!room) return;

      const memRows = await q(
        "SELECT * FROM room_enrollments WHERE room_id = ? AND member_id = ? AND status = 'active' AND removed_at IS NULL LIMIT 1",
        [room.id, req.user.id],
      );
      if (!memRows.length)
        return res.status(403).json({ error: "Not an active member" });
      const mem = memRows[0];

      const bodyToken = String(req.body.qrToken || "");
      const valid =
        bodyToken === currentQrToken(s, 0) ||
        bodyToken === currentQrToken(s, 1);
      if (!valid)
        return res.status(400).json({ error: "Invalid or expired QR token" });
      if (!req.body.deviceId)
        return res.status(422).json({ error: "deviceId is required" });

      const existing = await q(
        "SELECT * FROM attendance_records WHERE session_id = ? AND student_id = ?",
        [s.id, mem.id],
      );
      if (existing.length) {
        return res.json({
          message: "Already scanned",
          ...existing[0],
          recordId: existing[0].id,
        });
      }

      let distance = null;
      if (
        s.latitude != null &&
        s.longitude != null &&
        req.body.latitude != null &&
        req.body.longitude != null
      ) {
        distance = haversineMeters(
          s.latitude,
          s.longitude,
          req.body.latitude,
          req.body.longitude,
        );
      }
      let flag = null;
      if (distance != null && distance > Number(room.radius_meters || 50)) {
        flag = "OUT_OF_RADIUS";
      } else {
        const otherDevice = await q(
          "SELECT id FROM attendance_records WHERE session_id = ? AND device_id = ? AND student_id <> ? LIMIT 1",
          [s.id, req.body.deviceId, mem.id],
        );
        if (otherDevice.length) flag = "DEVICE_REUSED";
      }

      const result = await q(
        `INSERT INTO attendance_records
        (session_id, student_id, status, check_in_method, checked_in_at, device_id, flag, latitude, longitude, distance_meters)
       VALUES (?, ?, 'P', 'qr_gps', NOW(), ?, ?, ?, ?, ?)`,
        [
          s.id,
          mem.id,
          req.body.deviceId,
          flag,
          req.body.latitude ?? null,
          req.body.longitude ?? null,
          distance,
        ],
      );
      const rec = (
        await q("SELECT * FROM attendance_records WHERE id = ?", [
          result.insertId,
        ])
      )[0];
      res.status(201).json({ ...rec, recordId: rec.id });
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Server error" });
    }
  },
);

// =========================================================
// 4. ATTENDANCE / REPORTS
// =========================================================
async function computeReport(room) {
  const sessions = await q(
    "SELECT * FROM sessions WHERE room_id = ? ORDER BY created_at ASC",
    [room.id],
  );
  const members = await q(
    "SELECT * FROM room_enrollments WHERE room_id = ? AND removed_at IS NULL",
    [room.id],
  );
  const records = await q(
    "SELECT ar.*, s.created_at AS session_created_at FROM attendance_records ar JOIN sessions s ON s.id = ar.session_id WHERE s.room_id = ?",
    [room.id],
  );

  return members.map((m) => {
    const joinedTime = new Date(
      m.joined_at || m.approved_at || m.created_at || 0,
    ).getTime();
    const relevantSessions = sessions.filter(
      (s) => new Date(s.created_at).getTime() >= joinedTime,
    );
    let P = 0,
      L = 0,
      E = 0,
      U = 0;
    const cells = {};
    for (const s of relevantSessions) {
      const rec = records.find(
        (r) => r.session_id === s.id && r.student_id === m.id,
      );
      const st = rec ? rec.status : s.status === "closed" ? "U" : null;
      cells[s.id] = st;
      if (st === "P") P++;
      else if (st === "L") L++;
      else if (st === "E") E++;
      else if (st === "U") U++;
    }
    const total = P + L + E + U;
    const excusedCounts = room.excuse_mode !== "unexcused";
    const presentEquiv = P + L + (excusedCounts ? E : 0);
    const percentage = total
      ? Math.round((presentEquiv / total) * 1000) / 10
      : 100;
    const score =
      Math.round(
        (P * Number(room.score_present) +
          L * Number(room.score_late) +
          E * Number(room.score_excused) +
          U * Number(room.score_unexcused)) *
          100,
      ) / 100;
    return {
      memberId: m.id,
      userId: m.member_id,
      name: m.student_name,
      studentId: m.student_code,
      gender: m.gender,
      status: m.status,
      P,
      L,
      E,
      U,
      totalSessions: total,
      percentage,
      score,
      cells,
    };
  });
}

app.get("/api/rooms/:id/sheet", requireUser, requireOwner, async (req, res) => {
  const sessions = await q(
    "SELECT * FROM sessions WHERE room_id = ? ORDER BY created_at ASC",
    [req.room.id],
  );
  const report = await computeReport(req.room);
  const records = await q(
    "SELECT ar.* FROM attendance_records ar JOIN sessions s ON s.id = ar.session_id WHERE s.room_id = ?",
    [req.room.id],
  );
  res.json({
    roomId: req.room.id,
    roomName: req.room.name,
    sessions: sessions.map((s) => ({
      id: s.id,
      status: s.status,
      sessionDate: s.session_date,
      createdAt: s.created_at,
      endedAt: s.ended_at,
    })),
    students: report.map((st) => ({
      ...st,
      attendance: Object.fromEntries(
        sessions.map((s) => [s.id, st.cells[s.id] ?? null]),
      ),
    })),
    records,
  });
});

app.patch("/api/attendance/:recordId", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM attendance_records WHERE id = ?", [
    req.params.recordId,
  ]);
  if (!rows.length) return res.status(404).json({ error: "Record not found" });
  const rec = rows[0];
  const sRows = await q("SELECT * FROM sessions WHERE id = ?", [
    rec.session_id,
  ]);
  const room = await loadRoomOr404(sRows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  const allowed = ["P", "L", "E", "U"];
  const newStatus = String(req.body.status || "").toUpperCase();
  if (!allowed.includes(newStatus)) {
    return res.status(422).json({ error: "status must be P, L, E, or U" });
  }
  await q(
    `INSERT INTO attendance_edits (record_id, old_status, new_status, note, edited_by)
     VALUES (?, ?, ?, ?, ?)`,
    [rec.id, rec.status, newStatus, req.body.note || "", req.user.id],
  );
  await q(
    "UPDATE attendance_records SET status = ?, updated_by = ? WHERE id = ?",
    [newStatus, req.user.id, rec.id],
  );
  const updated = (
    await q("SELECT * FROM attendance_records WHERE id = ?", [rec.id])
  )[0];
  res.json({ ...updated, recordId: updated.id });
});

app.get("/api/attendance/:recordId/edits", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM attendance_records WHERE id = ?", [
    req.params.recordId,
  ]);
  if (!rows.length) return res.status(404).json({ error: "Record not found" });
  const sRows = await q("SELECT * FROM sessions WHERE id = ?", [
    rows[0].session_id,
  ]);
  const room = await loadRoomOr404(sRows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  const edits = await q(
    "SELECT * FROM attendance_edits WHERE record_id = ? ORDER BY id ASC",
    [rows[0].id],
  );
  res.json(edits);
});

app.get("/api/sessions/:id/flags", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM sessions WHERE id = ?", [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: "Session not found" });
  const room = await loadRoomOr404(rows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  const flagged = await q(
    "SELECT * FROM attendance_records WHERE session_id = ? AND flag IS NOT NULL",
    [rows[0].id],
  );
  res.json(flagged.map((r) => ({ ...r, recordId: r.id })));
});

app.patch("/api/attendance/:recordId/flag", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM attendance_records WHERE id = ?", [
    req.params.recordId,
  ]);
  if (!rows.length) return res.status(404).json({ error: "Record not found" });
  const sRows = await q("SELECT * FROM sessions WHERE id = ?", [
    rows[0].session_id,
  ]);
  const room = await loadRoomOr404(sRows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  const action = String(req.body.action || "").toLowerCase();
  if (action === "dismiss") {
    await q("UPDATE attendance_records SET flag = NULL WHERE id = ?", [
      rows[0].id,
    ]);
  } else if (action === "confirm") {
    await q("UPDATE attendance_records SET flag = 'CONFIRMED' WHERE id = ?", [
      rows[0].id,
    ]);
  } else {
    return res
      .status(422)
      .json({ error: 'action must be "dismiss" or "confirm"' });
  }
  const updated = (
    await q("SELECT * FROM attendance_records WHERE id = ?", [rows[0].id])
  )[0];
  res.json({ ...updated, recordId: updated.id });
});

app.get(
  "/api/rooms/:id/report",
  requireUser,
  requireOwner,
  async (req, res) => {
    const report = await computeReport(req.room);
    res.json({
      roomId: req.room.id,
      excuseMode: req.room.excuse_mode,
      students: report,
    });
  },
);

app.get(
  "/api/rooms/:id/my-attendance",
  requireUser,
  requireMember,
  async (req, res) => {
    const recs = await q(
      `SELECT ar.* FROM attendance_records ar
     JOIN sessions s ON s.id = ar.session_id
     WHERE s.room_id = ? AND ar.student_id = ?`,
      [req.room.id, req.enrollment.id],
    );
    res.json({
      memberId: req.enrollment.id,
      records: recs.map((r) => ({ ...r, recordId: r.id })),
    });
  },
);

app.get(
  "/api/rooms/:id/export.xlsx",
  requireUser,
  requireOwner,
  async (req, res) => {
    const sessions = await q(
      "SELECT * FROM sessions WHERE room_id = ? ORDER BY created_at ASC",
      [req.room.id],
    );
    const report = await computeReport(req.room);

    const wb = new ExcelJS.Workbook();
    const ws = wb.addWorksheet("Attendance");
    ws.addRow([
      "No",
      "Student ID",
      "Name",
      "Gender",
      ...sessions.map((_, i) => `S${i + 1}`),
      "P",
      "L",
      "E",
      "U",
      "Percentage",
      "Score",
    ]);
    report.forEach((st, idx) => {
      ws.addRow([
        idx + 1,
        st.studentId,
        st.name,
        st.gender,
        ...sessions.map((s) => st.cells[s.id] ?? ""),
        st.P,
        st.L,
        st.E,
        st.U,
        st.percentage,
        st.score,
      ]);
    });

    res.setHeader(
      "Content-Type",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    );
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="attendance-room-${req.room.id}.xlsx"`,
    );
    await wb.xlsx.write(res);
    res.end();
  },
);

// =========================================================
// 5. LEAVE REQUESTS
// =========================================================
app.post(
  "/api/rooms/:id/leave-requests",
  requireUser,
  requireMember,
  async (req, res) => {
    const date = String(req.body.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(422).json({ error: "date must be YYYY-MM-DD" });
    }
    const today = todayInTz(req.room.timezone);
    if (date < today)
      return res
        .status(400)
        .json({ error: "Cannot request leave for past date" });

    const dup = await q(
      `SELECT id FROM leave_requests
     WHERE room_id = ? AND student_id = ? AND session_date = ? AND status = 'pending' LIMIT 1`,
      [req.room.id, req.enrollment.id, date],
    );
    if (dup.length)
      return res
        .status(409)
        .json({ error: "Pending leave already exists for this date" });

    const result = await q(
      `INSERT INTO leave_requests
      (room_id, student_id, session_date, session_scope, leave_type, reason, status)
     VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
      [
        req.room.id,
        req.enrollment.id,
        date,
        req.body.sessionScope || "full_day",
        req.body.leaveType || "personal",
        req.body.reason || "",
      ],
    );
    const lr = (
      await q("SELECT * FROM leave_requests WHERE id = ?", [result.insertId])
    )[0];
    res.status(201).json({ ...lr, leaveRequestId: lr.id });
  },
);

app.get(
  "/api/rooms/:id/leave-requests/mine",
  requireUser,
  requireMember,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM leave_requests WHERE room_id = ? AND student_id = ? ORDER BY id DESC",
      [req.room.id, req.enrollment.id],
    );
    res.json(rows.map((r) => ({ ...r, leaveRequestId: r.id })));
  },
);

app.delete("/api/leave-requests/:id", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM leave_requests WHERE id = ?", [
    req.params.id,
  ]);
  if (!rows.length)
    return res.status(404).json({ error: "Leave request not found" });
  const lr = rows[0];
  const mem = await q(
    "SELECT id FROM room_enrollments WHERE id = ? AND member_id = ? AND status = 'active' AND removed_at IS NULL",
    [lr.student_id, req.user.id],
  );
  if (!mem.length)
    return res.status(403).json({ error: "Can only cancel your own request" });
  if (lr.status !== "pending")
    return res.status(409).json({ error: "Only pending can be cancelled" });
  await q("DELETE FROM leave_requests WHERE id = ?", [lr.id]);
  res.json({ message: "Leave request cancelled" });
});

app.get(
  "/api/rooms/:id/leave-requests",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      `SELECT lr.*, re.student_name, re.student_code
     FROM leave_requests lr
     JOIN room_enrollments re ON re.id = lr.student_id
     WHERE lr.room_id = ? ORDER BY lr.id DESC`,
      [req.room.id],
    );
    res.json(rows.map((r) => ({ ...r, leaveRequestId: r.id })));
  },
);

app.patch("/api/leave-requests/:id", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM leave_requests WHERE id = ?", [
    req.params.id,
  ]);
  if (!rows.length)
    return res.status(404).json({ error: "Leave request not found" });
  const lr = rows[0];
  const room = await loadRoomOr404(lr.room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  if (lr.status !== "pending")
    return res.status(409).json({ error: "Already decided" });
  const status = String(req.body.status || "").toLowerCase();
  if (!["approved", "rejected"].includes(status)) {
    return res
      .status(422)
      .json({ error: 'status must be "approved" or "rejected"' });
  }
  await q(
    "UPDATE leave_requests SET status = ?, reviewed_at = NOW(), reviewed_by = ? WHERE id = ?",
    [status, req.user.id, lr.id],
  );
  const updated = (
    await q("SELECT * FROM leave_requests WHERE id = ?", [lr.id])
  )[0];
  res.json({ ...updated, leaveRequestId: updated.id });
});

// =========================================================
// 6. SCHEDULE GENERATOR
// =========================================================
app.post(
  "/api/rooms/:id/planned-sessions/generate",
  requireUser,
  requireOwner,
  async (req, res) => {
    const startDate = String(req.body.startDate || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate)) {
      return res.status(422).json({ error: "startDate must be YYYY-MM-DD" });
    }
    const weeks = Number(req.body.weeks || 1);
    if (weeks < 1 || weeks > 52)
      return res.status(422).json({ error: "weeks must be 1-52" });
    const sessionsPerDay = Math.max(1, Number(req.body.sessionsPerDay || 1));
    const days = Array.isArray(req.body.days)
      ? req.body.days.map(Number)
      : [1, 3];
    const startTime = req.body.startTime || "09:00";
    const durationMinutes = Number(req.body.durationMinutes || 90);

    const start = new Date(`${startDate}T00:00:00Z`);
    const preview = [];
    for (let w = 0; w < weeks; w++) {
      for (let d = 0; d < 7; d++) {
        const cur = new Date(start);
        cur.setUTCDate(start.getUTCDate() + w * 7 + d);
        if (!days.includes(cur.getUTCDay())) continue;
        const dateStr = cur.toISOString().slice(0, 10);
        for (let k = 0; k < sessionsPerDay; k++) {
          const [hh, mm] = startTime.split(":").map(Number);
          const mins = (hh || 9) * 60 + (mm || 0) + k * durationMinutes;
          const sh = String(Math.floor(mins / 60) % 24).padStart(2, "0");
          const sm = String(mins % 60).padStart(2, "0");
          preview.push({
            date: dateStr,
            startTime: `${sh}:${sm}`,
            durationMinutes,
          });
        }
      }
    }
    res.json({ preview, count: preview.length });
  },
);

app.post(
  "/api/rooms/:id/planned-sessions",
  requireUser,
  requireOwner,
  async (req, res) => {
    const items = Array.isArray(req.body)
      ? req.body
      : Array.isArray(req.body.items)
        ? req.body.items
        : req.body.date
          ? [req.body]
          : null;
    if (!items)
      return res
        .status(422)
        .json({ error: "Provide items[] or a single {date, startTime}" });

    const created = [];
    for (const it of items) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(String(it.date || ""))) {
        return res
          .status(422)
          .json({ error: "Each row needs date YYYY-MM-DD" });
      }
      const result = await q(
        `INSERT INTO planned_sessions (room_id, session_date, start_time, duration_minutes, skipped)
       VALUES (?, ?, ?, ?, ?)`,
        [
          req.room.id,
          it.date,
          it.startTime || "09:00:00",
          Number(it.durationMinutes || 90),
          it.skipped ? 1 : 0,
        ],
      );
      const row = (
        await q("SELECT * FROM planned_sessions WHERE id = ?", [
          result.insertId,
        ])
      )[0];
      created.push(row);
    }
    res.status(201).json(created);
  },
);

app.get(
  "/api/rooms/:id/planned-sessions",
  requireUser,
  requireOwner,
  async (req, res) => {
    const rows = await q(
      "SELECT * FROM planned_sessions WHERE room_id = ? ORDER BY session_date, start_time",
      [req.room.id],
    );
    res.json(rows);
  },
);

app.patch("/api/planned-sessions/:id", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM planned_sessions WHERE id = ?", [
    req.params.id,
  ]);
  if (!rows.length)
    return res.status(404).json({ error: "Planned session not found" });
  const room = await loadRoomOr404(rows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });

  const updates = [];
  const vals = [];
  if (req.body.date !== undefined) {
    updates.push("session_date = ?");
    vals.push(req.body.date);
  }
  if (req.body.startTime !== undefined) {
    updates.push("start_time = ?");
    vals.push(req.body.startTime);
  }
  if (req.body.durationMinutes !== undefined) {
    updates.push("duration_minutes = ?");
    vals.push(req.body.durationMinutes);
  }
  if (req.body.skipped !== undefined) {
    updates.push("skipped = ?");
    vals.push(req.body.skipped ? 1 : 0);
  }
  if (updates.length) {
    vals.push(rows[0].id);
    await q(
      `UPDATE planned_sessions SET ${updates.join(", ")} WHERE id = ?`,
      vals,
    );
  }
  const updated = (
    await q("SELECT * FROM planned_sessions WHERE id = ?", [rows[0].id])
  )[0];
  res.json(updated);
});

app.delete("/api/planned-sessions/:id", requireUser, async (req, res) => {
  const rows = await q("SELECT * FROM planned_sessions WHERE id = ?", [
    req.params.id,
  ]);
  if (!rows.length)
    return res.status(404).json({ error: "Planned session not found" });
  const room = await loadRoomOr404(rows[0].room_id, res);
  if (!room) return;
  if (room.creator_id !== req.user.id)
    return res.status(403).json({ error: "Owner only" });
  await q("DELETE FROM planned_sessions WHERE id = ?", [rows[0].id]);
  res.json({ message: "Deleted" });
});

// =========================================================
// 7. ADMIN
// =========================================================
app.get("/api/admin/stats", requireUser, requireAdmin, async (_req, res) => {
  const [users, rooms, sessions] = await Promise.all([
    q("SELECT COUNT(*) AS c FROM users"),
    q("SELECT COUNT(*) AS c FROM rooms"),
    q("SELECT COUNT(*) AS c FROM sessions"),
  ]);
  const totalRec = await q("SELECT COUNT(*) AS c FROM attendance_records");
  const presentRec = await q(
    "SELECT COUNT(*) AS c FROM attendance_records WHERE status IN ('P','L','E')",
  );
  const rate = totalRec[0].c
    ? Math.round((presentRec[0].c / totalRec[0].c) * 1000) / 10
    : 0;
  res.json({
    users: users[0].c,
    rooms: rooms[0].c,
    sessions: sessions[0].c,
    attendanceRate: rate,
  });
});

app.get("/api/admin/users", requireUser, requireAdmin, async (req, res) => {
  const search = `%${req.query.search || ""}%`;
  const rows = await q(
    `SELECT id, full_name, email, role, is_active, is_email_verified, created_at
     FROM users WHERE full_name LIKE ? OR email LIKE ?
     ORDER BY id DESC`,
    [search, search],
  );
  res.json(rows);
});

app.get(
  "/api/admin/users.csv",
  requireUser,
  requireAdmin,
  async (_req, res) => {
    const rows = await q(
      "SELECT id, full_name, email, role, is_active, created_at FROM users ORDER BY id",
    );
    const lines = ["id,fullName,email,role,isActive,createdAt"];
    rows.forEach((r) => {
      lines.push(
        `${r.id},"${String(r.full_name).replace(/"/g, '""')}",${r.email},${r.role},${r.is_active},${r.created_at}`,
      );
    });
    res.setHeader("Content-Type", "text/csv");
    res.setHeader("Content-Disposition", 'attachment; filename="users.csv"');
    res.send(lines.join("\n"));
  },
);

app.get("/api/admin/users/:id", requireUser, requireAdmin, async (req, res) => {
  const users = await q(
    "SELECT id, full_name, email, role, is_active, is_email_verified, created_at FROM users WHERE id = ?",
    [req.params.id],
  );
  if (!users.length) return res.status(404).json({ error: "User not found" });
  const created = await q("SELECT * FROM rooms WHERE creator_id = ?", [
    req.params.id,
  ]);
  const joined = await q(
    `SELECT re.*, r.name AS room_name FROM room_enrollments re
     JOIN rooms r ON r.id = re.room_id
     WHERE re.member_id = ?`,
    [req.params.id],
  );
  res.json({ ...users[0], roomsCreated: created, roomsJoined: joined });
});

app.get(
  "/api/admin/users/:id/logins",
  requireUser,
  requireAdmin,
  async (req, res) => {
    const rows = await q(
      "SELECT id, device_info, masked_ip, logged_in_at, is_revoked FROM user_sessions WHERE user_id = ? ORDER BY id DESC",
      [req.params.id],
    );
    res.json(rows);
  },
);

app.get("/api/admin/rooms", requireUser, requireAdmin, async (_req, res) => {
  const rows = await q(
    `SELECT r.*, u.full_name AS creator_name FROM rooms r JOIN users u ON u.id = r.creator_id ORDER BY r.id DESC`,
  );
  res.json(rows);
});

app.patch(
  "/api/admin/users/:id/status",
  requireUser,
  requireAdmin,
  async (req, res) => {
    const users = await q("SELECT id FROM users WHERE id = ?", [req.params.id]);
    if (!users.length) return res.status(404).json({ error: "User not found" });
    const active = req.body.is_active === 1 || req.body.is_active === true;
    await q("UPDATE users SET is_active = ? WHERE id = ?", [
      active ? 1 : 0,
      req.params.id,
    ]);
    if (!active) {
      await q("UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ?", [
        req.params.id,
      ]);
    }
    res.json({ id: Number(req.params.id), isActive: active });
  },
);

// Auto-close expired sessions
setInterval(async () => {
  try {
    const expired = await q(
      "SELECT id FROM sessions WHERE status = 'active' AND auto_close_at IS NOT NULL AND auto_close_at <= NOW()",
    );
    for (const s of expired) {
      await closeSession(s.id);
      console.log(`[auto-close] closed session ${s.id}`);
    }
  } catch (e) {
    console.error("auto-close error", e);
  }
}, 15000);

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

app.listen(PORT, () => {
  console.log(`✅ Real Attendance API running on http://localhost:${PORT}/api`);
  console.log(`   MySQL DB: ${process.env.DB_NAME || "attendance_db"}`);
  console.log(`   OTP for dev: ${OTP_FIXED}`);
});
