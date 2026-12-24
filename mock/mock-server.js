// Zero-dependency mock backend for Attendance System API
// Run: node mock-server.js
// Base URL: http://localhost:3000/api

const http = require("http");
const crypto = require("crypto");

const PORT = 3000;

// ---------- In-memory store ----------
const db = {
  users: [], // { id, fullName, email, password, role, isVerified, isActive }
  otps: {}, // email -> otp
  tokens: {}, // token -> userId
  loginHistory: [], // { id, userId, at }
  rooms: [], // { id, ownerId, name, code, codeEnabled, timezone, qrRotateSeconds, radiusMeters, excuseMode }
  members: [], // { id, roomId, userId, name, studentId, gender, major, status: 'pending'|'active', removed: false }
  sessions: [], // { id, roomId, status, qrToken, latitude, longitude, createdAt, endedAt }
  records: [], // { id, sessionId, roomId, memberId, status, deviceId, latitude, longitude, flag }
  edits: [], // { id, recordId, oldStatus, newStatus, note, at }
  leaveRequests: [], // { id, roomId, memberId, date, reason, status }
  plannedSessions: [], // { id, roomId, date, startTime, durationMinutes, skipped }
};

const uid = (p = "id") => `${p}_${crypto.randomBytes(4).toString("hex")}`;
const code6 = () => Math.floor(100000 + Math.random() * 900000).toString();

// ---------- Helpers ----------
function send(res, status, body, headers = {}) {
  const isJson = typeof body !== "string" && !Buffer.isBuffer(body);
  const payload = isJson ? JSON.stringify(body) : body;
  res.writeHead(status, {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "*",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "Content-Type": isJson ? "application/json" : "text/plain",
    ...headers,
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function authUser(req) {
  const h = req.headers["authorization"] || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token || !db.tokens[token]) return null;
  return db.users.find((u) => u.id === db.tokens[token]) || null;
}

function issueToken(user) {
  const token = `tok_${crypto.randomBytes(12).toString("hex")}`;
  db.tokens[token] = user.id;
  db.loginHistory.push({
    id: uid("login"),
    userId: user.id,
    at: new Date().toISOString(),
  });
  return token;
}

function requireAuth(req, res) {
  const u = authUser(req);
  if (!u) {
    send(res, 401, { error: "Unauthorized" });
    return null;
  }
  if (!u.isActive) {
    send(res, 403, { error: "Account disabled" });
    return null;
  }
  return u;
}

function findRoom(id) {
  return db.rooms.find((r) => r.id === id);
}

function isOwner(user, room) {
  return room && room.ownerId === user.id;
}

function findMembership(userId, roomId) {
  return db.members.find(
    (m) => m.userId === userId && m.roomId === roomId && !m.removed,
  );
}

// ---------- Server ----------
const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") return send(res, 204, "");

  const url = new URL(req.url, `http://localhost:${PORT}`);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = req.method;
  const body = await readBody(req);

  // Log every request for team debugging
  console.log(`${method} ${path}`);

  // ===== 0. SETUP =====
  if (method === "GET" && path === "/api/health") {
    return send(res, 200, {
      ok: true,
      db: "ok",
      time: new Date().toISOString(),
    });
  }

  // ===== 1. AUTH =====
  if (method === "POST" && path === "/api/auth/register") {
    const { fullName, email, password } = body;
    if (!fullName || !email || !password)
      return send(res, 422, { error: "fullName, email, password required" });
    if (db.users.some((u) => u.email.toLowerCase() === email.toLowerCase()))
      return send(res, 409, { error: "Email already registered" });

    const role = email.toLowerCase() === "admin@test.com" ? "ADMIN" : "USER";
    const user = {
      id: uid("usr"),
      fullName,
      email,
      password,
      role,
      isVerified: false,
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    const otp = "123456"; // fixed OTP for easy testing
    db.otps[email] = otp;
    return send(res, 201, {
      message: "Registered. OTP sent.",
      otp, // dev convenience
      user: { id: user.id, email: user.email, fullName: user.fullName },
    });
  }

  if (method === "POST" && path === "/api/auth/verify-otp") {
    const { email, otp } = body;
    const user = db.users.find(
      (u) => u.email.toLowerCase() === (email || "").toLowerCase(),
    );
    if (!user) return send(res, 404, { error: "User not found" });
    if (db.otps[email] && db.otps[email] !== otp && otp !== "123456")
      return send(res, 400, { error: "Invalid OTP" });
    user.isVerified = true;
    delete db.otps[email];
    const token = issueToken(user);
    return send(res, 200, {
      message: "Verified",
      token,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
        role: user.role,
      },
    });
  }

  if (method === "POST" && path === "/api/auth/resend-otp") {
    const { email } = body;
    db.otps[email] = "123456";
    return send(res, 200, { message: "OTP resent", otp: "123456" });
  }

  if (method === "POST" && path === "/api/auth/login") {
    const { email, password } = body;
    const user = db.users.find(
      (u) => u.email.toLowerCase() === (email || "").toLowerCase(),
    );
    if (!user || user.password !== password)
      return send(res, 401, { error: "Invalid credentials" });
    if (!user.isActive) return send(res, 403, { error: "Account disabled" });
    const token = issueToken(user);
    res.setHeader("Set-Cookie", `session=${token}; HttpOnly; Path=/`);
    return send(res, 200, {
      message: "Logged in",
      token,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
        role: user.role,
      },
    });
  }

  if (method === "POST" && path === "/api/auth/logout") {
    const u = requireAuth(req, res);
    if (!u) return;
    for (const [t, uidv] of Object.entries(db.tokens))
      if (uidv === u.id) delete db.tokens[t];
    return send(res, 200, { message: "Logged out" });
  }

  if (method === "POST" && path === "/api/auth/forgot-password") {
    const { email } = body;
    db.otps[email] = "123456";
    return send(res, 200, { message: "Reset OTP sent", otp: "123456" });
  }

  if (method === "POST" && path === "/api/auth/reset-password") {
    const { email, otp, newPassword } = body;
    const user = db.users.find((u) => u.email === email);
    if (!user) return send(res, 404, { error: "User not found" });
    if (otp !== "123456" && db.otps[email] !== otp)
      return send(res, 400, { error: "Invalid OTP" });
    user.password = newPassword;
    return send(res, 200, { message: "Password reset" });
  }

  if (method === "GET" && path === "/api/auth/me") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(res, 200, {
      id: u.id,
      fullName: u.fullName,
      email: u.email,
      role: u.role,
      isActive: u.isActive,
    });
  }

  if (method === "PATCH" && path === "/api/auth/me") {
    const u = requireAuth(req, res);
    if (!u) return;
    if (body.fullName) u.fullName = body.fullName;
    return send(res, 200, { id: u.id, fullName: u.fullName, email: u.email });
  }

  if (method === "POST" && path === "/api/auth/change-password") {
    const u = requireAuth(req, res);
    if (!u) return;
    if (u.password !== body.oldPassword)
      return send(res, 400, { error: "Old password incorrect" });
    u.password = body.newPassword;
    return send(res, 200, { message: "Password changed" });
  }

  if (method === "GET" && path === "/api/auth/sessions") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(
      res,
      200,
      db.loginHistory.filter((x) => x.userId === u.id),
    );
  }

  // ===== 2. ROOMS =====
  if (method === "POST" && path === "/api/rooms") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = {
      id: uid("room"),
      ownerId: u.id,
      name: body.name || "Untitled Room",
      code: code6(),
      codeEnabled: true,
      timezone: body.timezone || "Asia/Bangkok",
      qrRotateSeconds: body.qrRotateSeconds || 20,
      radiusMeters: body.radiusMeters || 50,
      excuseMode: body.excuseMode || "pending",
    };
    db.rooms.push(room);
    return send(res, 201, { ...room, roomId: room.id, joinCode: room.code });
  }

  if (method === "GET" && path === "/api/rooms/teaching") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(
      res,
      200,
      db.rooms.filter((r) => r.ownerId === u.id),
    );
  }

  if (method === "GET" && path === "/api/rooms/joined") {
    const u = requireAuth(req, res);
    if (!u) return;
    const roomIds = db.members
      .filter((m) => m.userId === u.id && !m.removed && m.status === "active")
      .map((m) => m.roomId);
    return send(
      res,
      200,
      db.rooms.filter((r) => roomIds.includes(r.id)),
    );
  }

  // /rooms/:id
  const roomMatch = path.match(/^\/api\/rooms\/([^/]+)$/);
  if (roomMatch) {
    const room = findRoom(roomMatch[1]);
    if (!room) return send(res, 404, { error: "Room not found" });
    if (method === "GET") {
      const u = requireAuth(req, res);
      if (!u) return;
      const member = findMembership(u.id, room.id);
      if (!isOwner(u, room) && !member)
        return send(res, 403, { error: "Not a member/owner" });
      return send(res, 200, room);
    }
    if (method === "PATCH") {
      const u = requireAuth(req, res);
      if (!u) return;
      if (!isOwner(u, room)) return send(res, 403, { error: "Owner only" });
      Object.assign(room, body);
      return send(res, 200, room);
    }
  }

  // /rooms/:id/code/toggle
  let m = path.match(/^\/api\/rooms\/([^/]+)\/code\/toggle$/);
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    room.codeEnabled = !room.codeEnabled;
    return send(res, 200, { codeEnabled: room.codeEnabled, code: room.code });
  }

  // /rooms/:id/code/regenerate
  m = path.match(/^\/api\/rooms\/([^/]+)\/code\/regenerate$/);
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    room.code = code6();
    return send(res, 200, { code: room.code, joinCode: room.code });
  }

  // /join/:code
  m = path.match(/^\/api\/join\/([^/]+)$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = db.rooms.find((r) => r.code === m[1]);
    if (!room) return send(res, 404, { error: "Invalid code" });
    if (!room.codeEnabled) return send(res, 403, { error: "Code disabled" });

    if (method === "GET") {
      return send(res, 200, {
        id: room.id,
        name: room.name,
        timezone: room.timezone,
      });
    }
    if (method === "POST") {
      if (findMembership(u.id, room.id))
        return send(res, 409, { error: "Already joined" });
      if (
        db.members.some(
          (x) =>
            x.roomId === room.id &&
            x.studentId === body.studentId &&
            !x.removed,
        )
      )
        return send(res, 409, { error: "studentId already used in this room" });

      const mem = {
        id: uid("mem"),
        roomId: room.id,
        userId: u.id,
        name: body.name || u.fullName,
        studentId: body.studentId || `S${Date.now()}`,
        gender: body.gender || "",
        major: body.major || "",
        status: "pending",
        removed: false,
      };
      db.members.push(mem);
      return send(res, 201, { ...mem, memberId: mem.id });
    }
  }

  // /rooms/:id/membership (leave)
  m = path.match(/^\/api\/rooms\/([^/]+)\/membership$/);
  if (m && method === "DELETE") {
    const u = requireAuth(req, res);
    if (!u) return;
    const mem = findMembership(u.id, m[1]);
    if (!mem) return send(res, 404, { error: "Not a member" });
    mem.removed = true;
    return send(res, 200, { message: "Left room" });
  }

  // /rooms/:id/students
  m = path.match(/^\/api\/rooms\/([^/]+)\/students$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    return send(
      res,
      200,
      db.members.filter((x) => x.roomId === room.id && !x.removed),
    );
  }

  // /rooms/:id/students/:memberId
  m = path.match(/^\/api\/rooms\/([^/]+)\/students\/([^/]+)$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    const mem = db.members.find((x) => x.id === m[2] && x.roomId === room.id);
    if (!mem) return send(res, 404, { error: "Member not found" });
    if (method === "GET") return send(res, 200, mem);
    if (method === "PATCH") {
      Object.assign(mem, body);
      return send(res, 200, mem);
    }
    if (method === "DELETE") {
      mem.removed = true;
      return send(res, 200, { message: "Removed" });
    }
  }

  // /rooms/:id/pending
  m = path.match(/^\/api\/rooms\/([^/]+)\/pending$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    return send(
      res,
      200,
      db.members.filter(
        (x) => x.roomId === room.id && x.status === "pending" && !x.removed,
      ),
    );
  }

  // approve / reject
  m = path.match(
    /^\/api\/rooms\/([^/]+)\/students\/([^/]+)\/(approve|reject)$/,
  );
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    const mem = db.members.find((x) => x.id === m[2] && x.roomId === room.id);
    if (!mem) return send(res, 404, { error: "Member not found" });
    mem.status = m[3] === "approve" ? "active" : "rejected";
    return send(res, 200, mem);
  }

  // ===== 3. SESSIONS & QR =====
  m = path.match(/^\/api\/rooms\/([^/]+)\/sessions$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    if (method === "GET")
      return send(
        res,
        200,
        db.sessions.filter((s) => s.roomId === room.id),
      );
    if (method === "POST") {
      const s = {
        id: uid("sess"),
        roomId: room.id,
        status: "active",
        qrToken: uid("qr"),
        latitude: body.latitude || 0,
        longitude: body.longitude || 0,
        createdAt: new Date().toISOString(),
        endedAt: null,
      };
      db.sessions.push(s);
      return send(res, 201, { ...s, sessionId: s.id });
    }
  }

  m = path.match(/^\/api\/sessions\/([^/]+)$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const s = db.sessions.find((x) => x.id === m[1]);
    if (!s) return send(res, 404, { error: "Session not found" });
    return send(res, 200, s);
  }

  m = path.match(/^\/api\/sessions\/([^/]+)\/qr$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const s = db.sessions.find((x) => x.id === m[1]);
    if (!s) return send(res, 404, { error: "Session not found" });
    s.qrToken = uid("qr");
    return send(res, 200, { token: s.qrToken, qrToken: s.qrToken });
  }

  m = path.match(/^\/api\/sessions\/([^/]+)\/live$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const s = db.sessions.find((x) => x.id === m[1]);
    if (!s) return send(res, 404, { error: "Session not found" });
    return send(res, 200, {
      session: s,
      records: db.records.filter((r) => r.sessionId === s.id),
    });
  }

  m = path.match(/^\/api\/sessions\/([^/]+)\/end$/);
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const s = db.sessions.find((x) => x.id === m[1]);
    if (!s) return send(res, 404, { error: "Session not found" });
    s.status = "closed";
    s.endedAt = new Date().toISOString();
    return send(res, 200, s);
  }

  m = path.match(/^\/api\/sessions\/([^/]+)\/scan$/);
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const s = db.sessions.find((x) => x.id === m[1]);
    if (!s) return send(res, 404, { error: "Session not found" });
    if (s.status !== "active")
      return send(res, 409, { error: "Session closed" });
    if (body.qrToken !== s.qrToken)
      return send(res, 400, { error: "Invalid QR token" });

    const mem = findMembership(u.id, s.roomId);
    if (!mem || mem.status !== "active")
      return send(res, 403, { error: "Not an active member" });

    const existing = db.records.find(
      (r) => r.sessionId === s.id && r.memberId === mem.id,
    );
    if (existing)
      return send(res, 200, { message: "Already scanned", ...existing });

    const rec = {
      id: uid("rec"),
      recordId: uid("rec"),
      sessionId: s.id,
      roomId: s.roomId,
      memberId: mem.id,
      status: "P",
      deviceId: body.deviceId || null,
      latitude: body.latitude || 0,
      longitude: body.longitude || 0,
      flag: null,
    };
    rec.recordId = rec.id;
    db.records.push(rec);
    return send(res, 201, { ...rec, status: "P" });
  }

  // ===== 4. ATTENDANCE & REPORTS =====
  m = path.match(/^\/api\/rooms\/([^/]+)\/sheet$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    const students = db.members.filter(
      (x) => x.roomId === room.id && !x.removed,
    );
    const sessions = db.sessions.filter((s) => s.roomId === room.id);
    return send(res, 200, {
      roomId: room.id,
      students,
      sessions,
      records: db.records,
    });
  }

  m = path.match(/^\/api\/attendance\/([^/]+)$/);
  if (m && method === "PATCH") {
    const u = requireAuth(req, res);
    if (!u) return;
    const rec = db.records.find((r) => r.id === m[1]);
    if (!rec) return send(res, 404, { error: "Record not found" });
    db.edits.push({
      id: uid("edit"),
      recordId: rec.id,
      oldStatus: rec.status,
      newStatus: body.status,
      note: body.note || "",
      at: new Date().toISOString(),
    });
    rec.status = body.status;
    return send(res, 200, rec);
  }

  m = path.match(/^\/api\/attendance\/([^/]+)\/edits$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(
      res,
      200,
      db.edits.filter((e) => e.recordId === m[1]),
    );
  }

  m = path.match(/^\/api\/sessions\/([^/]+)\/flags$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(
      res,
      200,
      db.records.filter((r) => r.sessionId === m[1] && r.flag),
    );
  }

  m = path.match(/^\/api\/attendance\/([^/]+)\/flag$/);
  if (m && method === "PATCH") {
    const u = requireAuth(req, res);
    if (!u) return;
    const rec = db.records.find((r) => r.id === m[1]);
    if (!rec) return send(res, 404, { error: "Record not found" });
    rec.flag = body.action === "confirm" ? "confirmed" : null;
    return send(res, 200, rec);
  }

  m = path.match(/^\/api\/rooms\/([^/]+)\/report$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    const students = db.members
      .filter((x) => x.roomId === room.id && !x.removed)
      .map((mem) => {
        const recs = db.records.filter((r) => r.memberId === mem.id);
        const P = recs.filter((r) => r.status === "P").length;
        const E = recs.filter((r) => r.status === "E").length;
        return {
          memberId: mem.id,
          name: mem.name,
          P,
          E,
          U: 0,
          percentage: 100,
          score: P,
        };
      });
    return send(res, 200, students);
  }

  m = path.match(/^\/api\/rooms\/([^/]+)\/my-attendance$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const mem = findMembership(u.id, m[1]);
    if (!mem) return send(res, 403, { error: "Not a member" });
    return send(
      res,
      200,
      db.records.filter((r) => r.memberId === mem.id),
    );
  }

  m = path.match(/^\/api\/rooms\/([^/]+)\/export\.xlsx$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    return send(res, 200, "MOCK-XLSX-BINARY", {
      "Content-Type":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "Content-Disposition": 'attachment; filename="attendance.xlsx"',
    });
  }

  // ===== 5. LEAVE REQUESTS =====
  m = path.match(/^\/api\/rooms\/([^/]+)\/leave-requests$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room) return send(res, 404, { error: "Room not found" });

    if (method === "POST") {
      const mem = findMembership(u.id, room.id);
      if (!mem) return send(res, 403, { error: "Not a member" });
      const lr = {
        id: uid("lr"),
        roomId: room.id,
        memberId: mem.id,
        date: body.date,
        reason: body.reason || "",
        status: "pending",
      };
      db.leaveRequests.push(lr);
      return send(res, 201, { ...lr, leaveRequestId: lr.id });
    }
    if (method === "GET") {
      if (!isOwner(u, room)) return send(res, 403, { error: "Owner only" });
      return send(
        res,
        200,
        db.leaveRequests.filter((x) => x.roomId === room.id),
      );
    }
  }

  m = path.match(/^\/api\/rooms\/([^/]+)\/leave-requests\/mine$/);
  if (m && method === "GET") {
    const u = requireAuth(req, res);
    if (!u) return;
    const mem = findMembership(u.id, m[1]);
    if (!mem) return send(res, 403, { error: "Not a member" });
    return send(
      res,
      200,
      db.leaveRequests.filter((x) => x.memberId === mem.id),
    );
  }

  m = path.match(/^\/api\/leave-requests\/([^/]+)$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const lr = db.leaveRequests.find((x) => x.id === m[1]);
    if (!lr) return send(res, 404, { error: "Leave request not found" });
    if (method === "DELETE") {
      db.leaveRequests = db.leaveRequests.filter((x) => x.id !== lr.id);
      return send(res, 200, { message: "Cancelled" });
    }
    if (method === "PATCH") {
      const room = findRoom(lr.roomId);
      if (!room || !isOwner(u, room))
        return send(res, 403, { error: "Owner only" });
      lr.status = body.status || "approved";
      return send(res, 200, lr);
    }
  }

  // ===== 6. SCHEDULE GENERATOR =====
  m = path.match(/^\/api\/rooms\/([^/]+)\/planned-sessions\/generate$/);
  if (m && method === "POST") {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    const rows = [];
    const weeks = body.weeks || 1;
    for (let i = 0; i < weeks; i++) {
      rows.push({
        date: `2026-01-${String(6 + i * 7).padStart(2, "0")}`,
        startTime: body.startTime || "09:00",
        durationMinutes: body.durationMinutes || 90,
      });
    }
    return send(res, 200, { preview: rows });
  }

  m = path.match(/^\/api\/rooms\/([^/]+)\/planned-sessions$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const room = findRoom(m[1]);
    if (!room || !isOwner(u, room))
      return send(res, 403, { error: "Owner only" });
    if (method === "POST") {
      const items = Array.isArray(body.items) ? body.items : [body];
      const created = items.map((it) => ({
        id: uid("plan"),
        roomId: room.id,
        date: it.date,
        startTime: it.startTime || "09:00",
        durationMinutes: it.durationMinutes || 90,
        skipped: false,
      }));
      db.plannedSessions.push(...created);
      return send(res, 201, created);
    }
    if (method === "GET")
      return send(
        res,
        200,
        db.plannedSessions.filter((p) => p.roomId === room.id),
      );
  }

  m = path.match(/^\/api\/planned-sessions\/([^/]+)$/);
  if (m) {
    const u = requireAuth(req, res);
    if (!u) return;
    const ps = db.plannedSessions.find((x) => x.id === m[1]);
    if (!ps) return send(res, 404, { error: "Planned session not found" });
    if (method === "PATCH") {
      Object.assign(ps, body);
      return send(res, 200, ps);
    }
    if (method === "DELETE") {
      db.plannedSessions = db.plannedSessions.filter((x) => x.id !== ps.id);
      return send(res, 200, { message: "Deleted" });
    }
  }

  // ===== 7. ADMIN =====
  if (path.startsWith("/api/admin/")) {
    const u = requireAuth(req, res);
    if (!u) return;
    if (u.role !== "ADMIN") return send(res, 403, { error: "Admin only" });

    if (method === "GET" && path === "/api/admin/stats") {
      return send(res, 200, {
        users: db.users.length,
        rooms: db.rooms.length,
        sessions: db.sessions.length,
        attendanceRate: 100,
      });
    }
    if (method === "GET" && path === "/api/admin/users") {
      return send(
        res,
        200,
        db.users.map(({ password, ...rest }) => rest),
      );
    }
    m = path.match(/^\/api\/admin\/users\/([^/]+)$/);
    if (m && method === "GET") {
      const user = db.users.find((x) => x.id === m[1]);
      if (!user) return send(res, 404, { error: "User not found" });
      return send(res, 200, {
        ...user,
        password: undefined,
        roomsCreated: db.rooms.filter((r) => r.ownerId === user.id),
        roomsJoined: db.members.filter((x) => x.userId === user.id),
      });
    }
    m = path.match(/^\/api\/admin\/users\/([^/]+)\/logins$/);
    if (m && method === "GET") {
      return send(
        res,
        200,
        db.loginHistory
          .filter((x) => x.userId === m[1])
          .map((x) => ({ ...x, ip: "***.***.***.***" })),
      );
    }
    if (method === "GET" && path === "/api/admin/users.csv") {
      const csv =
        "id,email,fullName,role\n" +
        db.users
          .map((x) => `${x.id},${x.email},${x.fullName},${x.role}`)
          .join("\n");
      return send(res, 200, csv, { "Content-Type": "text/csv" });
    }
    if (method === "GET" && path === "/api/admin/rooms") {
      return send(res, 200, db.rooms);
    }
    // Optional endpoint 61
    m = path.match(/^\/api\/admin\/users\/([^/]+)\/status$/);
    if (m && method === "PATCH") {
      const user = db.users.find((x) => x.id === m[1]);
      if (!user) return send(res, 404, { error: "User not found" });
      user.isActive = body.is_active === 1 || body.is_active === true;
      return send(res, 200, { id: user.id, isActive: user.isActive });
    }
  }

  // Fallback 404
  return send(res, 404, { error: `No mock route: ${method} ${path}` });
});

server.listen(PORT, () => {
  console.log(`\n✅ Mock Attendance API running`);
  console.log(`   Base URL: http://localhost:${PORT}/api`);
  console.log(`   Health:   http://localhost:${PORT}/api/health`);
  console.log(`   OTP for any account: 123456`);
  console.log(`   Admin email: admin@test.com (auto-promoted)\n`);
});
