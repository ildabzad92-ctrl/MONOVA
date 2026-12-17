
const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const { Pool } = require("pg");
const { Server } = require("socket.io");
const cors = require("cors");
require("dotenv").config();

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 10000;
const CLIENT_URL = process.env.CLIENT_URL;

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is missing");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

const io = new Server(server, {
  cors: {
    origin: CLIENT_URL || false,
    credentials: true
  }
});

app.use(express.json({ limit: "20kb" }));

if (CLIENT_URL) {
  app.use(cors({
    origin: CLIENT_URL,
    credentials: true
  }));
}

// Serve frontend files
const frontendPath = path.join(__dirname, "../frontend");

app.use(express.static(frontendPath));

app.get("/", (req, res) => {
  res.sendFile(path.join(frontendPath, "index.html"));
});

// Basic rate limiter
const attempts = new Map();

function rateLimit(req, res, next) {
  const key = req.ip + ":" + req.path;
  const now = Date.now();
  const data = attempts.get(key) || { count: 0, time: now };

  if (now - data.time > 60000) {
    data.count = 0;
    data.time = now;
  }

  data.count++;
  attempts.set(key, data);

  if (data.count > 20) {
    return res.status(429).json({
      error: "تعداد درخواست‌ها بیش از حد مجاز است."
    });
  }

  next();
}

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function getCookie(req, name) {
  const header = req.headers.cookie || "";

  for (const part of header.split(";")) {
    const [key, ...value] = part.trim().split("=");

    if (key === name) {
      return decodeURIComponent(value.join("="));
    }
  }

  return null;
}

function setSessionCookie(res, token) {
  res.cookie("monova_session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: "/"
  });
}

function clearSessionCookie(res) {
  res.clearCookie("monova_session", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

async function createSession(req, res, userId) {
  const token = createToken();
  const tokenHash = hashToken(token);

  await pool.query(
    `INSERT INTO sessions
    (user_id, token_hash, user_agent, ip_address, expires_at)
    VALUES ($1, $2, $3, $4, NOW() + INTERVAL '7 days')`,
    [
      userId,
      tokenHash,
      req.headers["user-agent"] || null,
      req.ip
    ]
  );

  setSessionCookie(res, token);
}

async function requireAuth(req, res, next) {
  try {
    const token = getCookie(req, "monova_session");

    if (!token || token.length !== 64) {
      return res.status(401).json({
        error: "ابتدا وارد حساب کاربری شوید."
      });
    }

    const result = await pool.query(
      `SELECT u.id, u.first_name, u.last_name,
              u.username, u.email, u.avatar_url,
              u.bio, u.is_verified, u.is_admin
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
       AND u.is_active = TRUE`,
      [hashToken(token)]
    );

    if (!result.rows.length) {
      clearSessionCookie(res);
      return res.status(401).json({
        error: "نشست شما معتبر نیست."
      });
    }

    req.user = result.rows[0];
    next();
  } catch (error) {
    console.error("Authentication error:", error.message);
    res.status(500).json({ error: "خطای سرور" });
  }
}

// Health check
app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      name: "MONOVA",
      status: "online",
      database: "connected"
    });
  } catch (error) {
    res.status(503).json({
      name: "MONOVA",
      status: "database_error"
    });
  }
});

// Register
app.post("/api/auth/register", rateLimit, async (req, res) => {
  try {
    const {
      first_name,
      last_name,
      username,
      email,
      password
    } = req.body;

    if (
      !first_name ||
      !last_name ||
      !username ||
      !email ||
      !password
    ) {
      return res.status(400).json({
        error: "تمام فیلدها را تکمیل کنید."
      });
    }

    if (
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 72
    ) {
      return res.status(400).json({
        error: "رمز عبور باید بین ۸ تا ۷۲ کاراکتر باشد."
      });
    }

    const cleanUsername = String(username).trim().toLowerCase();
    const cleanEmail = String(email).trim().toLowerCase();

    if (!/^[a-z0-9_]{3,30}$/.test(cleanUsername)) {
      return res.status(400).json({
        error: "نام کاربری باید ۳ تا ۳۰ کاراکتر و شامل حروف انگلیسی، عدد یا _ باشد."
      });
    }

    if (
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) ||
      cleanEmail.length > 254
    ) {
      return res.status(400).json({
        error: "ایمیل معتبر نیست."
      });
    }

    const existing = await pool.query(
      `SELECT id FROM users
       WHERE LOWER(username) = $1
       OR LOWER(email) = $2`,
      [cleanUsername, cleanEmail]
    );

    if (existing.rows.length) {
      return res.status(409).json({
        error: "این نام کاربری یا ایمیل قبلاً ثبت شده است."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (first_name, last_name, username, email, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, first_name, last_name, username, email`,
      [
        String(first_name).trim(),
        String(last_name).trim(),
        cleanUsername,
        cleanEmail,
        passwordHash
      ]
    );

    const user = result.rows[0];

    await createSession(req, res, user.id);

    res.status(201).json({
      message: "حساب کاربری ساخته شد.",
      user
    });
  } catch (error) {
    console.error("Register error:", error.message);

    res.status(500).json({
      error: "ثبت‌نام انجام نشد."
    });
  }
});

// Login
app.post("/api/auth/login", rateLimit, async (req, res) => {
  try {
    const { email, username, password } = req.body;

    if (!password || (!email && !username)) {
      return res.status(400).json({
        error: "اطلاعات ورود ناقص است."
      });
    }

    const identity = String(email || username).trim().toLowerCase();

    const result = await pool.query(
      `SELECT id, first_name, last_name, username,
              email, password_hash, avatar_url,
              bio, is_verified, is_admin, is_active
       FROM users
       WHERE LOWER(email) = $1
       OR LOWER(username) = $1
       LIMIT 1`,
      [identity]
    );

    if (
      !result.rows.length ||
      !result.rows[0].is_active
    ) {
      return res.status(401).json({
        error: "اطلاعات ورود صحیح نیست."
      });
    }

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);

    if (!valid) {
      return res.status(401).json({
        error: "اطلاعات ورود صحیح نیست."
      });
    }

    await createSession(req, res, user.id);

    delete user.password_hash;
    delete user.is_active;

    res.json({
      message: "ورود موفقیت‌آمیز بود.",
      user
    });
  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      error: "ورود انجام نشد."
    });
  }
});

// Current user
app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// Logout
app.post("/api/auth/logout", requireAuth, async (req, res) => {
  try {
    const token = getCookie(req, "monova_session");

    await pool.query(
      `UPDATE sessions
       SET revoked_at = NOW()
       WHERE token_hash = $1`,
      [hashToken(token)]
    );

    clearSessionCookie(res);

    res.json({ message: "با موفقیت خارج شدید." });
  } catch (error) {
    console.error("Logout error:", error.message);
    res.status(500).json({ error: "خروج انجام نشد." });
  }
});

// Password reset placeholder
app.post("/api/auth/forgot-password", rateLimit, (req, res) => {
  res.status(503).json({
    error: "بازیابی رمز عبور هنوز به سرویس ایمیل متصل نشده است."
  });
});

// Socket connection
io.on("connection", (socket) => {
  console.log("Socket connected:", socket.id);

  socket.on("disconnect", () => {
    console.log("Socket disconnected:", socket.id);
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error("Server error:", err.message);

  res.status(500).json({
    error: "خطای داخلی سرور"
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`MONOVA running on port ${PORT}`);
});
