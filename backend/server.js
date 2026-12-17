
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Server } = require("socket.io");
const cors = require("cors");
const bcrypt = require("bcrypt");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProduction ? { rejectUnauthorized: false } : false
});

const allowedOrigin = process.env.CLIENT_URL;

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || origin === allowedOrigin) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed"));
  },
  credentials: true,
  methods: ["GET", "POST"]
}));

app.use(express.json({ limit: "20kb" }));

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

const io = new Server(server, {
  cors: {
    origin: allowedOrigin || false,
    credentials: true,
    methods: ["GET", "POST"]
  }
});

// =====================================
// BASIC RATE LIMITER
// =====================================

const attempts = new Map();

function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const key = req.ip + ":" + req.path;
    const now = Date.now();

    let entry = attempts.get(key);

    if (!entry || now > entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
    }

    entry.count++;
    attempts.set(key, entry);

    if (entry.count > max) {
      return res.status(429).json({
        message: "درخواست‌های زیادی ارسال شده است. کمی بعد تلاش کن."
      });
    }

    next();
  };
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of attempts) {
    if (now > entry.resetAt) attempts.delete(key);
  }
}, 60000).unref();

// =====================================
// HELPERS
// =====================================

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function setSessionCookie(res, token) {
  res.cookie("monova_session", token, {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

function clearSessionCookie(res) {
  res.clearCookie("monova_session", {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    path: "/"
  });
}

function readCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");

  for (const cookie of cookies) {
    const index = cookie.indexOf("=");
    if (index < 0) continue;

    const key = cookie.slice(0, index).trim();
    const value = cookie.slice(index + 1).trim();

    if (key === name) {
      try {
        return decodeURIComponent(value);
      } catch {
        return null;
      }
    }
  }

  return null;
}

async function logSecurity(userId, event, description = "") {
  try {
    await pool.query(
      `INSERT INTO security_logs
       (user_id, event_type, description)
       VALUES ($1, $2, $3)`,
      [userId, event, description]
    );
  } catch (error) {
    console.error("Security log error:", error.message);
  }
}

function publicUser(user) {
  return {
    id: user.id,
    firstName: user.first_name,
    lastName: user.last_name,
    username: user.username,
    email: user.email,
    avatar: user.avatar_url,
    bio: user.bio,
    verified: user.is_verified,
    createdAt: user.created_at
  };
}

// =====================================
// AUTH MIDDLEWARE
// =====================================

async function requireAuth(req, res, next) {
  try {
    const token = readCookie(req, "monova_session");

    if (!token || token.length !== 64) {
      return res.status(401).json({
        message: "ابتدا وارد حساب خود شو."
      });
    }

    const result = await pool.query(
      `SELECT s.id AS session_id, u.*
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1
       AND s.expires_at > NOW()
       AND s.revoked_at IS NULL
       AND u.is_active = TRUE`,
      [hashToken(token)]
    );

    if (!result.rows.length) {
      clearSessionCookie(res);
      return res.status(401).json({
        message: "نشست شما معتبر نیست."
      });
    }

    req.user = result.rows[0];
    req.sessionId = result.rows[0].session_id;

    next();
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "خطای سرور" });
  }
}

// =====================================
// SERVER STATUS
// =====================================

app.get("/", (req, res) => {
  res.json({
    name: "MONOVA",
    status: "online",
    message: "MONOVA server is running!"
  });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      status: "healthy",
      database: "connected",
      timestamp: new Date().toISOString()
    });
  } catch {
    res.status(503).json({
      status: "unhealthy",
      database: "disconnected"
    });
  }
});

// =====================================
// REGISTER
// =====================================

app.post(
  "/api/auth/register",
  rateLimit(5, 15 * 60 * 1000),
  async (req, res) => {
    try {
      const {
        firstName,
        lastName,
        username,
        email,
        password
      } = req.body;

      if (
        typeof firstName !== "string" ||
        typeof lastName !== "string" ||
        typeof username !== "string" ||
        typeof email !== "string" ||
        typeof password !== "string"
      ) {
        return res.status(400).json({
          message: "اطلاعات واردشده معتبر نیست."
        });
      }

      if (
        firstName.trim().length < 1 ||
        firstName.length > 50 ||
        lastName.trim().length < 1 ||
        lastName.length > 60
      ) {
        return res.status(400).json({
          message: "نام یا نام خانوادگی معتبر نیست."
        });
      }

      const cleanUsername = username.trim().toLowerCase();
      const cleanEmail = email.trim().toLowerCase();

      if (!/^[a-z0-9_]{3,24}$/.test(cleanUsername)) {
        return res.status(400).json({
          message: "نام کاربری باید ۳ تا ۲۴ کاراکتر باشد."
        });
      }

      if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) ||
        cleanEmail.length > 254
      ) {
        return res.status(400).json({
          message: "ایمیل معتبر وارد کن."
        });
      }

      if (password.length < 10 || password.length > 128) {
        return res.status(400).json({
          message: "رمز عبور باید حداقل ۱۰ کاراکتر باشد."
        });
      }

      const duplicate = await pool.query(
        `SELECT id FROM users
         WHERE LOWER(username) = $1
         OR LOWER(email) = $2`,
        [cleanUsername, cleanEmail]
      );

      if (duplicate.rows.length) {
        return res.status(409).json({
          message: "این ایمیل یا نام کاربری قبلاً استفاده شده است."
        });
      }

      const passwordHash = await bcrypt.hash(password, 12);

      const result = await pool.query(
        `INSERT INTO users
         (first_name, last_name, username, email, password_hash)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [
          firstName.trim(),
          lastName.trim(),
          cleanUsername,
          cleanEmail,
          passwordHash
        ]
      );

      const user = result.rows[0];

      await logSecurity(user.id, "account_created");

      res.status(201).json({
        message: "حساب MONOVA با موفقیت ساخته شد.",
        user: publicUser(user)
      });

    } catch (error) {
      if (error.code === "23505") {
        return res.status(409).json({
          message: "ایمیل یا نام کاربری تکراری است."
        });
      }

      console.error("Register error:", error);
      res.status(500).json({
        message: "ساخت حساب با خطا مواجه شد."
      });
    }
  }
);

// =====================================
// LOGIN
// =====================================

app.post(
  "/api/auth/login",
  rateLimit(10, 15 * 60 * 1000),
  async (req, res) => {
    try {
      const { identity, password } = req.body;

      if (
        typeof identity !== "string" ||
        typeof password !== "string" ||
        password.length > 128
      ) {
        return res.status(400).json({
          message: "اطلاعات ورود معتبر نیست."
        });
      }

      const value = identity.trim().toLowerCase();

      const result = await pool.query(
        `SELECT * FROM users
         WHERE LOWER(email) = $1
         OR LOWER(username) = $1
         LIMIT 1`,
        [value]
      );

      if (!result.rows.length) {
        return res.status(401).json({
          message: "اطلاعات ورود اشتباه است."
        });
      }

      const user = result.rows[0];

      const valid = await bcrypt.compare(
        password,
        user.password_hash
      );

      if (!valid || !user.is_active) {
        return res.status(401).json({
          message: "اطلاعات ورود اشتباه است."
        });
      }

      const token = createToken();
      const tokenHash = hashToken(token);

      await pool.query(
        `INSERT INTO sessions
         (user_id, token_hash, user_agent, expires_at)
         VALUES ($1, $2, $3, NOW() + INTERVAL '7 days')`,
        [
          user.id,
          tokenHash,
          String(req.headers["user-agent"] || "").slice(0, 500)
        ]
      );

      await pool.query(
        `UPDATE users SET last_seen_at = NOW()
         WHERE id = $1`,
        [user.id]
      );

      setSessionCookie(res, token);
      await logSecurity(user.id, "login_success");

      res.json({
        message: "ورود موفق بود.",
        redirect: "index.html",
        user: publicUser(user)
      });

    } catch (error) {
      console.error("Login error:", error);
      res.status(500).json({
        message: "ورود با خطا مواجه شد."
      });
    }
  }
);

// =====================================
// CURRENT USER
// =====================================

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({
    authenticated: true,
    user: publicUser(req.user)
  });
});

// =====================================
// LOGOUT
// =====================================

app.post("/api/auth/logout", requireAuth, async (req, res) => {
  try {
    await pool.query(
      `UPDATE sessions
       SET revoked_at = NOW()
       WHERE id = $1`,
      [req.sessionId]
    );

    await logSecurity(req.user.id, "logout");

    clearSessionCookie(res);

    res.json({
      message: "با موفقیت از حساب خارج شدی."
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "خروج از حساب انجام نشد."
    });
  }
});

// =====================================
// PASSWORD RESET
// =====================================

app.post(
  "/api/auth/forgot-password",
  rateLimit(5, 60 * 60 * 1000),
  async (req, res) => {
    return res.status(503).json({
      message: "بازیابی رمز عبور هنوز فعال نشده؛ ابتدا سرویس ارسال ایمیل باید متصل شود."
    });
  }
);

// =====================================
// SOCKET.IO
// =====================================

io.on("connection", (socket) => {
  console.log("User connected:", socket.id);

  socket.on("disconnect", () => {
    console.log("User disconnected:", socket.id);
  });
});

// =====================================
// ERROR HANDLER
// =====================================

app.use((err, req, res, next) => {
  console.error(err.message);

  res.status(500).json({
    message: "خطای داخلی سرور"
  });
});

// =====================================
// START
// =====================================

server.listen(PORT, "0.0.0.0", () => {
  console.log(`MONOVA running on port ${PORT}`);
});
