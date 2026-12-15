const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const { TelegramClient } = require("teleproto");
const { StringSession } = require("teleproto/sessions");

const app = express();
const PORT = Number(process.env.PORT || process.env.SERVER_PORT || 3000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://mini-telegram.hatchable.site";
const DEPLOYMENT_VERSION = "2026-12-15-diagnostic-refresh-1";

app.disable("x-powered-by");
app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json({ limit: "32kb" }));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
      max: 3,
      connectionTimeoutMillis: 10000
    })
  : null;

function encryptionKeyIsValid() {
  return /^[a-fA-F0-9]{64}$/.test(process.env.SESSION_ENCRYPTION_KEY || "");
}

function accessKeyIsValid() {
  return typeof process.env.MINI_TELEGRAM_ACCESS_KEY === "string" &&
    process.env.MINI_TELEGRAM_ACCESS_KEY.length >= 14;
}

let databaseReady = false;

async function initializeDatabase() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS telegram_sessions (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      encrypted_session TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  databaseReady = true;
}

app.get("/", (_req, res) => {
  res.json({
    service: "Mini Telegram Backend",
    deploymentVersion: DEPLOYMENT_VERSION,
    status: "online",
    message: "Backend is running. Login setup is being prepared."
  });
});

app.get("/health", (_req, res) => {
  res.json({ status: "ok", deploymentVersion: DEPLOYMENT_VERSION, databaseReady });
});

// Reports configuration status only. Never returns credentials or session data.
app.get("/api/telegram-check", async (_req, res) => {
  let databaseConnected = false;
  if (pool) {
    try {
      await pool.query("SELECT 1");
      databaseConnected = true;
    } catch {
      databaseReady = false;
    }
  }

  res.json({
    deploymentVersion: DEPLOYMENT_VERSION,
    teleproto: typeof TelegramClient === "function",
    stringSessions: typeof StringSession === "function",
    credentialsConfigured: Boolean(process.env.TG_API_ID && process.env.TG_API_HASH),
    databaseConfigured: Boolean(pool),
    databaseConnected,
    databaseReady,
    encryptionKeyConfigured: encryptionKeyIsValid(),
    accessKeyConfigured: accessKeyIsValid(),
    loginEnabled: false
  });
});

app.listen(PORT, "0.0.0.0", async () => {
  console.log(`Mini Telegram Backend listening on port ${PORT}`);
  try {
    await initializeDatabase();
    if (pool) console.log("PostgreSQL is ready");
  } catch {
    databaseReady = false;
    console.error("PostgreSQL initialization failed; check database availability and deployment environment.");
  }
});

process.on("SIGTERM", async () => {
  if (pool) await pool.end().catch(() => {});
  process.exit(0);
});
