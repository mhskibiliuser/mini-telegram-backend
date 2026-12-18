const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const crypto = require("crypto");
const { Readable } = require("stream");
const { TelegramClient } = require("teleproto");
const { StringSession } = require("teleproto/sessions");

const app = express();
const PORT = Number(process.env.PORT || process.env.SERVER_PORT || 3000);
const INSTANCE_ID = crypto.randomUUID();
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://mini-telegram.hatchable.site";
const DEPLOYMENT_VERSION = "2026-12-18-auto-upload-v12";

app.disable("x-powered-by");
const allowedFrontendOrigins = new Set([
  FRONTEND_ORIGIN,
  "https://mini-telegram.hatchable.site",
  "https://mini-telegram-media.hatchable.site"
].map((value) => {
  try { return new URL(value).origin; } catch { return ""; }
}).filter(Boolean));
app.use(cors({
  origin: (origin, callback) => {
    // Browsers send an Origin header; normalize configured URLs so a trailing
    // slash in FRONTEND_ORIGIN does not break every browser API request.
    if (!origin || allowedFrontendOrigins.has(origin)) return callback(null, true);
    return callback(new Error("Origin is not allowed by CORS"));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  optionsSuccessStatus: 204
}));
app.use(express.json({ limit: "16kb" }));

function normalizedDatabaseUrl(raw) {
  if (!raw) return raw;
  // Preserve the current pg-connection-string behavior without a boot warning.
  const sslModePattern = new RegExp("([?&])sslmode=(prefer|require|verify-ca)(?=(&|$))", "i");
  return raw.replace(sslModePattern, "$1sslmode=verify-full");
}

const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: normalizedDatabaseUrl(process.env.DATABASE_URL),
  ssl: { rejectUnauthorized: false },
  max: 3,
  connectionTimeoutMillis: 10000
}) : null;

// pg-pool emits "error" when an idle pooled client loses its connection.
// Without a listener Node treats that event as unhandled and terminates the
// entire backend process. Mark the DB as unavailable and let the existing
// runtime recovery path reconnect on the next request instead.
if (pool) {
  pool.on("error", (err) => {
    databaseReady = false;
    console.error(
      "PostgreSQL idle pool connection failed; backend remains online and will retry:",
      String(err && err.message || "unknown error").slice(0, 160)
    );
  });
}

// Session-level advisory locks must use a direct/unpooled PostgreSQL
// connection. A transaction-pooling proxy can move queries between sessions
// and silently break the lifetime guarantee required by pg_advisory_lock.
const lockPool = process.env.DATABASE_URL_UNPOOLED ? new Pool({
  connectionString: normalizedDatabaseUrl(process.env.DATABASE_URL_UNPOOLED),
  ssl: { rejectUnauthorized: false },
  max: 1,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 0,
  keepAlive: true,
  keepAliveInitialDelayMillis: 10000
}) : null;

// A lost lock-pool connection releases PostgreSQL's session advisory lock.
// Do not continue using Telegram under the assumption that this instance
// still owns the session; disconnect locally and allow a later recovery.
if (lockPool) {
  lockPool.on("error", (err) => {
    console.error(
      "PostgreSQL Telegram-lock connection failed; this instance must re-acquire ownership:",
      String(err && err.message || "unknown error").slice(0, 160)
    );
    telegramLockAcquired = false;
    telegramRestoreComplete = false;
    loginStatus = "instance_standby";
    if (telegramClient) {
      const client = telegramClient;
      telegramClient = null;
      client.disconnect().catch(() => {});
    }
  });
}

function encryptionKeyIsValid() {
  return /^[a-fA-F0-9]{64}$/.test(process.env.SESSION_ENCRYPTION_KEY || "");
}
function accessKeyIsValid() {
  return typeof process.env.MINI_TELEGRAM_ACCESS_KEY === "string" &&
    process.env.MINI_TELEGRAM_ACCESS_KEY.length >= 14;
}
function credentialsValid() {
  return /^\d+$/.test(process.env.TG_API_ID || "") && Boolean(process.env.TG_API_HASH);
}
function encryptSession(value) {
  const key = Buffer.from(process.env.SESSION_ENCRYPTION_KEY, "hex");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return ["v1", iv.toString("base64"), cipher.getAuthTag().toString("base64"), encrypted.toString("base64")].join(".");
}
function decryptSession(value) {
  const [version, iv, tag, data] = String(value).split(".");
  if (version !== "v1" || !iv || !tag || !data) throw new Error("Invalid stored session");
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(process.env.SESSION_ENCRYPTION_KEY, "hex"), Buffer.from(iv, "base64"));
  decipher.setAuthTag(Buffer.from(tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(data, "base64")), decipher.final()]).toString("utf8");
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function requireAccess(req, res, next) {
  if (!accessKeyIsValid()) return res.status(503).json({ error: "Backend access is not configured." });
  const supplied = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!safeEqual(supplied, process.env.MINI_TELEGRAM_ACCESS_KEY)) return res.status(401).json({ error: "Unauthorized." });
  next();
}

let databaseReady = false;
let telegramClient = null;
const dialogCache = new Map();
let pending = null;
let loginStatus = "logged_out";
let telegramRestoreComplete = false;
let databaseInitPromise = null;
let sessionRestorePromise = null;
let runtimeRecoveryPromise = null;
let lastLoginAttempt = 0;

// One PostgreSQL session-level advisory lock coordinates Telegram ownership
// across replicas, regions, and overlapping deployments sharing this database.
const TELEGRAM_LOCK_KEY = "72184920261217";
let telegramLockClient = null;
let telegramLockAcquired = false;
let telegramLockAcquirePromise = null;
let telegramLockLost = false;
let telegramLockHeartbeat = null;
let telegramReconnectPromise = null;
let telegramReconnectLastAttempt = 0;

function isDuplicatedTelegramAuthError(err) {
  const details = [err && err.errorMessage, err && err.message, err && err.name]
    .filter(Boolean).join(" ");
  return /AUTH_KEY_DUPLICATED|AuthKeyDuplicatedError/i.test(details);
}

async function acquireTelegramLock() {
  if (!lockPool || telegramLockLost) return false;
  if (telegramLockAcquired && telegramLockClient) return true;
  if (telegramLockAcquirePromise) return telegramLockAcquirePromise;

  telegramLockAcquirePromise = (async () => {
    const client = await lockPool.connect();
    let keepClient = false;
    try {
      const result = await client.query(
        "SELECT pg_try_advisory_lock($1::bigint) AS locked",
        [TELEGRAM_LOCK_KEY]
      );
      if (!result.rows[0] || result.rows[0].locked !== true) {
        client.release();
        return false;
      }

      telegramLockClient = client;
      telegramLockAcquired = true;
      keepClient = true;
      client.on("error", (err) => {
        if (telegramLockClient !== client) return;
        // A lost lock connection means PostgreSQL released the lock. This
        // process must stop using Telegram and stay fenced until restarted.
        telegramLockClient = null;
        telegramLockAcquired = false;
        telegramLockLost = true;
        if (telegramLockHeartbeat) {
          clearInterval(telegramLockHeartbeat);
          telegramLockHeartbeat = null;
        }
        telegramRestoreComplete = false;
        loginStatus = "instance_standby";
        dialogCache.clear();
        console.error(
          "Telegram ownership lock connection lost; this instance is stopping its Telegram client:",
          String(err && err.message || "connection error").slice(0, 140)
        );
        const activeClient = telegramClient;
        telegramClient = null;
        if (activeClient) activeClient.disconnect().catch(() => {});
        const loginClient = pending && pending.client;
        clearPending(new Error("Telegram ownership lock was lost."));
        if (loginClient) loginClient.disconnect().catch(() => {});
        try { client.release(true); } catch {}
      });

      // Keep the dedicated advisory-lock connection active. Some managed
      // PostgreSQL proxies close otherwise-idle sessions after a few minutes.
      // The lock remains session-scoped; this heartbeat does not release it.
      telegramLockHeartbeat = setInterval(async () => {
        if (telegramLockClient !== client || telegramLockLost) return;
        try {
          await client.query("SELECT 1");
        } catch (err) {
          console.error(
            "PostgreSQL Telegram-lock heartbeat failed:",
            String(err && err.message || "connection error").slice(0, 140)
          );
          // The client's error listener above performs the fail-closed cleanup.
        }
      }, 30000);
      if (typeof telegramLockHeartbeat.unref === "function") {
        telegramLockHeartbeat.unref();
      }
      return true;
    } catch (err) {
      if (!keepClient) client.release(true);
      throw err;
    }
  })();

  try {
    return await telegramLockAcquirePromise;
  } finally {
    telegramLockAcquirePromise = null;
  }
}

async function releaseTelegramLock() {
  const client = telegramLockClient;
  telegramLockClient = null;
  telegramLockAcquired = false;
  if (telegramLockHeartbeat) {
    clearInterval(telegramLockHeartbeat);
    telegramLockHeartbeat = null;
  }
  if (!client) return;
  try {
    await client.query(
      "SELECT pg_advisory_unlock($1::bigint)",
      [TELEGRAM_LOCK_KEY]
    );
    client.release();
  } catch {
    client.release(true);
  }
}

async function initializeDatabase() {
  if (!pool) throw new Error("DATABASE_URL is not configured");
  if (databaseReady) return;
  if (databaseInitPromise) return databaseInitPromise;

  databaseInitPromise = (async () => {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS telegram_sessions (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        encrypted_session TEXT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS cloud_export_jobs (
        id UUID PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'scanning',
        chats JSONB NOT NULL,
        chat_index INTEGER NOT NULL DEFAULT 0,
        offset_id BIGINT NOT NULL DEFAULT 0,
        include_images BOOLEAN NOT NULL DEFAULT TRUE,
        include_videos BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_error TEXT
      )
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS cloud_export_tasks (
        id BIGSERIAL PRIMARY KEY,
        job_id UUID NOT NULL REFERENCES cloud_export_jobs(id) ON DELETE CASCADE,
        peer TEXT NOT NULL,
        chat_name TEXT NOT NULL,
        message_id BIGINT NOT NULL,
        message_date BIGINT NOT NULL,
        media_type TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        claimed_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        result_url TEXT,
        error TEXT,
        UNIQUE(job_id, peer, message_id)
      )
    `);
    await pool.query("CREATE INDEX IF NOT EXISTS cloud_export_tasks_pending_idx ON cloud_export_tasks(status, id)");
    await pool.query("CREATE INDEX IF NOT EXISTS cloud_export_jobs_status_idx ON cloud_export_jobs(status, created_at)");
    await pool.query("SELECT 1");
    databaseReady = true;
  })();

  try {
    await databaseInitPromise;
  } catch (err) {
    databaseReady = false;
    throw err;
  } finally {
    databaseInitPromise = null;
  }
}
async function saveSession(client) {
  const session = client.session.save();
  if (!session) throw new Error("Telegram did not produce a persistent session.");
  await pool.query(
    "INSERT INTO telegram_sessions (id, encrypted_session, updated_at) VALUES (1, $1, NOW()) ON CONFLICT (id) DO UPDATE SET encrypted_session = EXCLUDED.encrypted_session, updated_at = NOW()",
    [encryptSession(session)]
  );
}
async function restoreSession() {
  if (!pool || !databaseReady || !encryptionKeyIsValid() || !credentialsValid()) return;
  if (telegramClient && loginStatus === "logged_in") return;
  // Telegram has explicitly invalidated this authorization key. Do not keep
  // reconnecting it on every health check; wait for an explicit reset + login.
  if (loginStatus === "session_restore_failed") return;
  if (sessionRestorePromise) return sessionRestorePromise;

  sessionRestorePromise = (async () => {
    let client = null;
    try {
      const result = await pool.query("SELECT encrypted_session FROM telegram_sessions WHERE id = 1");
      if (!result.rowCount) {
        loginStatus = "logged_out";
        return;
      }

      const session = decryptSession(result.rows[0].encrypted_session);
      client = new TelegramClient(new StringSession(session), Number(process.env.TG_API_ID), process.env.TG_API_HASH, {
        autoReconnect: true,
        reconnectRetries: Infinity,
        connectionRetries: 5
      });
      client.onReconnecting(() => console.warn("Telegram transport is reconnecting."));
      client.onReconnect(() => console.log("Telegram transport reconnected."));
      client.onDisconnect(() => console.warn("Telegram transport disconnected."));
      await client.connect();

      if (await client.checkAuthorization()) {
        telegramClient = client;
        loginStatus = "logged_in";
        console.log("Telegram session restored");
        client = null; // Ownership transferred to telegramClient.
      } else {
        // A false authorization check also means this saved session cannot
        // be used again. Clear it so the next start does not repeat the check.
        await pool.query("DELETE FROM telegram_sessions WHERE id = 1");
        dialogCache.clear();
        loginStatus = "logged_out";
        console.warn("Saved Telegram session is no longer authorized; its saved record was cleared. Sign in again.");
      }
    } catch (err) {
      if (isDuplicatedTelegramAuthError(err)) {
        // Telegram has invalidated this authorization key. Remove only that
        // unusable encrypted session so future boots do not retry it forever.
        loginStatus = "session_restore_failed";
        await pool.query("DELETE FROM telegram_sessions WHERE id = 1");
        dialogCache.clear();
        loginStatus = "logged_out";
        console.warn("Telegram rejected the saved authorization as duplicated; its saved session was cleared. Sign in again.");
      } else {
        loginStatus = "session_restore_failed";
        throw err;
      }
    } finally {
      if (client) await client.disconnect().catch(() => {});
    }
  })();

  try {
    await sessionRestorePromise;
  } finally {
    sessionRestorePromise = null;
  }
}

async function recoverTelegramConnection() {
  if (!telegramLockAcquired || telegramLockLost || !telegramClient || loginStatus !== "logged_in") return false;
  const client = telegramClient;
  if (client.connected === true) return true;
  if (client.connected !== false) return false;
  if (telegramReconnectPromise) return telegramReconnectPromise;
  if (Date.now() - telegramReconnectLastAttempt < 15000) return false;

  telegramReconnectLastAttempt = Date.now();
  telegramReconnectPromise = (async () => {
    telegramRestoreComplete = false;
    console.warn("Telegram transport is disconnected; attempting controlled reconnect.");
    try {
      // Reuse the existing authorized client/session. Never create a second
      // Telegram client while this process owns the PostgreSQL advisory lock.
      await client.connect();
      if (telegramClient !== client || !telegramLockAcquired || telegramLockLost) return false;
      if (client.connected !== true) throw new Error("Telegram transport remained disconnected after connect().");

      const authorized = await client.checkAuthorization();
      if (!authorized) {
        loginStatus = "logged_out";
        dialogCache.clear();
        telegramClient = null;
        await client.disconnect().catch(() => {});
        console.error("Telegram reconnected, but the saved authorization is no longer valid; sign-in is required.");
        return false;
      }

      loginStatus = "logged_in";
      telegramRestoreComplete = true;
      console.log("Telegram connection recovery completed; session remains authorized.");
      return true;
    } catch (err) {
      telegramRestoreComplete = false;
      console.error("Telegram connection recovery failed:", String(err && err.message || "unknown error").slice(0, 160));
      return false;
    } finally {
      telegramReconnectPromise = null;
    }
  })();

  return telegramReconnectPromise;
}

async function recoverRuntime() {
  if (runtimeRecoveryPromise) return runtimeRecoveryPromise;
  runtimeRecoveryPromise = (async () => {
    telegramRestoreComplete = false;
    await initializeDatabase();
    await pool.query("SELECT 1");
    const ownsTelegramLock = await acquireTelegramLock();
    if (!ownsTelegramLock) {
      loginStatus = "instance_standby";
      telegramRestoreComplete = false;
      console.warn("Telegram ownership lock is held by another backend instance; this instance is in standby.");
      return;
    }
    console.log("Telegram ownership lock acquired by backend instance:", INSTANCE_ID);
    try {
      await restoreSession();
    } catch (err) {
      // PostgreSQL can be healthy even when Telegram rejects a saved session.
      // Keep databaseReady true and expose the Telegram-specific failure.
      console.error("Telegram session recovery failed:", String(err && err.message || "unknown error").slice(0, 120));
    }
    telegramRestoreComplete = true;
  })();

  try {
    await runtimeRecoveryPromise;
  } catch (err) {
    databaseReady = false;
    telegramRestoreComplete = false;
    throw err;
  } finally {
    runtimeRecoveryPromise = null;
  }
}
function createWaiter() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
function clearPending(error) {
  if (!pending) return;
  const p = pending;
  pending = null;
  if (p.codeWaiter) p.codeWaiter.reject(error || new Error("Login cancelled"));
  if (p.passwordWaiter) p.passwordWaiter.reject(error || new Error("Login cancelled"));
}

app.get("/", (_req, res) => res.json({
  service: "Mini Telegram Backend",
  deploymentVersion: DEPLOYMENT_VERSION,
  status: "online"
}));
app.get("/health", (_req, res) => res.json({ status: "ok", deploymentVersion: DEPLOYMENT_VERSION, databaseReady }));

async function readTelegramLockHolders() {
  if (!pool) return [];
  const value = BigInt(TELEGRAM_LOCK_KEY);
  const high = Number((value >> 32n) & 0xffffffffn);
  const low = Number(value & 0xffffffffn);
  const result = await pool.query(`
    SELECT l.pid,
           a.application_name,
           a.client_addr::text AS client_addr,
           a.backend_start::text AS backend_start,
           a.state
      FROM pg_locks l
      LEFT JOIN pg_stat_activity a ON a.pid = l.pid
     WHERE l.locktype = 'advisory'
       AND l.granted = TRUE
       AND l.classid = $1::oid
       AND l.objid = $2::oid
       AND l.objsubid = 1
     ORDER BY a.backend_start ASC
     LIMIT 5
  `, [String(high), String(low)]);
  return result.rows.map(row => ({
    pid: Number(row.pid),
    applicationName: String(row.application_name || ""),
    clientAddress: row.client_addr || null,
    backendStart: row.backend_start || null,
    state: row.state || null
  }));
}

app.get("/api/telegram-check", async (_req, res) => {
  let databaseConnected = false;
  let recoveryError = null;
  if (pool) {
    try {
      // Recover both PostgreSQL readiness and Telegram session restoration.
      // A successful database probe alone is not enough to reconnect the account.
      await recoverRuntime();
      databaseConnected = true;
    } catch (err) {
      databaseReady = false;
      recoveryError = String(err && err.message || "Runtime recovery failed").slice(0, 120);
      try {
        await pool.query("SELECT 1");
        databaseConnected = true;
      } catch {}
    }
  }
  let telegramLockHolders = [];
  try { telegramLockHolders = await readTelegramLockHolders(); } catch {}
  res.json({
    deploymentVersion: DEPLOYMENT_VERSION,
    instanceId: INSTANCE_ID,
    telegramLockHolders,
    teleproto: typeof TelegramClient === "function",
    stringSessions: typeof StringSession === "function",
    credentialsConfigured: credentialsValid(),
    databaseConfigured: Boolean(pool),
    databaseConnected,
    databaseReady,
    lockDatabaseUnpooledConfigured: Boolean(process.env.DATABASE_URL_UNPOOLED),
    instanceId: INSTANCE_ID,
    encryptionKeyConfigured: encryptionKeyIsValid(),
    accessKeyConfigured: accessKeyIsValid(),
    loginEnabled: Boolean(pool && lockPool && databaseReady && encryptionKeyIsValid() && accessKeyIsValid() && credentialsValid() && telegramLockAcquired),
    telegramLockAcquired,
    telegramLockLost,
    restoreComplete: telegramRestoreComplete,
    telegramStatus: loginStatus,
    recoveryError
  });
});

// All account operations require the private bearer key.
app.use("/api", requireAccess);

// UDrop API credentials stay on the backend. Never expose these values to browsers.
const UDROP_API_BASE = "https://www.udrop.com/api/v2";
let udropAuthCache = null;
let udropAuthPromise = null;
let udropLastActivity = 0;
const udropFolderCache = new Map();

function udropSafeName(value, fallback) {
  const cleaned = String(value || "")
    .normalize("NFKC")
    .replace(/[\\\\/:*?"<>|\\x00-\\x1F]/g, "_")
    .replace(/\\s+/g, " ")
    .replace(/[. ]+$/g, "")
    .slice(0, 100);
  return cleaned || fallback;
}

async function getUdropAuth(force = false) {
  const key1 = String(process.env.UDROP_API_KEY1 || "").trim();
  const key2 = String(process.env.UDROP_API_KEY2 || "").trim();
  if (key1.length !== 64 || key2.length !== 64) {
    const error = new Error("UDrop API keys are not configured on the backend. Add UDROP_API_KEY1 and UDROP_API_KEY2 to Enzonic.");
    error.statusCode = 503;
    throw error;
  }

  // UDrop tokens expire after one hour idle. Serialize refresh so concurrent
  // status requests do not create multiple tokens for the same account.
  if (!force && udropAuthCache && Date.now() - udropLastActivity < 50 * 60 * 1000) {
    return udropAuthCache;
  }
  if (udropAuthPromise) return udropAuthPromise;

  udropAuthPromise = (async () => {
    const body = new URLSearchParams({ key1, key2 });
    const response = await fetch(UDROP_API_BASE + "/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(20000)
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data._status !== "success" || !data.data?.access_token || !data.data?.account_id) {
      const error = new Error(String(data.response || "UDrop authorization failed. Check the two API keys in Enzonic.").slice(0, 220));
      error.statusCode = response.status === 401 ? 401 : 502;
      throw error;
    }

    udropAuthCache = {
      access_token: String(data.data.access_token),
      account_id: String(data.data.account_id)
    };
    udropLastActivity = Date.now();
    return udropAuthCache;
  })();

  try {
    return await udropAuthPromise;
  } finally {
    udropAuthPromise = null;
  }
}
async function udropPost(endpoint, fields = {}, retryAuth = true) {
  const auth = await getUdropAuth();
  const body = new URLSearchParams({
    access_token: auth.access_token,
    account_id: auth.account_id,
    ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined && value !== null && value !== ""))
  });
  const response = await fetch(UDROP_API_BASE + endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    signal: AbortSignal.timeout(30000)
  });
  const data = await response.json().catch(() => ({}));
  udropLastActivity = Date.now();

  const errorText = String(data.response || "");
  if (retryAuth && (response.status === 401 || /could not validate access_token|bad or expired token/i.test(errorText))) {
    udropAuthCache = null;
    return udropPost(endpoint, fields, false);
  }
  if (!response.ok || data._status === "error") {
    const error = new Error(errorText.slice(0, 220) || ("UDrop request failed (" + response.status + ")."));
    error.statusCode = response.status === 429 ? 429 : 502;
    throw error;
  }
  return data;
}

async function ensureUdropFolder(folderName, parentId = null) {
  const safeName = udropSafeName(folderName, "Telegram media");
  const cacheKey = String(parentId || "root") + "::" + safeName.toLowerCase();
  const cached = udropFolderCache.get(cacheKey);
  if (cached) return cached;

  const listing = await udropPost("/folder/listing", parentId ? { parent_folder_id: parentId } : {});
  const folders = Array.isArray(listing.data?.folders) ? listing.data.folders : [];
  const existing = folders.find(folder =>
    String(folder.folderName || "").toLowerCase() === safeName.toLowerCase()
  );
  if (existing && existing.id) {
    const id = String(existing.id);
    udropFolderCache.set(cacheKey, id);
    return id;
  }

  const fields = { folder_name: safeName, is_public: "0" };
  if (parentId) fields.parent_id = parentId;
  const created = await udropPost("/folder/create", fields);
  const id = created.data && created.data.id;
  if (!id) throw new Error("UDrop created a folder but did not return its ID.");
  const folderId = String(id);
  udropFolderCache.set(cacheKey, folderId);
  return folderId;
}

function mediaFileDetails(message) {
  const media = message && message.media;
  if (!media) throw new Error("Telegram message has no media.");
  const doc = media.document;
  const photo = media.photo;
  const attributes = doc && Array.isArray(doc.attributes) ? doc.attributes : [];
  const videoAttribute = attributes.find(attribute => attribute.className === "DocumentAttributeVideo");
  const mime = doc && doc.mimeType ? String(doc.mimeType).toLowerCase() : (photo ? "image/jpeg" : "");
  const type = photo ? "image" : (doc && (mime.startsWith("image/") || mime.startsWith("video/") || videoAttribute)
    ? (mime.startsWith("video/") || videoAttribute ? "video" : "image") : null);
  if (!type) throw new Error("Only photo, image and video messages can be uploaded.");

  const photoSizes = photo && Array.isArray(photo.sizes) ? photo.sizes : [];
  const lastPhotoSize = photoSizes.at(-1);
  const size = Number(doc && doc.size || lastPhotoSize?.size || lastPhotoSize?.sizes?.at(-1) || 0);
  if (!Number.isSafeInteger(size) || size <= 0) {
    throw new Error("Telegram did not provide a reliable file size; this media cannot be safely streamed to UDrop.");
  }
  const fileAttribute = attributes.find(attribute => attribute.fileName);
  const defaultExtension = type === "video" ? "mp4" : (mime.split("/")[1] || "jpg").replace(/[^a-z0-9]/g, "");
  const original = String(fileAttribute && fileAttribute.fileName || (type + "-" + String(message.id) + "." + defaultExtension));
  const safeOriginal = udropSafeName(original, type + "-" + String(message.id) + "." + defaultExtension);
  const fileName = String(message.id).padStart(8, "0") + "_" + safeOriginal;
  return { type, mimeType: mime || (type === "video" ? "video/mp4" : "image/jpeg"), size, fileName };
}

async function streamTelegramFileToUdrop(message, details, folderId, retryAuth = true) {
  const auth = await getUdropAuth();
  const boundary = "----MiniTelegramUDrop" + crypto.randomBytes(18).toString("hex");
  const fields = [
    ["access_token", auth.access_token],
    ["account_id", auth.account_id],
    ["folder_id", folderId]
  ];
  const fieldBuffers = fields.map(([name, value]) => Buffer.from(
    "--" + boundary + "\r\n" +
    'Content-Disposition: form-data; name="' + name + '"' + "\r\n\r\n" +
    String(value) + "\r\n"
  ));
  const fileHeader = Buffer.from(
    "--" + boundary + "\r\n" +
    'Content-Disposition: form-data; name="upload_file"; filename="' + details.fileName.replace(/["\\\\]/g, "_") + '"' + "\r\n" +
    "Content-Type: " + details.mimeType + "\r\n\r\n"
  );
  const closing = Buffer.from("\r\n--" + boundary + "--\r\n");
  const contentLength = fieldBuffers.reduce((total, part) => total + part.length, 0) +
    fileHeader.length + details.size + closing.length;

  const bodyStream = Readable.from((async function* () {
    for (const part of fieldBuffers) yield part;
    yield fileHeader;
    let sent = 0;
    for await (const chunk of telegramClient.iterDownload(message)) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      sent += buffer.length;
      if (sent > details.size) throw new Error("Telegram streamed more bytes than the media metadata reported.");
      yield buffer;
    }
    if (sent !== details.size) {
      throw new Error("Telegram media stream ended early (" + sent + " of " + details.size + " bytes).");
    }
    yield closing;
  })());

  const response = await fetch(UDROP_API_BASE + "/file/upload", {
    method: "POST",
    headers: {
      "Content-Type": "multipart/form-data; boundary=" + boundary,
      "Content-Length": String(contentLength)
    },
    body: bodyStream,
    duplex: "half",
    signal: AbortSignal.timeout(20 * 60 * 1000)
  });
  const data = await response.json().catch(() => ({}));
  udropLastActivity = Date.now();
  const uploadError = String(data.response || "");
  if (retryAuth && (response.status === 401 || /could not validate access_token|bad or expired token/i.test(uploadError))) {
    udropAuthCache = null;
    return streamTelegramFileToUdrop(message, details, folderId, false);
  }
  if (!response.ok || data._status === "error") {
    const error = new Error(uploadError.slice(0, 220) || ("UDrop upload failed (" + response.status + ")."));
    error.statusCode = response.status === 429 ? 429 : 502;
    throw error;
  }
  const uploaded = Array.isArray(data.data) ? data.data[0] : data.data;
  if (!uploaded || uploaded.error) {
    throw new Error(String(uploaded && uploaded.error || data.response || "UDrop did not confirm the upload."));
  }
  return uploaded;
}



app.get("/api/udrop/status", async (_req, res) => {
  try {
    const [account, packageInfo] = await Promise.all([
      udropPost("/account/info"),
      udropPost("/account/package")
    ]);
    res.json({
      connected: true,
      username: String(account.data?.username || ""),
      status: String(account.data?.status || ""),
      plan: String(packageInfo.data?.label || packageInfo.data?.level_type || "UDrop account"),
      canUpload: String(packageInfo.data?.can_upload ?? "1") === "1",
      maxUploadSize: Number(packageInfo.data?.max_upload_size || 0),
      maxUploadSizeLabel: packageInfo.data?.max_upload_size
        ? (Number(packageInfo.data.max_upload_size) / 1024 / 1024).toFixed(0) + " MB"
        : "Not specified",
      chunkedUploads: false
    });
  } catch (err) {
    res.status(err.statusCode || 502).json({ error: String(err.message || "Could not connect to UDrop.") });
  }
});

app.get("/api/udrop/folders", async (_req, res) => {
  try {
    const result = await udropPost("/folder/listing");
    res.json({
      folders: Array.isArray(result.data?.folders) ? result.data.folders.map(folder => ({
        id: String(folder.id),
        name: String(folder.folderName || ""),
        parentId: folder.parentId === null ? null : String(folder.parentId)
      })) : []
    });
  } catch (err) {
    res.status(err.statusCode || 502).json({ error: String(err.message || "Could not list UDrop folders.") });
  }
});


// Cloud upload queue: PostgreSQL is the durable source of truth. The Worker
// only wakes this backend; Telegram downloads and UDrop transfers stay here.
let cloudTaskBusy = false;
let cloudTickBusy = false;
const cloudDateLabel = seconds => new Intl.DateTimeFormat("en-SG", {
  day: "numeric", month: "long", year: "numeric", timeZone: "Asia/Singapore"
}).format(new Date(Number(seconds) * 1000));

async function scanCloudJobPage(job) {
  const chats = Array.isArray(job.chats) ? job.chats : [];
  const index = Number(job.chat_index || 0);
  if (index >= chats.length) {
    await pool.query("UPDATE cloud_export_jobs SET status='uploading', updated_at=NOW() WHERE id=$1", [job.id]);
    return;
  }
  const chat = chats[index];
  const entity = await resolveDialog(String(chat.id));
  if (!entity) throw new Error("A selected Telegram chat is no longer available: " + String(chat.title || chat.id));
  const limit = 100;
  const offsetId = Number(job.offset_id || 0);
  let scanned = 0;
  let nextOffsetId = offsetId;
  const found = [];
  for await (const message of telegramClient.iterMessages(entity, { limit, ...(offsetId ? { offsetId } : {}) })) {
    scanned++;
    nextOffsetId = Number(message.id);
    if (!message.media) continue;
    const doc = message.media.document;
    const photo = message.media.photo;
    const attrs = doc && Array.isArray(doc.attributes) ? doc.attributes : [];
    const videoAttr = attrs.find(a => a.className === "DocumentAttributeVideo");
    const mime = doc && doc.mimeType ? String(doc.mimeType).toLowerCase() : "";
    const type = photo ? "image" : (doc && (mime.startsWith("image/") || mime.startsWith("video/") || videoAttr)
      ? (mime.startsWith("video/") || videoAttr ? "video" : "image") : null);
    if (!type || (type === "image" && !job.include_images) || (type === "video" && !job.include_videos)) continue;
    found.push({
      peer: String(chat.id), chatName: udropSafeName(chat.title, "Telegram chat"),
      messageId: Number(message.id), date: Number(message.date || 0), type
    });
  }
  for (const item of found) {
    await pool.query(
      `INSERT INTO cloud_export_tasks (job_id, peer, chat_name, message_id, message_date, media_type)
       VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (job_id, peer, message_id) DO NOTHING`,
      [job.id, item.peer, item.chatName, item.messageId, item.date, item.type]
    );
  }
  const finishedChat = scanned < limit;
  const nextIndex = finishedChat ? index + 1 : index;
  const nextCursor = finishedChat ? 0 : nextOffsetId;
  const allScanned = nextIndex >= chats.length;
  await pool.query(
    "UPDATE cloud_export_jobs SET chat_index=$2, offset_id=$3, status=$4, updated_at=NOW() WHERE id=$1",
    [job.id, nextIndex, nextCursor, allScanned ? "uploading" : "scanning"]
  );
}

async function processCloudTask(task) {
  try {
    const entity = await resolveDialog(task.peer);
    if (!entity) throw new Error("Telegram chat could not be found.");
    const found = await telegramClient.getMessages(entity, { ids: Number(task.message_id) });
    const message = Array.from(found || []).find(item => Number(item.id) === Number(task.message_id));
    if (!message || !message.media) throw new Error("Telegram media message was not found.");
    const details = mediaFileDetails(message);
    if (details.type !== task.media_type) throw new Error("Media type changed since the queue was scanned.");
    await getUdropAuth();
    const chatFolderId = await ensureUdropFolder(task.chat_name);
    const dateFolderId = await ensureUdropFolder(cloudDateLabel(task.message_date), chatFolderId);
    const uploaded = await streamTelegramFileToUdrop(message, details, dateFolderId);
    const url = String(uploaded.url || uploaded.short_url || "");
    await pool.query(
      "UPDATE cloud_export_tasks SET status='uploaded', completed_at=NOW(), result_url=$2, error=NULL WHERE id=$1",
      [task.id, url]
    );
    console.log("Cloud queue upload completed:", String(task.id));
  } catch (err) {
    const message = String(err && err.message || "Upload failed").slice(0, 220);
    await pool.query(
      "UPDATE cloud_export_tasks SET status='failed', completed_at=NOW(), error=$2 WHERE id=$1",
      [task.id, message]
    ).catch(() => {});
    console.error("Cloud queue upload failed:", String(task.id), message);
  } finally {
    cloudTaskBusy = false;
    // Keep draining while the backend process is alive; the cron trigger is
    // a recovery wake-up, not a one-file-per-minute rate limiter.
    setImmediate(() => cloudQueueTick().catch(err => {
      console.error("Cloud queue continuation failed:", String(err && err.message || "unknown error").slice(0, 160));
    }));
  }
}

async function cloudQueueTick() {
  if (cloudTickBusy || !pool || !databaseReady || !telegramLockAcquired || !telegramRestoreComplete ||
      !telegramClient || loginStatus !== "logged_in") return { ready: false };
  cloudTickBusy = true;
  try {
    // Never automatically retry a task whose transfer process vanished: UDrop
    // may have accepted the file before the backend lost its response.
    await pool.query(
      "UPDATE cloud_export_tasks SET status='uncertain', error='Transfer worker stopped before confirming the result; check UDrop before retrying.' WHERE status='processing' AND claimed_at < NOW() - INTERVAL '30 minutes'"
    );
    const jobs = await pool.query(
      "SELECT * FROM cloud_export_jobs WHERE status IN ('scanning','uploading') ORDER BY created_at ASC LIMIT 1"
    );
    const job = jobs.rows[0];
    if (!job) return { ready: true, idle: true };
    if (job.status === "scanning") {
      await scanCloudJobPage(job);
    }
    if (!cloudTaskBusy) {
      const claimed = await pool.query(`
        UPDATE cloud_export_tasks
           SET status='processing', claimed_at=NOW(), error=NULL
         WHERE id = (
           SELECT id FROM cloud_export_tasks
            WHERE job_id=$1 AND status='pending'
            ORDER BY id ASC
            FOR UPDATE SKIP LOCKED LIMIT 1
         )
        RETURNING *
      `, [job.id]);
      if (claimed.rows[0]) {
        cloudTaskBusy = true;
        setImmediate(() => processCloudTask(claimed.rows[0]).catch(err => {
          cloudTaskBusy = false;
          console.error("Cloud queue task runner failed:", String(err && err.message || "unknown error").slice(0,160));
        }));
      }
    }
    const counts = await pool.query(
      "SELECT status, COUNT(*)::int AS count FROM cloud_export_tasks WHERE job_id=$1 GROUP BY status",
      [job.id]
    );
    const scanState = await pool.query("SELECT status, chat_index, offset_id, chats FROM cloud_export_jobs WHERE id=$1", [job.id]);
    const state = scanState.rows[0];
    const totals = Object.fromEntries(counts.rows.map(row => [row.status, Number(row.count)]));
    const scanComplete = state && Number(state.chat_index) >= (Array.isArray(state.chats) ? state.chats.length : 0);
    if (scanComplete && !totals.pending && !totals.processing) {
      const hasIssues = Boolean(totals.failed || totals.uncertain);
      await pool.query("UPDATE cloud_export_jobs SET status=$2, updated_at=NOW() WHERE id=$1",
        [job.id, hasIssues ? "completed_with_errors" : "completed"]);
    }
    return { ready: true, jobId: job.id, counts: totals };
  } finally {
    cloudTickBusy = false;
  }
}

app.post("/api/cloud-queue/start", async (req, res) => {
  if (!requireTelegram(res)) return;
  const input = Array.isArray(req.body.chats) ? req.body.chats : [];
  const chats = input.slice(0, 20).map(chat => ({
    id: String(chat && chat.id || "").trim(),
    title: udropSafeName(chat && chat.title, "Telegram chat")
  })).filter(chat => chat.id);
  if (!chats.length) return res.status(400).json({ error: "Select at least one Telegram chat." });
  if (input.length > 20) return res.status(400).json({ error: "A maximum of 20 chats can be queued per job." });
  if (!req.body.includeImages && !req.body.includeVideos) return res.status(400).json({ error: "Choose images, videos, or both." });
  for (const chat of chats) {
    if (!(await resolveDialog(chat.id))) return res.status(404).json({ error: "A selected chat could not be found: " + chat.title });
  }
  const existing = await pool.query("SELECT id FROM cloud_export_jobs WHERE status IN ('scanning','uploading') LIMIT 1");
  if (existing.rowCount) return res.status(409).json({ error: "A cloud export is already running." });
  const id = crypto.randomUUID();
  await pool.query(
    "INSERT INTO cloud_export_jobs (id, chats, include_images, include_videos) VALUES ($1,$2::jsonb,$3,$4)",
    [id, JSON.stringify(chats), Boolean(req.body.includeImages), Boolean(req.body.includeVideos)]
  );
  res.status(202).json({ jobId: id, status: "scanning", message: "Cloud export queued. The scheduled Worker will process it." });
});

app.get("/api/cloud-queue/status", async (_req, res) => {
  const jobs = await pool.query(
    "SELECT id, status, created_at, updated_at, last_error FROM cloud_export_jobs ORDER BY created_at DESC LIMIT 5"
  );
  const output = [];
  for (const job of jobs.rows) {
    const counts = await pool.query(
      "SELECT status, COUNT(*)::int AS count FROM cloud_export_tasks WHERE job_id=$1 GROUP BY status",
      [job.id]
    );
    output.push({ ...job, counts: Object.fromEntries(counts.rows.map(row => [row.status, Number(row.count)])) });
  }
  res.json({ jobs: output });
});

app.post("/api/cloud-worker/tick", async (_req, res) => {
  if (!requireTelegram(res)) return;
  try {
    const result = await cloudQueueTick();
    res.status(202).json(result);
  } catch (err) {
    console.error("Cloud queue tick failed:", String(err && err.message || "unknown error").slice(0, 160));
    res.status(502).json({ error: "Cloud queue tick failed." });
  }
});

app.post("/api/udrop/upload-telegram-media", async (req, res) => {
  if (!requireTelegram(res)) return;
  const peer = String(req.body.peer || "");
  const messageId = Number(req.body.message);
  const chatName = udropSafeName(req.body.chatName, "Telegram chat");
  const dateFolder = udropSafeName(req.body.dateFolder, "Unknown date");
  if (!peer || !Number.isSafeInteger(messageId) || messageId <= 0) {
    return res.status(400).json({ error: "A valid Telegram chat and message ID are required." });
  }

  try {
    const entity = await resolveDialog(peer);
    if (!entity) return res.status(404).json({ error: "Telegram chat could not be found." });
    const found = await telegramClient.getMessages(entity, { ids: messageId });
    const message = Array.from(found || []).find(item => Number(item.id) === messageId);
    if (!message || !message.media) return res.status(404).json({ error: "Telegram media message was not found." });

    const details = mediaFileDetails(message);
    const auth = await getUdropAuth();
    void auth; // Authorization is verified before creating destination folders.
    const chatFolderId = await ensureUdropFolder(chatName);
    const dateFolderId = await ensureUdropFolder(dateFolder, chatFolderId);
    const uploaded = await streamTelegramFileToUdrop(message, details, dateFolderId);

    res.json({
      uploaded: true,
      chatName,
      dateFolder,
      folderId: dateFolderId,
      name: String(uploaded.name || details.fileName),
      size: Number(uploaded.size || details.size),
      fileId: String(uploaded.file_id || ""),
      shortUrl: String(uploaded.short_url || ""),
      url: String(uploaded.url || ""),
      type: details.type
    });
  } catch (err) {
    console.error("UDrop Telegram media upload failed:", String(err && err.message || "unknown error").slice(0, 180));
    res.status(err.statusCode || 502).json({ error: String(err && err.message || "Could not upload this Telegram media to UDrop.").slice(0, 220) });
  }
});

app.get("/api/login/status", async (_req, res) => {
  if ((!telegramRestoreComplete || !telegramLockAcquired) && pool) {
    try { await recoverRuntime(); } catch {}
  }
  const status = telegramRestoreComplete && telegramLockAcquired ? loginStatus : "restoring";
  res.json({ status, authenticated: status === "logged_in", restoreComplete: telegramRestoreComplete });
});

app.post("/api/login/start", async (req, res) => {
  if (!pool || !lockPool || !databaseReady || !encryptionKeyIsValid() || !credentialsValid()) {
    return res.status(503).json({ error: "Login prerequisites are not ready." });
  }
  if (!telegramLockAcquired) {
    try { await recoverRuntime(); } catch {}
    if (!telegramLockAcquired) {
      return res.status(503).json({ error: "Another backend process currently owns the Telegram session. This instance is waiting; retry shortly." });
    }
  }
  if (loginStatus === "session_restore_failed") {
    return res.status(409).json({ error: "The saved Telegram session needs to be reset before signing in again." });
  }
  if (telegramClient && loginStatus === "logged_in") return res.status(409).json({ error: "A Telegram account is already connected." });
  if (pending) return res.status(409).json({ error: "A login attempt is already in progress." });
  if (Date.now() - lastLoginAttempt < 30000) return res.status(429).json({ error: "Please wait before trying again." });
  const phoneNumber = String(req.body.phoneNumber || "").trim();
  if (!/^\+[1-9]\d{6,14}$/.test(phoneNumber)) return res.status(400).json({ error: "Enter a valid international phone number, including + and country code." });
  lastLoginAttempt = Date.now();

  const client = new TelegramClient(new StringSession(""), Number(process.env.TG_API_ID), process.env.TG_API_HASH, {});
  pending = { client, phoneNumber, codeWaiter: null, passwordWaiter: null, status: "starting" };
  loginStatus = "starting";
  const current = pending;

  res.json({ status: "starting", message: "Login started. Check Telegram for your login code." });

  (async () => {
    try {
      await client.start({
        phoneNumber,
        phoneCode: async () => {
          if (pending !== current) throw new Error("AUTH_USER_CANCEL");
          current.status = "waiting_code";
          loginStatus = "waiting_code";
          current.codeWaiter = createWaiter();
          return current.codeWaiter.promise;
        },
        password: async () => {
          if (pending !== current) throw new Error("AUTH_USER_CANCEL");
          current.status = "waiting_password";
          loginStatus = "waiting_password";
          current.passwordWaiter = createWaiter();
          return current.passwordWaiter.promise;
        },
        onError: async (err) => {
          current.lastError = String(err && (err.errorMessage || err.message) || "Telegram login failed").slice(0, 120);
          return false;
        }
      });
      if (pending !== current) {
        await client.disconnect().catch(() => {});
        return;
      }
      if (!telegramLockAcquired || telegramLockLost) {
        throw new Error("This backend no longer owns the Telegram session lock.");
      }
      await saveSession(client);
      telegramClient = client;
      pending = null;
      loginStatus = "logged_in";
      console.log("Telegram login completed and encrypted session saved");
    } catch (err) {
      if (pending === current) {
        pending = null;
        loginStatus = "login_failed";
        console.error("Telegram login failed:", String(err && (err.errorMessage || err.message) || "unknown error").slice(0, 160));
      }
      await client.disconnect().catch(() => {});
    }
  })();
});

app.post("/api/login/code", (req, res) => {
  if (!pending || loginStatus !== "waiting_code" || !pending.codeWaiter) return res.status(409).json({ error: "The backend is not waiting for a login code." });
  const code = String(req.body.code || "").trim();
  if (!/^\d{4,8}$/.test(code)) return res.status(400).json({ error: "Enter the numeric code from Telegram." });
  const waiter = pending.codeWaiter;
  pending.codeWaiter = null;
  loginStatus = "processing";
  waiter.resolve(code);
  res.json({ status: "processing", message: "Code submitted securely." });
});

app.post("/api/login/password", (req, res) => {
  if (!pending || loginStatus !== "waiting_password" || !pending.passwordWaiter) return res.status(409).json({ error: "The backend is not waiting for a two-step verification password." });
  const password = String(req.body.password || "");
  if (!password || password.length > 256) return res.status(400).json({ error: "Enter your Telegram two-step verification password." });
  const waiter = pending.passwordWaiter;
  pending.passwordWaiter = null;
  loginStatus = "processing";
  waiter.resolve(password);
  res.json({ status: "processing", message: "Password submitted securely." });
});

app.post("/api/login/reset-session", async (_req, res) => {
  if (!telegramLockAcquired) return res.status(503).json({ error: "This backend does not currently own the Telegram session lock. Retry shortly." });
  if (pending) return res.status(409).json({ error: "A Telegram login attempt is in progress. Cancel it before resetting the saved session." });
  if (sessionRestorePromise) await sessionRestorePromise.catch(() => {});
  // This removes only the backend's encrypted Telegram authorization record.
  // It does not delete chats, messages, contacts, or anything on the user's phone.
  if (telegramClient) {
    await telegramClient.disconnect().catch(() => {});
    telegramClient = null;
  }
  await pool.query("DELETE FROM telegram_sessions WHERE id = 1");
  dialogCache.clear();
  loginStatus = "logged_out";
  telegramRestoreComplete = true;
  res.json({ status: "logged_out", sessionCleared: true });
});

app.post("/api/logout", async (_req, res) => {
  if (!telegramLockAcquired) return res.status(503).json({ error: "This backend does not currently own the Telegram session lock." });
  const loginClient = pending && pending.client;
  clearPending(new Error("AUTH_USER_CANCEL"));
  if (loginClient) await loginClient.disconnect().catch(() => {});
  if (telegramClient) await telegramClient.logOut().catch(() => {});
  telegramClient = null;
  await pool.query("DELETE FROM telegram_sessions WHERE id = 1");
  loginStatus = "logged_out";
  res.json({ status: "logged_out" });
});


// Chat API: only text metadata/messages are returned; media is never downloaded.
function displayName(entity) {
  return [entity.firstName, entity.lastName].filter(Boolean).join(" ") || entity.title || entity.username || "Telegram chat";
}
function classify(entity) {
  const cls = entity.className || "";
  if (cls === "Channel") return "channels";
  if (cls === "Chat" || cls === "ChatForbidden") return "groups";
  return "personal";
}
function requireTelegram(res) {
  if (!telegramLockAcquired) {
    res.set("Retry-After", "2");
    res.status(503).json({ error: "This backend instance does not currently own the Telegram session lock. Retry shortly." });
    return false;
  }
  if (!telegramRestoreComplete) {
    res.status(503).json({ error: "Telegram session is still restoring. Wait a few seconds and retry." });
    return false;
  }
  if (!telegramClient || loginStatus !== "logged_in") {
    res.status(409).json({ error: "Telegram is not connected." });
    return false;
  }
  return true;
}

async function resolveDialog(peer) {
  const key = String(peer || "");
  if (!key) return null;
  const cached = dialogCache.get(key);
  if (cached) return cached;

  // Rebuild the in-memory entity cache if this request reaches a fresh
  // backend instance or the cache was cleared by a concurrent dialog refresh.
  const dialogs = await telegramClient.getDialogs({ limit: 200 });
  for (const dialog of Array.from(dialogs || [])) {
    const entity = dialog.entity || dialog;
    if (entity && entity.id !== undefined) {
      const id = String(entity.id);
      dialogCache.set(id, entity);
      if (id === key) return entity;
    }
  }
  return null;
}
app.get("/api/dialogs", async (_req, res) => {
  if (!requireTelegram(res)) return;
  try {
    const dialogs = await telegramClient.getDialogs({ limit: 200 });
    dialogCache.clear();
    const items = Array.from(dialogs || []).map((d) => {
      const entity = d.entity || d;
      const id = String(entity.id);
      dialogCache.set(id, entity);
      return {
        id, title: displayName(entity), username: entity.username || "",
        kind: classify(entity), preview: d.message?.message || (d.message?.media ? "Attachment" : "No messages yet"),
        date: d.date || d.message?.date || 0, unread: d.unreadCount || 0
      };
    });
    res.json({ items });
  } catch (err) {
    res.status(502).json({ error: "Could not load Telegram chats." });
  }
});
app.get("/api/contacts", async (_req, res) => {
  if (!requireTelegram(res)) return;
  try {
    const contacts = await telegramClient.getContacts();
    const items = Array.from(contacts || []).map((entity) => {
      const id = String(entity.id);
      dialogCache.set(id, entity);
      return { id, title: displayName(entity), username: entity.username || "", kind: "personal" };
    });
    res.json({ items });
  } catch {
    res.status(502).json({ error: "Could not load Telegram contacts." });
  }
});
app.get("/api/messages", async (req, res) => {
  if (!requireTelegram(res)) return;
  let entity;
  try { entity = await resolveDialog(req.query.peer); }
  catch { return res.status(502).json({ error: "Could not resolve this Telegram chat." }); }
  if (!entity) return res.status(404).json({ error: "Chat not found in the latest Telegram dialog list. Refresh your chat list." });
  try {
    const messages = await telegramClient.getMessages(entity, { limit: 60 });
    const items = Array.from(messages || []).reverse().map((m) => {
      const doc = m.media && m.media.document;
      const photo = m.media && m.media.photo;
      const attrs = doc && Array.isArray(doc.attributes) ? doc.attributes : [];
      const videoAttr = attrs.find((a) => a.className === "DocumentAttributeVideo");
      const mimeType = doc && doc.mimeType ? String(doc.mimeType) : "";
      let media = null;
      if (photo) media = { type: "image", mimeType: "image/jpeg", size: Number(photo.sizes?.at?.(-1)?.size || 0) };
      else if (doc && (mimeType.startsWith("image/") || mimeType.startsWith("video/") || videoAttr)) {
        media = {
          type: mimeType.startsWith("video/") || videoAttr ? "video" : "image",
          mimeType: mimeType || (videoAttr ? "video/mp4" : "application/octet-stream"),
          size: Number(doc.size || 0),
          fileName: attrs.find((a) => a.fileName)?.fileName || ""
        };
      }
      return {
        id: m.id,
        text: m.message || (media ? "" : m.media ? "Unsupported attachment" : m.action ? "Service message" : ""),
        date: m.date || 0, out: Boolean(m.out), media
      };
    }).filter((m) => m.text || m.media);
    res.json({ items });
  } catch {
    res.status(502).json({ error: "Could not load messages." });
  }
});
app.get("/api/media/catalog", async (req, res) => {
  if (!requireTelegram(res)) return;
  const peer = String(req.query.peer || "");
  const requestedLimit = Number(req.query.limit || 500);
  const limit = Number.isFinite(requestedLimit) ? Math.min(1000, Math.max(1, Math.floor(requestedLimit))) : 500;
  const offsetId = req.query.offsetId === undefined ? 0 : Number(req.query.offsetId);
  const minId = req.query.minId === undefined ? 0 : Number(req.query.minId);
  const from = req.query.from === undefined ? null : Number(req.query.from);
  const to = req.query.to === undefined ? null : Number(req.query.to);
  if (!peer) return res.status(400).json({ error: "A chat is required." });
  if (!Number.isSafeInteger(offsetId) || offsetId < 0 || !Number.isSafeInteger(minId) || minId < 0 || (offsetId && minId)) {
    return res.status(400).json({ error: "The media history cursor is invalid." });
  }
  if ((from !== null && !Number.isFinite(from)) || (to !== null && !Number.isFinite(to))) {
    return res.status(400).json({ error: "Date filters must be Unix timestamps in seconds." });
  }
  if (from !== null && to !== null && from > to) {
    return res.status(400).json({ error: "The start date must be before the end date." });
  }

  let entity;
  try { entity = await resolveDialog(peer); }
  catch { return res.status(502).json({ error: "Could not resolve this Telegram chat." }); }
  if (!entity) return res.status(404).json({ error: "Chat not found. Refresh your chat list." });

  try {
    const items = [];
    let scanned = 0;
    let nextOffsetId = null;
    const iteratorOptions = minId
      ? { limit, minId, reverse: true }
      : { limit, ...(offsetId ? { offsetId } : {}) };
    for await (const message of telegramClient.iterMessages(entity, iteratorOptions)) {
      scanned += 1;
      nextOffsetId = Number(message.id);
      const date = Number(message.date || 0);
      if (from !== null && date < from) continue;
      if (to !== null && date > to) continue;
      if (!message.media) continue;

      const document = message.media.document;
      const photo = message.media.photo;
      const attributes = document && Array.isArray(document.attributes) ? document.attributes : [];
      const videoAttribute = attributes.find((attribute) => attribute.className === "DocumentAttributeVideo");
      const mimeType = document && document.mimeType ? String(document.mimeType).toLowerCase() : "";
      let type = null;
      let size = 0;
      let fileName = "";

      if (photo) {
        type = "image";
        const sizes = Array.isArray(photo.sizes) ? photo.sizes : [];
        size = Number(sizes.at(-1)?.size || 0);
        fileName = "photo-" + String(message.id) + ".jpg";
      } else if (document && (mimeType.startsWith("image/") || mimeType.startsWith("video/") || videoAttribute)) {
        type = mimeType.startsWith("video/") || videoAttribute ? "video" : "image";
        size = Number(document.size || 0);
        const fileAttribute = attributes.find((attribute) => attribute.fileName);
        fileName = String(fileAttribute && fileAttribute.fileName || (type === "video" ? "video-" : "image-") + String(message.id));
      }

      if (!type) continue;
      items.push({
        id: Number(message.id),
        date,
        type,
        mimeType: mimeType || (type === "video" ? "video/mp4" : "image/jpeg"),
        size,
        fileName,
        caption: String(message.message || "")
      });
    }

    res.json({
      peer, chatName: displayName(entity), scanned, limit,
      offsetId, minId, nextOffsetId: scanned >= limit ? nextOffsetId : null,
      hasMore: scanned >= limit, possiblyMore: scanned >= limit,
      count: items.length, items
    });
  } catch (err) {
    console.error("Telegram media catalog failed:", String(err && err.message || "unknown error").slice(0, 160));
    res.status(502).json({ error: "Could not scan media in this chat." });
  }
});

app.get("/api/media", async (req, res) => {
  if (!requireTelegram(res)) return;
  let entity;
  try { entity = await resolveDialog(req.query.peer); }
  catch { return res.status(502).json({ error: "Could not resolve this Telegram chat." }); }
  const messageId = Number(req.query.message);
  if (!entity || !Number.isSafeInteger(messageId) || messageId <= 0) {
    return res.status(400).json({ error: "A valid chat and message are required." });
  }
  try {
    const found = await telegramClient.getMessages(entity, { ids: messageId });
    const message = Array.from(found || []).find((m) => Number(m.id) === messageId);
    if (!message || !message.media) return res.status(404).json({ error: "Media not found." });
    const doc = message.media.document;
    const mime = doc && doc.mimeType ? String(doc.mimeType) : "image/jpeg";
    const safeMime = ["image/jpeg", "image/png", "image/gif", "image/webp", "video/mp4", "video/webm", "video/quicktime"].includes(mime.toLowerCase()) ? mime : "application/octet-stream";
    const attr = doc && Array.isArray(doc.attributes) ? doc.attributes.find((a) => a.fileName) : null;
    const fallbackName = safeMime.startsWith("video/") ? "telegram-video.mp4" : "telegram-image.jpg";
    const name = (String(attr && attr.fileName || fallbackName)
      .normalize("NFKD")
      .replace(/[^\\x20-\\x7E]/g, "_")
      .replace(/[\r\n"\\\\;/:*?<>|]/g, "_")
      .slice(0, 120) || fallbackName);
    const headers = {
      "Content-Type": safeMime,
      "Content-Disposition": 'inline; filename="' + name + '"',
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff"
    };
    const expectedSize = Number(doc && doc.size || 0);
    if (Number.isSafeInteger(expectedSize) && expectedSize > 0) {
      headers["Content-Length"] = String(expectedSize);
    }
    res.set(headers);

    // Stream chunks directly to the browser so large videos are not fully
    // buffered in this Node process before the response begins.
    const mediaStream = Readable.from(telegramClient.iterDownload(message));
    mediaStream.on("error", (streamError) => {
      console.error("Telegram media stream failed:", String(streamError && streamError.message || "unknown error").slice(0, 160));
      if (!res.headersSent) res.status(502).json({ error: "Could not stream this Telegram media." });
      else res.destroy(streamError);
    });
    res.on("close", () => {
      if (!res.writableEnded) mediaStream.destroy();
    });
    mediaStream.pipe(res);
  } catch (err) {
    console.error("Telegram media download failed:", String(err && err.message || "unknown error").slice(0, 160));
    res.status(502).json({ error: "Could not download this Telegram media." });
  }
});

app.post("/api/send", async (req, res) => {
  if (!requireTelegram(res)) return;
  let entity;
  try { entity = await resolveDialog(req.body.peer); }
  catch { return res.status(502).json({ error: "Could not resolve this Telegram chat." }); }
  const message = String(req.body.message || "").trim();
  if (!entity) return res.status(404).json({ error: "Chat not found in the latest Telegram dialog list. Refresh your chat list." });
  if (!message || message.length > 4096) return res.status(400).json({ error: "Message must be between 1 and 4096 characters." });
  try {
    await telegramClient.sendMessage(entity, { message });
    res.json({ sent: true });
  } catch {
    res.status(502).json({ error: "Telegram could not send that message." });
  }
});

app.listen(PORT, "0.0.0.0", async () => {
  console.log(`Mini Telegram Backend listening on port ${PORT}`);
  if (!pool) {
    console.error("DATABASE_URL is not configured; Telegram login is disabled.");
    telegramRestoreComplete = true;
    return;
  }

  try {
    await recoverRuntime();
    console.log("PostgreSQL is ready");
  } catch (err) {
    console.error("Backend startup recovery failed:", String(err && err.message || "unknown error").slice(0, 160));
    // Leave restoreComplete false. The diagnostic and login-status endpoints
    // can retry initialization and session restoration after PostgreSQL recovers.
  }
  console.log("Telegram restore check complete:", telegramRestoreComplete ? loginStatus : "restoring");
});
const telegramConnectionWatchdog = setInterval(() => {
  if (telegramLockAcquired && !telegramLockLost && telegramClient &&
      loginStatus === "logged_in" && telegramClient.connected === false) {
    recoverTelegramConnection().catch((err) => {
      console.error("Telegram connection watchdog failed:", String(err && err.message || "unknown error").slice(0, 140));
    });
  }
}, 15000);
if (typeof telegramConnectionWatchdog.unref === "function") telegramConnectionWatchdog.unref();

process.on("SIGTERM", async () => {
  clearInterval(telegramConnectionWatchdog);
  const loginClient = pending && pending.client;
  clearPending(new Error("Server shutting down"));
  if (loginClient) await loginClient.disconnect().catch(() => {});
  if (telegramClient) await telegramClient.disconnect().catch(() => {});
  telegramClient = null;
  await releaseTelegramLock();
  if (lockPool) await lockPool.end().catch(() => {});
  if (pool) await pool.end().catch(() => {});
  process.exit(0);
});
