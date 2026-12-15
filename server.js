const express = require("express");
const cors = require("cors");
const { TelegramClient } = require("teleproto");
const { StoreSession } = require("teleproto/sessions");

const app = express();
const PORT = Number(process.env.PORT || process.env.SERVER_PORT || 3000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://mini-telegram.hatchable.site";

app.disable("x-powered-by");
app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json({ limit: "32kb" }));

app.get("/", (_req, res) => {
  res.json({
    service: "Mini Telegram Backend",
    status: "online",
    message: "API is running. Telegram login is not enabled yet."
  });
});

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

// Safe startup diagnostic only. Never returns credentials or session data.
app.get("/api/telegram-check", (_req, res) => {
  res.json({
    teleproto: typeof TelegramClient === "function",
    persistentSessions: typeof StoreSession === "function",
    credentialsConfigured: Boolean(process.env.TG_API_ID && process.env.TG_API_HASH),
    loginEnabled: false
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Mini Telegram Backend listening on port ${PORT}`);
});
