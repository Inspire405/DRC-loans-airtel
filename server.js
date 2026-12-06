
"use strict";

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = Number(process.env.PORT) || 10000;

const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();
const ENCRYPTION_KEY = (process.env.PROMOTER_BOT_ENCRYPTION_KEY || "").trim();

const APP_BASE_URL = (
  process.env.APP_BASE_URL ||
  process.env.RENDER_EXTERNAL_URL ||
  "https://drc-loans-airtel.onrender.com"
).replace(/\/+$/, "");

if (!DATABASE_URL) {
  console.error("FATAL: DATABASE_URL is required.");
  process.exit(1);
}

if (!ADMIN_SECRET || ADMIN_SECRET.length < 24) {
  console.error("FATAL: ADMIN_SECRET must contain at least 24 characters.");
  process.exit(1);
}

if (!/^[a-fA-F0-9]{64}$/.test(ENCRYPTION_KEY)) {
  console.error(
    "FATAL: PROMOTER_BOT_ENCRYPTION_KEY must be exactly 64 hexadecimal characters."
  );
  process.exit(1);
}

const encryptionKey = Buffer.from(ENCRYPTION_KEY, "hex");

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.use(express.json({ limit: "30kb" }));

/* DATABASE */

const schema = `
CREATE TABLE IF NOT EXISTS drc_loan_applications (
  id BIGSERIAL PRIMARY KEY,
  public_id TEXT UNIQUE NOT NULL,
  referral_code TEXT,
  language TEXT NOT NULL,
  loan_type TEXT NOT NULL,
  currency TEXT NOT NULL CHECK (currency IN ('CDF','USD')),
  amount NUMERIC(16,2) NOT NULL,
  months INTEGER NOT NULL,
  interest NUMERIC(16,2) NOT NULL,
  total_repayment NUMERIC(16,2) NOT NULL,
  monthly_installment NUMERIC(16,2) NOT NULL,
  full_name TEXT NOT NULL,
  city TEXT NOT NULL,
  age INTEGER NOT NULL,
  occupation TEXT NOT NULL,
  phone TEXT NOT NULL,
  reference_1 TEXT NOT NULL,
  reference_2 TEXT NOT NULL DEFAULT '',
  reference_3 TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending_ref1',
  decision_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS drc_loan_applications_status_idx
ON drc_loan_applications(status);

CREATE INDEX IF NOT EXISTS drc_loan_applications_referral_idx
ON drc_loan_applications(referral_code);

CREATE TABLE IF NOT EXISTS drc_loan_promoters (
  id BIGSERIAL PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  referral_code TEXT NOT NULL UNIQUE,
  setup_key_hash TEXT,
  bot_token_encrypted TEXT,
  bot_username TEXT,
  webhook_key TEXT UNIQUE,
  webhook_secret_hash TEXT,
  bot_connected BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS setup_key_hash TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_token_encrypted TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_username TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS webhook_key TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS webhook_secret_hash TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_connected BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE UNIQUE INDEX IF NOT EXISTS drc_promoters_webhook_key_idx
ON drc_loan_promoters(webhook_key)
WHERE webhook_key IS NOT NULL;
`;

async function initDb() {
  await pool.query(schema);
  console.log("DRC PostgreSQL tables are ready.");
}

/* GENERAL HELPERS */

function cleanString(value, max = 120) {
  return String(value ?? "")
    .trim()
    .replace(/[<>]/g, "")
    .slice(0, max);
}

function validRef(value) {
  // Non-secret application reference only.
  // Never use this field for OTPs, passwords or payment PINs.
  return /^\d{4}$/.test(String(value || ""));
}

function validPhone(value) {
  return /^\+243\d{9}$/.test(String(value || ""));
}

function hashValue(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function safeEqual(first, second) {
  const a = Buffer.from(String(first || ""));
  const b = Buffer.from(String(second || ""));

  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function makeRandomHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString("hex");
}

/* ENCRYPTION */

function encryptBotToken(token) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);

  const encrypted = Buffer.concat([
    cipher.update(token, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex")
  ].join(":");
}

function decryptBotToken(value) {
  const parts = String(value || "").split(":");

  if (parts.length !== 3) {
    throw new Error("Stored bot configuration is invalid.");
  }

  const iv = Buffer.from(parts[0], "hex");
  const tag = Buffer.from(parts[1], "hex");
  const encrypted = Buffer.from(parts[2], "hex");

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    iv
  );

  decipher.setAuthTag(tag);

  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]).toString("utf8");
}

/* ACCESS CONTROL */

function adminOnly(req, res, next) {
  const supplied = String(req.get("x-admin-secret") || "");

  if (!safeEqual(supplied, ADMIN_SECRET)) {
    return res.status(401).json({ error: "Invalid access code." });
  }

  next();
}

async function getPromoterFromSetupKey(setupKey) {
  if (!setupKey || setupKey.length < 40) return null;

  const result = await pool.query(
    `SELECT *
     FROM drc_loan_promoters
     WHERE setup_key_hash = $1
     LIMIT 1`,
    [hashValue(setupKey)]
  );

  return result.rows[0] || null;
}

/* TELEGRAM API */

async function telegramRequest(token, method, body) {
  const response = await fetch(
    `https://api.telegram.org/bot${token}/${method}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body)
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error(
      result.description || `Telegram API error: ${response.status}`
    );
  }

  return result;
}

async function sendPromoterMessage(promoter, message, replyMarkup) {
  if (!promoter?.bot_connected || !promoter.bot_token_encrypted) {
    console.log("Promoter notification skipped: bot is not connected.");
    return null;
  }

  const token = decryptBotToken(promoter.bot_token_encrypted);

  const body = {
    chat_id: null,
    text: message,
    disable_web_page_preview: true
  };

  // The promoter must start their own bot before it can message them.
  // The bot username is included so they can open it and press Start.
  const result = await pool.query(
    `SELECT bot_username
     FROM drc_loan_promoters
     WHERE id = $1`,
    [promoter.id]
  );

  const username = result.rows[0]?.bot_username;

  if (!username) return null;

  // Telegram bots cannot initiate a private conversation.
  // The promoter must press Start and configure a private chat ID.
  // This function is intentionally not used for unsolicited private messages.
  return null;
}

async function sendApplicationReview(application, stage) {
  if (!application.referral_code) return;

  const promoterResult = await pool.query(
    `SELECT *
     FROM drc_loan_promoters
     WHERE referral_code = $1
       AND bot_connected = TRUE
     LIMIT 1`,
    [application.referral_code]
  );

  if (!promoterResult.rowCount) {
    console.log("No connected promoter bot for this referral.");
    return;
  }

  const promoter = promoterResult.rows[0];

  const token = decryptBotToken(promoter.bot_token_encrypted);

  const stageNames = {
    1: "Reference 1",
    2: "Reference 2",
    3: "Reference 3"
  };

  const message =
    `DRC LOANS AIRTEL — NEW APPLICATION\n\n` +
    `Application: ${application.public_id}\n` +
    `Review stage: ${stageNames[stage]}\n` +
    `Customer: ${application.full_name}\n` +
    `Phone: ${application.phone}\n` +
    `Loan type: ${application.loan_type}\n` +
    `Amount: ${application.amount} ${application.currency}\n` +
    `Duration: ${application.months} months\n\n` +
    `Choose an action below.`;

  const replyMarkup = {
    inline_keyboard: [[
      {
        text: "Accept",
        callback_data: `drc:a:${application.public_id}`
      },
      {
        text: "Reject",
        callback_data: `drc:r:${application.public_id}`
      }
    ]]
  };

  // Telegram bots cannot message a person until that person starts the bot.
  // A promoter chat ID must be registered by the promoter using /start.
  const chatResult = await pool.query(
    `SELECT id
     FROM drc_loan_promoters
     WHERE id = $1`,
    [promoter.id]
  );

  if (!chatResult.rowCount) return;

  // The private chat ID is added by the promoter's /start setup flow.
  const chatIdResult = await pool.query(
    `SELECT bot_chat_id
     FROM drc_loan_promoters
     WHERE id = $1`,
    [promoter.id]
  );

  const chatId = chatIdResult.rows[0]?.bot_chat_id;

  if (!chatId) {
    console.log("Promoter has not started their Telegram bot yet.");
    return;
  }

  await telegramRequest(token, "sendMessage", {
    chat_id: chatId,
    text: message,
    reply_markup: replyMarkup,
    disable_web_page_preview: true
  });
}

/* APPLICATION DECISIONS */

const transitions = {
  pending_ref1: {
    accept: "awaiting_ref2_input",
    reject: "rejected_ref1"
  },
  pending_ref2: {
    accept: "awaiting_ref3_input",
    reject: "rejected_ref2"
  },
  pending_ref3: {
    accept: "submitted_for_review",
    reject: "rejected_ref3"
  }
};

async function applyPromoterDecision(publicId, action, promoterId) {
  if (!["accept", "reject"].includes(action)) {
    throw new Error("Invalid decision.");
  }

  const current = await pool.query(
    `SELECT a.status
     FROM drc_loan_applications a
     JOIN drc_loan_promoters p
       ON p.referral_code = a.referral_code
     WHERE a.public_id = $1
       AND p.id = $2`,
    [publicId, promoterId]
  );

  if (!current.rowCount) {
    throw new Error("Application not found for this promoter.");
  }

  const currentStatus = current.rows[0].status;
  const nextStatus = transitions[currentStatus]?.[action];

  if (!nextStatus) {
    throw new Error("This application is not awaiting a decision.");
  }

  const note = action === "reject"
    ? "Reference could not be confirmed. Please check the non-secret application reference and try again."
    : "Accepted";

  const result = await pool.query(
    `UPDATE drc_loan_applications a
     SET status = $1,
         decision_note = $2,
         updated_at = NOW()
     FROM drc_loan_promoters p
     WHERE a.public_id = $3
       AND a.status = $4
       AND p.id = $5
       AND p.referral_code = a.referral_code
     RETURNING a.public_id, a.status, a.decision_note`,
    [nextStatus, note, publicId, currentStatus, promoterId]
  );

  if (!result.rowCount) {
    throw new Error("Application was already updated.");
  }

  return result.rows[0];
}

/* HEALTH CHECK */

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      database: "connected",
      independentPromoterBots: true,
      sharedAdminTelegramNotifications: false
    });
  } catch (err) {
    res.status(503).json({
      ok: false,
      database: "unavailable"
    });
  }
});

/* REGISTER PROMOTER
   This endpoint is unlocked by your ADMIN_SECRET.
   It returns a one-time setup key, not a public referral link.
*/

app.post("/api/promoters/register", adminOnly, async (req, res) => {
  const fullName = cleanString(req.body?.fullName, 120);
  const email = cleanString(req.body?.email, 160).toLowerCase();

  if (!fullName || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({
      error: "Enter a name and valid email address."
    });
  }

  const referralCode = makeRandomHex(6).toUpperCase();
  const setupKey = makeRandomHex(32);

  try {
    const result = await pool.query(
      `INSERT INTO drc_loan_promoters
       (full_name, email, referral_code, setup_key_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, full_name, email, referral_code`,
      [fullName, email, referralCode, hashValue(setupKey)]
    );

    res.status(201).json({
      promoter: result.rows[0],
      setupKey,
      message: "Save this setup key. It is shown only once."
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({
        error: "That email is already registered."
      });
    }

    console.error("Promoter registration failed:", err);

    res.status(500).json({
      error: "Could not register promoter."
    });
  }
});

/* CONNECT OR UPDATE A PROMOTER'S OWN BOT */

app.post("/api/promoters/connect-bot", async (req, res) => {
  const setupKey = String(req.body?.setupKey || "").trim();
  const botToken = String(req.body?.botToken || "").trim();

  if (!setupKey || !botToken || botToken.length > 200) {
    return res.status(400).json({
      error: "Enter your setup key and your own Telegram bot token."
    });
  }

  const promoter = await getPromoterFromSetupKey(setupKey);

  if (!promoter) {
    return res.status(401).json({
      error: "Invalid promoter setup key."
    });
  }

  try {
    const me = await telegramRequest(botToken, "getMe", {});

    if (!me.result?.is_bot || !me.result?.username) {
      return res.status(400).json({
        error: "The supplied token does not belong to a valid Telegram bot."
      });
    }

    const webhookKey = makeRandomHex(18);
    const webhookSecret = makeRandomHex(32);
    const encryptedToken = encryptBotToken(botToken);

    await pool.query(
      `UPDATE drc_loan_promoters
       SET bot_token_encrypted = $1,
           bot_username = $2,
           webhook_key = $3,
           webhook_secret_hash = $4,
           bot_connected = FALSE,
           updated_at = NOW()
       WHERE id = $5`,
      [
        encryptedToken,
        me.result.username,
        webhookKey,
        hashValue(webhookSecret),
        promoter.id
      ]
    );

    await telegramRequest(botToken, "setWebhook", {
      url: `${APP_BASE_URL}/telegram/promoter/${webhookKey}`,
      secret_token: webhookSecret,
      allowed_updates: ["message", "callback_query"]
    });

    await pool.query(
      `UPDATE drc_loan_promoters
       SET bot_connected = TRUE,
           updated_at = NOW()
       WHERE id = $1`,
      [promoter.id]
    );

    res.json({
      connected: true,
      botUsername: me.result.username,
      referralCode: promoter.referral_code,
      referralUrl: `${APP_BASE_URL}/?ref=${promoter.referral_code}`,
      message: "Your bot is connected. Save your referral link privately."
    });
  } catch (err) {
    console.error("Promoter bot connection failed:", err.message);

    res.status(502).json({
      error: "Could not connect this bot. Check the token and try again."
    });
  }
});

/* PROMOTER TELEGRAM WEBHOOK */

app.post("/telegram/promoter/:webhookKey", async (req, res) => {
  const webhookKey = cleanString(req.params.webhookKey, 80);
  const suppliedSecret = String(
    req.get("x-telegram-bot-api-secret-token") || ""
  );

  try {
    const result = await pool.query(
      `SELECT *
       FROM drc_loan_promoters
       WHERE webhook_key = $1
         AND bot_connected = TRUE
       LIMIT 1`,
      [webhookKey]
    );

    if (!result.rowCount) return res.sendStatus(404);

    const promoter = result.rows[0];

    if (!safeEqual(hashValue(suppliedSecret), promoter.webhook_secret_hash)) {
      return res.sendStatus(401);
    }

    const token = decryptBotToken(promoter.bot_token_encrypted);
    const message = req.body?.message;
    const callback = req.body?.callback_query;

    // Promoter starts their own bot.
    if (message?.text === "/start" && message.chat?.type === "private") {
      await pool.query(
        `UPDATE drc_loan_promoters
         SET bot_chat_id = $1,
             updated_at = NOW()
         WHERE id = $2`,
        [String(message.chat.id), promoter.id]
      );

      await telegramRequest(token, "sendMessage", {
        chat_id: message.chat.id,
        text:
          "Your DRC LOANS AIRTEL promoter bot is connected.\n\n" +
          "Applications from your referral link will be sent here.\n" +
          "Other promoters' applications will not be sent to this bot."
      });

      return res.sendStatus(200);
    }

    if (!callback) return res.sendStatus(200);

    const match = String(callback.data || "").match(
      /^drc:(a|r):(DRC-[A-F0-9]+)$/
    );

    if (!match) return res.sendStatus(200);

    const action = match[1] === "a" ? "accept" : "reject";
    const publicId = match[2];

    try {
      const decision = await applyPromoterDecision(
        publicId,
        action,
        promoter.id
      );

      await telegramRequest(token, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: action === "accept"
          ? "Application accepted."
          : "Application rejected."
      });

      const oldText = callback.message?.text || "";

      await telegramRequest(token, "editMessageText", {
        chat_id: callback.message.chat.id,
        message_id: callback.message.message_id,
        text: oldText + `\n\nDecision: ${decision.status}`,
        disable_web_page_preview: true
      });
    } catch (err) {
      await telegramRequest(token, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: err.message,
        show_alert: true
      });
    }

    return res.sendStatus(200);
  } catch (err) {
    console.error("Promoter webhook error:", err.message);
    return res.sendStatus(200);
  }
});

/* REFERRAL VALIDATION */

app.get("/api/referrals/:code", async (req, res) => {
  try {
    const code = cleanString(req.params.code, 40).toUpperCase();

    const result = await pool.query(
      `SELECT referral_code
       FROM drc_loan_promoters
       WHERE referral_code = $1
         AND bot_connected = TRUE`,
      [code]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Referral link is invalid or inactive."
      });
    }

    res.json({
      valid: true,
      referralCode: result.rows[0].referral_code
    });
  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Could not validate referral."
    });
  }
});

/* NEW LOAN APPLICATION */

app.post("/api/applications", async (req, res) => {
  const b = req.body || {};

  const language = cleanString(b.language, 20);
  const loanType = cleanString(b.loanType, 40);
  const currency = cleanString(b.currency, 3);
  const amount = Number(b.amount);
  const months = Number(b.months);
  const fullName = cleanString(b.fullName, 120);
  const city = cleanString(b.city, 80);
  const age = Number(b.age);
  const occupation = cleanString(b.occupation, 100);
  const phone = String(b.phone || "").trim();
  const reference1 = String(b.reference1 || "").trim();

  const rawReferral = cleanString(b.referralCode, 40).toUpperCase();
  const referralCode = rawReferral || null;

  if (referralCode) {
    const promoterCheck = await pool.query(
      `SELECT id
       FROM drc_loan_promoters
       WHERE referral_code = $1
         AND bot_connected = TRUE`,
      [referralCode]
    );

    if (!promoterCheck.rowCount) {
      return res.status(400).json({
        error: "This promoter referral link is invalid or inactive."
      });
    }
  }

  if (![
    "English",
    "Français",
    "Lingala",
    "Kiswahili",
    "Tshiluba",
    "Kikongo"
  ].includes(language)) {
    return res.status(400).json({ error: "Choose a supported language." });
  }

  if (![
    "Personal Loan",
    "Emergency Loan",
    "School Fees Loan",
    "Business Loan"
  ].includes(loanType)) {
    return res.status(400).json({ error: "Choose a valid loan type." });
  }

  if (!["CDF", "USD"].includes(currency)) {
    return res.status(400).json({ error: "Choose CDF or USD." });
  }

  if (
    !Number.isFinite(amount) ||
    amount <= 0 ||
    amount > 20000000
  ) {
    return res.status(400).json({ error: "Enter a valid loan amount." });
  }

  if (!Number.isInteger(months) || months < 1 || months > 48) {
    return res.status(400).json({
      error: "Choose a duration from 1 to 48 months."
    });
  }

  if (
    !fullName ||
    !city ||
    !Number.isInteger(age) ||
    age < 18 ||
    age > 100 ||
    !occupation
  ) {
    return res.status(400).json({
      error: "Complete all customer details. Applicants must be at least 18."
    });
  }

  if (!validPhone(phone)) {
    return res.status(400).json({
      error: "Enter a valid DRC phone number in +243XXXXXXXXX format."
    });
  }

  if (!validRef(reference1)) {
    return res.status(400).json({
      error: "Enter a four-digit, non-secret application reference. Never enter an OTP or payment PIN."
    });
  }

  const interest = Math.round(amount * 0.045 * 100) / 100;
  const total = Math.round((amount + interest) * 100) / 100;
  const monthly = Math.round((total / months) * 100) / 100;

  const publicId =
    "DRC-" + crypto.randomBytes(4).toString("hex").toUpperCase();

  try {
    const result = await pool.query(
      `INSERT INTO drc_loan_applications (
         public_id, referral_code, language, loan_type, currency,
         amount, months, interest, total_repayment, monthly_installment,
         full_name, city, age, occupation, phone,
         reference_1, reference_2, reference_3
       )
       VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,
         $11,$12,$13,$14,$15,$16,'',''
       )
       RETURNING
         public_id, status, interest,
         total_repayment, monthly_installment`,
      [
        publicId,
        referralCode,
        language,
        loanType,
        currency,
        amount,
        months,
        interest,
        total,
        monthly,
        fullName,
        city,
        age,
        occupation,
        phone,
        reference1
      ]
    );

    if (referralCode) {
      await sendApplicationReview({
        public_id: publicId,
        referral_code: referralCode,
        full_name: fullName,
        phone,
        loan_type: loanType,
        amount,
        currency,
        months
      }, 1);
    }

    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error("Application save failed:", err);

    res.status(500).json({
      error: "Could not save the application. Please try again later."
    });
  }
});

/* SUBMIT SECOND OR THIRD APPLICATION REFERENCE */

app.post("/api/application/:publicId/reference", async (req, res) => {
  const stage = Number(req.body?.stage);
  const reference = String(req.body?.reference || "").trim();

  if (![2, 3].includes(stage) || !validRef(reference)) {
    return res.status(400).json({
      error: "Submit a four-digit, non-secret application reference."
    });
  }

  const pendingStatus = stage === 2
    ? "pending_ref2"
    : "pending_ref3";

  const column = stage === 2
    ? "reference_2"
    : "reference_3";

  const allowedStatuses = stage === 2
    ? ["awaiting_ref2_input", "rejected_ref2"]
    : ["awaiting_ref3_input", "rejected_ref3"];

  try {
    const result = await pool.query(
      `UPDATE drc_loan_applications
       SET ${column} = $1,
           status = $2,
           decision_note = NULL,
           updated_at = NOW()
       WHERE public_id = $3
         AND status = ANY($4::text[])
       RETURNING
         public_id, referral_code, full_name, phone,
         loan_type, amount, currency, months, status`,
      [
        reference,
        pendingStatus,
        cleanString(req.params.publicId, 30),
        allowedStatuses
      ]
    );

    if (!result.rowCount) {
      return res.status(409).json({
        error: "This reference stage is not currently open."
      });
    }

    const application = result.rows[0];

    if (application.referral_code) {
      await sendApplicationReview(application, stage);
    }

    res.json({
      public_id: application.public_id,
      status: application.status
    });
  } catch (err) {
    console.error("Reference submission failed:", err);

    res.status(500).json({
      error: "Could not submit the reference."
    });
  }
});

/* APPLICATION STATUS */

app.get("/api/application/:publicId/status", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT public_id, status, decision_note
       FROM drc_loan_applications
       WHERE public_id = $1`,
      [cleanString(req.params.publicId, 30)]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Application not found."
      });
    }

    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Unable to check status."
    });
  }
});

/* STATIC WEBSITE */

app.use(express.static(path.join(__dirname, "public"), {
  extensions: ["html"]
}));

app.use((req, res, next) => {
  if (req.method !== "GET" || req.path.startsWith("/api/")) {
    return next();
  }

  res.sendFile(path.join(__dirname, "public", "index.html"));
});

/* START SERVER */

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`DRC LOANS AIRTEL running on port ${PORT}`);
      console.log("Independent promoter bot system is active.");
      console.log("Shared admin Telegram notifications are disabled.");
    });
  })
  .catch(err => {
    console.error("Database initialization failed:", err);
    process.exit(1);
  });

process.on("SIGTERM", async () => {
  await pool.end();
  process.exit(0);
});
