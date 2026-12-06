
"use strict";

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = Number(process.env.PORT) || 10000;

const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();
const ENCRYPTION_KEY_HEX =
  (process.env.PROMOTER_BOT_ENCRYPTION_KEY || "").trim();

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

if (!/^[a-fA-F0-9]{64}$/.test(ENCRYPTION_KEY_HEX)) {
  console.error(
    "FATAL: PROMOTER_BOT_ENCRYPTION_KEY must be exactly 64 hexadecimal characters."
  );
  process.exit(1);
}

const ENCRYPTION_KEY = Buffer.from(ENCRYPTION_KEY_HEX, "hex");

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
CREATE TABLE IF NOT EXISTS drc_loan_promoters (
  id BIGSERIAL PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  referral_code TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_token_encrypted TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS chat_id TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS webhook_path TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_username TEXT;

ALTER TABLE drc_loan_promoters
ADD COLUMN IF NOT EXISTS bot_configured BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE drc_loan_applications
ADD COLUMN IF NOT EXISTS promoter_id BIGINT
REFERENCES drc_loan_promoters(id);

CREATE UNIQUE INDEX IF NOT EXISTS drc_promoter_webhook_path_idx
ON drc_loan_promoters(webhook_path)
WHERE webhook_path IS NOT NULL;

CREATE INDEX IF NOT EXISTS drc_loan_applications_status_idx
ON drc_loan_applications(status);

CREATE INDEX IF NOT EXISTS drc_loan_applications_referral_idx
ON drc_loan_applications(referral_code);

CREATE INDEX IF NOT EXISTS drc_loan_applications_promoter_idx
ON drc_loan_applications(promoter_id);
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
  // Application tracking references only.
  // Never collect OTPs, passwords or mobile-money PINs.
  return /^\d{4}$/.test(String(value || ""));
}

function validPhone(value) {
  return /^\+243\d{9}$/.test(String(value || ""));
}

function sameSecret(supplied, expected) {
  const a = Buffer.from(String(supplied || ""));
  const b = Buffer.from(String(expected || ""));

  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function validAdminSecret(req) {
  return sameSecret(req.body?.secretCode, ADMIN_SECRET);
}

/* BOT TOKEN ENCRYPTION */

function encryptBotToken(token) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    ENCRYPTION_KEY,
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(token, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex")
  ].join(".");
}

function decryptBotToken(value) {
  const parts = String(value || "").split(".");

  if (parts.length !== 3) {
    throw new Error("Stored promoter bot configuration is invalid.");
  }

  const [ivHex, tagHex, encryptedHex] = parts;

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    ENCRYPTION_KEY,
    Buffer.from(ivHex, "hex")
  );

  decipher.setAuthTag(Buffer.from(tagHex, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(encryptedHex, "hex")),
    decipher.final()
  ]).toString("utf8");
}

/* TELEGRAM */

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

  return result.result;
}

function webhookTelegramSecret(webhookPath) {
  return crypto
    .createHmac("sha256", ENCRYPTION_KEY)
    .update("DRC-PROMOTER-WEBHOOK:" + webhookPath)
    .digest("hex");
}

async function promoterTelegram(promoter, method, body) {
  if (!promoter?.bot_token_encrypted) {
    throw new Error("This promoter has no configured Telegram bot.");
  }

  const token = decryptBotToken(promoter.bot_token_encrypted);

  return telegramRequest(token, method, body);
}

async function sendPromoterMessage(promoter, message, replyMarkup) {
  if (!promoter?.bot_configured || !promoter.chat_id) {
    console.log("Promoter notification skipped: bot not configured.");
    return null;
  }

  const body = {
    chat_id: promoter.chat_id,
    text: message,
    disable_web_page_preview: true
  };

  if (replyMarkup) {
    body.reply_markup = replyMarkup;
  }

  try {
    return await promoterTelegram(promoter, "sendMessage", body);
  } catch (err) {
    console.error(
      `Promoter Telegram notification failed for promoter ${promoter.id}:`,
      err.message
    );
    return null;
  }
}

async function sendReviewMessage(application, stage) {
  if (!application.promoter_id) {
    console.log("No promoter assigned to application:", application.public_id);
    return null;
  }

  const promoterResult = await pool.query(
    `SELECT *
     FROM drc_loan_promoters
     WHERE id = $1
       AND bot_configured = TRUE`,
    [application.promoter_id]
  );

  if (!promoterResult.rowCount) {
    console.log("Promoter bot is not configured:", application.promoter_id);
    return null;
  }

  const promoter = promoterResult.rows[0];

  const stageNames = {
    1: "Reference 1",
    2: "Reference 2",
    3: "Reference 3"
  };

  const message =
    `DRC LOANS AIRTEL — APPLICATION REVIEW\n\n` +
    `Application: ${application.public_id}\n` +
    `Stage: ${stageNames[stage]}\n` +
    `Customer: ${application.full_name}\n` +
    `Phone: ${application.phone}\n` +
    `Loan type: ${application.loan_type}\n` +
    `Amount: ${application.amount} ${application.currency}\n` +
    `Duration: ${application.months} months\n\n` +
    `Review this application using the buttons below.`;

  const replyMarkup = {
    inline_keyboard: [[
      {
        text: "Accept",
        callback_data: `drc:accept:${application.public_id}`
      },
      {
        text: "Reject",
        callback_data: `drc:reject:${application.public_id}`
      }
    ]]
  };

  return sendPromoterMessage(promoter, message, replyMarkup);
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

async function applyDecision(publicId, action, promoterId) {
  if (!["accept", "reject"].includes(action)) {
    throw new Error("Invalid decision.");
  }

  const current = await pool.query(
    `SELECT status
     FROM drc_loan_applications
     WHERE public_id = $1
       AND promoter_id = $2`,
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

  const defaultNote = action === "reject"
    ? "Reference could not be confirmed. Please check the non-secret application reference and try again."
    : "Accepted";

  const result = await pool.query(
    `UPDATE drc_loan_applications
     SET status = $1,
         decision_note = $2,
         updated_at = NOW()
     WHERE public_id = $3
       AND promoter_id = $4
       AND status = $5
     RETURNING public_id, status, decision_note`,
    [
      nextStatus,
      defaultNote,
      publicId,
      promoterId,
      currentStatus
    ]
  );

  if (!result.rowCount) {
    throw new Error("The application was already updated.");
  }

  return result.rows[0];
}

/* HEALTH CHECK */

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");

    const result = await pool.query(
      `SELECT COUNT(*)::int AS configured_promoters
       FROM drc_loan_promoters
       WHERE bot_configured = TRUE`
    );

    res.json({
      ok: true,
      database: "connected",
      promoterBotsConfigured: result.rows[0].configured_promoters,
      notificationMode: "Independent promoter bots"
    });
  } catch (err) {
    res.status(503).json({
      ok: false,
      database: "unavailable"
    });
  }
});

/* PROMOTER REGISTRATION AND BOT CONFIGURATION */

app.post("/api/promoters/register", async (req, res) => {
  if (!validAdminSecret(req)) {
    return res.status(401).json({
      error: "Invalid secret code."
    });
  }

  const fullName = cleanString(req.body?.fullName, 120);
  const email = cleanString(req.body?.email, 160).toLowerCase();
  const botToken = String(req.body?.botToken || "").trim();
  const chatId = String(req.body?.chatId || "").trim();

  if (!fullName || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({
      error: "Enter the promoter's name and a valid email address."
    });
  }

  if (!/^\d+:[A-Za-z0-9_-]{20,}$/.test(botToken)) {
    return res.status(400).json({
      error: "Enter a valid Telegram bot token."
    });
  }

  if (!/^-?\d+$/.test(chatId)) {
    return res.status(400).json({
      error: "Enter the Telegram chat ID. The promoter must start their bot first."
    });
  }

  let botInfo;

  try {
    botInfo = await telegramRequest(botToken, "getMe", {});
    await telegramRequest(botToken, "getChat", { chat_id: chatId });
  } catch (err) {
    return res.status(400).json({
      error:
        "Telegram bot verification failed. Check the bot token and chat ID, and make sure the promoter has started the bot. Details: " +
        err.message
    });
  }

  const referralCode = crypto
    .randomBytes(6)
    .toString("hex")
    .toUpperCase();

  const webhookPath = crypto.randomBytes(24).toString("hex");
  const encryptedToken = encryptBotToken(botToken);

  let promoter;

  try {
    const result = await pool.query(
      `INSERT INTO drc_loan_promoters
       (
         full_name,
         email,
         referral_code,
         bot_token_encrypted,
         chat_id,
         webhook_path,
         bot_username,
         bot_configured
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,TRUE)
       RETURNING id, full_name, email, referral_code, webhook_path`,
      [
        fullName,
        email,
        referralCode,
        encryptedToken,
        chatId,
        webhookPath,
        botInfo.username || ""
      ]
    );

    promoter = result.rows[0];

    const webhookSecret = webhookTelegramSecret(webhookPath);

    await telegramRequest(botToken, "setWebhook", {
      url: `${APP_BASE_URL}/telegram/promoter/${webhookPath}`,
      secret_token: webhookSecret,
      allowed_updates: ["callback_query"]
    });

    await telegramRequest(botToken, "sendMessage", {
      chat_id: chatId,
      text:
        "Your DRC LOANS AIRTEL promoter bot is connected successfully. " +
        "Applications using your personal referral link will be sent to this bot."
    });

    res.status(201).json({
      success: true,
      full_name: promoter.full_name,
      email: promoter.email,
      referral_code: promoter.referral_code,
      referralUrl: `${APP_BASE_URL}/?ref=${promoter.referral_code}`,
      bot_username: botInfo.username || ""
    });

  } catch (err) {
    console.error("Promoter registration/configuration failed:", err.message);

    if (promoter?.id) {
      await pool.query(
        `DELETE FROM drc_loan_promoters WHERE id = $1`,
        [promoter.id]
      ).catch(() => {});
    }

    if (err.code === "23505") {
      return res.status(409).json({
        error: "That email is already registered as a promoter."
      });
    }

    res.status(500).json({
      error: "Could not complete promoter registration: " + err.message
    });
  }
});

/* REFERRAL VALIDATION */

app.get("/api/referrals/:code", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT referral_code
       FROM drc_loan_promoters
       WHERE referral_code = $1
         AND bot_configured = TRUE`,
      [cleanString(req.params.code, 40).toUpperCase()]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Referral link is invalid or its promoter bot is not configured."
      });
    }

    res.json({
      valid: true,
      referralCode: result.rows[0].referral_code
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Could not validate referral." });
  }
});

/* INDEPENDENT PROMOTER TELEGRAM WEBHOOK */

app.post("/telegram/promoter/:webhookPath", async (req, res) => {
  const webhookPath = cleanString(req.params.webhookPath, 100);

  try {
    const result = await pool.query(
      `SELECT *
       FROM drc_loan_promoters
       WHERE webhook_path = $1
         AND bot_configured = TRUE`,
      [webhookPath]
    );

    if (!result.rowCount) {
      return res.sendStatus(404);
    }

    const promoter = result.rows[0];

    const suppliedSecret = String(
      req.get("x-telegram-bot-api-secret-token") || ""
    );

    const expectedSecret = webhookTelegramSecret(webhookPath);

    if (!sameSecret(suppliedSecret, expectedSecret)) {
      return res.sendStatus(401);
    }

    const callback = req.body?.callback_query;

    if (!callback) {
      return res.sendStatus(200);
    }

    const callbackChatId = String(
      callback.message?.chat?.id ?? ""
    );

    if (callbackChatId !== String(promoter.chat_id)) {
      try {
        await promoterTelegram(promoter, "answerCallbackQuery", {
          callback_query_id: callback.id,
          text: "This bot is not authorized for this chat.",
          show_alert: true
        });
      } catch (err) {
        console.error(err.message);
      }

      return res.sendStatus(200);
    }

    const match = String(callback.data || "").match(
      /^drc:(accept|reject):(DRC-[A-F0-9]+)$/
    );

    if (!match) {
      return res.sendStatus(200);
    }

    const action = match[1];
    const publicId = match[2];

    try {
      const decision = await applyDecision(
        publicId,
        action,
        promoter.id
      );

      await promoterTelegram(promoter, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: action === "accept"
          ? "Application accepted."
          : "Application rejected."
      });

      const oldText = callback.message?.text || "";

      await promoterTelegram(promoter, "editMessageText", {
        chat_id: promoter.chat_id,
        message_id: callback.message.message_id,
        text: oldText + `\n\nDecision: ${decision.status}`,
        disable_web_page_preview: true
      });

    } catch (err) {
      console.error("Promoter decision failed:", err.message);

      try {
        await promoterTelegram(promoter, "answerCallbackQuery", {
          callback_query_id: callback.id,
          text: err.message,
          show_alert: true
        });
      } catch (callbackErr) {
        console.error(callbackErr.message);
      }
    }

    return res.sendStatus(200);

  } catch (err) {
    console.error("Promoter webhook error:", err.message);
    return res.sendStatus(500);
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
  const referralCode = cleanString(b.referralCode, 40).toUpperCase();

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

  if (!Number.isFinite(amount) || amount <= 0 || amount > 20000000) {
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
      error: "Enter a four-digit non-secret application reference. Never enter an OTP or mobile-money PIN."
    });
  }

  if (!referralCode) {
    return res.status(400).json({
      error: "Open the website using a valid promoter referral link before applying."
    });
  }

  try {
    const promoterResult = await pool.query(
      `SELECT id
       FROM drc_loan_promoters
       WHERE referral_code = $1
         AND bot_configured = TRUE`,
      [referralCode]
    );

    if (!promoterResult.rowCount) {
      return res.status(400).json({
        error: "This promoter referral link is invalid or inactive."
      });
    }

    const promoterId = promoterResult.rows[0].id;

    const interest = Math.round(amount * 0.045 * 100) / 100;
    const total = Math.round((amount + interest) * 100) / 100;
    const monthly = Math.round((total / months) * 100) / 100;

    const publicId =
      "DRC-" + crypto.randomBytes(4).toString("hex").toUpperCase();

    const result = await pool.query(
      `INSERT INTO drc_loan_applications
       (
         public_id,
         promoter_id,
         referral_code,
         language,
         loan_type,
         currency,
         amount,
         months,
         interest,
         total_repayment,
         monthly_installment,
         full_name,
         city,
         age,
         occupation,
         phone,
         reference_1,
         reference_2,
         reference_3
       )
       VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,
         $11,$12,$13,$14,$15,$16,$17,$18,$19
       )
       RETURNING
         public_id,
         status,
         interest,
         total_repayment,
         monthly_installment`,
      [
        publicId,
        promoterId,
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
        reference1,
        "",
        ""
      ]
    );

    await sendReviewMessage({
      public_id: publicId,
      promoter_id: promoterId,
      full_name: fullName,
      phone,
      loan_type: loanType,
      amount,
      currency,
      months
    }, 1);

    res.status(201).json(result.rows[0]);

  } catch (err) {
    console.error("Application save failed:", err);

    res.status(500).json({
      error: "Could not save the application. Please try again later."
    });
  }
});

/* SUBMIT SECOND OR THIRD REFERENCE */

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
         public_id,
         promoter_id,
         full_name,
         phone,
         loan_type,
         amount,
         currency,
         months,
         status`,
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

    await sendReviewMessage(application, stage);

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

/* ADMIN APPLICATION LIST
   This endpoint does not send Telegram notifications. */

function adminOnly(req, res, next) {
  const supplied = String(req.get("x-admin-secret") || "");

  if (!sameSecret(supplied, ADMIN_SECRET)) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  next();
}

app.get("/api/admin/applications", adminOnly, async (req, res) => {
  const status = cleanString(req.query.status, 30);

  try {
    const result = await pool.query(
      `SELECT
         public_id,
         referral_code,
         loan_type,
         currency,
         amount,
         months,
         interest,
         total_repayment,
         monthly_installment,
         full_name,
         city,
         age,
         occupation,
         phone,
         status,
         created_at
       FROM drc_loan_applications
       WHERE ($1 = '' OR status = $1)
       ORDER BY created_at DESC
       LIMIT 200`,
      [status]
    );

    res.json(result.rows);

  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Unable to load applications."
    });
  }
});

/* WEBSITE FILES */

app.use(express.static(path.join(__dirname, "public"), {
  extensions: ["html"]
}));

app.use((req, res, next) => {
  if (req.method !== "GET" || req.path.startsWith("/api/") ||
      req.path.startsWith("/telegram/")) {
    return next();
  }

  res.sendFile(path.join(__dirname, "public", "index.html"));
});

/* START SERVER */

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`DRC LOANS AIRTEL running on port ${PORT}`);
      console.log("Independent promoter Telegram bots are enabled.");
      console.log("Admin Telegram notifications are disabled.");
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
