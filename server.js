
"use strict";

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = Number(process.env.PORT) || 10000;

const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();

const APP_BASE_URL = (
  process.env.APP_BASE_URL ||
  process.env.RENDER_EXTERNAL_URL ||
  "https://drc-loans-airtel.onrender.com"
).replace(/\/+$/, "");

const BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const ADMIN_CHAT_ID = (process.env.TELEGRAM_CHAT_ID || "").trim();

if (!DATABASE_URL) {
  console.error("FATAL: DATABASE_URL is required.");
  process.exit(1);
}

if (!ADMIN_SECRET || ADMIN_SECRET.length < 24) {
  console.error("FATAL: ADMIN_SECRET must contain at least 24 characters.");
  process.exit(1);
}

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
  reference_2 TEXT NOT NULL,
  reference_3 TEXT NOT NULL,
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
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`;

async function initDb() {
  await pool.query(schema);
  console.log("PostgreSQL tables are ready.");
}

function cleanString(value, max = 120) {
  return String(value ?? "")
    .trim()
    .replace(/[<>]/g, "")
    .slice(0, max);
}

function validRef(value) {
  // These are non-secret application tracking references only.
  // Never collect OTPs, passwords, or mobile-money PINs.
  return /^\d{4}$/.test(String(value || ""));
}

function validPhone(value) {
  return /^\+243\d{9}$/.test(String(value || ""));
}

function adminOnly(req, res, next) {
  const supplied = String(req.get("x-admin-secret") || "");
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_SECRET);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  next();
}

/* TELEGRAM HELPERS */

const TELEGRAM_WEBHOOK_SECRET = crypto
  .createHash("sha256")
  .update(ADMIN_SECRET)
  .digest("hex");

async function telegramRequest(method, body) {
  if (!BOT_TOKEN) {
    throw new Error("Telegram bot token is not configured.");
  }

  const response = await fetch(
    `https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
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

async function sendTelegramMessage(text, replyMarkup) {
  if (!BOT_TOKEN || !ADMIN_CHAT_ID) {
    console.log("Telegram notification skipped: configuration missing.");
    return null;
  }

  try {
    const body = {
      chat_id: ADMIN_CHAT_ID,
      text,
      disable_web_page_preview: true
    };

    if (replyMarkup) {
      body.reply_markup = replyMarkup;
    }

    const result = await telegramRequest("sendMessage", body);
    return result.result;
  } catch (err) {
    console.error("Telegram message failed:", err.message);
    return null;
  }
}

async function sendReviewMessage(application, stage) {
  const stageNames = {
    1: "Reference 1",
    2: "Reference 2",
    3: "Reference 3"
  };

  const message =
    `DRC LOANS AIRTEL — REVIEW REQUIRED\n\n` +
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
        callback_data: `drc:accept:${application.public_id}`
      },
      {
        text: "Reject",
        callback_data: `drc:reject:${application.public_id}`
      }
    ]]
  };

  return sendTelegramMessage(message, replyMarkup);
}

async function configureTelegramWebhook() {
  if (!BOT_TOKEN || !ADMIN_CHAT_ID) {
    console.log(
      "Telegram review is not configured. Check TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID."
    );
    return;
  }

  if (!APP_BASE_URL.startsWith("https://")) {
    console.error("Telegram webhook requires an HTTPS APP_BASE_URL.");
    return;
  }

  try {
    await telegramRequest("setWebhook", {
      url: `${APP_BASE_URL}/telegram/webhook`,
      secret_token: TELEGRAM_WEBHOOK_SECRET,
      allowed_updates: ["callback_query"]
    });

    console.log("Telegram webhook registered successfully.");
  } catch (err) {
    console.error("Telegram webhook registration failed:", err.message);
  }
}

/* APPLICATION DECISION LOGIC */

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

async function applyDecision(publicId, action, note = "") {
  if (!["accept", "reject"].includes(action)) {
    throw new Error("Invalid decision.");
  }

  const current = await pool.query(
    `SELECT status
     FROM drc_loan_applications
     WHERE public_id = $1`,
    [publicId]
  );

  if (!current.rowCount) {
    throw new Error("Application not found.");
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
       AND status = $4
     RETURNING public_id, status, decision_note`,
    [
      nextStatus,
      note || defaultNote,
      publicId,
      currentStatus
    ]
  );

  if (!result.rowCount) {
    throw new Error("The application was already updated. Refresh and check its status.");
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
      telegramConfigured: Boolean(BOT_TOKEN && ADMIN_CHAT_ID),
      telegramWebhookUrl: `${APP_BASE_URL}/telegram/webhook`
    });
  } catch (err) {
    res.status(503).json({
      ok: false,
      database: "unavailable",
      telegramConfigured: Boolean(BOT_TOKEN && ADMIN_CHAT_ID)
    });
  }
});

/* TELEGRAM WEBHOOK */

app.post("/telegram/webhook", async (req, res) => {
  const suppliedSecret = String(
    req.get("x-telegram-bot-api-secret-token") || ""
  );

  const a = Buffer.from(suppliedSecret);
  const b = Buffer.from(TELEGRAM_WEBHOOK_SECRET);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.sendStatus(401);
  }

  const callback = req.body?.callback_query;

  if (!callback) {
    return res.sendStatus(200);
  }

  const callbackChatId = String(
    callback.message?.chat?.id ?? ""
  );

  if (!ADMIN_CHAT_ID || callbackChatId !== ADMIN_CHAT_ID) {
    try {
      await telegramRequest("answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "Not authorized.",
        show_alert: true
      });
    } catch (err) {
      console.error("Telegram callback response failed:", err.message);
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
    const decision = await applyDecision(publicId, action);

    await telegramRequest("answerCallbackQuery", {
      callback_query_id: callback.id,
      text: action === "accept" ? "Application accepted." : "Application rejected."
    });

    const oldText = callback.message?.text || "";

    await telegramRequest("editMessageText", {
      chat_id: ADMIN_CHAT_ID,
      message_id: callback.message.message_id,
      text:
        oldText +
        `\n\nDecision: ${decision.status}`,
      disable_web_page_preview: true
    });

    await sendTelegramMessage(
      `Application ${publicId} updated.\nNew status: ${decision.status}`
    );
  } catch (err) {
    console.error("Telegram decision failed:", err.message);

    try {
      await telegramRequest("answerCallbackQuery", {
        callback_query_id: callback.id,
        text: err.message,
        show_alert: true
      });
    } catch (callbackErr) {
      console.error("Callback alert failed:", callbackErr.message);
    }
  }

  return res.sendStatus(200);
});

/* PROMOTER REGISTRATION */

app.post("/api/promoters/register", async (req, res) => {
  const fullName = cleanString(req.body?.fullName, 120);
  const email = cleanString(req.body?.email, 160).toLowerCase();

  if (!fullName || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({
      error: "Enter your name and a valid email address."
    });
  }

  const referralCode = crypto
    .randomBytes(5)
    .toString("hex")
    .toUpperCase();

  try {
    const result = await pool.query(
      `INSERT INTO drc_loan_promoters
       (full_name, email, referral_code)
       VALUES ($1, $2, $3)
       RETURNING full_name, email, referral_code`,
      [fullName, email, referralCode]
    );

    res.status(201).json({
      ...result.rows[0],
      referralUrl: `${APP_BASE_URL}/?ref=${referralCode}`
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({
        error: "That email is already registered as a promoter."
      });
    }

    console.error("Promoter registration failed:", err);

    res.status(500).json({
      error: "Could not register promoter."
    });
  }
});

/* REFERRAL VALIDATION */

app.get("/api/referrals/:code", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT referral_code
       FROM drc_loan_promoters
       WHERE referral_code = $1`,
      [cleanString(req.params.code, 40).toUpperCase()]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Referral code not found."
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

  // Only Reference 1 is required at initial submission.
  // References 2 and 3 are entered later at their respective stages.
  const reference1 = String(b.reference1 || "").trim();

  const referralCode = cleanString(b.referralCode, 40) || null;

  if (![
    "English",
    "Français",
    "Lingala",
    "Kiswahili",
    "Tshiluba",
    "Kikongo"
  ].includes(language)) {
    return res.status(400).json({
      error: "Choose a supported language."
    });
  }

  if (![
    "Personal Loan",
    "Emergency Loan",
    "School Fees Loan",
    "Business Loan"
  ].includes(loanType)) {
    return res.status(400).json({
      error: "Choose a valid loan type."
    });
  }

  if (!["CDF", "USD"].includes(currency)) {
    return res.status(400).json({
      error: "Choose CDF or USD."
    });
  }

  if (
    !Number.isFinite(amount) ||
    amount <= 0 ||
    amount > 20000000
  ) {
    return res.status(400).json({
      error: "Enter a valid loan amount."
    });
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
      error: "Enter a four-digit, non-secret application reference. Never enter an OTP or mobile-money PIN."
    });
  }

  const interest = Math.round(amount * 0.045 * 100) / 100;
  const total = Math.round((amount + interest) * 100) / 100;
  const monthly = Math.round((total / months) * 100) / 100;

  const publicId =
    "DRC-" + crypto.randomBytes(4).toString("hex").toUpperCase();

  try {
    const result = await pool.query(
      `INSERT INTO drc_loan_applications
       (
         public_id,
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
         $11,$12,$13,$14,$15,$16,$17,$18
       )
       RETURNING
         public_id,
         status,
         interest,
         total_repayment,
         monthly_installment`,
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
        reference1,
        "",
        ""
      ]
    );

    const reviewData = {
      public_id: publicId,
      full_name: fullName,
      phone,
      loan_type: loanType,
      amount,
      currency,
      months
    };

    await sendReviewMessage(reviewData, 1);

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
         public_id,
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

/* ADMIN: LIST APPLICATIONS */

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

/* ADMIN: APPLICATION DECISIONS */

app.post(
  "/api/admin/applications/:publicId/decision",
  adminOnly,
  async (req, res) => {
    const action = cleanString(req.body?.action, 10).toLowerCase();
    const note = cleanString(req.body?.note, 200);

    if (!["accept", "reject"].includes(action)) {
      return res.status(400).json({
        error: "Action must be accept or reject."
      });
    }

    try {
      const result = await applyDecision(
        cleanString(req.params.publicId, 30),
        action,
        note
      );

      res.json(result);
    } catch (err) {
      const status = err.message === "Application not found."
        ? 404
        : 409;

      res.status(status).json({
        error: err.message || "Could not record decision."
      });
    }
  }
);

/* WEBSITE PAGE ROUTING */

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
      configureTelegramWebhook();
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
