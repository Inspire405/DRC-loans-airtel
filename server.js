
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
  ""
).replace(/\/+$/, "");

const BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const ADMIN_CHAT_ID = (process.env.TELEGRAM_CHAT_ID || "").trim();

if (!DATABASE_URL) {
  console.error("FATAL: DATABASE_URL is required.");
  process.exit(1);
}

if (!ADMIN_SECRET || ADMIN_SECRET.length < 24) {
  console.error(
    "FATAL: Set ADMIN_SECRET to a random value of at least 24 characters."
  );
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl:
    process.env.NODE_ENV === "production"
      ? { rejectUnauthorized: false }
      : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.use(express.json({ limit: "30kb" }));

app.use(
  express.static(path.join(__dirname, "public"), {
    extensions: ["html"]
  })
);

const schema = `
CREATE TABLE IF NOT EXISTS applications (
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

CREATE INDEX IF NOT EXISTS applications_status_idx
ON applications(status);

CREATE INDEX IF NOT EXISTS applications_referral_idx
ON applications(referral_code);

CREATE TABLE IF NOT EXISTS promoters (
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
  // Non-secret application tracking references only.
  // Never use OTPs or mobile-money PINs.
  return /^\d{4}$/.test(String(value || ""));
}

function validPhone(value) {
  return /^\+243\d{9}$/.test(String(value || ""));
}

function adminOnly(req, res, next) {
  const supplied = String(req.get("x-admin-secret") || "");

  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_SECRET);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();
}

async function telegram(message) {
  if (!BOT_TOKEN || !ADMIN_CHAT_ID) return;

  try {
    const response = await fetch(
      `https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json"
        },
        body: JSON.stringify({
          chat_id: ADMIN_CHAT_ID,
          text: message,
          disable_web_page_preview: true
        })
      }
    );

    if (!response.ok) {
      console.error(
        "Telegram notification failed:",
        response.status
      );
    }
  } catch (err) {
    console.error(
      "Telegram notification error:",
      err.message
    );
  }
}

// HEALTH CHECK

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      database: "connected"
    });
  } catch {
    res.status(503).json({
      ok: false,
      database: "unavailable"
    });
  }
});

// PROMOTER REGISTRATION

app.post("/api/promoters/register", async (req, res) => {
  const fullName = cleanString(req.body?.fullName, 120);
  const email = cleanString(req.body?.email, 160).toLowerCase();

  if (
    !fullName ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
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
      `INSERT INTO promoters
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

// REFERRAL VALIDATION

app.get("/api/referrals/:code", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT referral_code
       FROM promoters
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

// NEW LOAN APPLICATION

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

  const refs = [
    b.reference1,
    b.reference2,
    b.reference3
  ].map(value => String(value || "").trim());

  const referralCode =
    cleanString(b.referralCode, 40) || null;

  if (
    ![
      "English",
      "Français",
      "Lingala",
      "Kiswahili",
      "Tshiluba",
      "Kikongo"
    ].includes(language)
  ) {
    return res.status(400).json({
      error: "Choose a supported language."
    });
  }

  if (
    ![
      "Personal Loan",
      "Emergency Loan",
      "School Fees Loan",
      "Business Loan"
    ].includes(loanType)
  ) {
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

  if (
    !Number.isInteger(months) ||
    months < 1 ||
    months > 48
  ) {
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

  if (!refs.every(validRef)) {
    return res.status(400).json({
      error: "Each file reference must be a four-digit, non-secret application reference. Never enter an OTP or mobile-money PIN."
    });
  }

  // Flat 4.5% charged once for the entire loan period.

  const interest =
    Math.round(amount * 0.045 * 100) / 100;

  const total =
    Math.round((amount + interest) * 100) / 100;

  const monthly =
    Math.round((total / months) * 100) / 100;

  const publicId =
    "DRC-" +
    crypto.randomBytes(4).toString("hex").toUpperCase();

  try {
    const result = await pool.query(
      `INSERT INTO applications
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
        refs[0],
        refs[1],
        refs[2]
      ]
    );

    await telegram(
      `New DRC LOANS AIRTEL application
Reference: ${publicId}
Loan: ${amount} ${currency}
Duration: ${months} months
Status: pending_ref1
Review in the secured admin API.`
    );

    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error("Application save failed:", err);

    res.status(500).json({
      error: "Could not save the application. Please try again later."
    });
  }
});

// SUBMIT REFERENCE 2 OR 3

app.post(
  "/api/application/:publicId/reference",
  async (req, res) => {
    const stage = Number(req.body?.stage);
    const reference = String(
      req.body?.reference || ""
    ).trim();

    if (
      ![2, 3].includes(stage) ||
      !validRef(reference)
    ) {
      return res.status(400).json({
        error: "Submit a four-digit, non-secret application reference."
      });
    }

    const pendingStatus =
      stage === 2 ? "pending_ref2" : "pending_ref3";

    const column =
      stage === 2 ? "reference_2" : "reference_3";

    const allowedStatuses =
      stage === 2
        ? ["awaiting_ref2_input", "rejected_ref2"]
        : ["awaiting_ref3_input", "rejected_ref3"];

    try {
      const result = await pool.query(
        `UPDATE applications
         SET ${column} = $1,
             status = $2,
             updated_at = NOW()
         WHERE public_id = $3
           AND status = ANY($4::text[])
         RETURNING public_id, status`,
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

      await telegram(
        `Application ${result.rows[0].public_id}: reference stage ${stage} submitted for administrator review.`
      );

      res.json(result.rows[0]);
    } catch (err) {
      console.error("Reference submission failed:", err);

      res.status(500).json({
        error: "Could not submit the reference."
      });
    }
  }
);

// APPLICATION STATUS

app.get(
  "/api/application/:publicId/status",
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT public_id, status, decision_note
         FROM applications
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
  }
);

// ADMIN APPLICATION LIST

app.get(
  "/api/admin/applications",
  adminOnly,
  async (req, res) => {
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
         FROM applications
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
  }
);

// ADMIN ACCEPT / REJECT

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

app.post(
  "/api/admin/applications/:publicId/decision",
  adminOnly,
  async (req, res) => {
    const action = cleanString(
      req.body?.action,
      10
    ).toLowerCase();

    const note = cleanString(
      req.body?.note,
      200
    );

    if (!["accept", "reject"].includes(action)) {
      return res.status(400).json({
        error: "Action must be accept or reject."
      });
    }

    try {
      const current = await pool.query(
        `SELECT status
         FROM applications
         WHERE public_id = $1`,
        [cleanString(req.params.publicId, 30)]
      );

      if (!current.rowCount) {
        return res.status(404).json({
          error: "Application not found."
        });
      }

      const next =
        transitions[current.rows[0].status]?.[action];

      if (!next) {
        return res.status(409).json({
          error: "This application is not awaiting a decision."
        });
      }

      const result = await pool.query(
        `UPDATE applications
         SET status = $1,
             decision_note = $2,
             updated_at = NOW()
         WHERE public_id = $3
         RETURNING public_id, status, decision_note`,
        [
          next,
          note ||
            (action === "reject"
              ? "Reference could not be confirmed. Please check and resubmit through the official process."
              : "Accepted"),
          cleanString(req.params.publicId, 30)
        ]
      );

      await telegram(
        `Application ${result.rows[0].public_id}: ${next}`
      );

      res.json(result.rows[0]);
    } catch (err) {
      console.error(err);

      res.status(500).json({
        error: "Could not record decision."
      });
    }
  }
);

// WEBSITE FALLBACK
// Express 5 compatible: do not use app.get("*", ...).

app.use((req, res, next) => {
  if (
    req.method !== "GET" ||
    req.path.startsWith("/api/")
  ) {
    return next();
  }

  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

// START SERVER ONLY AFTER DATABASE INITIALIZATION

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(
        `DRC LOANS AIRTEL running on port ${PORT}`
      );
    });
  })
  .catch(err => {
    console.error(
      "Database initialization failed:",
      err
    );

    process.exit(1);
  });

process.on("SIGTERM", async () => {
  await pool.end();
  process.exit(0);
});
