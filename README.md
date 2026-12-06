# DRC LOANS AIRTEL

A starter Node.js/Express + PostgreSQL application for loan enquiries and non-secret application-reference review.

## Important safeguards
- The three four-digit values are application tracking references only.
- Never ask for or store Airtel Money PINs, OTPs, SMS codes, or account passwords.
- This starter does not transfer money or claim Airtel affiliation. Add disbursement only through an authorized Airtel Money merchant/API agreement.
- Obtain legal approval, publish lender identity, fees, APR/repayment terms, privacy notice, complaints contact, and eligibility rules before accepting real customers.
- The 4.5% flat interest is applied once to principal for the whole term, not monthly.

## Deploy on Render
1. Create a PostgreSQL database on Render.
2. Create a Web Service connected to this repository.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add environment variables from `.env.example`.
6. Set `DATABASE_URL` to the Render PostgreSQL **Internal Database URL** where possible.
7. Set `ADMIN_SECRET` to a long random value.
8. Deploy. Check `https://YOUR-SERVICE.onrender.com/api/health`.

The server creates its table at startup and exits if database initialization fails, avoiding a misleading healthy deployment.

## Admin API
Send `x-admin-secret: YOUR_ADMIN_SECRET`.

- `GET /api/admin/applications`
- `GET /api/admin/applications?status=pending_ref1`
- `POST /api/admin/applications/DRC-XXXXXXXX/decision`
  JSON body: `{"action":"accept"}` or `{"action":"reject","note":"Reference could not be confirmed."}`

Workflow:
`pending_ref1` -> accept -> `pending_ref2` -> accept -> `pending_ref3` -> accept -> `submitted_for_review`.

Rejections move to a rejected state. The applicant status endpoint is:
`GET /api/application/DRC-XXXXXXXX/status`

This starter intentionally does not include a public admin dashboard or per-promoter Telegram bots yet. The API supports the review workflow; secure admin UI and promoter onboarding should be added before launch.

## Pages
- `/` customer application
- `/promoter.html` promoter registration and referral link
- `/admin.html` administrator review dashboard (protect access to this URL; secret is required)

## Referral tracking
Promoter registrations generate unique referral codes. Share links in the form `https://YOUR-SERVICE.onrender.com/?ref=CODE`. Applications store the referral code submitted in the URL.

## Important workflow note
This project uses non-secret application references only. Do not add OTP/SMS-code/mobile-money PIN collection. The administrator dashboard can accept/reject the current reference stage. A rejection returns the applicant to the appropriate entry stage.

## Render environment variables
- `DATABASE_URL`: Render PostgreSQL internal connection URL
- `ADMIN_SECRET`: long random admin-only secret (minimum 24 characters)
- `APP_BASE_URL`: full deployed URL, e.g. `https://your-service.onrender.com`
- `NODE_ENV`: `production`
- `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`: optional single admin notification bot

## Not included yet
- Separate Telegram bot/token setup for each promoter.
- Airtel Money payment/disbursement API integration.
- Multi-language translation of every page (the language selector is present; English is the current interface language).
- Full compliance/legal onboarding and loan servicing.
Do not launch for real lending until these items, the applicable DRC licensing requirements, and privacy/security review are completed.
