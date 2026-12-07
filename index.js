const express = require("express");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

// ---------- Config ----------
const config = {
  SMTP_HOST: "smtp.gmail.com",
  SMTP_USER: "mdrifathossainshuvo2812@gmail.com", // change if your domain is different
  SMTP_PASS: "nvzrippndptsrhgw",
  SMTP_FROM: "MyApp <mdrifathossainshuvo2812@gmail.com>", // change if your domain is different
  OTP_SECRET: "a3f9c1e7b2d84f60915ce8a7d3b6f2041c9e5a8d7b3f6c2e90a1d4b8e7f35c62",
  JWT_SECRET: "7d2e9b4a1f8c3e6d05a9b7c4e1f2d8a36b5c9e0f4a7d1b8c3e6f2a9d5b0c4e81",
  FRONTEND_URL: "http://localhost:5173",
  PORT: 4000,
};

const app = express();

app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: config.FRONTEND_URL, credentials: true }));

// Demo storage. For production use Redis or a database.
const otpStore = new Map(); // email -> { hash, expires, attempts, lastSent }

const transporter = nodemailer.createTransport({
  host: config.SMTP_HOST,
  port: 465,
  secure: true, // port 465 uses SSL
  auth: { user: config.SMTP_USER, pass: config.SMTP_PASS },
});

// Check the email settings once when the server starts
transporter
  .verify()
  .then(() => console.log("Email server connected OK"))
  .catch((err) => console.error("Email connection FAILED:", err.message));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: "Too many requests, try again later" },
});

// ---------- Helpers ----------
const hashOtp = (otp) =>
  crypto.createHmac("sha256", config.OTP_SECRET).update(otp).digest("hex");

const cleanEmail = (value) => String(value || "").trim().toLowerCase();

// Sends async errors to the error handler at the bottom
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// ---------- Routes ----------

// 1. Request an OTP
app.post(
  "/auth/request-otp",
  limiter,
  asyncHandler(async (req, res) => {
    const email = cleanEmail(req.body.email);

    if (!/^\S+@\S+\.\S+$/.test(email)) {
      return res.status(400).json({ error: "Invalid email" });
    }

    // 60 second cooldown between codes
    const existing = otpStore.get(email);
    if (existing && Date.now() - existing.lastSent < 60 * 1000) {
      return res
        .status(429)
        .json({ error: "Please wait a minute before requesting a new code" });
    }

    const otp = crypto.randomInt(100000, 1000000).toString();

    await transporter.sendMail({
      from: config.SMTP_FROM,
      to: email,
      subject: "Your MyApp login code",
      text: `Your MyApp login code is ${otp}. It expires in 5 minutes.`,
      html: `<p>Your <b>MyApp</b> login code is:</p>
             <h2 style="letter-spacing:4px">${otp}</h2>
             <p>It expires in 5 minutes. If you didn't request this, ignore this email.</p>`,
    });

    otpStore.set(email, {
      hash: hashOtp(otp),
      expires: Date.now() + 5 * 60 * 1000,
      attempts: 0,
      lastSent: Date.now(),
    });

    res.json({ message: "Code sent. Check your email." });
  })
);

// 2. Verify the OTP and log in
app.post(
  "/auth/verify-otp",
  limiter,
  asyncHandler(async (req, res) => {
    const email = cleanEmail(req.body.email);
    const otp = String(req.body.otp || "").trim();

    const record = otpStore.get(email);

    if (!record || Date.now() > record.expires) {
      otpStore.delete(email);
      return res.status(400).json({ error: "Code expired. Request a new one." });
    }

    if (record.attempts >= 5) {
      otpStore.delete(email);
      return res
        .status(429)
        .json({ error: "Too many wrong attempts. Request a new code." });
    }

    record.attempts += 1;

    const isValid = crypto.timingSafeEqual(
      Buffer.from(hashOtp(otp)),
      Buffer.from(record.hash)
    );

    if (!isValid) {
      return res.status(400).json({ error: "Wrong code" });
    }

    otpStore.delete(email); // one-time use

    // TODO: find or create the user in your database here

    const token = jwt.sign({ email }, config.JWT_SECRET, { expiresIn: "7d" });

    res.cookie("token", token, {
      httpOnly: true,
      sameSite: "lax",
      secure: false, // set to true only when the site runs on HTTPS
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({ email });
  })
);

// 3. Who am I? (checks the login cookie)
app.get(
  "/me",
  asyncHandler(async (req, res) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ error: "Not logged in" });

    try {
      const user = jwt.verify(token, config.JWT_SECRET);
      res.json({ email: user.email });
    } catch {
      res.status(401).json({ error: "Invalid or expired session" });
    }
  })
);

// 4. Logout
app.post(
  "/auth/logout",
  asyncHandler(async (req, res) => {
    res.clearCookie("token");
    res.json({ ok: true });
  })
);

// ---------- Always return JSON, never HTML ----------
app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
});

app.use((err, req, res, next) => {
  console.error("Server error:", err.message);
  res.status(500).json({ error: "Server error. Check the backend terminal." });
});

app.listen(config.PORT, () =>
  console.log(`API running on http://localhost:${config.PORT}`)
);