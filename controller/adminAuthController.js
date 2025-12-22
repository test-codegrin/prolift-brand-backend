import { db } from "../config/db.js";
import { transporter } from "../config/mailer.js";
import { generateOTP } from "../utils/otp.js";
import { generateAdminToken } from "../utils/jwt.js";

/**
 * OTP store
 * key   -> email
 * value -> { otp, expiresAt }
 */
const otpStore = new Map();

export const sendAdminOTP = async (req, res) => {
  let { email } = req.body;
  email = email.trim().toLowerCase();

  if (!email) {
    return res.status(400).json({ message: "Email is required" });
  }

  try {
    // Check if admin exists
    const [admins] = await db.query(
      "SELECT id, admin_name FROM admin WHERE email = ? ",
      [email]
    );

    // Admin not found → reject
    if (admins.length === 0) {
      return res.status(403).json({
        message: "Unauthorized email. Admin access only."
      });
    }

    const admin = admins[0];
    const userName = admin.admin_name || "";

    //  Generate OTP
    const otp = generateOTP();
    const expiresAt = Date.now() + 5 * 60 * 1000; // 5 minutes

    //  Store OTP (temporary)
    otpStore.set(email, { otp, expiresAt });

    // Send email
    await transporter.sendMail({
      from: `"Admin Login" <${process.env.MAIL_USER}>`,
      to: email,
      subject: "Your Admin Login Verification Code",
      html: `
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 600px;
            margin: 0 auto;
            padding: 20px;
          }
          .container {
            background-color: #f9f9f9;
            border-radius: 8px;
            padding: 30px;
            border: 1px solid #e0e0e0;
          }
          .header {
            text-align: center;
            margin-bottom: 30px;
          }
          .header h1 {
            color: #1a1a1a;
            margin: 0;
            font-size: 24px;
          }
          .otp-box {
            background-color: #ffffff;
            border: 2px dashed #4CAF50;
            border-radius: 8px;
            padding: 20px;
            text-align: center;
            margin: 30px 0;
          }
          .otp-code {
            font-size: 36px;
            font-weight: bold;
            color: #4CAF50;
            letter-spacing: 8px;
            margin: 10px 0;
          }
          .message {
            text-align: center;
            margin: 20px 0;
          }
          .warning {
            background-color: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 12px;
            margin: 20px 0;
            font-size: 14px;
          }
          .footer {
            text-align: center;
            margin-top: 30px;
            font-size: 12px;
            color: #666;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>Login Verification Code</h1>
          </div>

          <div class="message">
            <p>Hello${userName ? ' ' + userName : ''},</p>
            <p>Your one-time verification code is:</p>
          </div>

          <div class="otp-box">
            <div class="otp-code">${otp}</div>
          </div>

          <div class="message">
            <p>Enter this code to complete your login.</p>
            <p><strong>This code will expire in 5 minutes.</strong></p>
          </div>

          <div class="warning">
            ⚠️ If you didn't request this code, please ignore this email. Someone may have entered your email address by mistake.
          </div>

          <div class="footer">
            <p>This is an automated message, please do not reply.</p>
            <p>&copy; ${new Date().getFullYear()} prolift brand. All rights reserved.</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
      Your Login Verification Code

      Hello${userName ? ' ' + userName : ''},

      Your one-time verification code is: ${otp}

      Enter this code to complete your login.
      This code will expire in 5 minutes.

      If you didn't request this code, please ignore this email.

      This is an automated message, please do not reply.
    `
    });

    return res.json({ message: "OTP sent to admin email" });

  } catch (error) {
    console.error("SendAdminOTP Error:", error);
    return res.status(500).json({ message: "Failed to send OTP" });
  }
};

// VERIFY OTP + ISSUE JWT
export const verifyAdminOTP = async (req, res) => {
  let { email, otp } = req.body || {};
  

  if (!email || !otp)
    return res.status(400).json({ message: "Email and OTP are required" });
  
  email = email.trim().toLowerCase(); 

  const storedOtpData = otpStore.get(email);

  if (!storedOtpData) {
    return res.status(401).json({ message: "OTP not found or expired" });
  }

  if (Date.now() > storedOtpData.expiresAt) {
    otpStore.delete(email);
    return res.status(401).json({ message: "OTP expired" });
  }

  if (storedOtpData.otp !== otp) {
    return res.status(401).json({ message: "Invalid OTP" });
  }

  // OTP verified → remove it
  otpStore.delete(email);

  // Fetch admin details
  const [[admin]] = await db.query(
    "SELECT id, email, admin_name FROM admin WHERE email = ?",
    [email]
  );

  // Generate JWT
  const token = generateAdminToken({
    adminId: admin.id,
    email: admin.email,
  });

  res.json({
    message: "Admin authenticated successfully",
    token,
    admin: {
      id: admin.id,
      email: admin.email,
      admin_name: admin.admin_name,
    },
  });
};

// RESEND OTP
export const resendAdminOTP = async (req, res) => {
  let { email } = req.body;
  email = email.trim().toLowerCase();

  if (!email) {
    return res.status(400).json({ message: "Email is required" });
  }

  try {
    // Check admin exists
    const [admins] = await db.query(
      "SELECT id, admin_name FROM admin WHERE email = ?",
      [email]
    );

    if (admins.length === 0) {
      return res.status(403).json({
        message: "Unauthorized email. Admin access only."
      });
    }

    const admin = admins[0];
    const userName = admin.admin_name || "";

    // const existingOtpData = otpStore.get(email);

    // // ⏱ Cooldown check (60 seconds)
    // if (
    //   existingOtpData &&
    //   Date.now() - existingOtpData.lastSentAt < 60 * 1000
    // ) {
    //   const waitTime = Math.ceil(
    //     (60 * 1000 - (Date.now() - existingOtpData.lastSentAt)) / 1000
    //   );

    //   return res.status(429).json({
    //     message: `Please wait ${waitTime}s before requesting a new OTP`
    //   });
    // }

    // Generate new OTP
    const otp = generateOTP();
    const expiresAt = Date.now() + 5 * 60 * 1000;

    otpStore.set(email, {
      otp,
      expiresAt,
      lastSentAt: Date.now(),
    });

    // Send email
    await transporter.sendMail({
      from: `"Admin Login" <${process.env.MAIL_USER}>`,
      to: email,
      subject: "Admin Login New Verification Code",
      html: `
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 600px;
            margin: 0 auto;
            padding: 20px;
          }
          .container {
            background-color: #f9f9f9;
            border-radius: 8px;
            padding: 30px;
            border: 1px solid #e0e0e0;
          }
          .header {
            text-align: center;
            margin-bottom: 30px;
          }
          .header h1 {
            color: #1a1a1a;
            margin: 0;
            font-size: 24px;
          }
          .otp-box {
            background-color: #ffffff;
            border: 2px dashed #4CAF50;
            border-radius: 8px;
            padding: 20px;
            text-align: center;
            margin: 30px 0;
          }
          .otp-code {
            font-size: 36px;
            font-weight: bold;
            color: #4CAF50;
            letter-spacing: 8px;
            margin: 10px 0;
          }
          .message {
            text-align: center;
            margin: 20px 0;
          }
          .warning {
            background-color: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 12px;
            margin: 20px 0;
            font-size: 14px;
          }
          .footer {
            text-align: center;
            margin-top: 30px;
            font-size: 12px;
            color: #666;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>Login Verification Code</h1>
          </div>

          <div class="message">
            <p>Hello${userName ? ' ' + userName : ''},</p>
            <p>Your one-time verification code is:</p>
          </div>

          <div class="otp-box">
            <div class="otp-code">${otp}</div>
          </div>

          <div class="message">
            <p>Enter this code to complete your login.</p>
            <p><strong>This code will expire in 5 minutes.</strong></p>
          </div>

          <div class="warning">
            ⚠️ If you didn't request this code, please ignore this email. Someone may have entered your email address by mistake.
          </div>

          <div class="footer">
            <p>This is an automated message, please do not reply.</p>
            <p>&copy; ${new Date().getFullYear()} prolift brand. All rights reserved.</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `
      Your Login Verification Code

      Hello${userName ? ' ' + userName : ''},

      Your one-time verification code is: ${otp}

      Enter this code to complete your login.
      This code will expire in 5 minutes.

      If you didn't request this code, please ignore this email.

      This is an automated message, please do not reply.
    `
    });

    return res.json({ message: "OTP resent successfully" });

  } catch (error) {
    console.error("ResendAdminOTP Error:", error);
    return res.status(500).json({ message: "Failed to resend OTP" });
  }
};
