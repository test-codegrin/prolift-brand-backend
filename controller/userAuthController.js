import { db } from "../config/db.js";
import bcrypt from "bcryptjs";
import { generateUserToken } from "../utils/jwt.js";
import { OAuth2Client } from "google-auth-library";

const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// REGISTER
export const registerUser = async (req, res) => {
  let { email, password, name } = req.body;

  if (!email || !password)
    return res.status(400).json({ message: "All fields required" });

  email = email.trim().toLowerCase(); 

  try {
    const hashedPassword = await bcrypt.hash(password, 10);

    await db.query(
      "INSERT INTO users (email, password, name) VALUES (?, ?, ?)",
      [email, hashedPassword, name]
    );

    res.json({ message: "User registered successfully" });
  } catch (err) {
    res.status(400).json({ message: "Email already exists" });
  }
};


// LOGIN
export const loginUser = async (req, res) => {
  let { email, password } = req.body;

  if (!email || !password)
    return res.status(400).json({ message: "Email and password required" });

  email = email.trim().toLowerCase(); 

  const [[user]] = await db.query(
    "SELECT * FROM users WHERE email = ?",
    [email]
  );

  if (!user || !user.password)
    return res.status(401).json({ message: "Invalid credentials" });

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch)
    return res.status(401).json({ message: "Invalid credentials" });

  const token = generateUserToken({
    userId: user.id,
    email: user.email,
  });

  res.json({
    message: "Login successful",
    token,
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
    },
  });
};


// GOOGLE LOGIN
export const googleLogin = async (req, res) => {
  const { idToken } = req.body;

  const ticket = await googleClient.verifyIdToken({
    idToken,
    audience: process.env.GOOGLE_CLIENT_ID,
  });

  let { email, name, sub } = ticket.getPayload();

  email = email.trim().toLowerCase(); 

  let [[user]] = await db.query(
    "SELECT * FROM users WHERE email = ?",
    [email]
  );

  if (!user) {
    const [result] = await db.query(
      "INSERT INTO users (email, name, google_id) VALUES (?, ?, ?)",
      [email, name, sub]
    );

    user = { id: result.insertId, email, name };
  }

  const token = generateUserToken({
    userId: user.id,
    email: user.email,
  });

  res.json({
    message: "Google login successful",
    token,
    user,
  });
};
