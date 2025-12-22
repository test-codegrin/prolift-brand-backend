import { db } from "../config/db.js";

export const getUserProfile = async (req, res) => {
  try {
    const userId = req.user.userId;

    const [[user]] = await db.query(
      "SELECT id, email, name FROM users WHERE id = ?",
      [userId]
    );

    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    res.json({
      message: "User profile fetched successfully",
      user,
    });
  } catch (error) {
    console.error("GetUserProfile Error:", error);
    res.status(500).json({ message: "Failed to fetch user profile" });
  }
};
