import { decryptData } from "../utils/crypto.js";

export const decryptRequest = (req, res, next) => {
  try {
    // Expect encrypted payload in req.body.data
    if (req.body?.data) {
      req.body = decryptData(req.body.data);
    }
    next();
  } catch (error) {
    return res.status(400).json({
      message: "Invalid encrypted request",
    });
  }
};
