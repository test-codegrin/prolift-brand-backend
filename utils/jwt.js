import jwt from "jsonwebtoken";

export const generateAdminToken = (payload) => {
  return jwt.sign(payload, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || "1d",
  });
};

export const generateUserToken = (payload) => {
  return jwt.sign(payload, process.env.JWT_USER_SECRET, {
    expiresIn: process.env.JWT_USER_EXPIRES_IN || "7d",
  });
};
