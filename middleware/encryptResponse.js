import { encryptData } from "../utils/crypto.js";

export const encryptResponse = (req, res, next) => {
  const originalJson = res.json;

  res.json = function (data) {
    const encrypted = encryptData(data);
    return originalJson.call(this, { data: encrypted });
  };

  next();
};
